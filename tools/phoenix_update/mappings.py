#!/usr/bin/env python3
"""Versioned mapping registry and runtime target resolution for Phoenix.

Phoenix 1.8.9 ships a new obfuscated ``client.jar`` on most game updates.  The
OpenSlinky sources are always written against one *mapping set*: the compact
snapshot (``baseline.dat.gz``) plus its metadata and bridge/watchdog data that
was captured for a particular ``client.jar`` SHA-256.

This module is the single, version-aware entry point for that data:

  * ``mappings.json`` is a small registry describing the mapping set(s) this
    build supports: Minecraft version, loader, loader version label, the exact
    ``client.jar`` SHA-256 it was built against, and the files that belong to
    it.  Only the shipped/active set is required at runtime; earlier entries
    are kept as metadata for diagnostics (and can be made loadable again by
    putting their snapshot in a directory referenced by ``"dir"``).
  * ``detect_installation()`` reads the Phoenix instance's ``resolved.json``
    and the SHA-256 of its ``client.jar``.  This is the *runtime* version
    detection used by both the update pipeline and the standalone app.
  * ``select_mapping()`` turns that detection into one of four clear states:
    ``up_to_date``, ``update_pending`` (known Minecraft/loader version, new
    jar -> the automatic remapper must run), ``unsupported`` (fail gracefully,
    never launch/inject with a mismatched DLL) or ``error``.
  * ``MappingResolver`` is the abstraction layer used to resolve a class,
    method or field name through a mapping set (snapshot + optional alias /
    manual-pin files) instead of hardcoding lookup details in callers.
  * ``ensure_registry()`` / ``register_active()`` keep the registry in sync
    with ``baseline.json`` and the current source tree.
  * ``record_state()`` atomically writes ``mapping_state.json`` in the state
    directory so every launch/update has a clear, inspectable latest result.

CLI:
    python mappings.py --check            # 0 up-to-date, 10 update pending,
                                          # 3 unsupported, 1 error
    python mappings.py --detect           # JSON detection report
    python mappings.py --sync             # sync registry from baseline.json
    python mappings.py --resolve-class YEn
    python mappings.py --resolve-method "YEn qwe (I)V"
"""
import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import remap  # noqa: E402

SCHEMA = 1
SUPPORTED_LOADERS = ('phoenix',)
DEFAULT_MC_VERSION = '1.8.9'
REGISTRY_NAME = 'mappings.json'
STATE_NAME = 'mapping_state.json'
MAX_KNOWN_MAPPINGS = 32

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_UNSUPPORTED = 3
EXIT_UPDATE_PENDING = 10

MAPPING_FILES = {
    'baseline': 'baseline.dat.gz',
    'baseline_meta': 'baseline.json',
    'bridge': 'bridge.json',
    'watchdog': 'watchdog.json',
    'overrides': 'overrides.json',
}

STATUS_EXIT = {
    'up_to_date': EXIT_OK,
    'update_pending': EXIT_UPDATE_PENDING,
    'unsupported': EXIT_UNSUPPORTED,
    'error': EXIT_ERROR,
}


class MappingError(Exception):
    """Raised when mapping data or the registry is unusable."""


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def utc_now():
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def state_dir():
    base = os.environ.get('SLINKY_STATE_DIR')
    if not base:
        base = os.path.join(os.path.expanduser('~'), '.slinky', 'phoenix_update')
    try:
        os.makedirs(base, exist_ok=True)
    except Exception:
        pass
    return base


def appdata_dir():
    return os.environ.get('APPDATA') or os.path.expanduser('~')


def _read_json(path, default=None):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return default


def _atomic_write_json(path, data):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(data, f, indent=2)
        f.write('\n')
    os.replace(tmp, path)


def mapping_id(mc_version, loader, jar_sha256):
    return '%s-%s-%s' % (loader or 'phoenix', mc_version or 'unknown',
                         (jar_sha256 or 'unknown')[:12])


def _entry_dir(update_dir, entry):
    d = (entry or {}).get('dir') or ''
    if not d:
        return os.path.abspath(update_dir)
    if os.path.isabs(d):
        return d
    return os.path.abspath(os.path.join(update_dir, d))


def _baseline_meta_to_entry(update_dir):
    meta = remap.load_baseline_meta(os.path.join(update_dir, 'baseline.json'))
    digest = (meta.get('jar_sha256') or '').strip()
    if not digest:
        raise MappingError('baseline.json is missing jar_sha256 in %s' % update_dir)
    mc = (meta.get('minecraft_version') or meta.get('mc_version') or DEFAULT_MC_VERSION).strip()
    loader = (meta.get('loader') or 'phoenix').strip()
    entry = {
        'id': mapping_id(mc, loader, digest),
        'minecraft_version': mc,
        'loader': loader,
        'loader_version': (meta.get('loader_version') or '').strip(),
        'jar_sha256': digest,
        'jar_size': int(meta.get('jar_size') or 0),
        'label': meta.get('label') or '',
        'active': True,
        'created_utc': meta.get('captured_utc') or utc_now(),
        'files': dict(MAPPING_FILES),
    }
    for key, fn in (('class_map', 'class_map.json'), ('member_map', 'member_map.json')):
        if os.path.isfile(os.path.join(update_dir, fn)):
            entry['files'][key] = fn
    return entry


# ---------------------------------------------------------------------------
# registry load / validation / save
# ---------------------------------------------------------------------------

def _legacy_registry(update_dir):
    entry = _baseline_meta_to_entry(update_dir)
    return {'schema': SCHEMA, 'mappings': [entry]}


def _validate_registry(reg, source='registry'):
    if not isinstance(reg, dict):
        raise MappingError('%s is not a JSON object' % source)
    if reg.get('schema') != SCHEMA:
        raise MappingError('%s has unsupported schema %r (expected %d)' %
                           (source, reg.get('schema'), SCHEMA))
    entries = reg.get('mappings')
    if not isinstance(entries, list) or not entries:
        raise MappingError('%s has no mapping entries' % source)
    active = 0
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            raise MappingError('%s entry %d is not an object' % (source, i))
        for key in ('id', 'minecraft_version', 'loader', 'jar_sha256'):
            if not isinstance(e.get(key), str) or not e.get(key).strip():
                raise MappingError('%s entry %d is missing %s' % (source, i, key))
        files = e.get('files')
        if not isinstance(files, dict) or not files.get('baseline') or not files.get('baseline_meta'):
            raise MappingError('%s entry %d has no baseline files' % (source, i))
        if e.get('active'):
            active += 1
    if active > 1:
        raise MappingError('%s has %d active entries (expected exactly 1)' % (source, active))
    if active == 0:
        raise MappingError('%s has no active entry' % source)
    return reg


def load_registry(update_dir=None, path=None, allow_legacy=True):
    """Load and validate mappings.json (or synthesize it from baseline.json)."""
    update_dir = os.path.abspath(update_dir or HERE)
    path = path or os.path.join(update_dir, REGISTRY_NAME)
    if not os.path.isfile(path):
        if not allow_legacy:
            raise MappingError('mapping registry not found: %s' % path)
        return _validate_registry(_legacy_registry(update_dir), 'legacy baseline')
    reg = _read_json(path)
    if reg is None:
        raise MappingError('cannot parse mapping registry: %s' % path)
    return _validate_registry(reg, path)


def active_mapping(registry):
    for e in (registry or {}).get('mappings') or []:
        if e.get('active'):
            return e
    return None


def write_registry(registry, update_dir=None, path=None):
    _validate_registry(registry, 'outgoing registry')
    update_dir = os.path.abspath(update_dir or HERE)
    path = path or os.path.join(update_dir, REGISTRY_NAME)
    _atomic_write_json(path, registry)
    return path


def supported_versions(registry):
    entries = (registry or {}).get('mappings') or []
    return sorted(set('%s/%s' % (e.get('loader', ''), e.get('minecraft_version', ''))
                      for e in entries if e.get('active')))


def _set_active(registry, entry):
    old_list = list(registry.get('mappings') or [])
    kept = []
    for e in old_list:
        if e.get('id') == entry.get('id'):
            continue
        e = dict(e)
        if e.get('active'):
            e['active'] = False
            e.setdefault('archived_utc', utc_now())
        kept.append(e)
    new_entry = dict(entry)
    new_entry['active'] = True
    registry['schema'] = SCHEMA
    registry['mappings'] = [new_entry] + kept[:MAX_KNOWN_MAPPINGS - 1]
    return new_entry


def _make_entry(update_dir, mc_version, loader, jar_sha256, jar_size=0,
                loader_version='', label='', created_utc=''):
    entry = {
        'id': mapping_id(mc_version, loader, jar_sha256),
        'minecraft_version': mc_version,
        'loader': loader,
        'loader_version': loader_version or '',
        'jar_sha256': jar_sha256,
        'jar_size': int(jar_size or 0),
        'label': label or '',
        'active': True,
        'created_utc': created_utc or utc_now(),
        'files': dict(MAPPING_FILES),
    }
    for key, fn in (('class_map', 'class_map.json'), ('member_map', 'member_map.json')):
        if os.path.isfile(os.path.join(update_dir, fn)):
            entry['files'][key] = fn
    return entry


def ensure_registry(update_dir=None):
    """Make sure mappings.json exists and its active entry matches baseline.json.

    Returns ``(registry, changed)``.  A missing registry or a registry that is
    behind the current baseline (for example after a manual make_baseline.py
    run) is repaired from ``baseline.json``.  Corrupt registries are replaced
    from the baseline as well, so a damaged metadata file cannot block launches.
    """
    update_dir = os.path.abspath(update_dir or HERE)
    meta = remap.load_baseline_meta(os.path.join(update_dir, 'baseline.json'))
    digest = (meta.get('jar_sha256') or '').strip()
    if not digest:
        raise MappingError('baseline.json is missing jar_sha256 in %s' % update_dir)
    reg = None
    try:
        reg = load_registry(update_dir=update_dir, allow_legacy=False)
    except MappingError:
        reg = None
    active = active_mapping(reg) if reg else None
    if active and active.get('jar_sha256') == digest:
        return reg, False
    entry = _baseline_meta_to_entry(update_dir)
    if reg and active:
        # Keep the metadata of the previous active set as an inactive entry
        # while replacing the active one with the baseline currently on disk.
        reg = {'schema': reg.get('schema', SCHEMA), 'mappings': list(reg.get('mappings') or [])}
    else:
        reg = {'schema': SCHEMA, 'mappings': []}
    _set_active(reg, entry)
    write_registry(reg, update_dir=update_dir)
    return reg, True


def register_active(update_dir, detection, baseline_meta=None, loader_version='', label=''):
    """Record a successful update in mappings.json.

    ``detection`` is the dict returned by detect_installation() (or a minimal
    dict with minecraft_version/jar_sha256).  ``baseline_meta`` is the
    baseline.json payload just written.  The previous active entry is kept as
    inactive metadata (not required at runtime).
    """
    update_dir = os.path.abspath(update_dir or HERE)
    meta = baseline_meta or remap.load_baseline_meta(os.path.join(update_dir, 'baseline.json'))
    digest = (detection.get('jar_sha256') or meta.get('jar_sha256') or '').strip()
    if not digest:
        raise MappingError('cannot register mapping set without jar_sha256')
    try:
        reg = load_registry(update_dir=update_dir, allow_legacy=True)
    except MappingError:
        reg = {'schema': SCHEMA, 'mappings': []}
    mc = (detection.get('minecraft_version') or meta.get('minecraft_version')
          or meta.get('mc_version') or DEFAULT_MC_VERSION).strip()
    loader = (detection.get('loader') or meta.get('loader') or 'phoenix').strip()
    lv = loader_version if loader_version else (meta.get('loader_version') or '')
    entry = _make_entry(update_dir, mc, loader, digest,
                        jar_size=detection.get('jar_size') or meta.get('jar_size') or 0,
                        loader_version=lv,
                        label=label if label is not None else (meta.get('label') or ''),
                        created_utc=meta.get('captured_utc') or utc_now())
    _set_active(reg, entry)
    write_registry(reg, update_dir=update_dir)
    return entry


# ---------------------------------------------------------------------------
# runtime game/loader detection
# ---------------------------------------------------------------------------

def _find_phoenix_jar():
    env = os.environ.get('SLINKY_PHOENIX_JAR')
    if env and os.path.isfile(env):
        return os.path.normpath(env)
    root = os.path.join(appdata_dir(), 'PhoenixLauncher', 'instances')
    if not os.path.isdir(root):
        return None
    cands = []
    for inst in os.listdir(root):
        jar = os.path.join(root, inst, 'client', 'client.jar')
        if os.path.isfile(jar):
            cands.append((os.path.getmtime(jar), jar))
    if not cands:
        return None
    cands.sort(reverse=True)
    return os.path.normpath(cands[0][1])


def _find_resolved_json(jar_path, resolved_json=None):
    if resolved_json and os.path.isfile(resolved_json):
        return os.path.normpath(resolved_json)
    env = os.environ.get('SLINKY_RESOLVED_JSON')
    if env and os.path.isfile(env):
        return os.path.normpath(env)
    if jar_path:
        d = os.path.dirname(os.path.abspath(jar_path))
        for cand in (os.path.join(d, 'resolved.json'),
                     os.path.join(os.path.dirname(d), 'resolved.json')):
            if os.path.isfile(cand):
                return os.path.normpath(cand)
    root = os.path.join(appdata_dir(), 'PhoenixLauncher')
    inst_root = os.path.join(root, 'instances')
    if os.path.isdir(inst_root):
        jar_abs = os.path.abspath(jar_path) if jar_path else ''
        cands = []
        for inst in os.listdir(inst_root):
            rj = os.path.join(inst_root, inst, 'resolved.json')
            if not os.path.isfile(rj):
                continue
            # Prefer the instance that actually contains this client.jar.
            jar_dir = os.path.join(inst_root, inst, 'client')
            preferred = bool(jar_abs) and os.path.abspath(jar_dir).lower() in jar_abs.lower()
            cands.append((0 if preferred else 1, rj))
        if cands:
            cands.sort()
            return os.path.normpath(cands[0][1])
    rj = os.path.join(root, 'resolved.json')
    if os.path.isfile(rj):
        return os.path.normpath(rj)
    return None


def detect_installation(jar_path=None, resolved_json=None, digest=None):
    """Detect the installed Phoenix game/loader version.

    Reads ``resolved.json`` for the Minecraft version (``id``) and hashes the
    installed ``client.jar``.  Never raises for a missing/broken installation;
    the returned dict carries ``status`` (``ok`` / ``missing``) and ``error``.
    """
    det = {
        'status': 'ok',
        'loader': 'phoenix',
        'loader_version': (os.environ.get('SLINKY_PHOENIX_VERSION') or '').strip(),
        'minecraft_version': '',
        'jar_path': '',
        'jar_sha256': '',
        'jar_size': 0,
        'resolved_json': '',
        'instance_dir': '',
        'main_class': '',
        'java_name': '',
        'kind': '',
        'error': '',
        'resolved_error': '',
        'inferred': False,
    }
    jar = os.path.normpath(jar_path) if jar_path else _find_phoenix_jar()
    if not jar or not os.path.isfile(jar):
        det['status'] = 'missing'
        det['error'] = 'Phoenix client.jar not found'
        jar = None
    else:
        det['jar_path'] = jar
        try:
            det['jar_size'] = os.path.getsize(jar)
            det['jar_sha256'] = digest or sha256_file(jar)
        except Exception as e:
            det['status'] = 'missing'
            det['error'] = 'cannot read Phoenix client.jar: %s' % e
            jar = None

    rj = _find_resolved_json(jar, resolved_json)
    resolved = {}
    if rj:
        det['resolved_json'] = rj
        det['instance_dir'] = os.path.dirname(rj)
        data = _read_json(rj, None)
        if isinstance(data, dict):
            resolved = data
            det['minecraft_version'] = str(data.get('id') or '').strip()
            det['main_class'] = str(data.get('main_class') or '')
            det['kind'] = str(data.get('kind') or '')
            java = data.get('java')
            if isinstance(java, dict):
                det['java_name'] = str(java.get('name') or '')
        else:
            det['resolved_error'] = 'cannot parse resolved.json: %s' % rj
    if not det['instance_dir'] and det['jar_path']:
        jd = os.path.dirname(det['jar_path'])
        det['instance_dir'] = os.path.dirname(jd) if os.path.basename(jd).lower() == 'client' else jd
    return det


def select_mapping(registry, detection, update_dir=None):
    """Choose the mapping set for a detected installation.

    Returns a dict with ``status`` (up_to_date / update_pending / unsupported /
    error), ``exit_code``, ``reason``, ``mapping_id``, ``entry`` and the
    detection report.  The decision is based on the *active* mapping set only:
    archived entries are metadata and are never silently used with a DLL built
    against another jar.
    """
    update_dir = os.path.abspath(update_dir or HERE)
    detection = detection or {}
    det_mc = (detection.get('minecraft_version') or '').strip()
    det_loader = (detection.get('loader') or 'phoenix').strip()
    jar_sha = (detection.get('jar_sha256') or '').strip()
    entries = (registry or {}).get('mappings') or []
    active = active_mapping(registry)
    supported = supported_versions(registry)
    res = {
        'status': 'error',
        'exit_code': EXIT_ERROR,
        'reason': '',
        'mapping_id': '',
        'entry': None,
        'detection': detection,
        'supported_versions': supported,
    }
    if detection.get('status') != 'ok' or not detection.get('jar_path'):
        res['reason'] = detection.get('error') or 'Phoenix client.jar not found'
        return res
    if det_loader.lower() not in SUPPORTED_LOADERS:
        res.update(status='unsupported', exit_code=EXIT_UNSUPPORTED,
                   reason='loader %r is not supported (supported: %s)' %
                          (det_loader, ', '.join(SUPPORTED_LOADERS)))
        return res
    if not active:
        res.update(status='error', exit_code=EXIT_ERROR,
                   reason='mapping registry has no active entry')
        return res
    active_mc = (active.get('minecraft_version') or '').strip()
    active_loader = (active.get('loader') or '').strip()
    if active_loader.lower() != det_loader.lower():
        res.update(status='unsupported', exit_code=EXIT_UNSUPPORTED,
                   reason='active mapping set %s is for loader %s, detected %s' %
                          (active.get('id'), active_loader, det_loader))
        return res
    if not det_mc:
        # No resolved.json id (for example a standalone jar in a test): only
        # accept it when it matches the active set's jar, otherwise assume the
        # single supported Minecraft version for a remap and say so.
        if active.get('jar_sha256') == jar_sha:
            det_mc = active_mc
            detection['minecraft_version'] = det_mc
            detection['inferred'] = True
        elif len(set((e.get('minecraft_version') or '') for e in entries if e.get('active'))) == 1:
            det_mc = active_mc
            detection['minecraft_version'] = det_mc
            detection['inferred'] = True
        else:
            res.update(status='unsupported', exit_code=EXIT_UNSUPPORTED,
                       reason='cannot detect the Minecraft version (resolved.json id missing)')
            return res
    if det_mc.lower() != active_mc.lower():
        res.update(status='unsupported', exit_code=EXIT_UNSUPPORTED,
                   reason='Minecraft version %s is not supported by this build '
                          '(supported: %s)' % (det_mc, ', '.join(supported) or 'none'))
        return res
    res['mapping_id'] = active.get('id', '')
    res['entry'] = active
    if jar_sha and active.get('jar_sha256') == jar_sha:
        base_dir = _entry_dir(update_dir, active)
        files = active.get('files') or {}
        missing = [k for k in ('baseline', 'baseline_meta')
                   if not os.path.isfile(os.path.join(base_dir, files.get(k, MAPPING_FILES[k])))]
        if missing:
            res.update(status='error', exit_code=EXIT_ERROR,
                       reason='mapping files missing for %s: %s' %
                              (active.get('id'), ', '.join(missing)))
            return res
        res.update(status='up_to_date', exit_code=EXIT_OK,
                   reason='client.jar matches active mapping set %s' % active.get('id'))
        return res
    res.update(status='update_pending', exit_code=EXIT_UPDATE_PENDING,
               reason='client.jar %s differs from active mapping set %s (%s); '
                      'the automatic remapper will rebuild the mapping' %
                      ((jar_sha[:12] or '?'), active.get('id'), (active.get('jar_sha256') or '')[:12]))
    return res


# ---------------------------------------------------------------------------
# clean resolution abstraction
# ---------------------------------------------------------------------------

def _alias_key(name):
    return (name or '').strip().replace('.', '/')


class MappingResolver:
    """Resolve class / method / field names through one mapping set.

    The mapping set's baseline snapshot is keyed by the jar names the current
    sources were translated to.  Optional alias data (``overrides.json`` plus
    optional ``class_map.json`` / ``member_map.json`` listed in the mapping
    entry) maps logical/source names to those target names:

        classes: {"Source": "Target"}
        methods: {"Source": {"name desc": ["targetName", "targetDesc"]}}
        fields:  {"Source": {"name desc": ["targetName", "targetDesc"]}}

    Every ``resolve_*`` call returns ``None`` when a target cannot be resolved
    unambiguously, so callers fail safely instead of guessing.
    """

    def __init__(self, entry, update_dir=None, baseline=None):
        if not isinstance(entry, dict):
            raise MappingError('invalid mapping entry')
        self.entry = entry
        self.update_dir = os.path.abspath(update_dir or HERE)
        self.base_dir = _entry_dir(self.update_dir, entry)
        self.class_alias = {}
        self.method_alias = {}
        self.field_alias = {}
        self.classes = baseline if baseline is not None else self._load_baseline()
        self._load_alias_files()

    @classmethod
    def from_registry(cls, registry, update_dir=None, mapping_id_=None):
        entry = None
        for e in (registry or {}).get('mappings') or []:
            if mapping_id_ and e.get('id') == mapping_id_:
                entry = e
                break
        if entry is None:
            entry = active_mapping(registry)
        if entry is None:
            raise MappingError('no mapping entry selected')
        return cls(entry, update_dir=update_dir)

    def _file(self, key, default):
        files = self.entry.get('files') or {}
        return os.path.join(self.base_dir, files.get(key, default))

    def _load_baseline(self):
        path = self._file('baseline', MAPPING_FILES['baseline'])
        if not os.path.isfile(path):
            raise MappingError('mapping snapshot not found: %s' % path)
        try:
            return remap.load_baseline(path)
        except Exception as e:
            raise MappingError('cannot load mapping snapshot %s: %s' % (path, e))

    def _load_alias_files(self):
        candidates = [self._file('overrides', MAPPING_FILES['overrides'])]
        for key in ('class_map', 'member_map'):
            files = self.entry.get('files') or {}
            if files.get(key):
                candidates.append(os.path.join(self.base_dir, files[key]))
        for path in candidates:
            if not os.path.isfile(path):
                continue
            data = _read_json(path, {})
            if isinstance(data, dict):
                self._merge_alias(data)

    def _merge_alias(self, data):
        c = data.get('classes')
        if isinstance(c, dict):
            for k, v in c.items():
                if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip():
                    self.class_alias[_alias_key(k)] = v.strip()
        m = data.get('methods')
        if isinstance(m, dict):
            for cls, mp in m.items():
                if isinstance(mp, dict):
                    dst = self.method_alias.setdefault(_alias_key(cls), {})
                    for k, v in mp.items():
                        if isinstance(k, str):
                            dst[k] = v
        f = data.get('fields')
        if isinstance(f, dict):
            for cls, mp in f.items():
                if isinstance(mp, dict):
                    dst = self.field_alias.setdefault(_alias_key(cls), {})
                    for k, v in mp.items():
                        if isinstance(k, str):
                            dst[k] = v

    def class_key(self, name):
        n = (name or '').strip()
        if not n:
            return None
        for cand in (n, n.replace('/', '.'), n.replace('.', '/')):
            if cand in self.classes:
                return cand
        return None

    def resolve_class(self, name):
        n = (name or '').strip()
        if not n:
            return None
        for cand in (n, _alias_key(n)):
            if cand in self.class_alias:
                tgt = self.class_alias[cand]
                if tgt in self.classes or self.class_key(tgt) is not None:
                    return tgt
                return None
        return self.class_key(n)

    def _member_exists(self, kind, cls, name, desc=None):
        key = self.class_key(cls)
        if key is None:
            return False
        rec = self.classes.get(key) or {}
        seq = rec.get('methods' if kind == 'method' else 'fields') or []
        for item in seq:
            if item[0] == name and (not desc or item[1] == desc):
                return True
        return False

    def _alias_lookup(self, kind, cls, name, desc):
        amap = self.method_alias if kind == 'method' else self.field_alias
        keys = [cls, _alias_key(cls)]
        ckey = self.class_key(cls)
        if ckey:
            keys.extend([ckey, _alias_key(ckey)])
        tcls = self.resolve_class(cls)
        if tcls:
            keys.extend([tcls, _alias_key(tcls)])
        seen = set()
        for k in keys:
            if not k or k in seen:
                continue
            seen.add(k)
            mp = amap.get(k)
            if not isinstance(mp, dict):
                continue
            lookup = [(name + ' ' + (desc or '')).strip() if desc else name, name]
            for akey in lookup:
                if akey not in mp:
                    continue
                val = mp[akey]
                if isinstance(val, (list, tuple)):
                    tname = val[0] if len(val) > 0 else name
                    tdesc = val[1] if len(val) > 1 and val[1] is not None else (desc or '')
                elif isinstance(val, str):
                    tname, tdesc = val, (desc or '')
                else:
                    continue
                target_cls = tcls or ckey or cls
                if self._member_exists(kind, target_cls, tname, tdesc):
                    return {'class': target_cls, 'name': tname, 'desc': tdesc,
                            'via': 'alias', 'source_class': cls, 'source_name': name}
                # A manual pin can legitimately point at a member defined on a
                # parent type that is not part of the compact snapshot; accept
                # it when the target class itself was explicitly pinned.
                if tcls and ckey is None:
                    return {'class': target_cls, 'name': tname, 'desc': tdesc,
                            'via': 'alias', 'source_class': cls, 'source_name': name}
        return None

    def resolve_member(self, kind, cls, name, desc=None):
        if kind not in ('method', 'field'):
            raise ValueError('kind must be method or field')
        if not cls or not name:
            return None
        alias = self._alias_lookup(kind, cls, name, desc)
        if alias is not None:
            return alias
        ckey = self.class_key(cls)
        if ckey is None:
            return None
        rec = self.classes.get(ckey) or {}
        seq = rec.get('methods' if kind == 'method' else 'fields') or []
        matches = []
        for item in seq:
            if item[0] != name:
                continue
            if desc is not None and item[1] != desc:
                continue
            pair = (item[0], item[1])
            if pair not in matches:
                matches.append(pair)
        if desc is None and len(matches) != 1:
            # Ambiguous overloads are not guessed.
            return None
        if not matches:
            return None
        target_cls = self.resolve_class(cls) or ckey
        return {'class': target_cls, 'name': matches[0][0], 'desc': matches[0][1],
                'via': 'baseline', 'source_class': cls, 'source_name': name}

    def resolve_method(self, cls, name, desc=None):
        return self.resolve_member('method', cls, name, desc)

    def resolve_field(self, cls, name, desc=None):
        return self.resolve_member('field', cls, name, desc)

    def resolve(self, kind, cls, name=None, desc=None):
        if kind == 'class':
            return self.resolve_class(cls)
        if kind in ('method', 'field'):
            return self.resolve_member(kind, cls, name, desc)
        raise ValueError('unknown mapping kind: %r' % (kind,))

    def stats(self):
        methods = sum(len(c.get('methods') or []) for c in self.classes.values())
        fields = sum(len(c.get('fields') or []) for c in self.classes.values())
        return {'mapping_id': self.entry.get('id', ''), 'classes': len(self.classes),
                'methods': methods, 'fields': fields,
                'class_aliases': len(self.class_alias)}


# ---------------------------------------------------------------------------
# state / diagnostics
# ---------------------------------------------------------------------------

def record_state(status, reason='', mapping_id_='', entry=None, detection=None, extra=None):
    """Atomically record the latest mapping/update result for diagnostics."""
    path = os.path.join(state_dir(), STATE_NAME)
    det = detection or {}
    state = {
        'schema': SCHEMA,
        'updated_utc': utc_now(),
        'status': status,
        'reason': reason or '',
        'mapping_id': mapping_id_ or (entry or {}).get('id', ''),
    }
    for k in ('minecraft_version', 'loader', 'jar_path', 'jar_sha256', 'jar_size',
              'resolved_json', 'inferred'):
        if det.get(k) not in (None, ''):
            state[k] = det[k]
    if extra:
        state.update(extra)
    try:
        _atomic_write_json(path, state)
    except Exception:
        pass
    return state


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(description='Phoenix versioned mapping registry')
    ap.add_argument('--update-dir', default=HERE)
    ap.add_argument('--jar', default='')
    ap.add_argument('--resolved-json', default='')
    ap.add_argument('--check', action='store_true', help='report mapping status and exit with its code')
    ap.add_argument('--detect', action='store_true', help='print installation detection JSON')
    ap.add_argument('--sync', action='store_true', help='sync mappings.json from baseline.json')
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--resolve-class', default='')
    ap.add_argument('--resolve-method', default='', help='"Class name desc"')
    ap.add_argument('--resolve-field', default='', help='"Class name desc"')
    ap.add_argument('--quiet', action='store_true')
    args = ap.parse_args(argv)
    try:
        if args.sync:
            reg, changed = ensure_registry(args.update_dir)
            if args.json:
                print(json.dumps(reg, indent=2))
            elif not args.quiet:
                print('mapping registry synced (%s)' % ('changed' if changed else 'already current'))
            return 0
        det = detect_installation(jar_path=args.jar or None,
                                  resolved_json=args.resolved_json or None)
        if args.detect:
            print(json.dumps(det, indent=2))
            return 0 if det.get('status') == 'ok' else EXIT_ERROR
        reg = load_registry(args.update_dir, allow_legacy=True)
        if args.resolve_class or args.resolve_method or args.resolve_field:
            resolver = MappingResolver(active_mapping(reg), args.update_dir)
            if args.resolve_class:
                out = resolver.resolve_class(args.resolve_class)
            else:
                kind = 'method' if args.resolve_method else 'field'
                raw = args.resolve_method or args.resolve_field
                parts = raw.split(None, 2)
                cls = parts[0] if len(parts) > 0 else ''
                name = parts[1] if len(parts) > 1 else ''
                desc = parts[2] if len(parts) > 2 else None
                out = resolver.resolve(kind, cls, name, desc)
            print(json.dumps(out, indent=2) if args.json else out)
            return 0 if out is not None else EXIT_ERROR
        sel = select_mapping(reg, det, args.update_dir)
        if args.json:
            print(json.dumps(sel, indent=2, default=str))
        elif not args.quiet:
            print('mapping status: %s (%s)' % (sel['status'], sel['reason']))
        return sel['exit_code'] if args.check else (EXIT_OK if sel['status'] in ('up_to_date', 'update_pending') else sel['exit_code'])
    except MappingError as e:
        if not args.quiet:
            print('mapping error: %s' % e, file=sys.stderr)
        return EXIT_ERROR


if __name__ == '__main__':
    sys.exit(main())
