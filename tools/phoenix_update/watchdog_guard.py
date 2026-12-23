#!/usr/bin/env python3
"""Phoenix watchdog analyser + automatic guard for the update pipeline.

Phoenix ships a watchdog (obfuscated in current builds as DWa/xif/Cck/UVb/rWf)
that terminates the JVM with Runtime.halt(1) when it finds a Slinky-like
module:

  * module file name contains a marker (currently "slinky")
  * module file size + SHA-256 match one of the known-file hashes
  * a PE section name starts with a marker (currently ".slinky")
  * the module image contains >= threshold of the signature strings
  * a -javaagent jar contains >= threshold of the signature strings

This module recovers those rules from the (possibly re-obfuscated) client.jar
without relying on class names, then

  1. tells update.py which newly detected signature strings must be renamed
     away in src/data/rdata.s before building (passes --plan to
     tools/sanitize_phoenix_strings.py),
  2. after building verifies the overlay against every detection rule, using
     the decrypted/plain DLL for the string scan (the release build encrypts
     .rdata at rest but decrypts it in memory),
  3. records the extracted rules in watchdog.json and reports diffs between
     Phoenix versions,
  4. picks a fallback deploy file name when the watchdog's filename marker
     would match the default phx_overlay.dll.

If verification finds an unfixable conflict (for example one of our PE section
names starts matching the section marker, or the decrypted image still hits
the signature threshold), update.py aborts and restores the previous sources
so the already-deployed DLL keeps working.
"""
import base64
import collections
import hashlib
import json
import os
import struct
import time

DEFAULT_KEY = bytes([60, 154, 23, 91, 226, 65, 141, 118, 47, 180, 5, 201, 110, 211, 26, 136])

DEFAULT_RULES = {
    'schema': 1,
    'filename_marker': 'slinky',
    'section_prefix': '.slinky',
    'signatures': [
        'SlinkyHooks13',
        'SlinkyChannelHandler',
        'slinky_handler',
        'slinky_init',
        'dev/slinky/module/ModuleManager',
        'dev.slinky.inject.Bootstrap',
    ],
    'threshold': 2,
    'known_files': {
        '46087920': 'cc96a657c49c9aac0da696c3c61cde1b44ec39a0ae08f9a1d2198dc16a13cf81',
        '9497088': '5017c1c70874416396a5ade2b29852ea92c9cdb4c3801aa6ae0fa9f123f20934',
        '3486692': '907d59a0b473c777b030fc5bd2edb778c90e7c8ca56fbd98fe2c5fd48ac85798',
        '2464256': '47d00a4fb5b08701fc895ab62803ecbf68c5486fc41a721b51e13d060691a3c9',
    },
    'scan': {'buffer_size': 65536, 'window_step': 61440, 'pe_probe_size': 4096},
    'decoder': {'class': 'oSc', 'method': 'ykg', 'key': list(DEFAULT_KEY)},
    'classes': {'signature': 'Cck', 'scanner': 'xif', 'scheduler': 'DWa', 'module': 'UVb', 'agent': 'rWf'},
    'scheduler': {'classes': ['DWa'], 'period_seconds': 5, 'thread': 'Phoenix-Worker'},
    'halt_classes': ['DWa'],
    'agent_classes': ['rWf'],
}


# ---------------------------------------------------------------------------
# rule extraction from a parsed jar (bytecode.parse_class dicts)
#
# refs entries are 5-tuples: (token_pos, kind, owner, name, desc)
# ---------------------------------------------------------------------------

def _argc(desc):
    """Argument count of a method descriptor such as '(L;IL;)V'."""
    if not desc or not desc.startswith('('):
        return 0
    try:
        inner = desc[1:desc.index(')')]
    except ValueError:
        return 0
    n = 0
    i = 0
    while i < len(inner):
        c = inner[i]
        if c == 'L':
            j = inner.find(';', i)
            if j < 0:
                break
            i = j + 1
            n += 1
        else:
            i += 1
            n += 1
    return n


def _clinit(cls):
    for m in cls.get('methods', []):
        if m[0] == '<clinit>':
            return m
    return None


def _extract_key(cls):
    """Recover the XOR key from the decoder class '<clinit>' byte array."""
    cl = _clinit(cls)
    if not cl:
        return None
    toks = cl[3]
    key = {}
    for i, t in enumerate(toks):
        if t == ('op', 84):  # bastore
            if i >= 2 and toks[i - 1][0] == 'iconst' and toks[i - 2][0] == 'iconst':
                idx = toks[i - 2][1]
                val = toks[i - 1][1] & 0xFF
                if 0 <= idx < 1024:
                    key[idx] = val
    if not key:
        return None
    n = max(key) + 1
    if len(key) != n or n < 2:
        return None
    return bytes(key[i] for i in range(n))


def _find_decoders(jar):
    out = []
    for cn, cls in jar.items():
        for m in cls.get('methods', []):
            nm, ds, fl, _toks, refs = m
            if ds != '(Ljava/lang/String;)Ljava/lang/String;' or not (fl & 8):
                continue
            owners = [r[2] for r in refs if r[1] == 'method']
            if any(o and o.startswith('java/util/Base64') for o in owners):
                key = _extract_key(cls)
                if key:
                    out.append((cn, nm, key))
    return out


def _decode(text, decoders):
    if not isinstance(text, str) or len(text) < 4:
        return None
    for _cls, _meth, key in decoders:
        try:
            raw = base64.b64decode(text, validate=True)
        except Exception:
            continue
        if not raw:
            continue
        out = bytes(b ^ key[i % len(key)] for i, b in enumerate(raw))
        try:
            s = out.decode('latin-1')
        except Exception:
            continue
        if s and all(0x20 <= ord(c) <= 0x7E for c in s):
            return s
    return None


def _decoded_tokens(method, decoders):
    out = []
    for pos, t in enumerate(method[3]):
        if t[0] == 'str':
            d = _decode(t[1], decoders)
            if d is not None:
                out.append((pos, d))
    return out


def _is_hex64(s):
    return len(s) == 64 and all(c in '0123456789abcdefABCDEF' for c in s)


def _field_desc(cls, fname):
    for nm, ds, _fl in cls.get('fields', []):
        if nm == fname:
            return ds
    return None


def _strip_prefixes(sigs, dec):
    """Decoded strings in <clinit> that are not signatures or hex hashes."""
    sigset = set(sigs)
    return [s for _pos, s in dec if s not in sigset and not _is_hex64(s)]


def _extract_rules_from_class(cn, cls, decoders, decoder_info):
    cl = _clinit(cls)
    if not cl:
        return None
    toks, refs = cl[3], cl[4]
    dec = _decoded_tokens(cl, decoders)
    if len(dec) < 2:
        return None
    decoded_at = {pos: s for pos, s in dec}

    # -- signature list: List.of(...) fed by decoded string constants --------
    signatures = []
    best_call = None
    for r in refs:
        if r[1] != 'method' or r[2] != 'java/util/List' or r[3] != 'of':
            continue
        argc = _argc(r[4])
        if argc < 2:
            continue
        pos = r[0]
        before = [s for p, s in dec if p < pos]
        if len(before) < argc:
            continue
        cand = before[-argc:]
        if len(set(cand)) != argc or any(len(s) < 2 for s in cand):
            continue
        if best_call is None or argc > best_call:
            signatures = cand
            best_call = argc
    if len(signatures) < 2:
        return None

    # -- known-file map: Map.of(size -> sha256 hex) --------------------------
    known_files = collections.OrderedDict()
    map_positions = [r[0] for r in refs
                     if r[1] == 'method' and r[2] == 'java/util/Map' and r[3] == 'of']
    if map_positions:
        map_pos = min(map_positions)
        pending_long = None
        for pos, t in enumerate(toks[:map_pos]):
            if t[0] == 'const' and t[1] == 'long':
                pending_long = t[2]
            elif t[0] == 'str' and pos in decoded_at:
                d = decoded_at[pos]
                if pending_long is not None and _is_hex64(d):
                    known_files[str(pending_long)] = d.lower()
                    pending_long = None

    # -- marker strings (filename marker + PE section prefix) ----------------
    filename_field = None
    section_field = None
    for m in cls.get('methods', []):
        refs_m = m[4]
        mrefs = {(r[2], r[3]) for r in refs_m if r[1] == 'method'}
        fields = []
        for r in refs_m:
            if r[1] != 'field' or r[2] != cn:
                continue
            if _field_desc(cls, r[3]) == 'Ljava/lang/String;' and r[3] not in fields:
                fields.append(r[3])
        if not fields:
            continue
        if ('java/io/File', 'getName') in mrefs and ('java/lang/String', 'contains') in mrefs:
            filename_field = fields[0]
        if ('java/lang/String', 'startsWith') in mrefs and fields:
            section_field = fields[0]

    def field_value(fname):
        if not fname:
            return None
        put_positions = []
        for r in refs:
            if r[1] != 'field' or r[2] != cn or r[3] != fname:
                continue
            p = r[0]
            if p < len(toks) and toks[p][0] == 'fld' and toks[p][1] == 0xb3:  # putstatic
                put_positions.append(p)
        for p in put_positions:
            before = [s for pos, s in dec if pos < p]
            if before:
                return before[-1]
        return None

    filename_marker = field_value(filename_field)
    section_prefix = field_value(section_field)
    others = _strip_prefixes(signatures, dec)
    if not filename_marker:
        cand = [s for s in others if not s.startswith('.') and s != section_prefix]
        filename_marker = cand[0] if cand else 'slinky'
    if not section_prefix:
        cand = [s for s in others if s.startswith('.')]
        section_prefix = cand[0] if cand else '.slinky'

    # -- threshold: int compared against Set.size() --------------------------
    vals = []
    for m in cls.get('methods', []):
        mt = m[3]
        for r in m[4]:
            if r[1] == 'method' and r[2] in ('java/util/HashSet', 'java/util/Set') and \
                    r[3] == 'size' and r[4] == '()I':
                for k in range(r[0] + 1, min(r[0] + 5, len(mt))):
                    if mt[k][0] == 'iconst' and 1 <= mt[k][1] <= 16:
                        vals.append(mt[k][1])
                        break
    threshold = collections.Counter(vals).most_common(1)[0][0] if vals else 2

    # -- scan geometry constants ---------------------------------------------
    scan = dict(DEFAULT_RULES['scan'])
    ints = [t[2] for t in toks if t[0] == 'const' and t[1] == 'int' and 1024 <= t[2] <= (1 << 20)]
    if ints:
        scan['buffer_size'] = max(ints)
    for m in cls.get('methods', []):
        for t in m[3]:
            if t[0] == 'const' and t[1] == 'int' and 1024 <= t[2] < scan['buffer_size']:
                scan['window_step'] = t[2]

    return {
        'schema': 1,
        'filename_marker': filename_marker,
        'section_prefix': section_prefix,
        'signatures': signatures,
        'threshold': threshold,
        'known_files': dict(known_files),
        'scan': scan,
        'decoder': decoder_info,
        'classes': {'signature': cn},
    }


def _related_classes(jar, signature_class=None):
    halt = []
    agent_input = []
    agent_mx = []
    module = []
    scheduler = []
    agent_jar_check = []
    for cn, cls in jar.items():
        owners = set()
        for m in cls.get('methods', []):
            for r in m[4]:
                if r[1] == 'method':
                    owners.add((r[2], r[3], r[4]))
        def has(owner, name):
            return any(o == owner and n == name for o, n, _d in owners)

        if has('java/lang/Runtime', 'halt'):
            halt.append(cn)
        if has('java/lang/management/RuntimeMXBean', 'getInputArguments'):
            agent_input.append(cn)
        if has('java/lang/management/ManagementFactory', 'getRuntimeMXBean'):
            agent_mx.append(cn)
        if has('com/sun/jna/platform/win32/Kernel32Util', 'getModules'):
            module.append(cn)
        if has('java/util/concurrent/ScheduledExecutorService', 'scheduleWithFixedDelay'):
            scheduler.append(cn)
        if signature_class and any(o == signature_class and n == 'uMf' and
                                   d == '(Ljava/io/File;)Ljava/util/Set;' for o, n, d in owners):
            agent_jar_check.append(cn)
    modset = set(module)
    scanner = []
    for cn, cls in jar.items():
        if cn in modset or cn == signature_class:
            continue
        for m in cls.get('methods', []):
            if any(r[1] == 'method' and r[2] in modset for r in m[4]):
                scanner.append(cn)
                break
    agent = sorted(set(agent_jar_check)) or sorted(set(agent_input)) or sorted(set(agent_mx))
    return sorted(set(halt)), agent, sorted(set(scanner)), sorted(set(scheduler)), sorted(modset)


def _scheduler_info(jar, scheduler_classes):
    period = 5
    thread = 'Phoenix-Worker'
    for cn in scheduler_classes:
        cls = jar.get(cn) or {}
        for m in cls.get('methods', []):
            toks, refs = m[3], m[4]
            for r in refs:
                if r[1] == 'method' and r[2] == 'java/util/concurrent/ScheduledExecutorService' and \
                        r[3] == 'scheduleWithFixedDelay':
                    pos = r[0]
                    longs = []
                    for t in toks[:pos]:
                        if t[0] == 'lconst':
                            longs.append(t[1])
                        elif t[0] == 'const' and t[1] == 'long':
                            longs.append(t[2])
                    for v in reversed(longs):
                        if 1 <= v <= 3600:
                            period = int(v)
                            break
                    break
            for t in toks:
                if t[0] == 'str':
                    s = t[1]
                    if s and 2 < len(s) < 64 and all(0x20 <= ord(c) <= 0x7E for c in s) and \
                            _decode(s, [(None, None, DEFAULT_KEY)]) is None:
                        if 'Worker' in s or 'Phoenix' in s:
                            thread = s
    return {'classes': scheduler_classes, 'period_seconds': period, 'thread': thread}


def extract_rules(jar):
    """Return a rules dict recovered from a parsed client.jar, or None."""
    decoders = _find_decoders(jar)
    # If the decoder class could not be recognised, still try the historical
    # key: if the key changed too, extraction simply returns None and the
    # update pipeline keeps the previous rule set for sanitize/verify.
    if not decoders:
        decoders = [('?', '?', DEFAULT_KEY)]
    best = None
    best_score = -1
    for cn, cls in jar.items():
        cl = _clinit(cls)
        if not cl:
            continue
        refs = cl[4]
        list_calls = [r for r in refs if r[1] == 'method' and r[2] == 'java/util/List' and r[3] == 'of']
        if not list_calls:
            continue
        map_calls = [r for r in refs if r[1] == 'method' and r[2] == 'java/util/Map' and r[3] == 'of']
        has_zip = any(r[1] == 'method' and r[2] == 'java/util/zip/ZipFile'
                      for m in cls.get('methods', []) for r in m[4])
        has_starts = any(r[1] == 'method' and r[2] == 'java/lang/String' and r[3] == 'startsWith'
                         for m in cls.get('methods', []) for r in m[4])
        decoded = _decoded_tokens(cl, decoders)
        score = len(decoded)
        if map_calls:
            score += 5
        if has_zip:
            score += 4
        if has_starts:
            score += 3
        score += max(_argc(r[4]) for r in list_calls)
        if score <= best_score:
            continue
        dec_info = {'class': decoders[0][0], 'method': decoders[0][1],
                    'key': list(decoders[0][2])}
        rules = _extract_rules_from_class(cn, cls, decoders, dec_info)
        if rules:
            best = rules
            best_score = score
    if not best:
        return None

    halt, agent, scanner, scheduler, module = _related_classes(jar, best['classes'].get('signature'))
    if scanner:
        best['classes']['scanner'] = scanner[0] if len(scanner) == 1 else scanner
    if scheduler:
        best['classes']['scheduler'] = scheduler[0] if len(scheduler) == 1 else scheduler
    if module:
        best['classes']['module'] = module[0] if len(module) == 1 else module
    best['classes']['agent'] = agent[0] if len(agent) == 1 else (agent or 'rWf')
    best['scheduler'] = _scheduler_info(jar, scheduler or ['DWa'])
    best['halt_classes'] = halt or ['DWa']
    best['agent_classes'] = agent or ['rWf']
    best['schema'] = 1
    return best


# ---------------------------------------------------------------------------
# persistence / diff
# ---------------------------------------------------------------------------

def rules_path(update_dir):
    return os.path.join(update_dir, 'watchdog.json')


def load_rules(update_dir):
    p = rules_path(update_dir)
    try:
        with open(p, 'r', encoding='utf-8') as f:
            data = json.load(f)
        r = data.get('rules') if isinstance(data, dict) else None
        if isinstance(r, dict) and r.get('signatures'):
            return r
    except Exception:
        pass
    return json.loads(json.dumps(DEFAULT_RULES))


def save_rules(update_dir, rules, jar_digest=''):
    data = {
        'schema': 1,
        'jar_sha256': jar_digest,
        'captured_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'rules': rules,
    }
    os.makedirs(update_dir, exist_ok=True)
    p = rules_path(update_dir)
    tmp = p + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(data, f, indent=1)
        f.write('\n')
    os.replace(tmp, p)


def diff_rules(old, new):
    out = []
    for k in ('filename_marker', 'section_prefix', 'threshold'):
        if old.get(k) != new.get(k):
            out.append('%s: %r -> %r' % (k, old.get(k), new.get(k)))
    osigs = list(old.get('signatures') or [])
    nsigs = list(new.get('signatures') or [])
    added = [s for s in nsigs if s not in osigs]
    removed = [s for s in osigs if s not in nsigs]
    if added:
        out.append('signatures added: %s' % ', '.join(added))
    if removed:
        out.append('signatures removed: %s' % ', '.join(removed))
    ok = old.get('known_files') or {}
    nk = new.get('known_files') or {}
    kadd = [k for k in nk if k not in ok]
    krem = [k for k in ok if k not in nk]
    kchg = [k for k in nk if k in ok and nk[k] != ok[k]]
    if kadd:
        out.append('known-file entries added: %s' % ', '.join('%s bytes' % x for x in kadd))
    if krem:
        out.append('known-file entries removed: %s' % ', '.join('%s bytes' % x for x in krem))
    if kchg:
        out.append('known-file hashes changed: %s' % ', '.join(kchg))
    osp = old.get('scheduler') or {}
    nsp = new.get('scheduler') or {}
    if osp.get('period_seconds') != nsp.get('period_seconds'):
        out.append('scan period: %r -> %r seconds' % (osp.get('period_seconds'), nsp.get('period_seconds')))
    if osp.get('thread') != nsp.get('thread'):
        out.append('worker thread: %r -> %r' % (osp.get('thread'), nsp.get('thread')))
    oscan = old.get('scan') or {}
    nscan = new.get('scan') or {}
    for k in ('buffer_size', 'window_step', 'pe_probe_size'):
        if oscan.get(k) != nscan.get(k):
            out.append('scan.%s: %r -> %r' % (k, oscan.get(k), nscan.get(k)))
    return out


# ---------------------------------------------------------------------------
# dynamic sanitize plan for src/data/rdata.s
# ---------------------------------------------------------------------------

def _neutral_name(old):
    """Deterministic same-shape neutral replacement for a signature string."""
    for salt in range(64):
        h = hashlib.sha256((old + '|' + str(salt)).encode('utf-8')).digest()
        out = []
        for i, ch in enumerate(old):
            v = h[i % len(h)]
            if 'a' <= ch <= 'z':
                out.append(chr(ord('a') + v % 26))
            elif 'A' <= ch <= 'Z':
                out.append(chr(ord('A') + v % 26))
            elif '0' <= ch <= '9':
                out.append(chr(ord('0') + v % 10))
            else:
                out.append(ch)
        new = ''.join(out)
        if new != old:
            return new
    return old


def _rdata_emitted_text(rdata_path):
    """Return the bytes rdata.s actually emits as data (.asciz literals + .byte runs).

    Assembler symbol names (e.g. str_slinky_handler) are intentionally excluded:
    they never reach the DLL image.
    """
    with open(rdata_path, 'r', encoding='utf-8', errors='replace') as f:
        lines = f.read().split('\n')
    out = bytearray()
    i = 0
    n = len(lines)
    while i < n:
        st = lines[i].strip()
        if st.startswith('.asciz ') and '"' in st:
            try:
                lit = st[st.index('"') + 1:st.rindex('"')]
                out.extend(lit.encode('utf-8').decode('unicode_escape').encode('latin-1'))
            except Exception:
                pass
            i += 1
            continue
        if lines[i].startswith('.byte '):
            while i < n and lines[i].startswith('.byte '):
                body = lines[i][len('.byte '):].rstrip('\r')
                for tok in body.split(','):
                    try:
                        out.append(int(tok.strip(), 16))
                    except Exception:
                        pass
                i += 1
            continue
        i += 1
    return bytes(out)


def plan_rdata_renames(rdata_path, rules):
    """Signature strings present in emitted rdata.s data -> same-length neutral names."""
    if not rdata_path or not os.path.isfile(rdata_path):
        return {}
    data = _rdata_emitted_text(rdata_path)
    sigs = list(rules.get('signatures') or [])
    all_sigs = [s.encode('latin-1', 'ignore') for s in sigs]
    plan = {}
    used = set()
    for s in sigs:
        old = s.encode('latin-1', 'ignore')
        if not old or old not in data:
            continue
        new = _neutral_name(s)
        tries = 0
        while (new == s or new in used or
               any(sig in new.encode('latin-1', 'ignore') for sig in all_sigs)):
            tries += 1
            new = _neutral_name(s + '#' * tries)
            if tries > 64:
                break
        if new == s or len(new.encode('latin-1', 'ignore')) != len(old):
            continue
        plan[s] = new
        used.add(new)
    return plan


# ---------------------------------------------------------------------------
# deploy name
# ---------------------------------------------------------------------------

def safe_deploy_name(rules, preferred='phx_overlay.dll'):
    """Return a DLL file name that does not contain the filename marker."""
    marker = (rules.get('filename_marker') or '').lower()
    if not marker or marker not in preferred.lower():
        return preferred
    for salt in range(64):
        h = hashlib.sha256((marker + '|' + preferred + '|' + str(salt)).encode('utf-8')).hexdigest()
        cand = 'ovl_%s.dll' % h[:8]
        if marker not in cand.lower():
            return cand
    return 'ovl_x.dll'


# ---------------------------------------------------------------------------
# verification of the built overlay
# ---------------------------------------------------------------------------

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def pe_section_names(image):
    """Same minimal PE parse as the watchdog uses."""
    if len(image) < 24:
        return []
    if struct.unpack_from('<H', image, 0)[0] != 0x5A4D:
        return []
    pe = struct.unpack_from('<I', image, 0x3C)[0]
    if pe < 0 or pe > len(image) - 24:
        return []
    if struct.unpack_from('<I', image, pe)[0] != 0x00004550:
        return []
    nsec, = struct.unpack_from('<H', image, pe + 6)
    optsize, = struct.unpack_from('<H', image, pe + 20)
    table = pe + 24 + optsize
    names = []
    for i in range(nsec):
        off = table + i * 40
        if off < 0 or off > len(image) - 40:
            break
        names.append(image[off:off + 8].decode('latin-1').strip('\x00 ').strip())
    return names


def find_signatures(image, signatures, buffer_size=65536, step=61440):
    """Reproduce the watchdog's sliding-window scan; return the set of hits."""
    found = set()
    if not image:
        return found
    step = max(1, int(step))
    window = max(1, int(buffer_size))
    encoded = []
    for s in signatures:
        try:
            encoded.append((s, s.encode('latin-1')))
        except Exception:
            pass
    for off in range(0, len(image), step):
        chunk = image[off:off + window]
        for s, b in encoded:
            if s not in found and b in chunk:
                found.add(s)
        if len(found) >= len(encoded):
            break
    return found


def verify_overlay(deploy_path, scan_path, rules, deploy_name, log=None):
    """Verify a built DLL against the extracted watchdog rules.

    deploy_path: the file that will be placed next to the launcher (protected
                 release DLL or debug DLL). Used for name / PE / known-file
                 checks. If its size+hash matches a known-file entry, harmless
                 zero padding is appended to the file so both change.
    scan_path:   unencrypted image (release: slinky.plain.dll; debug: the same
                 debug DLL) used for the runtime string-signature scan.
    Returns (ok, problems).
    """
    problems = []

    def say(msg):
        if log:
            log(msg)

    marker = (rules.get('filename_marker') or '').lower()
    if marker and marker in deploy_name.lower():
        problems.append('deploy name %r contains forbidden filename marker %r'
                        % (deploy_name, rules.get('filename_marker')))

    try:
        with open(deploy_path, 'rb') as f:
            head = f.read(4096)
    except Exception as e:
        return False, ['cannot read deploy DLL %s: %s' % (deploy_path, e)]
    names = pe_section_names(head)
    prefix = rules.get('section_prefix') or ''
    bad_sections = [n for n in names if prefix and n.startswith(prefix)]
    if bad_sections:
        problems.append('forbidden PE section name(s): %s' % bad_sections)
    else:
        say('watchdog verify: deploy name %r, PE sections %s -> clean' % (deploy_name, names))

    # known-file check: size must not map to the same SHA-256.
    known = rules.get('known_files') or {}
    fixed = False
    last_size = 0
    for _attempt in range(6):
        size = os.path.getsize(deploy_path)
        last_size = size
        expected = known.get(str(size))
        if not expected or sha256_file(deploy_path) != expected:
            fixed = True
            break
        pad = 16
        try:
            with open(deploy_path, 'ab') as f:
                f.write(b'\x00' * pad)
            say('watchdog: built DLL matched known-file hash for size %d; appended %d padding bytes'
                % (size, pad))
        except Exception as e:
            problems.append('built DLL matches known-file size/hash and padding failed: %s' % e)
            break
    if not fixed and not problems:
        problems.append('built DLL still matches a watchdog known-file size/hash entry')
    elif fixed:
        say('watchdog verify: deploy size %d not a known-file hash -> clean' % last_size)

    # string-signature scan on the decrypted/plain image
    try:
        with open(scan_path, 'rb') as f:
            data = f.read()
    except Exception as e:
        problems.append('cannot read scan image %s: %s' % (scan_path, e))
        return (not problems), problems
    threshold = max(1, int(rules.get('threshold') or 2))
    sigs = list(rules.get('signatures') or [])
    scan = rules.get('scan') or {}
    found = find_signatures(data, sigs,
                            int(scan.get('buffer_size') or 65536),
                            int(scan.get('window_step') or 61440))
    if len(found) >= threshold:
        problems.append('overlay image contains %d/%d forbidden signature(s) (threshold %d): %s'
                        % (len(found), len(sigs), threshold, sorted(found)))
    else:
        say('watchdog verify: %d/%d signature(s) present (threshold %d) -> clean'
            % (len(found), len(sigs), threshold))
    return (not problems), problems


def rules_summary(rules):
    return ('filename=%r section=%r signatures=%d known_files=%d threshold=%s period=%ss scan=%s'
            % (rules.get('filename_marker'), rules.get('section_prefix'),
               len(rules.get('signatures') or []), len(rules.get('known_files') or {}),
               rules.get('threshold'), (rules.get('scheduler') or {}).get('period_seconds'),
               rules.get('scan')))
