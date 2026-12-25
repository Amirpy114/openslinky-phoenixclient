#!/usr/bin/env python3
"""Regression tests for the versioned mapping system and safe updates.

Run from anywhere:
    python tools/phoenix_update/test_mappings.py

Covers:
  T1  runtime installation detection (resolved.json Minecraft version + jar hash)
  T2  mapping selection: up_to_date / update_pending / unsupported / error
  T3  registry validation and legacy fallback / corrupt-registry repair
  T4  register_active history + ensure_registry sync
  T5  MappingResolver class/method/field resolution + explicit aliases
  T6  mapping_state.json recording
  T7  FileTransaction rollback (restores modified files, removes new ones)
  T8  update.run() rollback on a failure while applying translated sources
      (sources + baseline + watchdog + mappings all restored byte-for-byte)

All file-system work happens in a temporary directory; the real source tree,
baseline and deployed files are only read, never modified.
"""
import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import make_baseline as mb  # noqa: E402
import mappings  # noqa: E402
import remap  # noqa: E402
import update  # noqa: E402

ok = True
tmp = tempfile.mkdtemp(prefix='mapping_tests_')


def check(label, cond, detail=''):
    global ok
    print('%s %s%s' % ('PASS' if cond else 'FAIL', label, (': ' + detail) if detail else ''))
    ok &= bool(cond)


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()


def write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=1)


def make_instance(base, mc='1.8.9', jar_bytes=b'fake-phoenix-jar'):
    inst = os.path.join(base, 'instances', 'Phoenix ' + mc)
    jar = os.path.join(inst, 'client', 'client.jar')
    os.makedirs(os.path.dirname(jar), exist_ok=True)
    with open(jar, 'wb') as f:
        f.write(jar_bytes)
    write_json(os.path.join(inst, 'resolved.json'), {
        'id': mc,
        'main_class': 'net.minecraft.client.main.Main',
        'kind': 'release',
        'java': {'name': 'test-jre'},
        'client': {'path': jar},
    })
    return inst, jar


try:
    old_state = os.environ.get('SLINKY_STATE_DIR')
    old_resolved = os.environ.get('SLINKY_RESOLVED_JSON')
    os.environ['SLINKY_STATE_DIR'] = os.path.join(tmp, 'state')
    os.environ.pop('SLINKY_RESOLVED_JSON', None)

    # ---- T1 detection ------------------------------------------------------
    inst, jar = make_instance(os.path.join(tmp, 't1'))
    det = mappings.detect_installation(jar_path=jar)
    check('T1a detection status ok', det['status'] == 'ok', str(det.get('error')))
    check('T1b minecraft version from resolved.json', det['minecraft_version'] == '1.8.9',
          det.get('minecraft_version'))
    check('T1c jar hash + instance dir', det['jar_sha256'] == sha(jar) and det['instance_dir'] == inst,
          det.get('instance_dir', ''))
    det_missing = mappings.detect_installation(jar_path=os.path.join(tmp, 'no.jar'))
    check('T1d missing jar is reported cleanly',
          det_missing['status'] == 'missing' and 'not found' in det_missing['error'].lower())

    # ---- T2 selection ------------------------------------------------------
    real_reg = mappings.ensure_registry(HERE)[0]
    active = mappings.active_mapping(real_reg)
    up_det = dict(det, jar_sha256=active['jar_sha256'])
    sel = mappings.select_mapping(real_reg, up_det, HERE)
    check('T2a matching jar -> up_to_date', sel['status'] == 'up_to_date' and sel['exit_code'] == 0,
          sel['reason'])
    pending_det = dict(det)
    sel = mappings.select_mapping(real_reg, pending_det, HERE)
    check('T2b new jar -> update_pending (10)',
          sel['status'] == 'update_pending' and sel['exit_code'] == mappings.EXIT_UPDATE_PENDING,
          sel['reason'])
    _, jar710 = make_instance(os.path.join(tmp, 't2'), mc='1.7.10', jar_bytes=b'other-version')
    det710 = mappings.detect_installation(jar_path=jar710)
    sel = mappings.select_mapping(real_reg, det710, HERE)
    check('T2c unsupported Minecraft version -> unsupported (3)',
          sel['status'] == 'unsupported' and sel['exit_code'] == mappings.EXIT_UNSUPPORTED and
          '1.7.10' in sel['reason'], sel['reason'])
    unsupported_loader = dict(up_det, loader='other-loader')
    sel = mappings.select_mapping(real_reg, unsupported_loader, HERE)
    check('T2d unsupported loader -> unsupported (3)', sel['status'] == 'unsupported' and
          sel['exit_code'] == mappings.EXIT_UNSUPPORTED, sel['reason'])
    missing_det = mappings.detect_installation(jar_path=os.path.join(tmp, 'nope.jar'))
    sel = mappings.select_mapping(real_reg, missing_det, HERE)
    check('T2e missing jar -> error (1)', sel['status'] == 'error' and sel['exit_code'] == 1,
          sel['reason'])
    # Unknown MC version (no resolved.json) is inferred only for the active jar.
    no_res = {'status': 'ok', 'loader': 'phoenix', 'minecraft_version': '',
              'jar_path': jar, 'jar_sha256': active['jar_sha256'], 'jar_size': 1,
              'resolved_json': '', 'inferred': False}
    sel = mappings.select_mapping(real_reg, no_res, HERE)
    check('T2f missing mc version inferred for matching jar', sel['status'] == 'up_to_date' and
          no_res.get('minecraft_version') == '1.8.9' and no_res.get('inferred'), sel['reason'])

    # ---- T3 registry validation / repair ----------------------------------
    bad = os.path.join(tmp, 't3')
    os.makedirs(bad, exist_ok=True)
    write_json(os.path.join(bad, 'baseline.json'), remap.load_baseline_meta(
        os.path.join(HERE, 'baseline.json')))
    # legacy fallback when mappings.json is absent
    legacy = mappings.load_registry(bad, allow_legacy=True)
    check('T3a legacy registry synthesized from baseline.json',
          mappings.active_mapping(legacy)['jar_sha256'] == active['jar_sha256'])
    try:
        mappings.load_registry(bad, allow_legacy=False)
        raised = False
    except mappings.MappingError:
        raised = True
    check('T3b strict load fails clearly when registry is missing', raised)

    reg_schema = dict(real_reg, schema=999)
    write_json(os.path.join(bad, 'mappings.json'), reg_schema)
    try:
        mappings.load_registry(bad)
        raised = False
    except mappings.MappingError as e:
        raised = 'schema' in str(e)
    check('T3c wrong registry schema rejected', raised)
    fixed, changed = mappings.ensure_registry(bad)
    check('T3d corrupt registry repaired from baseline.json',
          changed and mappings.active_mapping(fixed)['jar_sha256'] == active['jar_sha256'])

    two = json.loads(json.dumps(real_reg))
    extra = dict(two['mappings'][0]); extra['id'] = 'duplicate'; extra['active'] = True
    two['mappings'].append(extra)
    write_json(os.path.join(bad, 'mappings.json'), two)
    try:
        mappings.load_registry(bad)
        raised = False
    except mappings.MappingError:
        raised = True
    check('T3e multiple active entries rejected', raised)

    # ---- T4 register_active / ensure_registry ------------------------------
    t4 = os.path.join(tmp, 't4')
    os.makedirs(t4, exist_ok=True)
    for fn in ('baseline.json', 'baseline.dat.gz', 'bridge.json', 'watchdog.json', 'overrides.json'):
        shutil.copy2(os.path.join(HERE, fn), os.path.join(t4, fn))
    reg4 = mappings.ensure_registry(t4)[0]
    old_id = mappings.active_mapping(reg4)['id']
    new_digest = 'f' * 64
    new_entry = mappings.register_active(
        t4, {'minecraft_version': '1.8.9', 'loader': 'phoenix', 'jar_sha256': new_digest,
             'jar_size': 123}, baseline_meta={'jar_sha256': new_digest, 'jar_size': 123,
                                              'captured_utc': '2026-01-01T00:00:00Z'})
    reg4b = mappings.load_registry(t4)
    old_entries = [e for e in reg4b['mappings'] if e['id'] == old_id]
    check('T4a register_active sets new active + archives old metadata',
          mappings.active_mapping(reg4b)['jar_sha256'] == new_digest and
          new_entry['id'] != old_id and old_entries and not old_entries[0]['active'])
    # baseline.json still describes the old digest -> ensure_registry restores it
    reg4c, changed4 = mappings.ensure_registry(t4)
    check('T4b ensure_registry syncs registry back to baseline.json',
          changed4 and mappings.active_mapping(reg4c)['jar_sha256'] == active['jar_sha256'])

    # ---- T5 MappingResolver ------------------------------------------------
    resolver = mappings.MappingResolver.from_registry(real_reg, HERE)
    base = remap.load_baseline(os.path.join(HERE, 'baseline.dat.gz'))
    sample_cls = None
    sample = None
    for cn, c in base.items():
        for m in c.get('methods') or []:
            if m[0] not in ('<init>', '<clinit>'):
                sample_cls, sample = cn, m
                break
        if sample_cls:
            break
    check('T5a class resolves through snapshot',
          resolver.resolve_class(sample_cls) == sample_cls and
          resolver.resolve_class('no/such/Class') is None)
    got = resolver.resolve_method(sample_cls, sample[0], sample[1])
    check('T5b method resolves with descriptor',
          got is not None and got['class'] == sample_cls and got['name'] == sample[0] and
          got['desc'] == sample[1] and got['via'] == 'baseline')
    check('T5c missing method returns None',
          resolver.resolve_method(sample_cls, 'noSuchMethod', '(V)V') is None)
    # ambiguity: a method name with two overloads and no descriptor must not guess
    amb = None
    for cn, c in base.items():
        by_name = {}
        for m in c.get('methods') or []:
            if m[0] in ('<init>', '<clinit>'):
                continue
            by_name.setdefault(m[0], []).append(m[1])
        for nm, descs in by_name.items():
            if len(descs) > 1:
                amb = (cn, nm, descs[0], descs[1])
                break
        if amb:
            break
    if amb:
        cn, nm, d1, d2 = amb
        check('T5d overload without descriptor is not guessed',
              resolver.resolve_method(cn, nm) is None and
              resolver.resolve_method(cn, nm, d1) is not None and
              resolver.resolve_method(cn, nm, d2) is not None)
    else:
        print('SKIP T5d (no overloaded method found in snapshot)')

    # explicit alias layer
    alias_dir = os.path.join(tmp, 't5alias')
    os.makedirs(alias_dir, exist_ok=True)
    write_json(os.path.join(alias_dir, 'overrides.json'), {
        'classes': {'Logical': 'Target'},
        'methods': {'Target': {'run (I)V': ['go', '(I)V']}},
        'fields': {'Target': {'value I': ['val', 'I']}},
    })
    alias_base = {'Target': {
        'name': 'Target', 'super': 'java/lang/Object', 'ifaces': [], 'flags': 0,
        'fields': [('val', 'I', 0)],
        'methods': [('go', '(I)V', 0, (), [])],
    }}
    alias_entry = {'id': 'alias', 'files': {'baseline': 'unused', 'baseline_meta': 'unused',
                                            'overrides': 'overrides.json'}}
    ar = mappings.MappingResolver(alias_entry, alias_dir, baseline=alias_base)
    check('T5e class alias resolves', ar.resolve_class('Logical') == 'Target')
    m = ar.resolve_method('Logical', 'run', '(I)V')
    check('T5f method alias resolves', m is not None and m['name'] == 'go' and m['via'] == 'alias',
          str(m))
    f = ar.resolve_field('Target', 'value', 'I')
    check('T5g field alias resolves', f is not None and f['name'] == 'val' and f['via'] == 'alias',
          str(f))

    # ---- T6 state recording ------------------------------------------------
    st = mappings.record_state('unsupported', 'test reason', mapping_id_='m1',
                               detection={'minecraft_version': '1.7.10', 'loader': 'phoenix'})
    state_path = os.path.join(os.environ['SLINKY_STATE_DIR'], mappings.STATE_NAME)
    on_disk = json.load(open(state_path, encoding='utf-8'))
    check('T6 mapping_state.json written atomically with details',
          on_disk['status'] == 'unsupported' and on_disk['reason'] == 'test reason' and
          on_disk['minecraft_version'] == '1.7.10' and st['mapping_id'] == 'm1')

    # ---- T7 FileTransaction ------------------------------------------------
    troot = os.path.join(tmp, 't7')
    os.makedirs(os.path.join(troot, 'sub'), exist_ok=True)
    fa = os.path.join(troot, 'a.txt')
    fb = os.path.join(troot, 'sub', 'b.txt')
    fc = os.path.join(troot, 'new.txt')
    open(fa, 'w').write('A0')
    open(fb, 'w').write('B0')
    txn = update.FileTransaction(troot, os.path.join(tmp, 't7_backup'), [fa, fb, fc])
    txn.begin()
    open(fa, 'w').write('A1')
    open(fb, 'w').write('B1')
    open(fc, 'w').write('C1')
    rb_ok = txn.rollback()
    check('T7a rollback restores modified files and removes new files',
          rb_ok and open(fa).read() == 'A0' and open(fb).read() == 'B0' and not os.path.exists(fc))
    txn2 = update.FileTransaction(troot, os.path.join(tmp, 't7_backup2'), [fa])
    txn2.begin(); open(fa, 'w').write('A2'); txn2.commit()
    txn2.rollback()
    check('T7b commit prevents later rollback', open(fa).read() == 'A2')

    # ---- T8 update.run rollback on apply failure --------------------------
    # Build a sandbox copy of the source tree's update inputs, use the real
    # current jar (so translation is an identity remap), and force an error
    # while writing the second translated file.  Everything, including the
    # baseline/watchdog/mappings files written before the failure, must be
    # restored byte-for-byte.
    sandbox = os.path.join(tmp, 't8')
    for rel in ('CMakeLists.txt', 'src/engine/gui/jni_ids_phoenix.cpp',
                'src/engine/jni/hook_tables.inc', 'src/data/rdata.s',
                'tools/sanitize_phoenix_strings.py'):
        dst = os.path.join(sandbox, *rel.split('/'))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(os.path.join(ROOT, *rel.split('/')), dst)
    bridge_sites = mb.load_bridge(HERE)
    for rel in sorted(set(e['file'] for e in bridge_sites)):
        dst = os.path.join(sandbox, *rel.split('/'))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(os.path.join(ROOT, *rel.split('/')), dst)
    shutil.copytree(HERE, os.path.join(sandbox, 'tools', 'phoenix_update'),
                    ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    fake_jar = os.path.join(tmp, 't8_fake.jar')
    shutil.copy2(mb.find_phoenix_jar(), fake_jar)
    with open(fake_jar, 'ab') as f:
        f.write(b'\n')  # different jar digest; parse_jar_cached is stubbed below
    real_det = mappings.detect_installation(jar_path=fake_jar)
    # keep detection on the supported 1.8.9 instance
    resolved_t8 = os.path.join(tmp, 't8_resolved.json')
    write_json(resolved_t8, {'id': '1.8.9', 'client': {'path': fake_jar}})
    os.environ['SLINKY_RESOLVED_JSON'] = resolved_t8

    sb_ud = os.path.join(sandbox, 'tools', 'phoenix_update')
    watched = []
    for rel in ('src/engine/gui/jni_ids_phoenix.cpp', 'src/engine/jni/hook_tables.inc',
                'src/data/rdata.s', 'src/platform/win/phx_marker.inc',
                'tools/phoenix_update/baseline.dat.gz', 'tools/phoenix_update/baseline.json',
                'tools/phoenix_update/watchdog.json', 'tools/phoenix_update/mappings.json',
                'tools/phoenix_update/bridge.json'):
        p = os.path.join(sandbox, *rel.split('/'))
        watched.append((rel, p))
    for rel in sorted(set(e['file'] for e in bridge_sites)):
        p = os.path.join(sandbox, *rel.split('/'))
        if (rel, p) not in watched:
            watched.append((rel, p))
    before = {rel: (sha(p) if os.path.isfile(p) else None) for rel, p in watched}

    real_parse = mb.parse_jar_cached
    real_write_text = update.write_text
    calls = {'n': 0}

    def fake_parse(jar_path, digest=None, log=print):
        return real_parse(mb.find_phoenix_jar(), None, log=lambda *a, **k: None)

    def failing_write_text(path, text):
        calls['n'] += 1
        if calls['n'] >= 2:
            raise RuntimeError('simulated failure while applying translated sources')
        return real_write_text(path, text)

    ns = argparse.Namespace(source_root=sandbox, deploy_dir=[], jar=fake_jar, check=False,
                            force=False, no_build=True, no_deploy=True, no_app=True,
                            no_package=True, build_mode='auto', quiet=True, build_path=[])
    logs = []
    mb.parse_jar_cached = fake_parse
    update.write_text = failing_write_text
    try:
        rc8 = update.run(ns, lambda m, echo=True: logs.append(m))
    finally:
        mb.parse_jar_cached = real_parse
        update.write_text = real_write_text
    after = {rel: (sha(p) if os.path.isfile(p) else None) for rel, p in watched}
    changed = [rel for rel in before if before[rel] != after[rel]]
    state8 = {}
    try:
        state8 = json.load(open(os.path.join(os.environ['SLINKY_STATE_DIR'], mappings.STATE_NAME),
                                encoding='utf-8'))
    except Exception:
        pass
    check('T8a apply failure returns 1 and rolls back every watched file',
          rc8 == 1 and not changed, 'changed=%s' % changed)
    check('T8b rollback recorded in mapping_state.json',
          state8.get('status') == 'rolled_back' and state8.get('rollback_ok') is True,
          str({k: state8.get(k) for k in ('status', 'reason', 'rollback_ok')}))
    if changed or rc8 != 1:
        print('   last logs:', ' | '.join(logs[-6:]))

    print('MAPPINGS TEST RESULT:', 'PASS' if ok else 'FAIL')
finally:
    try:
        if old_state is None:
            os.environ.pop('SLINKY_STATE_DIR', None)
        else:
            os.environ['SLINKY_STATE_DIR'] = old_state
        if old_resolved is None:
            os.environ.pop('SLINKY_RESOLVED_JSON', None)
        else:
            os.environ['SLINKY_RESOLVED_JSON'] = old_resolved
    except Exception:
        pass
    shutil.rmtree(tmp, ignore_errors=True)

sys.exit(0 if ok else 1)
