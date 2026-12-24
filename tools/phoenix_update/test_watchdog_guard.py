#!/usr/bin/env python3
"""Unit tests for watchdog_guard.py (Phoenix watchdog schema 1 and 2).

Run from anywhere:
    python tools/phoenix_update/test_watchdog_guard.py

The overlay files are taken from the local build output (build-release/slinky.plain.dll
and dist/SlinkyPhoenix/phx_overlay.dll). Tests that need those files, or the Phoenix
client.jar, are skipped with a message when the files are not present.
"""
import hashlib
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import watchdog_guard as wg  # noqa: E402

PLAIN = os.path.join(ROOT, 'build-release', 'slinky.plain.dll')
PROT = os.path.join(ROOT, 'dist', 'SlinkyPhoenix', 'phx_overlay.dll')
RULES = json.load(open(os.path.join(HERE, 'watchdog.json'), encoding='utf-8'))['rules']

ok = True
have_overlay = os.path.isfile(PLAIN) and os.path.isfile(PROT)
tmp = tempfile.mkdtemp(prefix='wg_unit_')
try:
    if have_overlay:
        # T1: the current deploy passes every rule
        r, p = wg.verify_overlay(PROT, PLAIN, RULES, 'phx_overlay.dll')
        print('T1 current deploy clean:', r, p)
        ok &= r

        # T2: filename marker conflict (schema 1 style rule)
        bad = dict(RULES, filename_marker='phx')
        r, p = wg.verify_overlay(PROT, PLAIN, bad, 'phx_overlay.dll')
        print('T2 filename conflict detected:', (not r), p)
        ok &= (not r and any('filename marker' in x for x in p))

        # T3: section marker conflict
        bad = dict(RULES, section_prefix='.text')
        r, p = wg.verify_overlay(PROT, PLAIN, bad, 'phx_overlay.dll')
        print('T3 section conflict detected:', (not r), p)
        ok &= (not r and any('PE section' in x for x in p))

        # T4: signature conflict on plain image
        bad = dict(RULES, signatures=['PhxHookBridge', 'ChannelBridgeHandler', 'phx_packet_hnd'],
                   threshold=2)
        r, p = wg.verify_overlay(PROT, PLAIN, bad, 'phx_overlay.dll')
        print('T4 signature conflict detected:', (not r), p)
        ok &= (not r and any('signature' in x for x in p))

        # T5: below threshold passes
        good = dict(RULES, signatures=['PhxHookBridge', 'NoSuchSignature'], threshold=2)
        r, p = wg.verify_overlay(PROT, PLAIN, good, 'phx_overlay.dll')
        print('T5 below threshold passes:', r, p)
        ok &= r

        # T6: known-file size+hash collision -> zero padding fixes it
        copy = os.path.join(tmp, 'collide.dll')
        shutil.copy2(PROT, copy)
        h = hashlib.sha256(open(copy, 'rb').read()).hexdigest()
        size = os.path.getsize(copy)
        coll = dict(RULES, known_files={str(size): h})
        r, p = wg.verify_overlay(copy, PLAIN, coll, 'phx_overlay.dll')
        new_size = os.path.getsize(copy)
        new_h = hashlib.sha256(open(copy, 'rb').read()).hexdigest()
        print('T6 known-file collision padded:', r, p, 'size', size, '->', new_size,
              'hash changed:', new_h != h)
        ok &= (r and new_size == size + 16 and new_h != h and str(new_size) not in coll['known_files'])

        # T7: signature finder mirrors the step/window scan
        found = wg.find_signatures(open(PLAIN, 'rb').read(),
                                   ['PhxHookBridge', 'ChannelBridgeHandler'], 65536, 61440)
        print('T7 find_signatures:', sorted(found))
        ok &= (sorted(found) == ['ChannelBridgeHandler', 'PhxHookBridge'])
    else:
        print('SKIP T1-T7: overlay files not built (%s, %s)' % (PLAIN, PROT))

    # T8: safe deploy name
    for marker in ('slinky', 'phx', 'phx_overlay', 'x'):
        n = wg.safe_deploy_name({'filename_marker': marker}, 'phx_overlay.dll')
        print('T8 safe name marker=%r -> %s' % (marker, n))
        ok &= (marker not in n.lower() and n.endswith('.dll'))

    if have_overlay:
        # T9: content-marker relocation on the real overlay leaves fewer than 20 hits
        marker = RULES['content_marker']
        plain_data = open(PLAIN, 'rb').read()
        before, after, cleared = wg.simulate_marker_relocation(plain_data, marker)
        print('T9 content marker %r: before=%d after=%d cleared=%d threshold=%d' %
              (marker, before, after, cleared, RULES['content_threshold']))
        ok &= (before >= RULES['content_threshold'] and after < RULES['content_threshold'])

        # T10: a content marker in a non-.rdata section cannot be relocated -> verify fails
        def mini_pe(section_name, payload):
            hdr = bytearray(0x200)
            hdr[0:2] = b'MZ'
            hdr[0x3C:0x40] = (0x80).to_bytes(4, 'little')
            hdr[0x80:0x84] = b'PE\0\0'
            hdr[0x84:0x86] = (0x14C).to_bytes(2, 'little')
            hdr[0x86:0x88] = (1).to_bytes(2, 'little')
            hdr[0x94:0x96] = (0).to_bytes(2, 'little')
            sh = 0x98
            hdr[sh:sh + 8] = section_name.encode('latin-1').ljust(8, b'\0')[:8]
            hdr[sh + 8:sh + 12] = len(payload).to_bytes(4, 'little')
            hdr[sh + 12:sh + 16] = (0x1000).to_bytes(4, 'little')
            hdr[sh + 16:sh + 20] = len(payload).to_bytes(4, 'little')
            hdr[sh + 20:sh + 24] = len(hdr).to_bytes(4, 'little')
            return bytes(hdr) + payload

        payload = (marker * RULES['content_threshold']).encode('latin-1')
        bad_pe = os.path.join(tmp, 'bad_content.dll')
        open(bad_pe, 'wb').write(mini_pe('.data', payload))
        check_rules = dict(RULES, signatures=[], threshold=1)
        r, p = wg.verify_overlay(PROT, bad_pe, check_rules, 'phx_overlay.dll')
        print('T10 unfixable content marker detected:', (not r), p)
        ok &= (not r and any('content marker' in x for x in p))
        good_pe = os.path.join(tmp, 'good_content.dll')
        open(good_pe, 'wb').write(mini_pe('.rdata', payload + b'\0'))
        r, p = wg.verify_overlay(PROT, good_pe, check_rules, 'phx_overlay.dll')
        print('T10b relocatable .rdata content marker passes:', r, p)
        ok &= r

    # T11/T12: extraction from the current Phoenix jar (schema 2)
    try:
        import make_baseline as mb
        jar = mb.find_phoenix_jar()
    except Exception as e:
        jar = None
        print('SKIP T11-T12: cannot locate Phoenix jar:', e)
    if jar and os.path.isfile(jar):
        parsed = mb.parse_jar_cached(jar, mb.sha256_file(jar))
        decoders = wg._find_decoders(parsed)
        extracted = wg.extract_rules(parsed)
        print('T11 extracted monitor=%r scheduler=%r halt=%r delays=%r content=%r/%r' % (
            extracted['classes'].get('monitor'), extracted['classes'].get('scheduler'),
            extracted.get('halt_classes'), extracted.get('scheduler', {}).get('delays_ms'),
            extracted.get('content_marker'), extracted.get('content_threshold')))
        ok &= (extracted['classes'].get('monitor') == 'uCl' and
               extracted['classes'].get('scheduler') == 'VPh' and
               'VPh' in extracted.get('halt_classes', []) and
               extracted.get('content_marker') == 'net/minecraft/' and
               extracted.get('content_threshold') == 20 and
               extracted.get('scheduler', {}).get('delays_ms') == [[5000, 30000], [15000, 60000]])

        def decoded_of(cn):
            out = set()
            for m in parsed[cn].get('methods', []):
                out.update(s for _pos, s in wg._decoded_tokens(m, decoders))
            return out

        mon = decoded_of('uCl')
        sched = decoded_of('VPh')
        print('T12 uCl decoded has classRedefinedCount:', 'classRedefinedCount' in mon,
              'VPh decoded has halt/getRuntime:', 'halt' in sched and 'getRuntime' in sched)
        ok &= ('classRedefinedCount' in mon and 'theUnsafe' in mon and
               'halt' in sched and 'getRuntime' in sched)
    elif jar is None:
        pass
    else:
        print('SKIP T11-T12: Phoenix jar not found (%s)' % jar)
finally:
    shutil.rmtree(tmp, ignore_errors=True)
print('WATCHDOG GUARD UNIT RESULT:', 'PASS' if ok else 'FAIL')
sys.exit(0 if ok else 1)
