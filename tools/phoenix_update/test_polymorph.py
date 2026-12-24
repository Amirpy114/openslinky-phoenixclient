#!/usr/bin/env python3
"""Unit tests for polymorph.py (per-install identifier regeneration)."""
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import polymorph  # noqa: E402

RDATA = os.path.join(ROOT, 'src', 'data', 'rdata.s')
RULES = json.load(open(os.path.join(HERE, 'watchdog.json'), encoding='utf-8'))['rules']


def _byte_stream(text):
    """Decode all contiguous ``.byte`` runs to reveal embedded class names."""
    out = bytearray()
    for line in text.split('\n'):
        if not line.startswith('.byte '):
            continue
        body = line[len('.byte '):].rstrip('\r')
        for tok in body.split(','):
            tok = tok.strip()
            if tok:
                out.append(int(tok, 16))
    return bytes(out)


def main():
    ok = True
    if not os.path.isfile(RDATA):
        print('SKIP: rdata.s missing')
        return 0
    tmp = tempfile.mkdtemp(prefix='phx_poly_')
    try:
        copy = os.path.join(tmp, 'rdata.s')
        shutil.copy2(RDATA, copy)
        before = open(copy, 'r', encoding='utf-8', newline='').read()
        old = polymorph.read_slots(copy)
        sigs = [s for s in RULES.get('signatures') or [] if s]
        before_bytes = _byte_stream(before)
        embedded_slots = {}
        for slot in ('hooks13', 'channel', 'packet'):
            for cand in (old.get(slot), polymorph.DEFAULT_TOKENS.get(slot)):
                if cand and cand.encode('latin-1') in before_bytes:
                    embedded_slots[slot] = cand
                    break
        print('T1 embedded class-name slots:', embedded_slots)
        # Run twice: every invocation must produce a different token set.
        t1 = polymorph.randomize_rdata(copy, RULES)
        after1 = open(copy, 'r', encoding='utf-8', newline='').read()
        t2 = polymorph.randomize_rdata(copy, RULES)
        after2 = open(copy, 'r', encoding='utf-8', newline='').read()
        print('T1 slots:', sorted(old), '->', sorted(t1), '->', sorted(t2))
        ok &= (sorted(old) == ['channel', 'hooks13', 'packet'])
        ok &= (sorted(t1) == sorted(t2) == ['channel', 'hooks13', 'packet'])
        changed_all = all(t1[k] != old[k] and t2[k] != t1[k] and t2[k] != old[k]
                          for k in old)
        print('T2 every token changes each build:', changed_all)
        ok &= changed_all
        same_len = all(len(t1[k]) == len(old[k]) == len(t2[k]) for k in old)
        print('T3 lengths preserved:', same_len)
        ok &= same_len
        leak = [s for s in sigs if any(s in t for t in list(t1.values()) + list(t2.values()))]
        print('T4 watchdog signatures in tokens:', leak)
        ok &= not leak
        # Only identifier bytes changed; line structure/count preserved.
        same_shape = (len(before.splitlines()) == len(after1.splitlines()) == len(after2.splitlines())
                      and before.count('\n') == after1.count('\n') == after2.count('\n'))
        print('T5 file layout preserved:', same_shape)
        ok &= same_shape
        # Embedded class-file bytes must move to the same new token as .asciz.
        old_values = set(old.values()) | set(polymorph.DEFAULT_TOKENS.values())
        for label, text in (('build1', after1), ('build2', after2)):
            bs = _byte_stream(text)
            leftover = sorted(v for v in old_values if v.encode('latin-1') in bs)
            print('T6 %s embedded old tokens left:' % label, leftover)
            ok &= not leftover
        moved = all(t1[slot].encode('latin-1') in _byte_stream(after1)
                    and t2[slot].encode('latin-1') in _byte_stream(after2)
                    for slot in embedded_slots)
        print('T7 embedded class names follow new tokens:', moved)
        ok &= moved and ('hooks13' in embedded_slots and 'channel' in embedded_slots)
        print('POLYMORPH RESULT:', 'PASS' if ok else 'FAIL')
        return 0 if ok else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
