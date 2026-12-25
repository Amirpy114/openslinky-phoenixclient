#!/usr/bin/env python3
"""Durability test: full synthetic re-obfuscation of the Phoenix jar.

Builds an in-memory copy of the installed client.jar with every obfuscated
class, method and field renamed to fresh random short names, then runs the same
remap + translation + verification pipeline used by update.py (with
``--shuffle`` also shuffling declaration order like the daily obfuscator) and
checks that:

  * every baseline class maps to its true renamed counterpart,
  * every seed class used by the loader / hook tables / bridge maps correctly,
  * member maps contain no wrong strong mappings and no weak mapping is ever
    consumed by the loader / hook / bridge translation,
  * translated loader / hooks / bridge verify cleanly against the new jar,
  * watchdog rules are still extracted from the renamed jar.

Run with ``--shuffle`` to also shuffle method/field declaration order like the
daily obfuscator does.  Truly identical twins (same flags, descriptor, bytecode
tokens and reflected references) are interchangeable and reported as
``twin-equivalent``; weak fallback mismatches on unreferenced baseline members
are reported separately, while any required weak lookup is a hard error.

This guards the "DLL survives daily Phoenix updates" promise: if the matcher
stops tolerating re-obfuscation, this test fails before a real update does.
Exit 0 = pass or skipped (jar not installed), 1 = failure.
"""
import copy
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import make_baseline as mb  # noqa: E402
import remap  # noqa: E402
import update  # noqa: E402
import watchdog_guard as wg  # noqa: E402

ALPH = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'


def build_synthetic(jar, seed=12345, shuffle=False, scramble_consts=True):
    rng = random.Random(seed)
    used = set(jar.keys())

    def rand_name(pool, minlen=1, maxlen=3):
        while True:
            n = ''.join(rng.choice(ALPH) for _ in range(rng.randint(minlen, maxlen)))
            if n not in pool:
                pool.add(n)
                return n

    obf = [n for n in jar if remap.is_obf(n)]
    clsmap = {n: rand_name(used) for n in obf}

    def td(desc):
        if not desc:
            return desc
        return re.sub(r'L([^;]+);', lambda m: 'L' + clsmap.get(m.group(1), m.group(1)) + ';', desc)

    field_old2new, meth_old2new = {}, {}
    # Seed the member-name pool with every existing member name so freshly
    # generated names never collide with an old name (the remapper keeps an
    # unchanged-name shortcut, and a synthetic collision would falsely trigger
    # it even though the real method was renamed).
    member_names = set()
    for c in jar.values():
        for f in c.get('fields') or []:
            member_names.add(f[0])
        for m in c.get('methods') or []:
            member_names.add(m[0])
    for n in obf:
        c = jar[n]
        fm, mm = {}, {}
        for f in c['fields']:
            if f[0] not in fm:
                fm[f[0]] = rand_name(member_names)
        for m in c['methods']:
            if m[0] in ('<init>', '<clinit>'):
                mm[m[0]] = m[0]
            elif m[0] not in mm:
                mm[m[0]] = rand_name(member_names)
        field_old2new[n], meth_old2new[n] = fm, mm

    def t_owner(own):
        return clsmap.get(own, own) if own is not None else None

    def m_name(own, name, kind):
        maps = meth_old2new if kind == 'method' else field_old2new
        seen = set()
        stack = [own]
        while stack:
            c = stack.pop(0)
            if not c or c in seen:
                continue
            seen.add(c)
            mp = maps.get(c)
            if mp and name in mp:
                return mp[name]
            cc = jar.get(c)
            if cc:
                for p in [cc.get('super')] + list(cc.get('ifaces') or []):
                    if p:
                        stack.append(p)
        return name

    new_jar = {}
    for oldn, c in jar.items():
        nn = clsmap.get(oldn, oldn)
        fm = field_old2new.get(oldn)
        mm = meth_old2new.get(oldn)
        nc = copy.deepcopy(c)
        nc['name'] = nn
        nc['super'] = t_owner(c.get('super'))
        nc['ifaces'] = [t_owner(x) for x in (c.get('ifaces') or [])]
        nf = [(fm[f[0]] if fm else f[0], td(f[1]), f[2]) for f in c['fields']]
        nm = []
        for m in c['methods']:
            nrefs = []
            for r in m[4]:
                pos, kind, own, name, desc = r
                if kind in ('field', 'method'):
                    no = t_owner(own)
                    nname = m_name(own, name, kind) if own in jar else name
                    nrefs.append((pos, kind, no, nname, td(desc)))
                else:
                    nrefs.append((pos, kind, t_owner(own), name, desc))
            # The real daily obfuscator re-randomizes literal long constants
            # (opaque predicate seeds); simulate that so the matcher has to
            # tolerate it just like a live Phoenix update.
            toks = m[3]
            if scramble_consts:
                toks = tuple(
                    ('const', 'long', rng.getrandbits(64) - (1 << 63))
                    if t[0] == 'const' and t[1] == 'long' else t
                    for t in toks
                )
            nm.append((mm[m[0]] if mm else m[0], td(m[1]), m[2], toks, nrefs))
        if shuffle:
            rng.shuffle(nf)
            rng.shuffle(nm)
        nc['fields'] = nf
        nc['methods'] = nm
        new_jar[nn] = nc
    return new_jar, clsmap, field_old2new, meth_old2new


def main():
    jar_path = mb.find_phoenix_jar()
    if not jar_path or not os.path.isfile(jar_path):
        print('SKIP: Phoenix client.jar not found')
        return 0
    root = os.path.normpath(os.path.join(HERE, '..', '..'))
    base = remap.load_baseline(os.path.join(HERE, 'baseline.dat.gz'))
    jar = mb.parse_jar_cached(jar_path)
    shuffle = '--shuffle' in sys.argv
    new_jar, exp, field_old2new, meth_old2new = build_synthetic(jar, shuffle=shuffle)
    loader = update.read_text(os.path.join(root, 'src', 'engine', 'gui', 'jni_ids_phoenix.cpp'))
    hooks = update.read_text(os.path.join(root, 'src', 'engine', 'jni', 'hook_tables.inc'))
    sites = mb.load_bridge(HERE)
    ov = update.load_overrides(HERE)
    seeds = remap.collect_seed_classes(loader, hooks, sites, jar)

    ok = True
    clsmap, details, cprobs = remap.match_classes(base, new_jar, ov)
    TN = remap._class_feature_table(new_jar)

    def twins(a, b):
        ta, tb = TN.get(a), TN.get(b)
        if not ta or not tb:
            return False
        return all(ta[k] == tb[k] for k in ('mtok', 'lib', 'shp', 'str', 'hdr'))

    wrong = []
    for o in base:
        if not remap.is_obf(o):
            continue
        n = clsmap.get(o)
        e = exp.get(o)
        # Two classes with identical rename-invariant features are genuinely
        # interchangeable; semantic checks below catch any real mismatch.
        if n != e and not twins(n, e):
            wrong.append((o, n, e))
    seed_wrong = [(o, clsmap.get(o), exp.get(o)) for o in seeds
                  if remap.is_obf(o) and o in base and clsmap.get(o) != exp.get(o)]
    print('classes: %d renamed, wrong=%d, seed_wrong=%d, low-confidence=%d' % (
        len(exp), len(wrong), len(seed_wrong),
        sum(1 for p in cprobs if p[0] == 'class-low-confidence')))
    for w in wrong[:8]:
        print('  WRONG', w, details.get(w[0]))
    ok &= not wrong and not seed_wrong

    methods, fields, mprobs = remap.build_member_maps(base, new_jar, clsmap, ov)
    bad = 0
    weak_mismatch = 0
    twin_mismatch = 0
    bad_sample = []
    for o in base:
        if not remap.is_obf(o) or o not in exp or clsmap.get(o) != exp[o]:
            continue
        oldc = base[o]
        newc = new_jar[exp[o]]
        nm_by_key = {(x[0], x[1]): x for x in newc['methods']}
        nf_by_key = {(x[0], x[1]): x for x in newc['fields']}
        fm, mm = field_old2new[o], meth_old2new[o]

        def td(desc):
            return re.sub(r'L([^;]+);', lambda m: 'L' + exp.get(m.group(1), m.group(1)) + ';', desc or '')

        def check_mismatch(kind, oldname, olddesc, got, expected):
            nonlocal bad, weak_mismatch, twin_mismatch
            if kind == 'method':
                gm = nm_by_key.get(got) if got else None
                em = nm_by_key.get(expected)
                twin = bool(gm and em and gm[1:] == em[1:])
                weak = (o, 'method', oldname, olddesc) in remap._WEAK_MEMBERS
            else:
                gm = nf_by_key.get(got) if got else None
                em = nf_by_key.get(expected)
                twin = bool(gm and em and gm[1:] == em[1:])
                weak = (o, 'field', oldname, olddesc) in remap._WEAK_MEMBERS
            if twin:
                twin_mismatch += 1
            elif weak:
                # Unresolvable baseline ambiguity (no baseline callers/votes).
                # Safe only because required loader/hook/bridge sites reject
                # weak mappings below.
                weak_mismatch += 1
            else:
                bad += 1
                if len(bad_sample) < 8:
                    bad_sample.append((kind[0].upper(), o, oldname + ' ' + olddesc, got, expected))

        for m in oldc['methods']:
            got = methods.get(o, {}).get(m[0] + ' ' + m[1])
            expected = (mm[m[0]], td(m[1]))
            if got != expected:
                check_mismatch('method', m[0], m[1], got, expected)
        for f in oldc['fields']:
            got = fields.get(o, {}).get(f[0] + ' ' + f[1])
            expected = (fm[f[0]], td(f[1]))
            if got != expected:
                check_mismatch('field', f[0], f[1], got, expected)
    print('members (shuffle=%s): wrong=%d, weak-fallback=%d, twin-equivalent=%d, warnings=%d' % (
        shuffle, bad, weak_mismatch, twin_mismatch, len(mprobs)))
    for b in bad_sample:
        print('  BAD', b)
    ok &= (bad == 0)

    nl, lprobs, lstats = remap.translate_loader(loader, base, clsmap, methods, fields, ov, new_jar)
    nh, hprobs = remap.translate_hooks(hooks, base, new_jar, clsmap, methods, fields, loader)
    bt, nsites, bprobs = remap.translate_bridge_files(root, sites, base, clsmap, methods, fields)
    verrs = []
    verrs += [('loader',) + tuple(p) for p in remap.verify_loader(nl, new_jar)]
    verrs += [('hooks',) + tuple(p) for p in remap.verify_hooks(nh, new_jar, nl)]
    verrs += [('bridge',) + tuple(p) for p in remap.verify_bridge_files(bt, nsites, new_jar)]
    print('translate: %s lprobs=%d hprobs=%d bprobs=%d verify=%d' % (
        lstats, len(lprobs), len(hprobs), len(bprobs), len(verrs)))
    for p in (lprobs + hprobs + bprobs)[:8]:
        print('  TPROB', p)
    for e in verrs[:8]:
        print('  VERR', e)
    ok &= not (lprobs or hprobs or bprobs or verrs)

    rules = wg.extract_rules(new_jar)
    prev = wg.load_rules(HERE)
    got_sigs = rules.get('signatures') if rules else None
    print('watchdog: extracted=%s signatures_match=%s' % (
        bool(rules), bool(rules) and sorted(got_sigs) == sorted(prev.get('signatures') or [])))
    ok &= bool(rules) and sorted(got_sigs) == sorted(prev.get('signatures') or [])
    print('REMAP DURABILITY RESULT:', 'PASS' if ok else 'FAIL')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
