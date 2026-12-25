#!/usr/bin/env python3
"""Core remapping logic for the Phoenix 1.8.9 auto-update pipeline.

When Phoenix ships a new client.jar the jar is re-obfuscated: every class, field
and method can get a new short name.  The baseline (the jar our sources were
written against) is stored as a compact snapshot in baseline.dat.gz.  This
module matches every baseline class against the new jar (method body
fingerprints + shape + strings), builds the member map (declaration order and
field-reference votes) and rewrites the Phoenix-specific sources:

  * src/engine/gui/jni_ids_phoenix.cpp  (JNI id loader)
  * src/engine/jni/hook_tables.inc      (variant 2 hook tables)
  * the hand written bridge lines listed in bridge.json

Every translation is verified against the new jar before it is accepted.
"""
import collections
import difflib
import gzip
import json
import math
import os
import pickle
import re

HERE = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------------------
# baseline helpers
# ---------------------------------------------------------------------------

def is_obf(name):
    return bool(name) and '/' not in name and '.' not in name


def _match_tokens(toks):
    """Return bytecode tokens with re-randomized opaque constants normalized.

    Phoenix re-obfuscates long literal constants (opaque predicate seeds) on
    every build, so raw token equality would ignore every method that starts
    with an opaque check.  Long constants carry no rename-stable information
    for matching; normalizing them lets bodies align and cast field/member
    votes.  Methods that differ *only* in long constants stay ambiguous (more
    than one candidate per side) and are never paired strongly.
    """
    return tuple(
        ('const', 'long', '<opaque>') if t[0] == 'const' and t[1] == 'long' else t
        for t in toks
    )


def strip_class(c):
    return {
        'name': c.get('name'),
        'super': c.get('super'),
        'ifaces': list(c.get('ifaces') or []),
        'major': c.get('major'),
        'flags': c.get('flags'),
        'fields': [tuple(f[:3]) for f in c.get('fields', [])],
        'methods': [(m[0], m[1], m[2], m[3], m[4]) for m in c.get('methods', [])],
    }


def load_baseline(path):
    with gzip.open(path, 'rb') as f:
        return pickle.load(f)


def save_baseline(path, classes):
    raw = pickle.dumps(classes, protocol=4)
    tmp = path + '.tmp'
    with open(tmp, 'wb') as f:
        with gzip.GzipFile(filename='', mode='wb', fileobj=f, compresslevel=9, mtime=0) as gz:
            gz.write(raw)
    os.replace(tmp, path)


def load_baseline_meta(path):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return {}


def _class_key(d, name):
    """Resolve a class name (internal slash form, dotted or obf) to a jar key."""
    if not name:
        return None
    if name in d:
        return name
    alt = name.replace('/', '.')
    if alt in d:
        return alt
    alt2 = name.replace('.', '/')
    if alt2 in d:
        return alt2
    return None


def translate_desc(desc, clsmap):
    if not desc:
        return desc

    def repl(m):
        t = clsmap.get(m.group(1))
        return 'L' + t + ';' if t else m.group(0)

    return re.sub(r'L([^;]+);', repl, desc)


def desc_types(desc):
    return re.findall(r'L([^;]+);', desc or '')


def shape(desc):
    return re.sub(r'L[^;]+;', 'L;', desc or '')


# ---------------------------------------------------------------------------
# class matching (body fingerprints + shape + strings + field/method count)
# ---------------------------------------------------------------------------

def norm_desc(desc):
    """Descriptor with obfuscated class refs replaced by LOB; (library names kept)."""
    return re.sub(r'L([^;]+);', lambda m: m.group(0) if not is_obf(m.group(1)) else 'LOB;', desc or '')


def norm_type(name):
    return 'OB' if is_obf(name) else (name or '')


def _class_feature_table(classes):
    """Invariant features of every class used by the class matcher."""
    tab = {}
    for n, c in classes.items():
        methods = c.get('methods') or []
        fields = c.get('fields') or []
        mtok = collections.Counter()
        lib = collections.Counter()
        strs = collections.Counter()
        for m in methods:
            rawtoks = m[3]
            toks = _match_tokens(rawtoks) if rawtoks else rawtoks
            if toks:
                mtok[toks] += 1
            for t in rawtoks:
                if t[0] == 'str':
                    strs[t[1]] += 1
            for r in m[4]:
                pos, kind, own, name, desc = r
                if kind == 'class':
                    if own and not is_obf(own):
                        lib[(kind, own)] += 1
                elif own and name and not is_obf(own):
                    lib[(kind, own, name, desc)] += 1
        shp = collections.Counter()
        for f in fields:
            shp['F' + norm_desc(f[1])] += 1
        for m in methods:
            shp['M' + norm_desc(m[1])] += 1
        ifaces = tuple(sorted(norm_type(x) for x in (c.get('ifaces') or [])))
        hdr = {
            'flags': c.get('flags', 0) & 0xFFFF,
            'nf': len(fields),
            'nm': len(methods),
            'ns': sum(1 for m in methods if m[2] & 8),
            'super': norm_type(c.get('super')),
            'ifaces': ifaces,
        }
        tab[n] = {'mtok': mtok, 'lib': lib, 'shp': shp, 'str': strs, 'hdr': hdr,
                  'key': (hdr['flags'], hdr['nf'], hdr['nm']),
                  'shp_key': tuple(sorted(shp.items()))}
    return tab


def _jaccard_counter(a, b):
    if not a and not b:
        return 1.0
    inter = 0
    for k, v in a.items():
        w = b.get(k)
        if w:
            inter += v if v < w else w
    tot = sum(a.values()) + sum(b.values()) - inter
    return inter / tot if tot else 1.0


def _jaccard_set(a, b):
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


class _Scorer:
    """Scores baseline class vs new class using only rename-invariant features."""

    def __init__(self, base, new, TF, TN):
        self.base = base
        self.new = new
        self.TF = TF
        self.TN = TN
        N = len(new)
        self.N = N
        self.df = collections.Counter()
        for t in TN.values():
            for f in t['mtok']:
                self.df[f] += 1
        self.ldf = collections.Counter()
        for t in TN.values():
            for f in t['lib']:
                self.ldf[f] += 1
        self.wf = {f: math.log(1.0 + N / max(1, d)) for f, d in self.df.items()}
        self.wl = {f: math.log(1.0 + N / max(1, d)) for f, d in self.ldf.items()}
        self.OFW = {n: sum(self.wf.get(f, 0.0) * k for f, k in t['mtok'].items()) for n, t in TF.items()}
        self.OLW = {n: sum(self.wl.get(f, 0.0) * k for f, k in t['lib'].items()) for n, t in TF.items()}
        self.NFW = {n: sum(self.wf.get(f, 0.0) * k for f, k in t['mtok'].items()) for n, t in TN.items()}
        self.NLW = {n: sum(self.wl.get(f, 0.0) * k for f, k in t['lib'].items()) for n, t in TN.items()}

    def parts(self, o, n):
        to, tn = self.TF[o], self.TN[n]
        # --- body fingerprints -------------------------------------------
        den = self.OFW[o]
        if den:
            so = to['mtok']
            sn = tn['mtok']
            if len(so) > len(sn):
                inter = sum(self.wf.get(f, 0.0) * min(k, so.get(f, 0)) for f, k in sn.items())
            else:
                inter = sum(self.wf.get(f, 0.0) * min(k, sn.get(f, 0)) for f, k in so.items())
            body = inter / den
            # penalise a new class that carries many methods the old one lacked
            extra = self.NFW[n] - inter
            body *= 1.0 - 0.35 * (extra / max(1e-9, self.NFW[n]))
        else:
            body = 1.0 if not tn['mtok'] else 0.0
        # --- library reference fingerprints ------------------------------
        denl = self.OLW[o]
        if denl:
            lo, ln = to['lib'], tn['lib']
            if len(lo) > len(ln):
                inter = sum(self.wl.get(f, 0.0) * min(k, lo.get(f, 0)) for f, k in ln.items())
            else:
                inter = sum(self.wl.get(f, 0.0) * min(k, ln.get(f, 0)) for f, k in lo.items())
            lib = inter / denl
            extra = self.NLW[n] - inter
            lib *= 1.0 - 0.35 * (extra / max(1e-9, self.NLW[n]))
        else:
            lib = 1.0 if not tn['lib'] else 0.0
        shp = _jaccard_counter(to['shp'], tn['shp'])
        s_o = set(to['str'])
        s_n = set(tn['str'])
        st = _jaccard_set(s_o, s_n)
        ho, hn = to['hdr'], tn['hdr']
        h = 0.0
        if ho['flags'] == hn['flags']:
            h += 0.30
        if ho['nf'] == hn['nf'] and ho['nm'] == hn['nm']:
            h += 0.25
        if ho['super'] == hn['super']:
            h += 0.15
        h += 0.15 * _jaccard_set(set(ho['ifaces']), set(hn['ifaces']))
        if ho['ns'] == hn['ns']:
            h += 0.15
        return body, lib, shp, st, h

    def score(self, o, n):
        body, lib, shp, st, h = self.parts(o, n)
        s = 0.48 * body + 0.20 * lib + 0.12 * shp + 0.08 * st + 0.12 * h
        if o == n:
            s += 0.004
        return s


def _desc_tokens(desc):
    """Split a descriptor into comparable tokens: primitives, array brackets and class refs."""
    out = []
    i = 0
    n = len(desc or '')
    while i < n:
        c = desc[i]
        if c == 'L':
            j = desc.find(';', i)
            if j < 0:
                break
            out.append(('L', desc[i + 1:j]))
            i = j + 1
        else:
            out.append(c)
            i += 1
    return out


def _desc_compat(od, nd, ctx):
    """True if old descriptor od can correspond to new descriptor nd given the partial map ctx."""
    a = _desc_tokens(od)
    b = _desc_tokens(nd)
    if len(a) != len(b):
        return False
    for x, y in zip(a, b):
        if x == y:
            continue
        if isinstance(x, tuple) and isinstance(y, tuple):
            to, tn = x[1], y[1]
            if not is_obf(to):
                if to != tn:
                    return False
            elif to in ctx:
                if ctx[to] != tn:
                    return False
            elif not is_obf(tn):
                return False
        else:
            return False
    return True


def _ctx_sig(oc, nc, ctx):
    """Structural agreement of an old/new class pair under the partial class map ctx.

    Descriptors of already mapped classes are compared by their new names; unmapped
    obfuscated types act as wildcards.  Self-references are matched using the candidate
    pair itself (oc['name'] -> nc['name'])."""
    if ctx.get(oc.get('name')) != nc.get('name'):
        # caller passes ctx including the candidate? make explicit fallback below
        pass
    c2 = dict(ctx)
    c2[oc.get('name')] = nc.get('name')

    def group(items, is_method):
        g = collections.defaultdict(list)
        for it in items:
            fl = it[2]
            g[(bool(fl & 8), bool(fl & 0x400) if is_method else fl & 0x1f)].append(it)
        return g
    # methods: match by static + descriptor compatibility (greedy)
    om, nm = oc.get('methods') or [], nc.get('methods') or []
    used = [False] * len(nm)
    matched = 0
    # sort old methods by descriptor specificity so exact ones are matched first
    for m in om:
        for j, x in enumerate(nm):
            if used[j]:
                continue
            if bool(m[2] & 8) != bool(x[2] & 8):
                continue
            if _desc_compat(m[1], x[1], c2):
                used[j] = True
                matched += 1
                break
    tot_m = max(len(om), len(nm))
    mscore = matched / tot_m if tot_m else 1.0
    # fields
    of, nf = oc.get('fields') or [], nc.get('fields') or []
    used = [False] * len(nf)
    fmatched = 0
    for f in of:
        for j, x in enumerate(nf):
            if used[j]:
                continue
            if (f[2] & 0x1f) != (x[2] & 0x1f) or bool(f[2] & 8) != bool(x[2] & 8):
                continue
            if _desc_compat(f[1], x[1], c2):
                used[j] = True
                fmatched += 1
                break
    tot_f = max(len(of), len(nf))
    fscore = fmatched / tot_f if tot_f else 1.0
    # super
    so, sn = oc.get('super'), nc.get('super')
    if not so or not sn:
        sup = 1.0 if so == sn else 0.0
    elif not is_obf(so):
        sup = 1.0 if so == sn else 0.0
    elif so in c2:
        sup = 1.0 if c2[so] == sn else 0.0
    else:
        sup = 1.0 if is_obf(sn) else 0.0
    # interfaces
    oi, ni = [x for x in (oc.get('ifaces') or [])], [x for x in (nc.get('ifaces') or [])]
    if not oi and not ni:
        ifc = 1.0
    else:
        usedn = [False] * len(ni)
        cnt = 0
        for a in oi:
            for j, b in enumerate(ni):
                if usedn[j]:
                    continue
                if not is_obf(a):
                    ok = (a == b)
                elif a in c2:
                    ok = (c2[a] == b)
                else:
                    ok = is_obf(b)
                if ok:
                    usedn[j] = True
                    cnt += 1
                    break
        ifc = cnt / max(len(oi), len(ni))
    fl = 1.0 if (oc.get('flags', 0) & 0xFFFF) == (nc.get('flags', 0) & 0xFFFF) else 0.0
    return 0.44 * mscore + 0.24 * fscore + 0.14 * sup + 0.11 * ifc + 0.07 * fl


def _collect_votes(base, new, clsmap, TF, TN):
    """Structural votes for unresolved classes from already matched classes.

    For every matched (old -> new) class we align methods by rename-invariant
    keys (static, token sequence, normalised descriptor), then compare the
    member references and descriptor types at identical positions.  A reference
    to an old obf class in a matched method of the old class corresponds to a
    reference to the new name in the matched method of the new class.
    """
    votes = collections.defaultdict(collections.Counter)
    assigned_new = set(v for v in clsmap.values() if v)

    base_set = set(base)
    new_set = set(new)

    def vote(a, b, w):
        if a and b and a in base_set and b in new_set and is_obf(a) and is_obf(b):
            votes[a][b] += w

    def align_methods(oc, nc):
        om, nm = oc.get('methods') or [], nc.get('methods') or []
        ob = collections.defaultdict(list)
        nb = collections.defaultdict(list)
        for i, m in enumerate(om):
            ob[(bool(m[2] & 8), _match_tokens(m[3]), norm_desc(m[1]), len(m[4]))].append(i)
        for j, m in enumerate(nm):
            nb[(bool(m[2] & 8), _match_tokens(m[3]), norm_desc(m[1]), len(m[4]))].append(j)
        pairs = []
        for k, oi in ob.items():
            nj = nb.get(k)
            if not nj:
                continue
            if len(oi) == len(nj):
                pairs.extend(zip(oi, nj))
            else:
                for a, b in zip(oi, nj):
                    pairs.append((a, b))
        return pairs

    for o, n in clsmap.items():
        if not n or o not in base or n not in new or not is_obf(o):
            continue
        oc, nc = base[o], new[n]
        # super / interfaces
        vote(oc.get('super'), nc.get('super'), 2)
        oi = oc.get('ifaces') or []
        ni = nc.get('ifaces') or []
        if len(oi) == len(ni):
            for a, b in zip(oi, ni):
                vote(a, b, 1)
        # methods
        for i, j in align_methods(oc, nc):
            mo, mn = oc['methods'][i], nc['methods'][j]
            # descriptor types (params + return in order)
            do = desc_types(mo[1])
            dn = desc_types(mn[1])
            if len(do) == len(dn):
                for a, b in zip(do, dn):
                    vote(a, b, 2)
            ro = mo[4]
            rn = mn[4]
            if len(ro) == len(rn):
                for a, b in zip(ro, rn):
                    if a[1] != b[1]:
                        continue
                    if a[1] == 'class':
                        vote(a[2], b[2], 1)
                    else:
                        if a[4] != b[4] and not (a[4] and b[4] and norm_desc(a[4]) == norm_desc(b[4])):
                            continue
                        vote(a[2], b[2], 1)
        # fields: align by (static, normalised descriptor, flags & 0x1f) buckets
        ofb = collections.defaultdict(list)
        nfb = collections.defaultdict(list)
        for i, f in enumerate(oc.get('fields') or []):
            ofb[(bool(f[2] & 8), norm_desc(f[1]), f[2] & 0x1f)].append(i)
        for j, f in enumerate(nc.get('fields') or []):
            nfb[(bool(f[2] & 8), norm_desc(f[1]), f[2] & 0x1f)].append(j)
        for k, oi_ in ofb.items():
            nj_ = nfb.get(k)
            if not nj_ or len(oi_) != len(nj_):
                continue
            for i, j in zip(oi_, nj_):
                fo, fn = oc['fields'][i], nc['fields'][j]
                do = desc_types(fo[1])
                dn = desc_types(fn[1])
                if len(do) == len(dn):
                    for a, b in zip(do, dn):
                        vote(a, b, 2)
    return votes


def match_classes(base, new, overrides=None):
    """Return (clsmap, details, problems) mapping baseline class names to the new jar."""
    overrides = overrides or {}
    manual = overrides.get('classes', {})
    problems = []
    details = {}
    clsmap = {}
    used_new = set()

    # --- non-obfuscated (library) classes keep their names ----------------
    for o in base:
        if o in manual:
            continue
        if not is_obf(o):
            k = _class_key(new, o)
            clsmap[o] = k
            details[o] = {'new': k, 'score': 1.0, 'margin': 1.0, 'how': 'library'}
            if k:
                used_new.add(k)
    for o, n in manual.items():
        if n not in new:
            problems.append(('class-override-missing', o, n))
        clsmap[o] = n
        details[o] = {'new': n, 'score': 1.0, 'margin': 1.0, 'how': 'override'}
        if n in new:
            used_new.add(n)

    obf_base = [o for o in base if is_obf(o) and o not in clsmap]
    obf_new = [n for n in new if is_obf(n) and n not in used_new]

    TF = _class_feature_table(base)
    TN = _class_feature_table(new)
    sc = _Scorer(base, new, TF, TN)

    # --- candidate generation --------------------------------------------
    body_inv = collections.defaultdict(list)
    lib_inv = collections.defaultdict(list)
    for n, t in TN.items():
        for f, k in t['mtok'].items():
            body_inv[f].append((n, k))
        for f, k in t['lib'].items():
            lib_inv[f].append((n, k))
    hdr_bucket = collections.defaultdict(list)
    shp_bucket = collections.defaultdict(list)
    str_inv = collections.defaultdict(list)
    for n, t in TN.items():
        hdr_bucket[t['key']].append(n)
        shp_bucket[t['shp_key']].append(n)
        for s in t['str']:
            str_inv[s].append(n)
    new_set = set(new)

    def candidates(o):
        to = TF[o]
        cands = set()
        hb = hdr_bucket.get(to['key'])
        if hb:
            cands.update(hb)
        sb = shp_bucket.get(to['shp_key'])
        if sb:
            cands.update(sb)
        # body overlap shortlist
        if to['mtok']:
            acc = collections.Counter()
            for f, k in to['mtok'].items():
                w = sc.wf.get(f, 0.0)
                if not w:
                    continue
                for n, nk in body_inv.get(f, ()):
                    acc[n] += w * (k if k < nk else nk)
            for n, _ in acc.most_common(80):
                cands.add(n)
        # library reference overlap shortlist
        if to['lib']:
            acc = collections.Counter()
            for f, k in to['lib'].items():
                w = sc.wl.get(f, 0.0)
                if not w:
                    continue
                for n, nk in lib_inv.get(f, ()):
                    acc[n] += w * (k if k < nk else nk)
            for n, _ in acc.most_common(80):
                cands.add(n)
        # strings shortlist (rare strings only)
        if to['str']:
            acc = collections.Counter()
            for s in to['str']:
                lst = str_inv.get(s)
                if lst and len(lst) <= 200:
                    for n in lst:
                        acc[n] += 1
            for n, _ in acc.most_common(60):
                cands.add(n)
        if o in new_set:
            cands.add(o)
        return cands

    pairs = []
    for o in obf_base:
        for n in candidates(o):
            if n in used_new:
                continue
            s = sc.score(o, n)
            pairs.append((s, o, n))
    pairs.sort(key=lambda x: x[0], reverse=True)

    # --- phase 1: assign only confident one-to-one matches ----------------
    how = {}
    # best / second best per old class from the sorted pair list
    best = {}
    for s, o, n in pairs:
        b = best.get(o)
        if b is None:
            best[o] = [s, n, 0.0, None]
        elif b[3] is None and n != b[1]:
            b[2] = s
            b[3] = n
    confident = []
    for o, (s1, n1, s2, n2) in best.items():
        id_ok = (n1 == o and s1 >= 0.95)
        if s1 >= 0.30 and (id_ok or (s1 >= 0.93 and (s1 - s2) >= 0.08)):
            confident.append((s1, o, n1))
    confident.sort(reverse=True)
    for s, o, n in confident:
        if o in clsmap or n in used_new:
            continue
        clsmap[o] = n
        used_new.add(n)
        how[o] = 'confident'

    # --- phase 2: iterative votes + descriptor-context refinement ---------
    # shortlist of plausible candidates per old class (from the base score)
    pair_scores = collections.defaultdict(list)
    for s, o, n in pairs:
        if s >= 0.45 and len(pair_scores[o]) < 30:
            pair_scores[o].append((s, n))
    ctx_scores = {}
    rounds_used = 0
    for rnd in range(1, 12):
        changed = False
        # (a) structural votes from already matched classes
        votes = _collect_votes(base, new, clsmap, TF, TN)
        cand = []
        for o, cnt in votes.items():
            if o in clsmap:
                continue
            mc = cnt.most_common(2)
            n, c = mc[0]
            c2 = mc[1][1] if len(mc) > 1 else 0
            if c >= 2 and c >= 2 * c2:
                cand.append((c, c - c2, o, n))
        cand.sort(reverse=True)
        for c, dom, o, n in cand:
            if o in clsmap or n in used_new:
                continue
            s = sc.score(o, n)
            if s < 0.35:
                continue
            clsmap[o] = n
            used_new.add(n)
            how[o] = 'votes'
            changed = True
        if changed:
            rounds_used = rnd
            continue
        # (b) descriptor-aware refinement with the partial map as context
        ctx = {o: n for o, n in clsmap.items() if is_obf(o) and n}
        picks = []
        for o in obf_base:
            if o in clsmap:
                continue
            scored = []
            for s, n in pair_scores.get(o, ()):
                if n in used_new:
                    continue
                cs = _ctx_sig(base[o], new[n], ctx)
                rs = 0.55 * s + 0.45 * cs
                scored.append((rs, cs, s, n))
            if not scored:
                continue
            scored.sort(key=lambda t: t[0], reverse=True)
            s0, cs0, bs0, n0 = scored[0]
            s1 = scored[1][0] if len(scored) > 1 else 0.0
            if s0 >= 0.86 and (s0 - s1) >= 0.05:
                picks.append((s0 - s1, s0, cs0, bs0, o, n0))
        picks.sort(reverse=True)
        for dom, rs, cs0, bs0, o, n0 in picks:
            if o in clsmap or n0 in used_new:
                continue
            clsmap[o] = n0
            used_new.add(n0)
            how[o] = 'ctx'
            ctx_scores[o] = round(rs, 4)
            changed = True
        rounds_used = rnd
        if not changed:
            break

    # --- phase 3: fall back to best base score for whatever is left --------
    for s, o, n in pairs:
        if o in clsmap or n in used_new:
            continue
        if s < 0.30:
            break
        clsmap[o] = n
        used_new.add(n)
        how[o] = 'fallback'

    # --- details + problems ------------------------------------------------
    best_alt = {}
    for s, o, n in pairs:
        if clsmap.get(o) == n:
            continue
        cur = best_alt.get(o)
        if cur is None or s > cur[0]:
            best_alt[o] = (s, n)
    final_votes = _collect_votes(base, new, clsmap, TF, TN)
    for o in obf_base:
        n = clsmap.get(o)
        if n is None:
            details[o] = {'new': None, 'score': 0.0, 'margin': 0.0, 'how': 'missing'}
            problems.append(('class-unmapped', o))
            continue
        s = sc.score(o, n)
        alt = best_alt.get(o)
        s1 = alt[0] if alt else 0.0
        d = {'new': n, 'score': round(s, 4), 'margin': round(s - s1, 4),
             'alt': alt[1] if alt else None, 'how': how.get(o, 'auto'), 'round': rounds_used}
        if o in ctx_scores:
            d['refined'] = ctx_scores[o]
        # confidence: vote-resolved classes are trusted if votes are reasonably strong
        cnt = final_votes.get(o)
        ownv = cnt.get(n, 0) if cnt else 0
        if cnt:
            d['votes'] = cnt.most_common(3)
            d['own_votes'] = ownv
        details[o] = d
        if n == o and s >= 0.95:
            continue
        if d['how'] == 'ctx':
            continue
        if d['how'] == 'votes' and ownv >= 2:
            continue
        if s < 0.90 or (d['margin'] < 0.08 and ownv < 2):
            problems.append(('class-low-confidence', o, n, round(s, 3), round(d['margin'], 3), ownv))
    return clsmap, details, problems


# ---------------------------------------------------------------------------
# member map (methods by declaration order / body tokens, fields by votes)
# ---------------------------------------------------------------------------

# Members matched only through ambiguity-tolerant fallbacks (identical
# signatures, fuzzy bodies or declaration order).  Required loader / hook /
# bridge lookups must never silently depend on these; map_member() exposes
# the flag when with_evidence=True.
_WEAK_MEMBERS = set()


def build_member_maps(base, new, clsmap, overrides=None):
    """Map every baseline member to its counterpart in the new jar.

    Robust against full re-obfuscation including shuffled member declaration
    order.  Bodies are matched by rename-invariant signatures (static flag,
    normalized descriptor, bytecode tokens and normalized reference skeleton).
    Ambiguous methods and fields are resolved by call-site/field-reference votes
    propagated from aligned bodies; declaration order is only a last-resort
    fallback and is reported in ``problems``.
    """
    _WEAK_MEMBERS.clear()
    overrides = overrides or {}
    inv = {}
    for o, n in clsmap.items():
        if n:
            inv[n] = o

    def _old_desc_repl(m):
        c = m.group(1)
        if c in clsmap:
            return 'L' + clsmap[c] + ';'
        if is_obf(c):
            return 'L?;'
        return m.group(0)

    def xdesc_old(d):
        return re.sub(r'L([^;]+);', _old_desc_repl, d or '')

    def _new_desc_repl(m):
        c = m.group(1)
        if c in inv or not is_obf(c):
            return m.group(0)
        return 'L?;'

    def xdesc_new(d):
        return re.sub(r'L([^;]+);', _new_desc_repl, d or '')

    def xowner_old(own):
        if not own:
            return own
        if own in clsmap:
            return clsmap[own]
        if is_obf(own):
            return '?'
        return own

    def xowner_new(own):
        if not own:
            return own
        if own in inv or not is_obf(own):
            return own
        return '?'

    def xskel(m, old):
        out = []
        for r in m[4]:
            pos, kind, own, name, desc = r
            mo = xowner_old(own) if old else xowner_new(own)
            if kind in ('field', 'method'):
                md = xdesc_old(desc) if old else xdesc_new(desc)
            else:
                md = None
            # Member names of non-obfuscated (library/JDK) owners are stable
            # across re-obfuscation and distinguish overrides like
            # getBytes(...) vs setBytes(...) that share shape and tokens.
            mn = name if (mo and not is_obf(mo)) else None
            out.append((pos, kind, mo, md, mn))
        return tuple(out)

    def mflags(m):
        # Full method access flags: synchronized / bridge / varargs / native
        # and friends distinguish methods that otherwise share descriptor,
        # tokens and references (e.g. synchronized vs plain accessor twins).
        return m[2] & 0xFFFF

    def fflags(f):
        return f[2] & 0xFFFF

    def xsig(m, old):
        st = mflags(m)
        d = xdesc_old(m[1]) if old else xdesc_new(m[1])
        return (st, d, _match_tokens(m[3]), xskel(m, old))

    def xkey(m, old):
        st = mflags(m)
        d = xdesc_old(m[1]) if old else xdesc_new(m[1])
        return (st, d, _match_tokens(m[3]))

    # canonical declaring owner: a reference naming a subclass is keyed by the
    # class that actually declares the member
    old_owner_memo = {}
    new_owner_memo = {}

    def canon_owner(classes, memo, owner, name, desc, kind):
        if not owner:
            return owner
        k = (owner, name, desc, kind)
        got = memo.get(k)
        if got is not None:
            return got
        seen = set()
        stack = [owner]
        res = owner
        while stack:
            c = stack.pop(0)
            if not c or c in seen:
                continue
            seen.add(c)
            ck = _class_key(classes, c)
            cc = classes.get(ck) if ck else None
            if not cc:
                continue
            arr = cc['methods'] if kind == 'method' else cc['fields']
            if any(x[0] == name and x[1] == desc for x in arr):
                res = cc['name']
                break
            for p in [cc.get('super')] + list(cc.get('ifaces') or []):
                if p:
                    stack.append(p)
        memo[k] = res
        return res

    pairs = {}
    for o, n in clsmap.items():
        if not n or o not in base or n not in new or not is_obf(o):
            continue
        pairs[o] = (base[o], new[n])

    state = {}
    for o, (oc, nc) in pairs.items():
        om, nm = oc['methods'], nc['methods']
        old_sigs = [xsig(m, True) for m in om]
        new_sigs = [xsig(m, False) for m in nm]
        old_counts = collections.Counter(old_sigs)
        new_by_sig = collections.defaultdict(list)
        for j, sig in enumerate(new_sigs):
            new_by_sig[sig].append(j)
        aligned = {}
        for i, sig in enumerate(old_sigs):
            cand = new_by_sig.get(sig) or []
            if len(cand) == 1 and old_counts[sig] == 1:
                aligned[i] = cand[0]
        state[o] = {
            'oc': oc, 'nc': nc, 'om': om, 'nm': nm,
            'aligned': aligned, 'used': set(aligned.values()),
        }

    mv = collections.defaultdict(collections.Counter)
    fv = collections.defaultdict(collections.Counter)
    processed = set()

    def add_votes(o, i, j):
        if (o, i) in processed:
            return
        processed.add((o, i))
        st = state[o]
        m, x = st['om'][i], st['nm'][j]
        # An exact body pair should have the same reference positions.  Pair by
        # position rather than relying on translated names of referenced types,
        # because many referenced obfuscated classes are outside the baseline.
        ar = {}
        for r in m[4]:
            ar.setdefault(r[0], []).append(r)
        br = {}
        for r in x[4]:
            br.setdefault(r[0], []).append(r)
        for pos, alist in ar.items():
            blist = br.get(pos)
            if not blist or len(alist) != len(blist):
                continue
            for a, b in zip(alist, blist):
                if a[1] != b[1]:
                    continue
                kind = a[1]
                if kind not in ('field', 'method'):
                    continue
                if not (a[2] and a[3] and b[2] and b[3]):
                    continue
                old_canon = canon_owner(base, old_owner_memo, a[2], a[3], a[4], kind)
                new_canon = canon_owner(new, new_owner_memo, b[2], b[3], b[4], kind)
                if is_obf(old_canon):
                    if clsmap.get(old_canon) != new_canon:
                        continue
                elif old_canon != new_canon:
                    continue
                target = (new_canon, b[3], b[4])
                if kind == 'method':
                    mv[(old_canon, a[3], a[4])][target] += 1
                else:
                    fv[(old_canon, a[3], a[4])][target] += 1

    for o, st in state.items():
        for i, j in st['aligned'].items():
            add_votes(o, i, j)

    def align(o, i, j):
        st = state[o]
        st['aligned'][i] = j
        st['used'].add(j)
        add_votes(o, i, j)

    def resolve_token_exact():
        """Align methods whose (static, normalized desc, tokens) is unique."""
        progressed = False
        for o, st in state.items():
            om, nm = st['om'], st['nm']
            idx = collections.defaultdict(list)
            for j, x in enumerate(nm):
                if j not in st['used']:
                    idx[xkey(x, False)].append(j)
            for i, m in enumerate(om):
                if i in st['aligned']:
                    continue
                cand = idx.get(xkey(m, True))
                if cand and len(cand) == 1:
                    j = cand[0]
                    align(o, i, j)
                    idx.pop(xkey(m, True), None)
                    progressed = True
        return progressed

    def resolve_unchanged_name():
        progressed = False
        for o, st in state.items():
            om, nm = st['om'], st['nm']
            by_name = collections.defaultdict(list)
            for j, x in enumerate(nm):
                if j not in st['used']:
                    by_name[(x[0], xdesc_new(x[1]))].append(j)
            for i, m in enumerate(om):
                if i in st['aligned']:
                    continue
                cand = by_name.get((m[0], xdesc_old(m[1])))
                if cand and len(cand) == 1:
                    j = cand[0]
                    align(o, i, j)
                    by_name[(m[0], xdesc_old(m[1]))] = []
                    progressed = True
        return progressed

    def vote_round():
        """Resolve methods by strict mutual-best call-site votes."""
        progressed = False
        for o, st in state.items():
            om, nm = st['om'], st['nm']
            nname = st['nc']['name']
            edges = collections.defaultdict(list)  # new idx -> [(score, old idx)]
            rows = {}
            for i, m in enumerate(om):
                if i in st['aligned']:
                    continue
                votes = mv.get((o, m[0], m[1]))
                if not votes:
                    continue
                od = xdesc_old(m[1])
                sc = []
                for j, x in enumerate(nm):
                    if j in st['used']:
                        continue
                    if mflags(x) != mflags(m):
                        continue
                    if xdesc_new(x[1]) != od:
                        continue
                    c = votes.get((nname, x[0], x[1]), 0)
                    if c > 0:
                        sc.append((c, j))
                if not sc:
                    continue
                sc.sort(key=lambda t: (-t[0], t[1]))
                rows[i] = sc
                for c, j in sc:
                    edges[j].append((c, i))
            if not rows:
                continue
            # strict best per old method and strict best old method per new
            best_for_old = {}
            for i, sc in rows.items():
                if len(sc) > 1 and sc[1][0] == sc[0][0]:
                    continue
                best_for_old[i] = sc[0]
            claimed = collections.defaultdict(list)
            for i, (c, j) in best_for_old.items():
                claimed[j].append((c, i))
            taken = set()
            for j, lst in claimed.items():
                if len(lst) != 1 or j in st['used'] or j in taken:
                    continue
                # ensure no other old method has the same top score for j
                all_scores = sorted((c for c, _ in edges[j]), reverse=True)
                if len(all_scores) > 1 and all_scores[1] == all_scores[0]:
                    continue
                i = lst[0][1]
                if i in st['aligned']:
                    continue
                align(o, i, j)
                taken.add(j)
                progressed = True
        return progressed

    # propagate until fixed point: exact token/name matches expose more bodies,
    # which cast votes that resolve otherwise identical methods
    while True:
        p = False
        if resolve_token_exact():
            p = True
        if resolve_unchanged_name():
            p = True
        while vote_round():
            p = True
        if not p:
            break

    methods = {}
    fields = {}
    problems = []
    for o, (oc, nc) in pairs.items():
        st = state[o]
        om, nm = st['om'], st['nm']
        aligned = dict(st['aligned'])
        used = set(st['used'])
        mm = {}
        for i, j in aligned.items():
            m, x = om[i], nm[j]
            mm[m[0] + ' ' + m[1]] = (x[0], x[1])

        def assign(i, j, weak=False):
            aligned[i] = j
            used.add(j)
            m, x = om[i], nm[j]
            mm[m[0] + ' ' + m[1]] = (x[0], x[1])
            if weak:
                _WEAK_MEMBERS.add((o, 'method', m[0], m[1]))

        # Remaining methods: unique normalized descriptor + body tokens
        for i, m in enumerate(om):
            if i in aligned:
                continue
            od = xdesc_old(m[1])
            cand = [j for j, x in enumerate(nm) if j not in used
                    and mflags(x) == mflags(m)
                    and _match_tokens(x[3]) == _match_tokens(m[3])
                    and xdesc_new(x[1]) == od]
            if len(cand) == 1:
                assign(i, cand[0])

        # Unchanged name + normalized descriptor
        for i, m in enumerate(om):
            if i in aligned:
                continue
            od = xdesc_old(m[1])
            cand = [j for j, x in enumerate(nm) if j not in used
                    and x[0] == m[0] and mflags(x) == mflags(m)
                    and xdesc_new(x[1]) == od]
            if len(cand) == 1:
                assign(i, cand[0])

        # Exact normalized signature groups whose old/new counts agree.
        # xsig includes static flag, normalized descriptor, bytecode tokens and
        # reflected-reference skeleton: all members in such a group are genuine
        # identical twins, so pairing them is semantics-preserving even if the
        # declaration order changed.  xkey groups (descriptor+tokens only) do
        # not prove the referenced members match, so they stay weak and any
        # required loader / hook / bridge lookup using them is rejected later.
        def pair_groups(old_key, new_key, weak_on_group=True):
            old_rem = [i for i in range(len(om)) if i not in aligned]
            new_rem = [j for j in range(len(nm)) if j not in used]
            if not old_rem or not new_rem:
                return
            og = collections.defaultdict(list)
            ng = collections.defaultdict(list)
            for i in old_rem:
                og[old_key(om[i])].append(i)
            for j in new_rem:
                ng[new_key(nm[j])].append(j)
            for k, oi_list in og.items():
                nj_list = ng.get(k)
                if not nj_list or len(oi_list) != len(nj_list):
                    continue
                for i, j in zip(oi_list, nj_list):
                    assign(i, j, weak=(weak_on_group and len(oi_list) > 1))

        # First pair exact identical twins: inside an xsig group, methods
        # whose raw descriptors, bytecode tokens and reflected references are
        # literally identical are interchangeable (the obfuscator preserves
        # that multiplicity).  Pairing subgroups of the same size is only safe
        # when that size identifies a single subgroup on both sides; anything
        # else stays for the weak fallbacks below.
        def pair_true_twins():
            old_rem = [i for i in range(len(om)) if i not in aligned]
            new_rem = [j for j in range(len(nm)) if j not in used]
            if not old_rem or not new_rem:
                return
            og = collections.defaultdict(list)
            ng = collections.defaultdict(list)
            for i in old_rem:
                og[xsig(om[i], True)].append(i)
            for j in new_rem:
                ng[xsig(nm[j], False)].append(j)
            for k, oi_list in og.items():
                nj_list = ng.get(k)
                if not nj_list or len(oi_list) != len(nj_list):
                    continue
                def raw_subgroups(idxs, items):
                    groups = collections.defaultdict(list)
                    for idx in idxs:
                        m = items[idx]
                        raw = (mflags(m), m[1], m[3], tuple(m[4]))
                        groups[raw].append(idx)
                    return groups
                osg = raw_subgroups(oi_list, om)
                nsg = raw_subgroups(nj_list, nm)
                osz = collections.Counter(len(v) for v in osg.values())
                nsz = collections.Counter(len(v) for v in nsg.values())
                if len(osg) == 1 and len(nsg) == 1:
                    o_only, n_only = (list(osg.values())[0], list(nsg.values())[0])
                    for i, j in zip(o_only, n_only):
                        assign(i, j)
                    continue
                for sz, osub in ((len(v), v) for v in osg.values()):
                    if osz[sz] != 1 or nsz.get(sz) != 1:
                        continue
                    nsub = next(v for v in nsg.values() if len(v) == sz)
                    for i, j in zip(osub, nsub):
                        assign(i, j)

        pair_true_twins()

        # Remaining xsig groups (same shape/tokens but different referenced
        # members) and descriptor+tokens groups are ambiguous; pair them only
        # as a weak fallback so required sites will reject them.
        pair_groups(lambda m: xkey(m, True), lambda m: xkey(m, False), weak_on_group=True)

        # Fuzzy body match for methods whose bytecode actually changed.  First
        # only within the exact normalized descriptor; a shape-only match is
        # considered afterwards and only when no same-descriptor target exists.
        for i, m in enumerate(om):
            if i in aligned:
                continue
            od = xdesc_old(m[1])
            mf = mflags(m)
            best = None
            for j, x in enumerate(nm):
                if j in used or mflags(x) != mf or xdesc_new(x[1]) != od:
                    continue
                if not m[3] and not x[3]:
                    r = 1.0
                elif not m[3] or not x[3]:
                    r = 0.0
                else:
                    r = difflib.SequenceMatcher(
                        None, _match_tokens(m[3]), _match_tokens(x[3]), autojunk=False).ratio()
                if best is None or r > best[0]:
                    best = (r, j)
            if best and best[0] >= 0.7:
                j = best[1]
                assign(i, j, weak=True)
                if best[0] < 0.9:
                    x = nm[j]
                    problems.append(('method-fuzzy', o, m[0], m[1], nc['name'], x[0], x[1], round(best[0], 3)))

        for i, m in enumerate(om):
            if i in aligned:
                continue
            od = xdesc_old(m[1])
            mf = mflags(m)
            if any(j not in used and mflags(x) == mf and xdesc_new(x[1]) == od
                   for j, x in enumerate(nm)):
                continue
            best = None
            for j, x in enumerate(nm):
                if j in used or mflags(x) != mf:
                    continue
                if shape(x[1]) != shape(m[1]):
                    continue
                if not m[3] and not x[3]:
                    r = 1.0
                elif not m[3] or not x[3]:
                    r = 0.0
                else:
                    r = difflib.SequenceMatcher(
                        None, _match_tokens(m[3]), _match_tokens(x[3]), autojunk=False).ratio()
                if best is None or r > best[0]:
                    best = (r, j)
            if best and best[0] >= 0.9:
                j = best[1]
                x = nm[j]
                assign(i, j, weak=True)
                problems.append(('method-shape', o, m[0], m[1], nc['name'], x[0], x[1], round(best[0], 3)))

        # Last resort: pair leftover methods that share static flag and
        # normalized descriptor (or at least shape) in declaration order.
        rem_i = [i for i in range(len(om)) if i not in aligned]
        for i in rem_i:
            m = om[i]
            od = xdesc_old(m[1])
            mf = mflags(m)
            cand = [j for j in range(len(nm)) if j not in used
                    and mflags(nm[j]) == mf and xdesc_new(nm[j][1]) == od]
            if not cand:
                cand = [j for j in range(len(nm)) if j not in used
                        and mflags(nm[j]) == mf and shape(nm[j][1]) == shape(m[1])]
            if cand:
                assign(i, cand[0], weak=True)

        for i, m in enumerate(om):
            if i not in aligned:
                problems.append(('method-unmapped', o, m[0], m[1]))

        methods[o] = mm

        ff = {}
        nf = nc['fields']
        usedf = set()
        nname = nc['name']
        old_fields = oc['fields']
        field_got = {}
        # Fields with call-site votes are resolved before any fallback so that
        # unvoted fields cannot consume a new field that a voted field needs.
        voted = []
        for idx, f in enumerate(old_fields):
            votes = fv.get((o, f[0], f[1]))
            if not votes:
                continue
            cand = []
            for (no, nn, nd), cnt in votes.items():
                if no == nname and any(x[0] == nn and x[1] == nd for x in nf):
                    cand.append((cnt, nn, nd))
            if not cand:
                continue
            cand.sort(key=lambda t: (-t[0], t[1], t[2]))
            voted.append((cand[0][0], idx, cand))
        voted.sort(key=lambda t: (-t[0], t[1]))
        for topcnt, idx, cand in voted:
            f = old_fields[idx]
            # only trust a vote with a strict winner among targets
            if len(cand) > 1 and cand[1][0] == cand[0][0]:
                continue
            cnt, nn, nd = cand[0]
            if (nn, nd) in usedf:
                continue
            if not any(x[0] == nn and x[1] == nd for x in nf):
                continue
            usedf.add((nn, nd))
            field_got[idx] = (nn, nd, 'vote:%d' % cnt)
        for idx, f in enumerate(old_fields):
            if idx in field_got:
                continue
            td = xdesc_old(f[1])
            fl = fflags(f)
            cands = [x for x in nf if xdesc_new(x[1]) == td and fflags(x) == fl
                     and (x[0], x[1]) not in usedf]
            if len(cands) == 1:
                field_got[idx] = (cands[0][0], cands[0][1], 'unique')
                usedf.add((cands[0][0], cands[0][1]))
        # A field that kept its name across the update (common when a member
        # was not renamed) is unambiguous even when several fields share its
        # descriptor and flags.
        for idx, f in enumerate(old_fields):
            if idx in field_got:
                continue
            td = xdesc_old(f[1])
            fl = fflags(f)
            cands = [x for x in nf if x[0] == f[0] and xdesc_new(x[1]) == td
                     and fflags(x) == fl and (x[0], x[1]) not in usedf]
            if len(cands) == 1:
                field_got[idx] = (cands[0][0], cands[0][1], 'name')
                usedf.add((cands[0][0], cands[0][1]))
        for idx, f in enumerate(old_fields):
            if idx in field_got:
                continue
            td = xdesc_old(f[1])
            fl = fflags(f)
            cands = [x for x in nf if xdesc_new(x[1]) == td and fflags(x) == fl
                     and (x[0], x[1]) not in usedf]
            if cands:
                pick = cands[0]
                field_got[idx] = (pick[0], pick[1], 'order:%d' % len(cands))
                usedf.add((pick[0], pick[1]))
        for idx, f in enumerate(old_fields):
            if idx in field_got:
                continue
            fl = fflags(f)
            cands = [x for x in nf if shape(x[1]) == shape(f[1]) and fflags(x) == fl
                     and (x[0], x[1]) not in usedf]
            if len(cands) == 1:
                field_got[idx] = (cands[0][0], cands[0][1], 'shape-unique')
                usedf.add((cands[0][0], cands[0][1]))
        for idx, f in enumerate(old_fields):
            got = field_got.get(idx)
            if got:
                ff[f[0] + ' ' + f[1]] = (got[0], got[1])
                if got[2].startswith(('order', 'shape')):
                    _WEAK_MEMBERS.add((o, 'field', f[0], f[1]))
                    problems.append(('field-weak', o, f[0], f[1], n_ok(clsmap, o), got[0], got[1], got[2]))
            else:
                problems.append(('field-unmapped', o, f[0], f[1]))
        fields[o] = ff

    # explicit overrides: {"methods": {"oldcls": {"name desc": ["newname", "newdesc"]}}, "fields": {...}}
    for kind, dest in (('methods', methods), ('fields', fields)):
        for oldcls, mp in (overrides.get(kind) or {}).items():
            dest.setdefault(oldcls, {})
            for k, v in mp.items():
                if v is None:
                    dest[oldcls].pop(k, None)
                else:
                    dest[oldcls][k] = (v[0], v[1])
    return methods, fields, problems


def n_ok(clsmap, o):
    return clsmap.get(o)


def map_member(base, clsmap, methods, fields, cls, name, desc, kind, with_evidence=False):
    """Translate (class, member name, desc) from baseline names to new names.

    With ``with_evidence=True`` the return tuple is
    ``(new_name, new_desc, declaring_old_class, weak)`` where ``weak`` means
    the baseline member was only mapped by an ambiguity-tolerant fallback.
    """
    seen = set()
    stack = [cls]
    while stack:
        c = stack.pop(0)
        if not c or c in seen:
            continue
        seen.add(c)
        key_cls = _class_key(base, c)
        mp = (methods.get(key_cls) if kind == 'method' else fields.get(key_cls))
        if mp:
            key = name + ' ' + desc
            if key in mp:
                v = mp[key]
                if with_evidence:
                    weak = (key_cls, kind, name, desc) in _WEAK_MEMBERS
                    return (v[0], v[1], key_cls, weak)
                return (v[0], v[1], key_cls)
        oc = base.get(key_cls) if key_cls else None
        if oc:
            for p in [oc.get('super')] + list(oc.get('ifaces') or []):
                if p:
                    stack.append(p)
    return None


def jar_has_external_ancestor(jar, cls):
    """True if cls or any supertype in its chain is absent from the jar (JDK / LWJGL / etc.)."""
    seen = set()
    stack = [cls]
    while stack:
        c = stack.pop(0)
        if not c or c in seen:
            continue
        seen.add(c)
        key = _class_key(jar, c)
        if not key:
            return True
        co = jar[key]
        for p in [co.get('super')] + list(co.get('ifaces') or []):
            if p:
                stack.append(p)
    return False


def jar_find_member(jar, cls, name, desc, kind):
    """Check that (name, desc) exists in class cls or one of its supertypes in the new jar."""
    seen = set()
    stack = [cls]
    while stack:
        c = stack.pop(0)
        if not c or c in seen:
            continue
        seen.add(c)
        key = _class_key(jar, c)
        if not key:
            continue
        co = jar[key]
        if kind == 'method':
            for m in co['methods']:
                if m[0] == name and m[1] == desc:
                    return key
        else:
            for f in co['fields']:
                if f[0] == name and f[1] == desc:
                    return key
        for p in [co.get('super')] + list(co.get('ifaces') or []):
            if p:
                stack.append(p)
    return None


# ---------------------------------------------------------------------------
# loader translation (src/engine/gui/jni_ids_phoenix.cpp)
# ---------------------------------------------------------------------------

CF_SINGLE = re.compile(r'c = find_class\(l->loader, env, "([^"]+)"\)')
CF_PARSE = re.compile(r'c = find_class\(l->loader, env, "([^"]+)"\);\s*\n\s*if \(c\) c = [^\n]*\n\s*ids->(\w+) = c;')
LOOKUP = re.compile(
    r'(c = \(jclass\)ids->(\w+);\s*\n\s*x = c \? \(\*env\)->(Get(?:Static)?(?:Method|Field)ID)\(env, c, ")'
    r'([^"]*)(", ")([^"]*)("\) : 0;)')
STR_PAIR = re.compile(
    r'(ids->(\w+?)MethodName = \(void \*\)")([^"]*)(";\s*\n\s*ids->(\w+?)MethodSignature = \(void \*\)")([^"]*)(";)')


def loader_class_fields(text):
    out = {}
    for mm in CF_PARSE.finditer(text):
        out[mm.group(2)] = mm.group(1)
    return out


def translate_loader(text, base, clsmap, methods, fields, overrides=None, new_jar=None):
    overrides = overrides or {}
    problems = []
    unresolved = []
    cf = loader_class_fields(text)

    def repl_class(mm):
        old = mm.group(2)
        if is_obf(old):
            new = clsmap.get(old)
            if new is None:
                problems.append(('loader-class-unmapped', old))
                return mm.group(0)
            return mm.group(1) + new + mm.group(3)
        return mm.group(0)

    text2, n_cls = re.subn(r'(find_class\(l->loader, env, ")([^"]+)("\))', repl_class, text)

    def repl_lookup(mm):
        owner_field, call, name, desc = mm.group(2), mm.group(3), mm.group(4), mm.group(6)
        oldcls = cf.get(owner_field)
        if not oldcls or not is_obf(oldcls):
            return mm.group(0)
        kind = 'method' if 'Method' in call else 'field'
        got = map_member(base, clsmap, methods, fields, oldcls, name, desc, kind, with_evidence=True)
        if not got:
            # member inherited from an external (JDK / library) superclass, or a member that
            # kept its name/descriptor across the update: keep the original text
            if new_jar is not None:
                newcls = clsmap.get(oldcls, oldcls)
                nd = translate_desc(desc, clsmap)
                if newcls and (jar_find_member(new_jar, newcls, name, nd, kind) is not None
                               or jar_has_external_ancestor(new_jar, newcls)):
                    return mm.group(1) + name + mm.group(5) + nd + mm.group(7)
            unresolved.append(('loader', owner_field, oldcls, call, name, desc))
            return mm.group(0)
        nn, nd, _, weak = got
        if weak:
            problems.append(('loader-weak-member', owner_field, oldcls, call, name, desc, nn, nd))
        return mm.group(1) + nn + mm.group(5) + nd + mm.group(7)

    text3, n_mem = LOOKUP.subn(repl_lookup, text2)

    alias = overrides.get('prefix_alias', {})

    def class_for_prefix(prefix):
        pref = prefix
        if pref not in cf and pref in alias:
            pref = alias[pref]
        cands = [k for k in cf if pref == k or pref.startswith(k + '_')]
        if not cands:
            return None
        k = max(cands, key=len)
        return cf[k]

    unresolved2 = []

    def repl_pair(mm):
        prefix, oldname, prefix2, olddesc = mm.group(2), mm.group(3), mm.group(5), mm.group(6)
        if prefix != prefix2:
            return mm.group(0)
        oldcls = class_for_prefix(prefix)
        if not oldcls or not is_obf(oldcls):
            return mm.group(0)
        got = map_member(base, clsmap, methods, fields, oldcls, oldname, olddesc, 'method', with_evidence=True)
        if not got:
            unresolved2.append(('loader-pair', prefix, oldcls, oldname, olddesc))
            return mm.group(0)
        nn, nd, _, weak = got
        if weak:
            problems.append(('loader-weak-member', prefix, oldcls, oldname, olddesc, nn, nd))
        return 'ids->%sMethodName = (void *)"%s";\n    ids->%sMethodSignature = (void *)"%s";' % (prefix, nn, prefix, nd)

    text4, n_pair = STR_PAIR.subn(repl_pair, text3)
    problems.extend(unresolved)
    problems.extend(unresolved2)
    stats = {'classes': n_cls, 'members': n_mem, 'pairs': n_pair}
    return text4, problems, stats


def verify_loader(text, jar):
    """Check every find_class and member lookup of the (already translated) loader against the jar."""
    errs = []
    cf = loader_class_fields(text)
    for name in CF_SINGLE.findall(text):
        if _class_key(jar, name) is None and is_obf(name):
            errs.append(('loader-class-missing', name))
    for mm in LOOKUP.finditer(text):
        owner_field, call, name, desc = mm.group(2), mm.group(3), mm.group(4), mm.group(6)
        cls = cf.get(owner_field)
        if not cls:
            errs.append(('loader-owner-unknown', owner_field))
            continue
        kind = 'method' if 'Method' in call else 'field'
        if _class_key(jar, cls) is None:
            # JDK / LWJGL / netty classes are not in client.jar; nothing to verify there
            if is_obf(cls):
                errs.append(('loader-owner-class-missing', cls))
            continue
        if jar_find_member(jar, cls, name, desc, kind) is None:
            if jar_has_external_ancestor(jar, cls):
                # inherited from a JDK / library superclass we cannot inspect; keep as-is
                continue
            errs.append(('loader-member-missing', cls, kind, name, desc))
    return errs


# ---------------------------------------------------------------------------
# hook table translation (variant 2 block of src/engine/jni/hook_tables.inc)
# ---------------------------------------------------------------------------

V2_START = '// ---- Phoenix 1.8.9 (variant 2)'
V2_END = '// ---- CM Client 1.8.9 (variant 3)'


def _v2_block_bounds(text):
    start = text.index(V2_START)
    end = text.index(V2_END)
    return start, end


def translate_hooks(text, base, jar, clsmap, methods, fields, loader_text):
    """Translate the v2 block; loader_text (baseline) provides JIds field -> class names."""
    start, end = _v2_block_bounds(text)
    block = text[start:end]
    cf = loader_class_fields(loader_text)
    problems = []

    site_re = re.compile(r'\{"([^"]+)", "([^"]+)", "([^"]+)", ([A-Z_]+), (\d+)\}')

    def repl_site(mo):
        owner, name, desc, op, idx = mo.groups()
        oldcls = owner
        newcls = clsmap.get(oldcls, oldcls)
        if oldcls in base and clsmap.get(oldcls) is None:
            problems.append(('hook-owner-unmapped', owner))
        if name.startswith('BAD@') or name == 'ANY' or desc == 'ANY' or desc.startswith('BAD@'):
            return '{"%s", "%s", "%s", %s, %s}' % (newcls, name, desc, op, idx)
        if not is_obf(oldcls):
            nd = translate_desc(desc, clsmap)
            return '{"%s", "%s", "%s", %s, %s}' % (newcls, name, nd, op, idx)
        kind = 'field' if op in ('PUTFIELD', 'GETFIELD', 'PUTSTATIC', 'GETSTATIC') else 'method'
        got = map_member(base, clsmap, methods, fields, oldcls, name, desc, kind, with_evidence=True)
        if not got:
            # fallback: unique method with identical body tokens (matches original translator)
            nc = newcls
            if oldcls in base and nc in jar:
                for om in base[oldcls]['methods']:
                    if om[0] == name and om[1] == desc and om[3]:
                        eq = [xm for xm in jar[nc]['methods']
                              if _match_tokens(xm[3]) == _match_tokens(om[3])]
                        if len(eq) == 1:
                            got = (eq[0][0], eq[0][1], oldcls, True)
                            break
        if not got:
            problems.append(('hook-site-unmapped', owner, name, desc))
            return '{"%s", "%s", "%s", %s, %s}' % (newcls, name, translate_desc(desc, clsmap), op, idx)
        nn, nd, _, weak = got
        if weak:
            problems.append(('hook-site-weak-member', owner, oldcls, name, desc, nn, nd))
        return '{"%s", "%s", "%s", %s, %s}' % (newcls, nn, nd, op, idx)

    block2 = site_re.sub(repl_site, block)

    def translate_method_block(mb):
        cls_name = mb.group(1)
        body = mb.group(0)
        oldcls = cf.get(cls_name)
        if not oldcls:
            problems.append(('hook-method-class-unmapped', cls_name))
            return body
        if not is_obf(oldcls):
            return body

        def repl(mo):
            name, desc, table, count = mo.groups()
            if name == 'ANY' or desc == 'ANY':
                return mo.group(0)
            got = map_member(base, clsmap, methods, fields, oldcls, name, desc, 'method', with_evidence=True)
            if not got:
                problems.append(('hook-method-unmapped', cls_name, oldcls, name, desc))
                return mo.group(0)
            nn, nd, _, weak = got
            if weak:
                problems.append(('hook-method-weak-member', cls_name, oldcls, name, desc, nn, nd))
            return '{"%s", "%s", %s, %s}' % (nn, nd, table, count)

        return re.sub(r'\{"([^"]+)", "([^"]+)", (v2_0_\w+), (\d+)\}', repl, body)

    block3 = re.sub(r'static const Method v2_0_(\w+)\[\] = \{.*?\n\};', translate_method_block, block2, flags=re.S)
    return text[:start] + block3 + text[end:], problems


def verify_hooks(text, jar, loader_text):
    """Check hook table host methods and site refs against the jar (same rules as tools verify)."""
    errs = []
    start, end = _v2_block_bounds(text)
    block = text[start:end]
    cf = loader_class_fields(loader_text)
    sites = {}
    for m in re.finditer(r'static const Site (v2_0_\w+)\[\] = \{(.*?)\n\};', block, re.S):
        rows = []
        for r in re.finditer(r'\{"([^"]+)", "([^"]+)", "([^"]+)", ([A-Z_]+), (\d+)\}', m.group(2)):
            rows.append(r.groups())
        sites[m.group(1)] = rows
    for m in re.finditer(r'static const Method (v2_0_\w+)\[\] = \{(.*?)\n\};', block, re.S):
        arr = m.group(1)
        cname = arr[len('v2_0_'):]
        cls = cf.get(cname)
        if not cls:
            errs.append(('hook-class-unknown', arr))
            continue
        key = _class_key(jar, cls)
        if not key:
            errs.append(('hook-class-missing', arr, cls))
            continue
        co = jar[key]
        for r in re.finditer(r'\{"([^"]+)", "([^"]+)", (v2_0_\w+), (\d+)\}', m.group(2)):
            host, hdesc, sarr, cnt = r.groups()
            rows = sites.get(sarr, [])
            if host == 'ANY':
                continue
            hm = [x for x in co['methods'] if x[0] == host and x[1] == hdesc]
            if not hm:
                errs.append(('hook-host-missing', arr, cls, host, hdesc))
                continue
            refs = {(x[2], x[3], x[4]) for x in hm[0][4]}
            for (own, nm, ds, op, idx) in rows:
                if nm.startswith('BAD@') or nm == 'ANY' or ds == 'ANY':
                    continue
                if (own, nm, ds) not in refs:
                    errs.append(('hook-site-not-in-host', arr, host, hdesc, own, nm, ds))
    return errs


# ---------------------------------------------------------------------------
# bridge lines (hand written Phoenix lookups listed in bridge.json)
# ---------------------------------------------------------------------------

BRIDGE_CLASS_RE = re.compile(r'(find_class\([^,]+, [^,]+, "|phx_load_class\(jvm, ")([^"]+)(")')
BRIDGE_MEMBER_RE = re.compile(r'(Get(?:Static)?(?:Field|Method)ID\(env, [A-Za-z_]\w*, ")([^"]*)(", ")([^"]*)("\))')


def translate_bridge_files(source_root, bridge_entries, base, clsmap, methods, fields):
    """Rewrite the line-anchored bridge lookups in place (returns new contents + problems)."""
    by_file = collections.OrderedDict()
    for e in bridge_entries:
        by_file.setdefault(e['file'], []).append(e)
    new_contents = {}
    problems = []
    new_entries = []
    for rel, entries in by_file.items():
        path = os.path.join(source_root, rel)
        with open(path, 'r', encoding='utf-8', newline='') as f:
            lines = f.read().split('\n')
        for e in entries:
            ne = dict(e)
            anchor = e['line']
            idxs = [i for i, l in enumerate(lines) if anchor in l]
            if len(idxs) != 1:
                problems.append(('bridge-anchor', rel, anchor, len(idxs)))
                new_entries.append(ne)
                continue
            li = idxs[0]
            line = lines[li]
            oldcls = e['class']
            if e['kind'] == 'class':
                def rc(m):
                    got = clsmap.get(m.group(2), m.group(2))
                    return m.group(1) + got + m.group(3)
                newline = BRIDGE_CLASS_RE.sub(rc, line)
                if newline == line and oldcls and clsmap.get(oldcls, oldcls) != oldcls:
                    problems.append(('bridge-class-unchanged', rel, anchor, oldcls))
                ne['class'] = clsmap.get(oldcls, oldcls)
            else:
                mm = BRIDGE_MEMBER_RE.search(line)
                if not mm:
                    problems.append(('bridge-member-pattern', rel, anchor))
                    new_entries.append(ne)
                    continue
                name, desc = mm.group(2), mm.group(4)
                kind = 'method' if 'Method' in mm.group(0) else 'field'
                got = map_member(base, clsmap, methods, fields, oldcls, name, desc, kind, with_evidence=True)
                if not got:
                    problems.append(('bridge-member-unmapped', rel, anchor, oldcls, name, desc))
                    new_entries.append(ne)
                    continue
                nn, nd, _, weak = got
                if weak:
                    problems.append(('bridge-weak-member', rel, anchor, oldcls, name, desc, nn, nd))
                newline = line[:mm.start(2)] + nn + line[mm.end(2):mm.start(4)] + nd + line[mm.end(4):]
                ne['class'] = clsmap.get(oldcls, oldcls)
            lines[li] = newline
            new_entries.append(ne)
        new_contents[rel] = '\n'.join(lines)
    return new_contents, new_entries, problems


def verify_bridge_files(contents, bridge_entries, jar):
    errs = []
    for e in bridge_entries:
        rel = e['file']
        if rel not in contents:
            errs.append(('bridge-file-missing', rel))
            continue
        lines = contents[rel].split('\n')
        idxs = [i for i, l in enumerate(lines) if e['line'] in l]
        if len(idxs) != 1:
            errs.append(('bridge-anchor', rel, e['line'], len(idxs)))
            continue
        line = lines[idxs[0]]
        if e['kind'] == 'class':
            mm = BRIDGE_CLASS_RE.search(line)
            if not mm:
                errs.append(('bridge-class-pattern', rel, e['line']))
            elif _class_key(jar, mm.group(2)) is None:
                errs.append(('bridge-class-missing', mm.group(2)))
        else:
            mm = BRIDGE_MEMBER_RE.search(line)
            if not mm:
                errs.append(('bridge-member-pattern', rel, e['line']))
                continue
            name, desc = mm.group(2), mm.group(4)
            kind = 'method' if 'Method' in mm.group(0) else 'field'
            if jar_find_member(jar, e['class'], name, desc, kind) is None:
                if jar_has_external_ancestor(jar, e['class']):
                    continue
                errs.append(('bridge-member-missing', e['class'], kind, name, desc))
    return errs


# ---------------------------------------------------------------------------
# baseline seed/closure (what classes the compact snapshot must contain)
# ---------------------------------------------------------------------------

def collect_seed_classes(loader_text, hook_text, bridge_entries, jar):
    need = set()

    def add(name):
        k = _class_key(jar, name)
        if k and is_obf(k):
            need.add(k)

    for name in CF_SINGLE.findall(loader_text):
        add(name)
    cf = loader_class_fields(loader_text)
    start, end = _v2_block_bounds(hook_text)
    blk = hook_text[start:end]
    for m in re.finditer(r'static const Site v2_0_\w+\[\] = \{(.*?)\n\};', blk, re.S):
        for r in re.finditer(r'\{"([^"]+)", "([^"]+)", "([^"]+)", ([A-Z_]+), (\d+)\}', m.group(1)):
            add(r.group(1))
            for t in desc_types(r.group(3)):
                add(t)
    for m in re.finditer(r'static const Method v2_0_(\w+)\[\] = \{(.*?)\n\};', blk, re.S):
        add(cf.get(m.group(1)))
        for r in re.finditer(r'\{"([^"]+)", "([^"]+)", (v2_0_\w+), (\d+)\}', m.group(2)):
            for t in desc_types(r.group(2)):
                add(t)
    for e in bridge_entries:
        add(e.get('class'))
    return need


def baseline_closure(jar, seed):
    closure = set()
    stack = list(seed)
    while stack:
        n = stack.pop()
        k = _class_key(jar, n)
        if not k or k in closure:
            continue
        closure.add(k)
        c = jar[k]
        refs = set()
        if c.get('super'):
            refs.add(c['super'])
        refs.update(c.get('ifaces') or [])
        for f in c.get('fields', []):
            refs.update(desc_types(f[1]))
        for m in c.get('methods', []):
            refs.update(desc_types(m[1]))
        for r in refs:
            rk = _class_key(jar, r)
            if rk and rk not in closure:
                stack.append(rk)
    return closure


def make_baseline(jar, loader_text, hook_text, bridge_entries):
    seed = collect_seed_classes(loader_text, hook_text, bridge_entries, jar)
    closure = baseline_closure(jar, seed)
    return {k: strip_class(jar[k]) for k in sorted(closure)}


def dump_translation_report(report, path):
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=1, default=str)
