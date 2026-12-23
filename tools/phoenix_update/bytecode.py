#!/usr/bin/env python3
"""Minimal JVM class parser + instruction walker for rename-invariant matching.

Produces, per class:
  name, super, ifaces, flags
  fields:  [(name, desc, flags)]
  methods: [(name, desc, flags, tokens, refs)]
     tokens = hashable normalized instruction sequence (names stripped)
     refs   = [(token_index, 'field'|'method'|'class', cp_index)]
"""
import struct, zipfile, os, pickle, hashlib, sys

class R:
    __slots__ = ('b', 'i')
    def __init__(self, b, i=0): self.b = b; self.i = i
    def u1(self): v = self.b[self.i]; self.i += 1; return v
    def u2(self): v = struct.unpack_from('>H', self.b, self.i)[0]; self.i += 2; return v
    def u4(self): v = struct.unpack_from('>I', self.b, self.i)[0]; self.i += 4; return v
    def take(self, n): v = self.b[self.i:self.i+n]; self.i += n; return v

def ndesc(d):
    out = []; i = 0; n = len(d)
    while i < n:
        c = d[i]
        if c == 'L':
            i = d.index(';', i) + 1; out.append('L;')
        elif c == '[':
            out.append('['); i += 1
        else:
            out.append(c); i += 1
    return ''.join(out)

FIXED = [1]*256
for op in list(range(0x99, 0xa9)) + list(range(0xb2, 0xb9)) + [0xbb, 0xbd, 0xc0, 0xc1, 0xc6, 0xc7]:
    FIXED[op] = 3
for op in list(range(0x15, 0x1a)) + list(range(0x36, 0x3b)) + [0x10, 0x12]:
    FIXED[op] = 2
FIXED[0x11] = 3; FIXED[0x13] = 3; FIXED[0x14] = 3
FIXED[0x84] = 3
FIXED[0xa9] = 2
FIXED[0xb9] = 5; FIXED[0xba] = 5
FIXED[0xbc] = 2
FIXED[0xc5] = 4
FIXED[0xc8] = 5; FIXED[0xc9] = 5

def parse_class(b):
    r = R(b)
    if r.u4() != 0xCAFEBABE: raise ValueError('not class')
    r.u2(); major = r.u2()
    n = r.u2(); cp = [None]*n; i = 1
    while i < n:
        t = r.u1()
        if t == 1:
            ln = r.u2(); cp[i] = ('utf', r.take(ln).decode('utf-8', 'replace'))
        elif t == 3: cp[i] = ('int', struct.unpack('>i', r.take(4))[0])
        elif t == 4: cp[i] = ('float', struct.unpack('>f', r.take(4))[0])
        elif t == 5: cp[i] = ('long', struct.unpack('>q', r.take(8))[0]); i += 1
        elif t == 6: cp[i] = ('double', struct.unpack('>d', r.take(8))[0]); i += 1
        elif t == 7: cp[i] = ('class', r.u2())
        elif t == 8: cp[i] = ('string', r.u2())
        elif t in (9, 10, 11): cp[i] = ('ref', t, r.u2(), r.u2())
        elif t == 12: cp[i] = ('nat', r.u2(), r.u2())
        elif t in (15, 16, 19, 20): r.take(2 if t == 16 else (3 if t == 15 else 2))
        elif t in (17, 18): r.take(4)
        else: raise ValueError('tag %d' % t)
        i += 1

    def utf(idx):
        e = cp[idx]
        return e[1] if e and e[0] == 'utf' else None
    def clsname(idx):
        e = cp[idx]
        if not e: return None
        if e[0] == 'class': return utf(e[1])
        return None
    def nat(idx):
        e = cp[idx]
        return (utf(e[1]), utf(e[2])) if e and e[0] == 'nat' else (None, None)

    flags = r.u2()
    this = clsname(r.u2()); sup = clsname(r.u2())
    ni = r.u2(); ifaces = [clsname(r.u2()) for _ in range(ni)]

    def attrs():
        out = []
        for _ in range(r.u2()):
            nm = utf(r.u2()); ln = r.u4(); out.append((nm, r.take(ln)))
        return out

    fields = []
    for _ in range(r.u2()):
        fl = r.u2(); nm = utf(r.u2()); ds = utf(r.u2()); attrs()
        fields.append((nm, ds, fl))

    methods = []
    for _ in range(r.u2()):
        fl = r.u2(); nm = utf(r.u2()); ds = utf(r.u2())
        code = None
        for an, blob in attrs():
            if an == 'Code':
                cr = R(blob); cr.u2(); cr.u2()
                clen = cr.u4(); code = cr.take(clen)
        if code is not None:
            try:
                toks, refs = walk(code, cp)
            except Exception as e:
                raise RuntimeError(f"{this}.{nm}{ds}: {e} @ {code[:80].hex()}")
        else:
            toks, refs = (), []
        methods.append((nm, ds, fl, toks, refs))
    return dict(name=this, super=sup, ifaces=ifaces, major=major,
                flags=flags, fields=fields, methods=methods, cp=cp)

def _cp_ref(cp, idx, tag):
    e = cp[idx]
    if not e or e[0] != 'ref': return (None, None, None)
    cl = cp[e[2]]
    owner = cp[cl[1]][1] if cl and cl[0] == 'class' and cp[cl[1]] else None
    nt = cp[e[3]]
    if not nt or nt[0] != 'nat': return (owner, None, None)
    nm = cp[nt[1]][1] if cp[nt[1]] else None
    ds = cp[nt[2]][1] if cp[nt[2]] else None
    return (owner, nm, ds)

def walk(code, cp):
    """Return (tokens, refs). refs[k] = (pos, kind, name, desc) aligned with token pos."""
    toks = []; refs = []
    i = 0; n = len(code)
    while i < n:
        op = code[i]; pos = len(toks)
        if op == 0xaa:  # tableswitch
            j = i + 1 + ((4 - (i + 1) % 4) % 4)
            default, lo, hi = struct.unpack_from('>iii', code, j)
            toks.append(('tsw', lo, hi)); i = j + 12 + 4 * (hi - lo + 1); continue
        if op == 0xab:  # lookupswitch
            j = i + 1 + ((4 - (i + 1) % 4) % 4)
            default, npairs = struct.unpack_from('>ii', code, j)
            toks.append(('lsw', npairs)); i = j + 8 + 8 * npairs; continue
        if op == 0xc4:  # wide
            op2 = code[i+1]
            if op2 == 0x84:
                toks.append(('iinc', 0)); i += 6
            else:
                toks.append(('var', op2)); i += 4
            continue
        ln = FIXED[op]
        if op in (0x12, 0x13, 0x14):  # ldc
            idx = code[i+1] if op == 0x12 else struct.unpack_from('>H', code, i+1)[0]
            if idx >= len(cp):
                raise RuntimeError(f"ldc idx={idx} cplen={len(cp)} at {i} op={op:#x} "
                                   f"around={code[max(0,i-16):i+16].hex()}")
            e = cp[idx]
            if e[0] in ('float', 'double') and e[1] != e[1]:
                # NaN != NaN would make otherwise identical fingerprints unequal
                toks.append(('const', e[0], 'nan'))
            elif e[0] in ('int', 'float', 'long', 'double'):
                toks.append(('const', e[0], e[1]))
            elif e[0] == 'string':
                toks.append(('str', cp[e[1]][1]))
            elif e[0] == 'class' or (e[0] == 'ref'):
                toks.append(('ldcref',))
            else:
                toks.append(('const?', e[0]))
            i += ln; continue
        if op == 0x10: toks.append(('iconst', struct.unpack_from('>b', code, i+1)[0])); i += 2; continue
        if op == 0x11: toks.append(('iconst', struct.unpack_from('>h', code, i+1)[0])); i += 3; continue
        if op == 0x84: toks.append(('iinc', struct.unpack_from('>b', code, i+2)[0])); i += 3; continue
        if 0x02 <= op <= 0x08: toks.append(('iconst', op-0x03)); i += 1; continue
        if 0x09 <= op <= 0x0a: toks.append(('lconst', op-0x09)); i += 1; continue
        if 0x0b <= op <= 0x0d: toks.append(('fconst', op-0x0b)); i += 1; continue
        if 0x0e <= op <= 0x0f: toks.append(('dconst', op-0x0e)); i += 1; continue
        if 0xb2 <= op <= 0xb5:
            idx = struct.unpack_from('>H', code, i+1)[0]
            own, nm, ds = _cp_ref(cp, idx, 'field')
            toks.append(('fld', op, ndesc(ds or '')))
            refs.append((pos, 'field', own, nm, ds))
            i += 3; continue
        if 0xb6 <= op <= 0xb9:
            idx = struct.unpack_from('>H', code, i+1)[0]
            own, nm, ds = _cp_ref(cp, idx, 'method')
            toks.append(('mth', op, ndesc(ds or '')))
            refs.append((pos, 'method', own, nm, ds))
            i += (5 if op == 0xb9 else 3); continue
        if op == 0xba:
            toks.append(('indy',)); i += 5; continue
        if op in (0xbb, 0xbd, 0xc0, 0xc1):
            idx = struct.unpack_from('>H', code, i+1)[0]
            toks.append(('clsop', op,)) ; refs.append((pos, 'class', clsname_safe(cp, idx), None, None))
            i += 3; continue
        if op == 0xbc:
            toks.append(('newarray', code[i+1])); i += 2; continue
        if op == 0xc5:
            toks.append(('multiarray', code[i+3])); i += 4; continue
        if 0x99 <= op <= 0xa8 or op in (0xc6, 0xc7):
            toks.append(('br', op)); i += 3; continue
        toks.append(('op', op)); i += ln
    return tuple(toks), refs

def clsname_safe(cp, idx):
    e = cp[idx]
    if e and e[0] == 'class':
        u = cp[e[1]]
        return u[1] if u else None
    return None

def load_jar(path):
    z = zipfile.ZipFile(path); out = {}
    for nm in z.namelist():
        if not nm.endswith('.class'): continue
        try:
            out[nm[:-6].replace('/', '.')] = parse_class(z.read(nm))
        except Exception:
            pass
    return out

