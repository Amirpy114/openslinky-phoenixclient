#!/usr/bin/env python3
"""Package a public-release slinky.dll: strip debug info, patch the .rdata encryption magic,
encrypt .rdata (except PE import structures / IAT / base-relocation slots), and verify.

The matching runtime decryptor is src/platform/win/rdata_protect.cpp (compiled only when
SLINKY_RELEASE is defined).  The linked DLL itself is left untouched; the protected copy is
written to --out (and optionally zipped).
"""
import argparse
import re
import struct
import sys
import zipfile

MASK = (1 << 64) - 1
SEED = 0x243F6A8885A308D3
MAGIC_EXPECTED = 0x5F2A9C37D14BE806
MAX_RDATA = 0x200000


def mix64(x):
    x = (x + 0x9E3779B97F4A7C15) & MASK
    x = ((x ^ (x >> 30)) * 0xBF58476D1CE4E5B9) & MASK
    x = ((x ^ (x >> 27)) * 0x94D049BB133111EB) & MASK
    return (x ^ (x >> 31)) & MASK


def keystream_word(blk):
    return mix64(blk * 8 + SEED)


class PE:
    def __init__(self, data):
        self.data = data
        pe = struct.unpack_from('<I', data, 0x3C)[0]
        if data[pe:pe + 4] != b'PE\0\0':
            raise ValueError('not a PE file')
        coff = pe + 4
        machine, nsec, ts, sym, nsym, optsize, chars = struct.unpack_from('<HHIIIHH', data, coff)
        opt = coff + 20
        magic = struct.unpack_from('<H', data, opt)[0]
        if magic != 0x20B:
            raise ValueError('expected PE32+ (x64) image')
        self.magic = magic
        self.opt = opt
        self.opt_size = optsize
        self.dd = opt + 112
        self.sections = []
        sec_off = opt + optsize
        for i in range(nsec):
            s = sec_off + i * 40
            name = data[s:s + 8].rstrip(b'\0').decode('latin1')
            vsize, vaddr, rawsize, rawptr = struct.unpack_from('<IIII', data, s + 8)
            self.sections.append((name, vaddr, vsize, rawptr, rawsize))

    def directory(self, index):
        return struct.unpack_from('<II', self.data, self.dd + index * 8)

    def section_of(self, rva):
        for name, vaddr, vsize, rawptr, rawsize in self.sections:
            span = max(vsize, rawsize)
            if vaddr <= rva < vaddr + span:
                return name, vaddr, vsize, rawptr, rawsize
        return None

    def rva_to_off(self, rva):
        s = self.section_of(rva)
        if not s:
            return None
        return s[3] + (rva - s[1])

    def section(self, name):
        for s in self.sections:
            if s[0] == name:
                return s
        return None


def strip_debug(data):
    pe = PE(data)
    dbg_rva, dbg_size = pe.directory(6)
    if dbg_rva and dbg_size:
        off = pe.rva_to_off(dbg_rva)
        if off is None:
            raise ValueError('debug directory outside sections')
        n = dbg_size // 28
        for i in range(n):
            e = off + i * 28
            typ, size, addr, raw = struct.unpack_from('<IIII', data, e + 12)
            if raw and size and raw + size <= len(data):
                data[raw:raw + size] = b'\0' * size
            # clear the entry too
            data[e:e + 28] = b'\0' * 28
        data[off:off + dbg_size] = b'\0' * dbg_size
        struct.pack_into('<II', data, pe.dd + 6 * 8, 0, 0)
    return pe


def build_skip_bits(pe):
    data = pe.data
    sec = pe.section('.rdata')
    if not sec:
        raise ValueError('.rdata section missing')
    _, rdata_rva, rdata_vsize, rdata_raw, _ = sec
    if rdata_vsize == 0 or rdata_vsize > MAX_RDATA:
        raise ValueError('unexpected .rdata virtual size 0x%x' % rdata_vsize)
    bits = bytearray((rdata_vsize + 7) // 8)

    def mark(rva, length):
        if rva < rdata_rva:
            return
        rel = rva - rdata_rva
        if rel >= rdata_vsize:
            return
        end = min(length, rdata_vsize - rel)
        for i in range(end):
            r = rel + i
            bits[r >> 3] |= 1 << (r & 7)

    imp_rva, imp_size = pe.directory(1)
    iat_rva, iat_size = pe.directory(12)
    lo, hi = 0xFFFFFFFF, 0
    if imp_rva:
        lo = min(lo, imp_rva)
        hi = max(hi, imp_rva + imp_size)
    if iat_rva:
        lo = min(lo, iat_rva)
        hi = max(hi, iat_rva + iat_size)
    if imp_rva and lo != 0xFFFFFFFF:
        off = pe.rva_to_off(imp_rva)
        for i in range(64):
            d = off + i * 20
            oft, name_rva, ft = struct.unpack_from('<III', data, d)[0], struct.unpack_from('<I', data, d + 12)[0], struct.unpack_from('<I', data, d + 16)[0]
            if not oft and not name_rva and not ft:
                break
            if name_rva:
                lo = min(lo, name_rva)
                hi = max(hi, name_rva)
            count = 0
            if oft:
                lo = min(lo, oft)
                p = pe.rva_to_off(oft)
                while True:
                    v = struct.unpack_from('<Q', data, p + count * 8)[0]
                    if v == 0:
                        break
                    if not (v & (1 << 63)):
                        lo = min(lo, v)
                        hi = max(hi, v)
                    count += 1
                hi = max(hi, oft + count * 8)
            if ft:
                lo = min(lo, ft)
                hi = max(hi, ft + count * 8)
        lo &= ~0xFFF
        hi = (hi + 0x200 + 0xFFF) & ~0xFFF
        if hi > lo:
            mark(lo, hi - lo)

    rel_rva, rel_size = pe.directory(5)
    if rel_rva and rel_size:
        p = pe.rva_to_off(rel_rva)
        off = 0
        while off + 8 <= rel_size:
            page, bs = struct.unpack_from('<II', data, p + off)
            if bs < 8 or off + bs > rel_size:
                break
            n = (bs - 8) // 2
            for j in range(n):
                e = struct.unpack_from('<H', data, p + off + 8 + j * 2)[0]
                if (e >> 12) == 10:  # IMAGE_REL_BASED_DIR64
                    mark(page + (e & 0xFFF), 8)
            off += bs
    return rdata_rva, rdata_vsize, rdata_raw, bits


def map_symbol_rva(map_path, symbol):
    preferred = None
    found_va = None
    with open(map_path, 'r', errors='ignore') as f:
        for line in f:
            if 'Preferred load address is' in line:
                preferred = int(line.rsplit(None, 1)[-1], 16)
            m = re.match(r'^\s*[0-9a-fA-F]{4}:[0-9a-fA-F]{8}\s+(\S+)\s+([0-9a-fA-F]{16})\s', line)
            if m and m.group(1) == symbol:
                found_va = int(m.group(2), 16)
    if preferred is None or found_va is None:
        raise ValueError('symbol %s not found in %s' % (symbol, map_path))
    return found_va - preferred


def encrypt_rdata(data, pe, rdata_rva, rdata_vsize, rdata_raw, bits):
    for blk in range((rdata_vsize + 7) // 8):
        word = keystream_word(blk)
        base = blk * 8
        for sub in range(8):
            rel = base + sub
            if rel >= rdata_vsize:
                break
            if bits[rel >> 3] & (1 << (rel & 7)):
                continue
            data[rdata_raw + rel] ^= (word >> (sub * 8)) & 0xFF


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--dll', required=True)
    ap.add_argument('--map', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--plain', help='write the stripped, unencrypted DLL here')
    ap.add_argument('--zip', help='rebuild this portable zip from --zip-dir')
    ap.add_argument('--zip-dir', default='dist/SlinkyPhoenix')
    ap.add_argument('--forbid', action='append', default=[],
                    help='additional watchdog signature string that must not remain plaintext')
    ap.add_argument('--forbid-marker', action='append', default=[],
                    help='watchdog content marker that must not remain plaintext in the protected image')
    args = ap.parse_args()

    raw = bytearray(open(args.dll, 'rb').read())
    pe = PE(raw)
    # 1. strip debug info / PDB path
    pe = strip_debug(raw)
    for pat in (b'RSDS', b'slinky.pdb', b'.pdb'):
        if pat in raw:
            raise ValueError('debug marker %r still present after strip' % pat)

    # 2. locate and patch magic, then encrypt .rdata
    magic_rva = map_symbol_rva(args.map, 'slinky_rdata_magic')
    magic_sec = pe.section_of(magic_rva)
    if not magic_sec or magic_sec[0] != '.data':
        raise ValueError('slinky_rdata_magic not in .data (got %r)' % (magic_sec,))
    magic_off = pe.rva_to_off(magic_rva)
    plain = bytearray(raw)
    struct.pack_into('<Q', plain, magic_off, MAGIC_EXPECTED)

    rdata_rva, rdata_vsize, rdata_raw, bits = build_skip_bits(pe)
    out = bytearray(plain)
    encrypt_rdata(out, pe, rdata_rva, rdata_vsize, rdata_raw, bits)

    # 3. simulated runtime decryption must reproduce the stripped plain image exactly
    sim = bytearray(out)
    for blk in range((rdata_vsize + 7) // 8):
        word = keystream_word(blk)
        base = blk * 8
        for sub in range(8):
            rel = base + sub
            if rel >= rdata_vsize:
                break
            if bits[rel >> 3] & (1 << (rel & 7)):
                continue
            sim[rdata_raw + rel] ^= (word >> (sub * 8)) & 0xFF
    if sim != plain:
        raise ValueError('self-check failed: decryption does not restore the plain image')

    # 4. no obvious plaintext markers left in the packed image
    needles = [b'Auto Block', b'Block ESP', b'Aim Assist', b'Fast Mine', b'Auto Clicker',
               b'Piercing', b'Free Look', b'Phoenix', b'phoenix', b'net/minecraft', b'JNI',
               b'Slinky', b'slinky', b'.slinky', b'profiles', b'https://', b'slinky.gg',
               b'GetTempPathW', b'slinky.log']
    # Dynamically extracted watchdog rules: a changed content marker or new
    # signature must be hidden by the .rdata encryption exactly like the
    # built-in strings above, otherwise the packaged image itself would leak.
    for marker in list(args.forbid_marker or []) + list(args.forbid or []):
        if not marker:
            continue
        try:
            b = marker.encode('latin-1')
        except UnicodeEncodeError:
            b = marker.encode('utf-8')
        if b and b not in needles:
            needles.append(b)
    left = []
    for n in needles:
        idx = out.find(n)
        if idx >= 0:
            left.append((n, idx))
    if left:
        raise ValueError('plaintext markers remain in output: %r' % (left,))

    # 5. write artifacts (the --plain copy keeps the default magic, so it runs unencrypted)
    if args.plain:
        open(args.plain, 'wb').write(raw)
    open(args.out, 'wb').write(out)
    if args.zip:
        import os
        names = sorted(n for n in os.listdir(args.zip_dir) if os.path.isfile(os.path.join(args.zip_dir, n)))
        with zipfile.ZipFile(args.zip, 'w', zipfile.ZIP_DEFLATED) as z:
            for n in names:
                z.write(os.path.join(args.zip_dir, n), n)
        print('zip rebuilt:', args.zip, os.path.getsize(args.zip))
    print('protected:', args.out, len(out), 'bytes')
    print('  .rdata rva=0x%x size=0x%x, skipped bytes=%d' % (rdata_rva, rdata_vsize, sum(bin(b).count('1') for b in bits)))
    print('  magic patched at rva=0x%x off=0x%x' % (magic_rva, magic_off))


if __name__ == '__main__':
    main()
