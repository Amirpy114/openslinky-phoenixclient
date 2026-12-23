// Runtime decryptor for the .rdata section of a packaged public-release DLL.
//
// The packaging script (tools/protect_release.py) XOR-encrypts every byte of .rdata of the linked
// DLL except the PE import structures (import directory, ILT, IAT) and 8-byte base-relocation
// target slots (the loader writes relocated pointers into those before DllMain runs).  This
// function runs at the very top of DllMain, restores .rdata before any engine code reads a string
// or table, and restores the original page protection.
//
// It must not reference anything in .rdata itself before decryption finishes, so it contains no
// string literals, jump tables or external constant tables.  On an unencrypted build the magic
// variable still holds its default value and the function returns immediately.
#ifdef SLINKY_RELEASE
#include "slinky/win32.h"

extern "C" unsigned long long slinky_rdata_magic = 0x534c4e4b595f4f50ULL;
#define SLINKY_RDATA_MAGIC_EXPECTED 0x5f2a9c37d14be806ULL

static unsigned char skip_bits[0x40000];   // 2 MiB of bits; covers the whole .rdata virtual size

static __attribute__((always_inline)) inline unsigned int rd32(const unsigned char *p) {
    unsigned int v;
    __builtin_memcpy(&v, p, 4);
    return v;
}
static __attribute__((always_inline)) inline unsigned int rd16(const unsigned char *p) {
    unsigned short v;
    __builtin_memcpy(&v, p, 2);
    return v;
}

static __attribute__((always_inline)) inline unsigned long long mix64(unsigned long long x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}
static __attribute__((always_inline)) inline unsigned char key_byte(unsigned int blk, unsigned int sub) {
    unsigned long long k = mix64((unsigned long long)blk * 8ULL + 0x243f6a8885a308d3ULL);
    return (unsigned char)(k >> (sub * 8));
}

static void mark_byte(unsigned int rva, unsigned int sec_rva, unsigned int sec_size) {
    if (rva < sec_rva || rva - sec_rva >= sec_size) return;
    unsigned int rel = rva - sec_rva;
    skip_bits[rel >> 3] |= (unsigned char)(1u << (rel & 7));
}
static void mark_range(unsigned int rva, unsigned int len, unsigned int sec_rva, unsigned int sec_size) {
    for (unsigned int i = 0; i < len; i++) mark_byte(rva + i, sec_rva, sec_size);
}

extern "C" void slinky_decrypt_rdata(void *module) {
    if (slinky_rdata_magic != SLINKY_RDATA_MAGIC_EXPECTED) return;
    const unsigned char *base = (const unsigned char *)module;
    unsigned int pe = rd32(base + 0x3c);
    unsigned int coff = pe + 4;
    unsigned short nsec = (unsigned short)rd16(base + coff + 2);
    unsigned short opt_size = (unsigned short)rd16(base + coff + 16);
    unsigned int opt = coff + 20;
    // PE32+ data directories start at optional header + 112.
    const unsigned char *dd = base + opt + 112;
    unsigned int rel_rva = rd32(dd + 5 * 8), rel_size = rd32(dd + 5 * 8 + 4);
    unsigned int imp_rva = rd32(dd + 1 * 8), imp_size = rd32(dd + 1 * 8 + 4);
    unsigned int iat_rva = rd32(dd + 12 * 8), iat_size = rd32(dd + 12 * 8 + 4);
    unsigned int sec = opt + opt_size;
    unsigned int rdata_rva = 0, rdata_size = 0;
    for (unsigned int i = 0; i < nsec; i++, sec += 40) {
        const unsigned char *nm = base + sec;
        if (nm[0] == '.' && nm[1] == 'r' && nm[2] == 'd' && nm[3] == 'a' && nm[4] == 't' && nm[5] == 'a' && nm[6] == 0) {
            unsigned int vs = rd32(base + sec + 8);
            unsigned int raw = rd32(base + sec + 16);
            rdata_rva = rd32(base + sec + 12);
            rdata_size = vs ? vs : raw;
            break;
        }
    }
    if (!rdata_rva || rdata_size == 0 || rdata_size > 0x200000) return;

    // The loader resolves imports before DllMain reads the import directory, ILT arrays, hint/name
    // strings and IAT.  None of this can be encrypted at rest; skip every page touched by those
    // structures (a single 4 KiB page in this image) plus 0x200 bytes of slack for the last name.
    unsigned int lo = 0xffffffffu, hi = 0;
    if (imp_rva) {
        if (imp_rva < lo) lo = imp_rva;
        if (imp_rva + imp_size > hi) hi = imp_rva + imp_size;
    }
    if (iat_rva) {
        if (iat_rva < lo) lo = iat_rva;
        if (iat_rva + iat_size > hi) hi = iat_rva + iat_size;
    }
    if (imp_rva && lo != 0xffffffffu) {
        const unsigned char *imp = base + imp_rva;
        for (unsigned int i = 0; i < 64; i++) {
            const unsigned char *d = imp + i * 20;
            unsigned int oft = rd32(d), name_rva = rd32(d + 12), ft = rd32(d + 16);
            if (!oft && !name_rva && !ft) break;
            if (name_rva) {
                if (name_rva < lo) lo = name_rva;
                if (name_rva > hi) hi = name_rva;
            }
            unsigned int count = 0;
            if (oft) {
                if (oft < lo) lo = oft;
                const unsigned char *p = base + oft;
                for (;;) {
                    unsigned int v0 = rd32(p + count * 8), v1 = rd32(p + count * 8 + 4);
                    if (!v0 && !v1) break;
                    if (!(v0 & 0x80000000u)) {
                        if (v0 < lo) lo = v0;
                        if (v0 > hi) hi = v0;
                    }
                    count++;
                }
                if (oft + count * 8 > hi) hi = oft + count * 8;
            }
            if (ft) {
                if (ft < lo) lo = ft;
                if (ft + count * 8 > hi) hi = ft + count * 8;
            }
        }
        lo &= ~0xfffu;
        hi = (hi + 0x200u + 0xfffu) & ~0xfffu;
        if (hi > lo) mark_range(lo, hi - lo, rdata_rva, rdata_size);
    }

    // Skip every 8-byte IMAGE_REL_BASED_DIR64 base-relocation slot.
    if (rel_rva && rel_size) {
        const unsigned char *rel = base + rel_rva;
        unsigned int off = 0;
        while (off + 8 <= rel_size) {
            unsigned int page = rd32(rel + off), bs = rd32(rel + off + 4);
            if (bs < 8 || off + bs > rel_size) break;
            unsigned int n = (bs - 8) / 2;
            for (unsigned int j = 0; j < n; j++) {
                unsigned short e = (unsigned short)rd16(rel + off + 8 + j * 2);
                if ((e >> 12) == 10) mark_range(page + (e & 0xfff), 8, rdata_rva, rdata_size);
            }
            off += bs;
        }
    }

    unsigned char *data = (unsigned char *)base + rdata_rva;
    DWORD old_protect = 0;
    if (!VirtualProtect(data, rdata_size, 0x04 /* PAGE_READWRITE */, &old_protect)) return;
    unsigned int last_blk = 0xffffffffu;
    unsigned long long word = 0;
    for (unsigned int rel = 0; rel < rdata_size; rel++) {
        if (skip_bits[rel >> 3] & (1u << (rel & 7))) continue;
        unsigned int blk = rel >> 3;
        if (blk != last_blk) { last_blk = blk; word = mix64((unsigned long long)blk * 8ULL + 0x243f6a8885a308d3ULL); }
        data[rel] ^= (unsigned char)(word >> ((rel & 7) * 8));
    }
    DWORD tmp = 0;
    VirtualProtect(data, rdata_size, old_protect, &tmp);
}
#endif
