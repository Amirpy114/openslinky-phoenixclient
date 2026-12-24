// Runtime relocation of marker-bearing strings out of the DLL image.
//
// Phoenix's watchdog scans loaded module images for the content marker
// "net/minecraft/" (see docs/phoenix_watchdog).  The overlay's .rdata holds
// many JNI class/member descriptors and hook-table strings containing that
// marker, both in plain builds and after the release .rdata decryptor runs.
//
// At DLL start-up (right after the release decryptor, before any engine code
// runs) this file:
//   1. finds every NUL-terminated string in .rdata that contains the marker,
//   2. copies it into a private VirtualAlloc block outside the module range,
//   3. redirects every 8-byte base-relocation slot (pointer tables) that
//      points into such a string to the copy, and
//   4. clears the original string bytes in .rdata.
// The few direct code references are routed through phx_str(), which maps the
// original string address to its heap copy.
//
// The marker itself is stored XOR-encoded in this file so the helper never
// adds a plaintext occurrence to the image it is trying to clean.
#include "slinky/win32.h"

struct PhxStringReloc {
    unsigned long long old_start;
    unsigned long long old_end;
    unsigned long long new_start;
};

static PhxStringReloc g_relocs[1024];
static unsigned int g_reloc_count;

extern "C" const char *phx_str(const char *value) {
    if (!value) return value;
    unsigned long long p = (unsigned long long)(unsigned long long *)value;
    for (unsigned int i = 0; i < g_reloc_count; i++) {
        if (p >= g_relocs[i].old_start && p < g_relocs[i].old_end)
            return (const char *)(g_relocs[i].new_start + (p - g_relocs[i].old_start));
    }
    return value;
}

static inline unsigned int rd32(const unsigned char *p) {
    unsigned int v;
    __builtin_memcpy(&v, p, 4);
    return v;
}
static inline unsigned short rd16(const unsigned char *p) {
    unsigned short v;
    __builtin_memcpy(&v, p, 2);
    return v;
}

extern "C" void phx_relocate_marker_strings(void *module) {
    g_reloc_count = 0;
    const unsigned char *base = (const unsigned char *)module;
    if (!base || rd16(base) != 0x5a4d) return;
    unsigned int pe = rd32(base + 0x3c);
    if (rd32(base + pe) != 0x00004550) return;
    unsigned short nsec = rd16(base + pe + 6);
    unsigned short opt_size = rd16(base + pe + 20);
    unsigned int opt = pe + 24;
    unsigned int sec_table = opt + opt_size;
    unsigned int rdata_rva = 0, rdata_size = 0;
    for (unsigned int i = 0; i < nsec; i++) {
        const unsigned char *s = base + sec_table + i * 40;
        if (s[0] == '.' && s[1] == 'r' && s[2] == 'd' && s[3] == 'a' &&
            s[4] == 't' && s[5] == 'a' && s[6] == 0) {
            unsigned int vsize = rd32(s + 8);
            unsigned int raw = rd32(s + 16);
            rdata_rva = rd32(s + 12);
            rdata_size = vsize ? vsize : raw;
            break;
        }
    }
    if (!rdata_rva || rdata_size < 32) return;

    unsigned char *rdata = (unsigned char *)(base + rdata_rva);
    unsigned char needle[14];
    static const unsigned char enc[14] = {
        0x34, 0x3f, 0x2e, 0x75, 0x37, 0x33, 0x34,
        0x3f, 0x39, 0x28, 0x3b, 0x3c, 0x2e, 0x75,
    };
    for (unsigned int i = 0; i < 14; i++) needle[i] = (unsigned char)(enc[i] ^ 0x5a);

    // Pass 1: find unique NUL-terminated strings containing the marker.
    for (unsigned int i = 0; i + sizeof(needle) <= rdata_size; i++) {
        unsigned int k = 0;
        while (k < sizeof(needle) && rdata[i + k] == needle[k]) k++;
        if (k != sizeof(needle)) continue;
        unsigned int start = i;
        unsigned int back = 0;
        while (start > 0 && rdata[start - 1] != 0 && back < 1024) { start--; back++; }
        unsigned int end = i;
        unsigned int fwd = 0;
        while (end < rdata_size && rdata[end] != 0 && fwd < 4096) { end++; fwd++; }
        if (end >= rdata_size) continue;
        unsigned int len = end - start + 1;
        unsigned long long old_start = (unsigned long long)(base + rdata_rva + start);
        int duplicate = 0;
        for (unsigned int j = 0; j < g_reloc_count; j++) {
            if (g_relocs[j].old_start == old_start) { duplicate = 1; break; }
        }
        if (duplicate || g_reloc_count >= 1024) continue;
        g_relocs[g_reloc_count].old_start = old_start;
        g_relocs[g_reloc_count].old_end = old_start + len;
        g_relocs[g_reloc_count].new_start = 0;
        g_reloc_count++;
    }
    if (!g_reloc_count) return;

    // Pass 2: allocate one private block for the copies and fill it.
    unsigned long long total = 0;
    for (unsigned int i = 0; i < g_reloc_count; i++)
        total += g_relocs[i].old_end - g_relocs[i].old_start;
    unsigned char *heap = (unsigned char *)VirtualAlloc(
        0, (size_t)total, 0x3000 /* MEM_COMMIT|MEM_RESERVE */, 0x04 /* PAGE_READWRITE */);
    if (!heap) { g_reloc_count = 0; return; }

    DWORD old_protect = 0;
    if (!VirtualProtect(rdata, rdata_size, 0x04 /* PAGE_READWRITE */, &old_protect)) {
        g_reloc_count = 0;
        return;
    }
    unsigned char *dst = heap;
    for (unsigned int i = 0; i < g_reloc_count; i++) {
        unsigned int len = (unsigned int)(g_relocs[i].old_end - g_relocs[i].old_start);
        const unsigned char *src = (const unsigned char *)(unsigned long long *)g_relocs[i].old_start;
        for (unsigned int j = 0; j < len; j++) dst[j] = src[j];
        g_relocs[i].new_start = (unsigned long long)(unsigned long long *)dst;
        dst += len;
    }

    // Pass 3: redirect base-relocation pointer slots that point at these strings.
    unsigned int rel_rva = rd32(base + opt + 112 + 5 * 8);
    unsigned int rel_size = rd32(base + opt + 112 + 5 * 8 + 4);
    if (rel_rva && rel_size) {
        const unsigned char *rel = base + rel_rva;
        unsigned int off = 0;
        while (off + 8 <= rel_size) {
            unsigned int page = rd32(rel + off);
            unsigned int block_size = rd32(rel + off + 4);
            if (block_size < 8 || off + block_size > rel_size) break;
            unsigned int entries = (block_size - 8) / 2;
            for (unsigned int j = 0; j < entries; j++) {
                unsigned short e = rd16(rel + off + 8 + j * 2);
                if ((e >> 12) != 10 /* DIR64 */) continue;
                volatile unsigned long long *slot =
                    (volatile unsigned long long *)(unsigned long long *)(base + page + (e & 0xfff));
                unsigned long long value = *slot;
                for (unsigned int r = 0; r < g_reloc_count; r++) {
                    if (value >= g_relocs[r].old_start && value < g_relocs[r].old_end) {
                        *slot = g_relocs[r].new_start + (value - g_relocs[r].old_start);
                        break;
                    }
                }
            }
            off += block_size;
        }
    }

    // Pass 4: clear the original marker strings from the module image.
    for (unsigned int i = 0; i < g_reloc_count; i++) {
        unsigned char *p = (unsigned char *)(unsigned long long *)g_relocs[i].old_start;
        unsigned int len = (unsigned int)(g_relocs[i].old_end - g_relocs[i].old_start);
        for (unsigned int j = 0; j < len; j++) p[j] = 0;
    }
    DWORD tmp = 0;
    VirtualProtect(rdata, rdata_size, old_protect, &tmp);
}
