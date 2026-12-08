/* ctype_compat.c - glibc-format C-locale ctype tables for libcs that do not have them (bionic).
 * Rewritten from android-pic/ctype_glibc_compat.c without using the host's ctype (bionic's own classification
 * must not leak in): computed from the ASCII definitions. The lifted code indexes these tables inline
 * (35 sites: isspace/toupper in config parsing, DEH, W_LumpNameHash), so the format must be exactly glibc's:
 *   __ctype_b:       unsigned short[384], valid for index -128..255; little-endian glibc bit layout
 *                    (_ISbit(b) = b < 8 ? (1 << b) << 8 : (1 << b) >> 8)
 *   __ctype_tolower/__ctype_toupper: int32_t[384], index -128..255; identity outside 'A'-'Z'/'a'-'z', except that
 *                    negative indexes -128..-2 hold c+256 (glibc's signed-char convention) and -1 (EOF) holds -1
 * tests/runtime/test_ctype.c checks these against glibc's own tables on aarch64 for every index. */
#include <stdint.h>

#define ISU  0x0100  /* upper  (bit 0) */
#define ISL  0x0200  /* lower  (bit 1) */
#define ISA  0x0400  /* alpha  (bit 2) */
#define ISD  0x0800  /* digit  (bit 3) */
#define ISX  0x1000  /* xdigit (bit 4) */
#define ISS  0x2000  /* space  (bit 5) */
#define ISP  0x4000  /* print  (bit 6) */
#define ISG  0x8000  /* graph  (bit 7) */
#define ISB  0x0001  /* blank  (bit 8) */
#define ISC  0x0002  /* cntrl  (bit 9) */
#define ISPU 0x0004  /* punct  (bit 10) */
#define ISAN 0x0008  /* alnum  (bit 11) */

static unsigned short b_store[384];
static int32_t lo_store[384], up_store[384];
static const unsigned short *b_ptr;
static const int32_t *lo_ptr, *up_ptr;

static void init(void) {
    if (b_ptr) return;
    for (int i = -128; i < 256; i++) {
        int c = i;
        unsigned short m = 0;
        if (c >= 0 && c < 128) {
            int up = c >= 'A' && c <= 'Z', lw = c >= 'a' && c <= 'z', dg = c >= '0' && c <= '9';
            int xd = dg || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            int sp = c == ' ' || (c >= '\t' && c <= '\r');
            int pr = c >= 0x20 && c < 0x7f, gr = c > 0x20 && c < 0x7f;
            if (up) m |= ISU; if (lw) m |= ISL; if (up || lw) m |= ISA; if (dg) m |= ISD; if (xd) m |= ISX;
            if (sp) m |= ISS; if (pr) m |= ISP; if (gr) m |= ISG; if (c == ' ' || c == '\t') m |= ISB;
            if (c < 0x20 || c == 0x7f) m |= ISC; if (gr && !(up || lw || dg)) m |= ISPU; if (up || lw || dg) m |= ISAN;
        }
        b_store[i + 128] = m;
        /* negative indexes (signed char) map to c + 256, except EOF (-1) which maps to itself (as glibc) */
        int id = (c < 0 && c != -1) ? c + 256 : c;
        lo_store[i + 128] = (c >= 'A' && c <= 'Z') ? c + 32 : id;
        up_store[i + 128] = (c >= 'a' && c <= 'z') ? c - 32 : id;
    }
    b_ptr = b_store + 128; lo_ptr = lo_store + 128; up_ptr = up_store + 128;
}
const unsigned short **cd_compat_ctype_b_loc(void) { init(); return &b_ptr; }
const int32_t **cd_compat_ctype_tolower_loc(void) { init(); return &lo_ptr; }
const int32_t **cd_compat_ctype_toupper_loc(void) { init(); return &up_ptr; }
