/* intrinsics_rt.c - x86 SSE/SSE2 + string-instruction semantics for the RetDec decoder helpers (chocolate-doom).
 *
 * Origin: rewritten from the repo's src/intrinsics_rt.c (OpenTTD). That file's 64-byte-buffer thunk design
 * (impl_<base>(out,a,b,c,d,widths...) + intrinsics_thunks.c) is dropped: every helper here takes and returns typed
 * values, and src/intrinsics.ll (scripts/gen_intrinsics.py) adapts each exact decoder signature to one of them.
 * Differences from the OpenTTD code, each one measured by tests/intrinsics/run_tests.sh, which replays the same
 * x86 vectors through the unmodified OpenTTD runtime as well (build/intr/tests/result_openttd.txt):
 *   - scalar add/sub/mul/div: NaN results follow x86 (src1 NaN first, then src2, quieted; invalid -> negative
 *     indefinite 0xffc00000 / 0xfff8...). Plain C on ARM gives +default-NaN and SNaN-first priority.
 *   - cvtt*2si: NaN / out of range -> integer indefinite 0x80000000[00000000]. C casts are UB, and on ARM they
 *     saturate (0x7fff..., NaN -> 0).
 *   - single-operand cvt forms (cvtsi2ss/sd, cvtss2sd, cvtsd2ss): the decoder passes only the source; the OpenTTD
 *     thunk then hands NULL to an impl that reads its second buffer (crash) and treats the source as the dest.
 *   - rep movs: element-by-element like the hardware. memmove differs when dst lies inside (src, src+n): rep movs
 *     replicates the pattern. The df flag is honoured (OpenTTD ignored it).
 *   - store forms the decoder lifts without an address (L7) or truncated to i64 (L9) cannot be correct; they
 *     return/do the right thing when it happens to be harmless and call the fatal hook otherwise.
 * Default MXCSR is assumed (RNE, no FTZ/DAZ, all exceptions masked): this binary has no ldmxcsr/stmxcsr, and the
 * Linux/Android FPCR default (RNE, FZ=0, DN=0) matches. Build: -O2 -ffp-contract=off -fno-fast-math. */
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include "intrinsics.h"

typedef cdi_u128 u128;
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef int8_t i8; typedef int16_t i16; typedef int32_t i32; typedef int64_t i64;

/* register-file globals from src/globals.ll (i1 flags occupy one byte; we only write 0/1) */
extern u8 cf, pf, zf, sf, of, af, df;
extern u64 _asm_program_counter;

static void cdi_default_fatal(const char *what) {
    fprintf(stderr, "[intrinsics] FATAL at x86 pc 0x%llx: %s\n",
            (unsigned long long)_asm_program_counter, what);
    abort();
}
CDI_API void (*cdi_fatal_hook)(const char *what) = cdi_default_fatal;

/* ---- lane access ---- */
typedef union { u128 v; u8 b[16]; u16 w[8]; u32 d[4]; u64 q[2]; i8 sb[16]; i16 sw[8]; i32 sd[4]; i64 sq[2];
                float f[4]; double g[2]; } V;
static inline V mk(u128 x) { V r; r.v = x; return r; }

static inline u32 f2u(float f) { u32 u; memcpy(&u, &f, 4); return u; }
static inline u64 d2u(double d) { u64 u; memcpy(&u, &d, 8); return u; }
static inline int nanf_(u32 u) { return (u & 0x7fffffffu) > 0x7f800000u; }
static inline int nand_(u64 u) { return (u & 0x7fffffffffffffffull) > 0x7ff0000000000000ull; }
#define F32_INDEF 0xffc00000u
#define F64_INDEF 0xfff8000000000000ull

/* x86 SSE NaN rule (SDM vol.1 table 4-7): if src1 (dest) is NaN return it quieted, else if src2 is NaN return it
 * quieted, else (invalid operation) return the negative "QNaN floating-point indefinite". */
static inline u32 fix32(u32 r, u32 a, u32 b) {
    if (!nanf_(r)) return r;
    if (nanf_(a)) return a | 0x00400000u;
    if (nanf_(b)) return b | 0x00400000u;
    return F32_INDEF;
}
static inline u64 fix64(u64 r, u64 a, u64 b) {
    if (!nand_(r)) return r;
    if (nand_(a)) return a | 0x0008000000000000ull;
    if (nand_(b)) return b | 0x0008000000000000ull;
    return F64_INDEF;
}

#define SS_OP(NAME, OP) \
CDI_API u128 cdi_##NAME(u128 a, u128 b) { V x = mk(a), y = mk(b); \
    u32 r = f2u(x.f[0] OP y.f[0]); x.d[0] = fix32(r, x.d[0], y.d[0]); return x.v; }
#define SD_OP(NAME, OP) \
CDI_API u128 cdi_##NAME(u128 a, u128 b) { V x = mk(a), y = mk(b); \
    u64 r = d2u(x.g[0] OP y.g[0]); x.q[0] = fix64(r, x.q[0], y.q[0]); return x.v; }
SS_OP(addss, +) SS_OP(subss, -) SS_OP(mulss, *) SS_OP(divss, /)
SD_OP(addsd, +) SD_OP(subsd, -) SD_OP(mulsd, *) SD_OP(divsd, /)

CDI_API u128 cdi_andps(u128 a, u128 b) { return a & b; }

/* comiss/comisd/ucomis*: unordered ZF=PF=CF=1; greater 0,0,0; less CF=1; equal ZF=1; OF=SF=AF=0 */
static void cmpflags(int un, int lt, int eq) {
    of = 0; sf = 0; af = 0;
    if (un) { zf = 1; pf = 1; cf = 1; return; }
    pf = 0; zf = eq ? 1 : 0; cf = lt ? 1 : 0;
}
CDI_API void cdi_comiss(u128 a, u128 b) {
    V x = mk(a), y = mk(b); float p = x.f[0], q = y.f[0];
    cmpflags(nanf_(x.d[0]) || nanf_(y.d[0]), p < q, p == q);
}
CDI_API void cdi_comisd(u128 a, u128 b) {
    V x = mk(a), y = mk(b); double p = x.g[0], q = y.g[0];
    cmpflags(nand_(x.q[0]) || nand_(y.q[0]), p < q, p == q);
}

/* ---- conversions (RNE = FPCR default on ARM, same as MXCSR default) ---- */
CDI_API u128 cdi_cvtsi2ss_32(u64 v) { V r; r.v = 0; r.f[0] = (float)(i32)(u32)v; return r.v; }
CDI_API u128 cdi_cvtsi2ss_64(u64 v) { V r; r.v = 0; r.f[0] = (float)(i64)v; return r.v; }
CDI_API u128 cdi_cvtsi2sd_32(u64 v) { V r; r.v = 0; r.g[0] = (double)(i32)(u32)v; return r.v; }
CDI_API u128 cdi_cvtsi2sd_64(u64 v) { V r; r.v = 0; r.g[0] = (double)(i64)v; return r.v; }
CDI_API u128 cdi_cvtss2sd(u128 b) {
    V x = mk(b), r; r.v = 0; u32 u = x.d[0];
    if (nanf_(u)) r.q[0] = ((u64)(u >> 31) << 63) | 0x7ff8000000000000ull | ((u64)(u & 0x003fffffu) << 29);
    else r.g[0] = (double)x.f[0];
    return r.v;
}
CDI_API u128 cdi_cvtsd2ss(u128 b) {
    V x = mk(b), r; r.v = 0; u64 u = x.q[0];
    if (nand_(u)) r.d[0] = ((u32)(u >> 63) << 31) | 0x7fc00000u | (u32)((u >> 29) & 0x003fffffu);
    else r.f[0] = (float)x.g[0];
    return r.v;
}
/* truncating float->int: NaN or out of range -> integer indefinite (0x80000000 / 0x8000000000000000).
 * The i32 result is returned zero-extended (x86 zero-extends a 32-bit GPR write). */
CDI_API u64 cdi_cvttss2si_32(u128 b) {
    float f = mk(b).f[0];
    if (!(f >= -2147483648.0f && f < 2147483648.0f)) return 0x80000000u;
    return (u32)(i32)f;
}
CDI_API u64 cdi_cvttss2si_64(u128 b) {
    float f = mk(b).f[0];
    if (!(f >= -9223372036854775808.0f && f < 9223372036854775808.0f)) return 0x8000000000000000ull;
    return (u64)(i64)f;
}
CDI_API u64 cdi_cvttsd2si_32(u128 b) {
    double g = mk(b).g[0];
    if (!(g > -2147483649.0 && g < 2147483648.0)) return 0x80000000u;
    return (u32)(i32)g;
}
CDI_API u64 cdi_cvttsd2si_64(u128 b) {
    double g = mk(b).g[0];
    if (!(g >= -9223372036854775808.0 && g < 9223372036854775808.0)) return 0x8000000000000000ull;
    return (u64)(i64)g;
}

/* ---- moves ---- */
CDI_API u128 cdi_mov128(u128 a) { return a; }
CDI_API u128 cdi_movss_merge(u128 a, u128 b) { V x = mk(a); x.d[0] = mk(b).d[0]; return x.v; }
CDI_API u128 cdi_zext32(u128 v) { return (u128)(u32)v; }
CDI_API u128 cdi_zext64(u128 v) { return (u128)(u64)v; }
CDI_API u64 cdi_low32(u128 v) { return (u32)v; }
CDI_API u64 cdi_low64(u128 v) { return (u64)v; }
/* L9: `%r = call i64 @__asm_movaps(i128 %x); %s = sext i64 %r to i128; store i128 %s, P` keeps only 64 bits.
 * Correct exactly when the high half equals the sign fill of the low half (e.g. the frequent zeroing stores);
 * otherwise the stored value would be wrong, so fail loudly instead of corrupting memory. */
CDI_API u64 cdi_movaps_store_i64(u128 v) {
    u64 lo = (u64)v, hi = (u64)(v >> 64);
    if (hi != (u64)((i64)lo >> 63)) cdi_fatal_hook("L9 movaps/movups [m128],xmm stored via i64+sext loses the high half (apply pass_e)");
    return lo;
}
/* L7: `call void @__asm_movups(i128 <loaded *P>, i128 %x)`: the address is lost, nothing can be stored. The
 * site is harmless only if memory already holds the value. */
CDI_API void cdi_store128_lost(u128 loaded, u128 v) {
    if (loaded != v) cdi_fatal_hook("L7 movups/movaps [m128],xmm lifted without its address (apply pass_d)");
}
CDI_API void cdi_store64_lost(u64 loaded, u128 v) {
    if (loaded != (u64)v) cdi_fatal_hook("L7 movq [m64],xmm lifted without its address (apply fix_movq_store)");
}

/* ---- packed integer ---- */
CDI_API u128 cdi_pand(u128 a, u128 b) { return a & b; }
CDI_API u128 cdi_pandn(u128 a, u128 b) { return ~a & b; }
CDI_API u128 cdi_por(u128 a, u128 b) { return a | b; }
CDI_API u128 cdi_pxor(u128 a, u128 b) { return a ^ b; }
#define LANEWISE(NAME, FIELD, N, EXPR) \
CDI_API u128 cdi_##NAME(u128 a_, u128 b_) { V x = mk(a_), y = mk(b_), r; \
    for (int i = 0; i < N; i++) { r.FIELD[i] = (EXPR); } return r.v; }
LANEWISE(paddb, b, 16, (u8)(x.b[i] + y.b[i]))
LANEWISE(paddd, d, 4, x.d[i] + y.d[i])
LANEWISE(paddq, q, 2, x.q[i] + y.q[i])
LANEWISE(psubd, d, 4, x.d[i] - y.d[i])
LANEWISE(pmuludq, q, 2, (u64)x.d[2 * i] * (u64)y.d[2 * i])
LANEWISE(pcmpeqd, d, 4, x.d[i] == y.d[i] ? 0xffffffffu : 0u)
LANEWISE(pcmpgtd, d, 4, x.sd[i] > y.sd[i] ? 0xffffffffu : 0u)
LANEWISE(pcmpgtw, w, 8, x.sw[i] > y.sw[i] ? 0xffffu : 0u)
static inline u8 sat_u8(i16 v) { return v < 0 ? 0 : v > 255 ? 255 : (u8)v; }
CDI_API u128 cdi_packuswb(u128 a, u128 b) {
    V x = mk(a), y = mk(b), r;
    for (int i = 0; i < 8; i++) { r.b[i] = sat_u8(x.sw[i]); r.b[i + 8] = sat_u8(y.sw[i]); }
    return r.v;
}
/* unpack low/high: interleave dest lane i, source lane i */
#define UNPACK(NAME, FIELD, N, HI) \
CDI_API u128 cdi_##NAME(u128 a_, u128 b_) { V x = mk(a_), y = mk(b_), r; \
    for (int i = 0; i < N / 2; i++) { r.FIELD[2 * i] = x.FIELD[i + (HI ? N / 2 : 0)]; \
                                      r.FIELD[2 * i + 1] = y.FIELD[i + (HI ? N / 2 : 0)]; } return r.v; }
UNPACK(punpcklbw, b, 16, 0) UNPACK(punpcklwd, w, 8, 0) UNPACK(punpckldq, d, 4, 0) UNPACK(punpcklqdq, q, 2, 0)
UNPACK(punpckhbw, b, 16, 1) UNPACK(punpckhwd, w, 8, 1) UNPACK(punpckhdq, d, 4, 1)

/* ---- immediate forms ---- */
CDI_API u128 cdi_pshufd(u128 b, u32 imm) {
    V x = mk(b), r; for (int i = 0; i < 4; i++) r.d[i] = x.d[(imm >> (2 * i)) & 3]; return r.v;
}
CDI_API u128 cdi_pshuflw(u128 b, u32 imm) {
    V x = mk(b), r; for (int i = 0; i < 4; i++) r.w[i] = x.w[(imm >> (2 * i)) & 3]; r.q[1] = x.q[1]; return r.v;
}
/* shufps dest, src, imm: lanes 0,1 from dest (imm[1:0], imm[3:2]); lanes 2,3 from src (imm[5:4], imm[7:6]) */
CDI_API u128 cdi_shufps(u128 a, u128 b, u32 imm) {
    V x = mk(a), y = mk(b), r;
    r.d[0] = x.d[imm & 3]; r.d[1] = x.d[(imm >> 2) & 3]; r.d[2] = y.d[(imm >> 4) & 3]; r.d[3] = y.d[(imm >> 6) & 3];
    return r.v;
}
/* shift counts are the full unsigned imm8; logical shifts >= lane width give 0, psrad fills with the sign */
CDI_API u128 cdi_pslld(u128 a, u32 n) { V x = mk(a), r; for (int i = 0; i < 4; i++) r.d[i] = n > 31 ? 0 : x.d[i] << n; return r.v; }
CDI_API u128 cdi_psllq(u128 a, u32 n) { V x = mk(a), r; for (int i = 0; i < 2; i++) r.q[i] = n > 63 ? 0 : x.q[i] << n; return r.v; }
CDI_API u128 cdi_psrad(u128 a, u32 n) { V x = mk(a), r; for (int i = 0; i < 4; i++) r.sd[i] = x.sd[i] >> (n > 31 ? 31 : n); return r.v; }
CDI_API u128 cdi_psrlw(u128 a, u32 n) { V x = mk(a), r; for (int i = 0; i < 8; i++) r.w[i] = n > 15 ? 0 : (u16)(x.w[i] >> n); return r.v; }
CDI_API u128 cdi_psrlq(u128 a, u32 n) { V x = mk(a), r; for (int i = 0; i < 2; i++) r.q[i] = n > 63 ? 0 : x.q[i] >> n; return r.v; }
CDI_API u128 cdi_psrldq(u128 a, u32 n) { return n > 15 ? 0 : a >> (8 * n); }
CDI_API u32 cdi_pextrw(u128 a, u32 imm) { return mk(a).w[imm & 7]; }

/* ---- string ops: element-by-element like the hardware (overlapping forward copies replicate) ---- */
CDI_API void cdi_rep_movsd(void *dst, const void *src, u64 n) {
    u8 *d = dst; const u8 *s = src; long step = df ? -4 : 4;
    for (u64 i = 0; i < n; i++, d += step, s += step) { u32 t; memcpy(&t, s, 4); memcpy(d, &t, 4); }
}
CDI_API void cdi_rep_movsq(void *dst, const void *src, u64 n) {
    u8 *d = dst; const u8 *s = src; long step = df ? -8 : 8;
    if (!df && (d + 8 * n <= s || s + 8 * n <= d || d <= s)) { memmove(d, s, 8 * n); return; } /* same result, fast */
    for (u64 i = 0; i < n; i++, d += step, s += step) { u64 t; memcpy(&t, s, 8); memcpy(d, &t, 8); }
}
CDI_API void cdi_rep_stosq(void *dst, u64 v, u64 n) {
    u8 *d = dst; long step = df ? -8 : 8;
    for (u64 i = 0; i < n; i++, d += step) memcpy(d, &v, 8);
}

/* ---- privileged ---- */
CDI_API void cdi_hlt(void) { cdi_fatal_hook("hlt executed (x86 _start after __libc_start_main returned?)"); }
CDI_API u32 cdi_in8(u32 port) {
    static int warned;
    if (!warned++) fprintf(stderr, "[intrinsics] in al,dx (port 0x%x) at pc 0x%llx: no port I/O, returning 0xff\n",
                           port & 0xffff, (unsigned long long)_asm_program_counter);
    return 0xff;
}
CDI_API void cdi_out8(u32 port, u32 val) {
    static int warned;
    if (!warned++) fprintf(stderr, "[intrinsics] out dx,al (port 0x%x val 0x%x) at pc 0x%llx ignored\n",
                           port & 0xffff, val & 0xff, (unsigned long long)_asm_program_counter);
}

CDI_API void cdi_unimplemented(const char *name) {
    static char buf[256];
    snprintf(buf, sizeof buf, "decoder helper %s has no implementation (gen_intrinsics.py gap)", name);
    cdi_fatal_hook(buf);
}
