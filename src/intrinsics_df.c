/* intrinsics_df.c - SSE/SSE2/BMI/string helper semantics added for DF (dwarfort, libg_src_lib, libstdc++, libgcc_s),
 * same conventions as intrinsics_rt.c (u128 lanes little-endian, flags written to the register bank). */
#include <stdint.h>
#include <string.h>
#include <math.h>
#include <sys/random.h>
#include "intrinsics.h"
typedef cdi_u128 u128;
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef int8_t i8; typedef int16_t i16; typedef int32_t i32; typedef int64_t i64;
extern u8 cf, pf, zf, sf, of, af, df;
typedef union { u128 v; u8 b[16]; u16 w[8]; u32 d[4]; u64 q[2]; i8 sb[16]; i16 sw[8]; i32 sd[4]; i64 sq[2];
                float f[4]; double g[2]; } V;
static inline V mk(u128 x) { V r; r.v = x; return r; }
static inline int nanf_(float f) { return f != f; }
static inline int nand_(double d) { return d != d; }

/* packed FP: plain IEEE per lane (no x86 NaN-payload rule here) */
#define PD(NAME, EXPR) CDI_API u128 cdi_##NAME(u128 a, u128 b) { V x = mk(a), y = mk(b), r; \
    for (int i = 0; i < 2; i++) { double p = x.g[i], q = y.g[i]; r.g[i] = (EXPR); } return r.v; }
#define PS(NAME, EXPR) CDI_API u128 cdi_##NAME(u128 a, u128 b) { V x = mk(a), y = mk(b), r; \
    for (int i = 0; i < 4; i++) { float p = x.f[i], q = y.f[i]; r.f[i] = (EXPR); } return r.v; }
PD(addpd, p + q) PD(mulpd, p * q) PS(addps, p + q) PS(mulps, p * q) PS(divps, p / q)
CDI_API u128 cdi_andnpd(u128 a, u128 b) { return ~a & b; }
CDI_API u128 cdi_andnps(u128 a, u128 b) { return ~a & b; }
CDI_API u128 cdi_andpd(u128 a, u128 b) { return a & b; }
CDI_API u128 cdi_orpd(u128 a, u128 b) { return a | b; }
CDI_API u128 cdi_orps(u128 a, u128 b) { return a | b; }
CDI_API u128 cdi_xorpd(u128 a, u128 b) { return a ^ b; }
CDI_API u128 cdi_xorps(u128 a, u128 b) { return a ^ b; }
/* maxsd/maxss/minsd/minss: x86 returns the SECOND operand when either is NaN or both are zero (of any sign) */
CDI_API u128 cdi_maxsd(u128 a, u128 b) { V x = mk(a), y = mk(b); x.g[0] = (x.g[0] > y.g[0]) ? x.g[0] : y.g[0]; return x.v; }
CDI_API u128 cdi_minsd(u128 a, u128 b) { V x = mk(a), y = mk(b); x.g[0] = (x.g[0] < y.g[0]) ? x.g[0] : y.g[0]; return x.v; }
CDI_API u128 cdi_maxss(u128 a, u128 b) { V x = mk(a), y = mk(b); x.f[0] = (x.f[0] > y.f[0]) ? x.f[0] : y.f[0]; return x.v; }
CDI_API u128 cdi_minss(u128 a, u128 b) { V x = mk(a), y = mk(b); x.f[0] = (x.f[0] < y.f[0]) ? x.f[0] : y.f[0]; return x.v; }
CDI_API u128 cdi_cmplepd(u128 a, u128 b) { V x = mk(a), y = mk(b), r; for (int i = 0; i < 2; i++) r.q[i] = x.g[i] <= y.g[i] ? ~0ull : 0; return r.v; }
CDI_API u128 cdi_cmplesd(u128 a, u128 b) { V x = mk(a), y = mk(b); x.q[0] = x.g[0] <= y.g[0] ? ~0ull : 0; return x.v; }
CDI_API u128 cdi_cmpnlesd(u128 a, u128 b) { V x = mk(a), y = mk(b); x.q[0] = !(x.g[0] <= y.g[0]) ? ~0ull : 0; return x.v; }
CDI_API u128 cdi_unpckhpd(u128 a, u128 b) { V x = mk(a), y = mk(b), r; r.q[0] = x.q[1]; r.q[1] = y.q[1]; return r.v; }
CDI_API u128 cdi_unpcklpd(u128 a, u128 b) { V x = mk(a), y = mk(b), r; r.q[0] = x.q[0]; r.q[1] = y.q[0]; return r.v; }
CDI_API u128 cdi_punpckhqdq(u128 a, u128 b) { return cdi_unpckhpd(a, b); }
CDI_API u128 cdi_unpckhps(u128 a, u128 b) { V x = mk(a), y = mk(b), r; r.d[0] = x.d[2]; r.d[1] = y.d[2]; r.d[2] = x.d[3]; r.d[3] = y.d[3]; return r.v; }
CDI_API u128 cdi_unpcklps(u128 a, u128 b) { V x = mk(a), y = mk(b), r; r.d[0] = x.d[0]; r.d[1] = y.d[0]; r.d[2] = x.d[1]; r.d[3] = y.d[1]; return r.v; }
CDI_API u128 cdi_movhlps(u128 a, u128 b) { V x = mk(a), y = mk(b); x.q[0] = y.q[1]; return x.v; }
CDI_API u128 cdi_movlhps(u128 a, u128 b) { V x = mk(a), y = mk(b); x.q[1] = y.q[0]; return x.v; }
CDI_API u128 cdi_movhps(u128 a, u64 m) { V x = mk(a); x.q[1] = m; return x.v; }
CDI_API u32 cdi_movmskpd(u128 a) { V x = mk(a); return (u32)((x.q[0] >> 63) | ((x.q[1] >> 63) << 1)); }
CDI_API u128 cdi_shufpd(u128 a, u128 b, u32 imm) { V x = mk(a), y = mk(b), r; r.q[0] = x.q[imm & 1]; r.q[1] = y.q[(imm >> 1) & 1]; return r.v; }
/* packed integer */
CDI_API u128 cdi_paddw(u128 a, u128 b) { V x = mk(a), y = mk(b), r; for (int i = 0; i < 8; i++) r.w[i] = (u16)(x.w[i] + y.w[i]); return r.v; }
CDI_API u128 cdi_psubw(u128 a, u128 b) { V x = mk(a), y = mk(b), r; for (int i = 0; i < 8; i++) r.w[i] = (u16)(x.w[i] - y.w[i]); return r.v; }
CDI_API u128 cdi_psubq(u128 a, u128 b) { V x = mk(a), y = mk(b), r; for (int i = 0; i < 2; i++) r.q[i] = x.q[i] - y.q[i]; return r.v; }
CDI_API u128 cdi_pcmpeqb(u128 a, u128 b) { V x = mk(a), y = mk(b), r; for (int i = 0; i < 16; i++) r.b[i] = x.b[i] == y.b[i] ? 0xff : 0; return r.v; }
CDI_API u128 cdi_pcmpeqw(u128 a, u128 b) { V x = mk(a), y = mk(b), r; for (int i = 0; i < 8; i++) r.w[i] = x.w[i] == y.w[i] ? 0xffff : 0; return r.v; }
CDI_API u128 cdi_pcmpgtb(u128 a, u128 b) { V x = mk(a), y = mk(b), r; for (int i = 0; i < 16; i++) r.b[i] = x.sb[i] > y.sb[i] ? 0xff : 0; return r.v; }
CDI_API u128 cdi_pmaxsw(u128 a, u128 b) { V x = mk(a), y = mk(b), r; for (int i = 0; i < 8; i++) r.sw[i] = x.sw[i] > y.sw[i] ? x.sw[i] : y.sw[i]; return r.v; }
CDI_API u128 cdi_pmulhw(u128 a, u128 b) { V x = mk(a), y = mk(b), r; for (int i = 0; i < 8; i++) r.sw[i] = (i16)(((i32)x.sw[i] * (i32)y.sw[i]) >> 16); return r.v; }
CDI_API u128 cdi_pmullw(u128 a, u128 b) { V x = mk(a), y = mk(b), r; for (int i = 0; i < 8; i++) r.w[i] = (u16)((u32)x.w[i] * (u32)y.w[i]); return r.v; }
CDI_API u128 cdi_psllw(u128 a, u32 n) { V x = mk(a), r; for (int i = 0; i < 8; i++) r.w[i] = n > 15 ? 0 : (u16)(x.w[i] << n); return r.v; }
CDI_API u128 cdi_psraw(u128 a, u32 n) { V x = mk(a), r; for (int i = 0; i < 8; i++) r.sw[i] = (i16)(x.sw[i] >> (n > 15 ? 15 : n)); return r.v; }
CDI_API u128 cdi_psrld(u128 a, u32 n) { V x = mk(a), r; for (int i = 0; i < 4; i++) r.d[i] = n > 31 ? 0 : x.d[i] >> n; return r.v; }
CDI_API u128 cdi_pinsrw(u128 a, u64 v, u32 imm) { V x = mk(a); x.w[imm & 7] = (u16)v; return x.v; }
/* conversions (truncating forms: out of range / NaN -> 0x80000000 "integer indefinite") */
static i32 tr32(double v) { return (v != v || v >= 2147483648.0 || v < -2147483648.0) ? (i32)0x80000000u : (i32)v; }
CDI_API u128 cdi_cvtdq2pd(u128 a) { V x = mk(a), r; r.g[0] = (double)x.sd[0]; r.g[1] = (double)x.sd[1]; return r.v; }
CDI_API u128 cdi_cvtdq2ps(u128 a) { V x = mk(a), r; for (int i = 0; i < 4; i++) r.f[i] = (float)x.sd[i]; return r.v; }
CDI_API u128 cdi_cvttpd2dq(u128 a) { V x = mk(a), r; r.v = 0; r.sd[0] = tr32(x.g[0]); r.sd[1] = tr32(x.g[1]); return r.v; }
CDI_API u128 cdi_cvttps2dq(u128 a) { V x = mk(a), r; for (int i = 0; i < 4; i++) r.sd[i] = tr32((double)x.f[i]); return r.v; }
CDI_API u128 cdi_sqrtsd(u128 a) { V x = mk(a); x.g[0] = sqrt(x.g[0]); return x.v; }
CDI_API u128 cdi_sqrtss(u128 a) { V x = mk(a); x.f[0] = sqrtf(x.f[0]); return x.v; }
/* BMI tzcnt: CF = (src == 0), ZF = (result == 0) */
CDI_API u64 cdi_tzcnt32(u64 v) { u32 s = (u32)v; u64 r = s ? (u64)__builtin_ctz(s) : 32; cf = s == 0; zf = r == 0; return r; }
CDI_API u64 cdi_tzcnt64(u64 v) { u64 r = v ? (u64)__builtin_ctzll(v) : 64; cf = v == 0; zf = r == 0; return r; }
/* rdrand/rdseed: CF = 1 (success) */
CDI_API u64 cdi_rdrand(void) { u64 r = 0; if (getrandom(&r, sizeof r, 0) != (long)sizeof r) r = 0x9e3779b97f4a7c15ull; cf = 1; of = sf = zf = af = pf = 0; return r; }
/* string ops (element-by-element semantics, DF honoured) */
CDI_API void cdi_rep_movsb(void *dst, const void *src, u64 n) {
    u8 *d = dst; const u8 *s = src;
    if (!df) { if (d + n <= s || s + n <= d || d <= s) { memmove(d, s, n); return; } for (u64 i = 0; i < n; i++) d[i] = s[i]; return; }
    for (u64 i = 0; i < n; i++) *(d - i) = *(s - i);
}
CDI_API void cdi_rep_stosb(void *dst, u64 v, u64 n) { u8 *d = dst; if (!df) memset(d, (int)(u8)v, n); else for (u64 i = 0; i < n; i++) *(d - i) = (u8)v; }
CDI_API void cdi_rep_stosw(void *dst, u64 v, u64 n) { u8 *d = dst; long st = df ? -2 : 2; u16 x = (u16)v; for (u64 i = 0; i < n; i++, d += st) memcpy(d, &x, 2); }
CDI_API void cdi_rep_stosd(void *dst, u64 v, u64 n) { u8 *d = dst; long st = df ? -4 : 4; u32 x = (u32)v; for (u64 i = 0; i < n; i++, d += st) memcpy(d, &x, 4); }
