/* x86va.c - R15: x86-64 va_list / variadic register state -> native v*printf / v*scanf (see x86va.h).
 *
 * Shims built on it:
 *   native-ABI (called through the generic adapter):  __vfprintf_chk(fp, flag, fmt, ap)
 *                                                      __vsnprintf_chk(s, maxlen, flag, slen, fmt, ap)
 *   raw lifted-convention (need xmm0-7 + overflow area): __printf_chk(flag, fmt, ...), __fprintf_chk(fp, flag, fmt, ...),
 *                                                      __isoc99_sscanf(s, fmt, ...), __isoc99_fscanf(fp, fmt, ...)
 *   The raw ones build an x86 va_list over the register bank (al is not needed: the format decides which
 *   xmm registers are read) and share the same translation, so there is one code path to test.
 */
#include "cd_rt.h"
#include "x86va.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(__aarch64__)
#error "x86va.c builds AAPCS64 va_lists: aarch64 only (glibc and bionic share the ABI type)"
#endif

struct aapcs_va { void *stack; void *gr_top; void *vr_top; int gr_offs; int vr_offs; };
_Static_assert(sizeof(struct aapcs_va) == sizeof(va_list), "AAPCS64 va_list layout");

void cd_native_va(va_list *out, uint64_t *slots) {
    struct aapcs_va v = { slots, slots, slots, 0, 0 };
    memcpy(out, &v, sizeof v);
}

void cd_x86va_fetch(struct x86_va_list *ap, const uint8_t *cls, int n, uint64_t *slots) {
    for (int i = 0; i < n; i++) {
        uint64_t v;
        if (cls[i] == CD_ARG_DBL) {
            if (ap->fp_offset < 176) { memcpy(&v, (const char *)(uintptr_t)ap->reg_save_area + ap->fp_offset, 8); ap->fp_offset += 16; }
            else { memcpy(&v, (const void *)(uintptr_t)ap->overflow_arg_area, 8); ap->overflow_arg_area += 8; }
        } else {
            if (ap->gp_offset < 48) { memcpy(&v, (const char *)(uintptr_t)ap->reg_save_area + ap->gp_offset, 8); ap->gp_offset += 8; }
            else { memcpy(&v, (const void *)(uintptr_t)ap->overflow_arg_area, 8); ap->overflow_arg_area += 8; }
        }
        slots[i] = v;
    }
}

/* parse "N$" at *pp; returns N (1-based) or 0 */
static int posarg(const char **pp) {
    const char *p = *pp; int n = 0;
    while (*p >= '0' && *p <= '9') n = n * 10 + (*p++ - '0');
    if (n > 0 && *p == '$') { *pp = p + 1; return n; }
    return 0;
}

static int put(uint8_t *cls, int max, int *seq, int pos, uint8_t c, int *maxpos, const char **err) {
    int idx = pos ? pos - 1 : (*seq)++;
    if (idx >= max) { *err = "too many arguments"; return -1; }
    cls[idx] = c;
    if (idx + 1 > *maxpos) *maxpos = idx + 1;
    return 0;
}

int cd_printf_classes(const char *fmt, uint8_t *cls, int max, const char **err) {
    int seq = 0, maxpos = 0;
    *err = 0;
    memset(cls, CD_ARG_INT, (size_t)max);
    for (const char *p = fmt; *p; p++) {
        if (*p != '%') continue;
        p++;
        if (*p == '%') continue;
        int pos = posarg(&p);
        while (*p && strchr("-+ #0'I", *p)) p++;
        if (*p == '*') { p++; int wp = posarg(&p); if (put(cls, max, &seq, wp, CD_ARG_INT, &maxpos, err)) return -1; }
        else while (*p >= '0' && *p <= '9') p++;
        if (*p == '.') { p++;
            if (*p == '*') { p++; int pp2 = posarg(&p); if (put(cls, max, &seq, pp2, CD_ARG_INT, &maxpos, err)) return -1; }
            else while (*p >= '0' && *p <= '9') p++; }
        int is_L = 0;
        for (;;) {
            if (*p == 'h' || *p == 'l' || *p == 'q' || *p == 'j' || *p == 'z' || *p == 'Z' || *p == 't') { p++; continue; }
            if (*p == 'L') { is_L = 1; p++; continue; }
            break;
        }
        char c = *p;
        if (!c) { *err = "format ends inside a conversion"; return -1; }
        if (strchr("diouxXcCsSpn", c)) { if (put(cls, max, &seq, pos, CD_ARG_INT, &maxpos, err)) return -1; }
        else if (strchr("fFeEgGaA", c)) {
            if (is_L) { *err = "long double argument (%L...)"; return -1; }
            if (put(cls, max, &seq, pos, CD_ARG_DBL, &maxpos, err)) return -1;
        } else if (c == 'm') { /* glibc: strerror(errno), no argument */ }
        else { *err = "unknown printf conversion"; return -1; }
    }
    return maxpos;
}

int cd_scanf_classes(const char *fmt, uint8_t *cls, int max, const char **err) {
    int seq = 0, maxpos = 0;
    *err = 0;
    memset(cls, CD_ARG_INT, (size_t)max);
    for (const char *p = fmt; *p; p++) {
        if (*p != '%') continue;
        p++;
        if (*p == '%') continue;
        int pos = posarg(&p), suppress = 0;
        if (*p == '*') { suppress = 1; p++; }
        while (*p >= '0' && *p <= '9') p++;
        while (*p && strchr("hlqLjztm", *p)) p++;
        char c = *p;
        if (!c) { *err = "format ends inside a conversion"; return -1; }
        if (c == '[') { p++; if (*p == '^') p++; if (*p == ']') p++; while (*p && *p != ']') p++; if (!*p) { *err = "unterminated %["; return -1; } }
        else if (!strchr("diouxXaAeEfFgGcspn", c)) { *err = "unknown scanf conversion"; return -1; }
        if (!suppress && put(cls, max, &seq, pos, CD_ARG_INT, &maxpos, err)) return -1;   /* every scanf arg is a pointer */
    }
    return maxpos;
}

static int prep(const char *fmt, struct x86_va_list *ap, uint64_t *slots, int scan, const char *who) {
    uint8_t cls[CD_VA_MAX]; const char *err;
    int n = scan ? cd_scanf_classes(fmt, cls, CD_VA_MAX, &err) : cd_printf_classes(fmt, cls, CD_VA_MAX, &err);
    if (n < 0) cd_fatal("R15 %s: cannot translate x86 va_list for format \"%.200s\": %s", who, fmt, err);
    cd_x86va_fetch(ap, cls, n, slots);
    return n;
}

int cd_x86_vsnprintf(char *s, size_t n, const char *fmt, struct x86_va_list *ap) {
    uint64_t slots[CD_VA_MAX]; prep(fmt, ap, slots, 0, "vsnprintf");
    va_list va; cd_native_va(&va, slots); return vsnprintf(s, n, fmt, va);
}
int cd_x86_vfprintf(void *fp, const char *fmt, struct x86_va_list *ap) {
    uint64_t slots[CD_VA_MAX]; prep(fmt, ap, slots, 0, "vfprintf");
    va_list va; cd_native_va(&va, slots); return vfprintf((FILE *)fp, fmt, va);
}
int cd_x86_vsscanf(const char *str, const char *fmt, struct x86_va_list *ap) {
    uint64_t slots[CD_VA_MAX]; prep(fmt, ap, slots, 1, "vsscanf");
    va_list va; cd_native_va(&va, slots); return vsscanf(str, fmt, va);
}
int cd_x86_vfscanf(void *fp, const char *fmt, struct x86_va_list *ap) {
    uint64_t slots[CD_VA_MAX]; prep(fmt, ap, slots, 1, "vfscanf");
    va_list va; cd_native_va(&va, slots); return vfscanf((FILE *)fp, fmt, va);
}

/* ---- native-ABI shims (generic adapter marshals the 4/6 named args) ---- */
int x86___vfprintf_chk(FILE *fp, int flag, const char *fmt, struct x86_va_list *ap) {
    (void)flag; return cd_x86_vfprintf(fp, fmt, ap);
}
int x86___vsnprintf_chk(char *s, size_t maxlen, int flag, size_t slen, const char *fmt, struct x86_va_list *ap) {
    (void)flag;
    if (slen < maxlen) cd_fatal("*** buffer overflow detected ***: __vsnprintf_chk maxlen %zu > object size %zu", maxlen, slen);
    return cd_x86_vsnprintf(s, maxlen, fmt, ap);
}

/* ---- raw lifted-convention shims ---- */
void cd_x86va_from_regs(struct x86_va_list *ap, uint64_t *rsa, int nfixed_gp) {
    rsa[0] = rdi; rsa[1] = rsi; rsa[2] = rdx; rsa[3] = rcx; rsa[4] = r8; rsa[5] = r9;
    uint8_t *const x[8] = {xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7};
    for (int i = 0; i < 8; i++) memcpy((char *)rsa + 48 + 16 * i, x[i], 16);
    ap->gp_offset = (uint32_t)(8 * nfixed_gp);
    ap->fp_offset = 48;
    ap->overflow_arg_area = rsp + 8;
    ap->reg_save_area = (uint64_t)(uintptr_t)rsa;
}
#define RAW_BEGIN(nfixed) uint64_t rsa[22]; struct x86_va_list ap; cd_x86va_from_regs(&ap, rsa, nfixed)
#define RAW_END(val) do { rsp += 8; rax = (uint64_t)(int64_t)(val); return rax; } while (0)
/* DF: x86raw.c holds the other printf-family raw entries */

CD_X86ENTRY uint64_t __x86raw___printf_chk(void) {
    RAW_BEGIN(2); const char *fmt = (const char *)(uintptr_t)rsa[1];
    int r = cd_x86_vfprintf(stdout, fmt, &ap); RAW_END(r);
}
CD_X86ENTRY uint64_t __x86raw___fprintf_chk(void) {
    RAW_BEGIN(3); int r = cd_x86_vfprintf((FILE *)(uintptr_t)rsa[0], (const char *)(uintptr_t)rsa[2], &ap); RAW_END(r);
}
CD_X86ENTRY uint64_t __x86raw___isoc99_sscanf(void) {
    RAW_BEGIN(2); int r = cd_x86_vsscanf((const char *)(uintptr_t)rsa[0], (const char *)(uintptr_t)rsa[1], &ap); RAW_END(r);
}
CD_X86ENTRY uint64_t __x86raw___isoc99_fscanf(void) {
    RAW_BEGIN(2); int r = cd_x86_vfscanf((FILE *)(uintptr_t)rsa[0], (const char *)(uintptr_t)rsa[1], &ap); RAW_END(r);
}
