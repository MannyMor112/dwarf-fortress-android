/* interp.c - x86-64 interpreter fallback (ported from repo src/interp.c; skill 03 section 3, R12).
 *
 * __x86_interp(vma) executes original x86-64 bytes on the SAME register/flag globals as lifted code, reading the
 * code from the image the loader mapped at B (no separate text-image.bin: rip-relative addresses come out as B+v).
 * Control rules (unchanged from OpenTTD, which made them work):
 *  - entry_rsp = rsp at entry. An emulated `ret` that pops a slot at or above entry_rsp ends the session and
 *    returns rax (that slot is the return address our lifted caller pushed, or - for a tail-jmp entry - the
 *    slot of the frame we replaced; either way the lifted caller continues natively).
 *  - Reaching a VMA with a table entry (lifted define or PLT adapter) calls it (it pops its own slot); if the
 *    callee popped past entry_rsp (tail jmp from the entry frame) the session returns, else continue at the
 *    return address that was on the stack.
 *  - Reaching a native address (outside the image): called through __ij_resolve (adapters/shims pass through,
 *    library code gets x86_native_thunk), same pop rule. (Fixes the R12 case where the OpenTTD interpreter popped
 *    again after an adapter that had already popped.)
 * Fixes vs the repo version (each a real bug for this binary): endbr64 (f3 0f 1e fa) decoded as 3 bytes;
 * `notrack`/ds (3e) and es/ss (26/36) prefixes ignored (all 26 jump tables use `notrack jmp`); AH/CH/DH/BH byte
 * registers without REX; RIP-relative operands followed by an immediate (rip = end of the instruction, e.g.
 * `cmpb $0,x(%rip)`); inc/dec/test-imm/shift widths and masks; movss/movsd load/merge semantics; movsx/movzx
 * to 32/16-bit destinations; `rep ret`; a complete 00-3f ALU block (8/16/32/64-bit, adc/sbb). Added: ucomis/comis,
 * min/max, and/andn/or/xor ps/pd, rol/ror, bt imm, bswap, cmps/scas, SSE2 shifts/compares/pmovmskb.
 * Anything else aborts loudly with pc + bytes (add opcodes as crashes demand).
 * INTERP_TRACE=1 traces every step / call / exit. RECOMP_INTERP_FORCE=lo-hi[,lo-hi...] (link VMAs, hex) forces the
 * interpreter for those ranges even where a lifted define exists (L16/L23 mitigation).
 */
#include "cd_rt.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t *const REG[16] = { &rax, &rcx, &rdx, &rbx, &rsp, &rbp, &rsi, &rdi,
                                   &r8, &r9, &r10, &r11, &r12, &r13, &r14, &r15 };
static uint8_t *const XMM[16] = { xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7,
                                  xmm8, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15 };
#define MEM(a) ((uint8_t *)(uintptr_t)(a))
#define NEXT ((uint64_t)(uintptr_t)p)

static int g_tr = -1;
static struct { uint64_t lo, hi; } g_force[16];
static int g_nforce = -1;
static void force_init(void) {
    g_nforce = 0;
    const char *e = getenv("RECOMP_INTERP_FORCE");
    while (e && *e && g_nforce < 16) {
        char *end; uint64_t lo = strtoull(e, &end, 16); if (*end != '-') break;
        uint64_t hi = strtoull(end + 1, &end, 16);
        g_force[g_nforce].lo = CD_VA(lo); g_force[g_nforce].hi = CD_VA(hi); g_nforce++;
        e = (*end == ',') ? end + 1 : end;
    }
}
static int in_force(uint64_t pc) {
    for (int i = 0; i < g_nforce; i++) if (pc >= g_force[i].lo && pc < g_force[i].hi) return 1;
    return 0;
}

/* x86 PF = 1 when the low byte has an EVEN number of set bits */
static uint8_t pf_of(uint64_t r) { return (uint8_t)!(__builtin_popcount((unsigned)(r & 0xff)) & 1); }
static uint64_t wmask(int w) { return w == 8 ? ~0ull : ((1ull << (w * 8)) - 1); }
static int64_t sext(uint64_t v, int w) { int s = 64 - 8 * w; return (int64_t)(v << s) >> s; }

static void set_szp(uint64_t r, int w) { r &= wmask(w); zf = (r == 0); sf = (uint8_t)((r >> (w * 8 - 1)) & 1); pf = pf_of(r); }
static uint64_t fl_add(uint64_t a, uint64_t b, uint64_t c, int w) {
    uint64_t m = wmask(w); a &= m; b &= m;
    uint64_t r = (a + b + c) & m;
    cf = (w == 8) ? (uint8_t)((r < a) || (c && r == a)) : (uint8_t)((a + b + c) > m);
    of = (uint8_t)(((~(a ^ b) & (a ^ r)) >> (w * 8 - 1)) & 1);
    af = az = (uint8_t)(((a ^ b ^ r) >> 4) & 1);
    set_szp(r, w); return r;
}
static uint64_t fl_sub(uint64_t a, uint64_t b, uint64_t c, int w) {
    uint64_t m = wmask(w); a &= m; b &= m;
    uint64_t r = (a - b - c) & m;
    cf = (uint8_t)(a < b || (c && a == b));
    of = (uint8_t)((((a ^ b) & (a ^ r)) >> (w * 8 - 1)) & 1);
    af = az = (uint8_t)(((a ^ b ^ r) >> 4) & 1);
    set_szp(r, w); return r;
}
static uint64_t fl_logic(uint64_t r, int w) { cf = of = 0; af = az = 0; set_szp(r, w); return r & wmask(w); }

__attribute__((noreturn)) static void die(uint64_t pc, const char *what) {
    uint8_t *b = MEM(pc);
    cd_fatal("interp: UNSUPPORTED %s at B+0x%llx bytes=%02x %02x %02x %02x %02x %02x %02x %02x", what,
             (unsigned long long)(pc - CD_B), b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]);
}

typedef struct { int is_mem; uint64_t addr; int reg; } op_t;
static int g_rexp; /* a REX prefix is present (byte regs 4-7 = spl..dil instead of ah..bh) */

static uint64_t rd(const op_t *o, int w) {
    if (o->is_mem) { uint64_t v = 0; memcpy(&v, MEM(o->addr), (size_t)w); return v; }
    if (w == 1 && !g_rexp && o->reg >= 4 && o->reg < 8) return (*REG[o->reg - 4] >> 8) & 0xff;
    return *REG[o->reg] & wmask(w);
}
static void wr(const op_t *o, int w, uint64_t v) {
    if (o->is_mem) { memcpy(MEM(o->addr), &v, (size_t)w); return; }
    if (w == 1 && !g_rexp && o->reg >= 4 && o->reg < 8) { uint64_t *r = REG[o->reg - 4]; *r = (*r & ~0xff00ull) | ((v & 0xff) << 8); return; }
    uint64_t *r = REG[o->reg];
    if (w == 1) *r = (*r & ~0xffull) | (v & 0xff);
    else if (w == 2) *r = (*r & ~0xffffull) | (v & 0xffff);
    else if (w == 4) *r = v & 0xffffffffu;   /* 32-bit writes zero-extend */
    else *r = v;
}
static op_t R(int reg) { op_t o = {0, 0, reg}; return o; }

static op_t dec_modrm(uint8_t **pp, int rex, int *reg_out, int seg_fs, int imm_after) {
    uint8_t modrm = **pp; (*pp)++;
    int mod = modrm >> 6, reg = ((modrm >> 3) & 7) | ((rex & 4) << 1), rm = modrm & 7;
    *reg_out = reg;
    op_t o = {1, 0, -1};
    if (mod == 3) { o.is_mem = 0; o.reg = rm | ((rex & 1) << 3); return o; }
    if (rm == 4) {
        uint8_t sib = **pp; (*pp)++;
        int scale = sib >> 6, ix = ((sib >> 3) & 7) | ((rex & 2) << 2), bsr = sib & 7;
        uint64_t index = (ix != 4) ? (*REG[ix] << scale) : 0;
        if (bsr == 5 && mod == 0) { int32_t d; memcpy(&d, *pp, 4); *pp += 4; o.addr = (uint64_t)(int64_t)d + index; }
        else o.addr = *REG[bsr | ((rex & 1) << 3)] + index;
    } else if (rm == 5 && mod == 0) {
        int32_t d; memcpy(&d, *pp, 4); *pp += 4;
        o.addr = (uint64_t)(uintptr_t)(*pp) + (uint64_t)(int64_t)d + (uint64_t)imm_after; /* RIP = end of insn */
        if (seg_fs) o.addr = DF_TP + o.addr;            /* DF TLS model: fs base = TP (pass_tls.py) */
        return o;
    } else o.addr = *REG[rm | ((rex & 1) << 3)];
    if (mod == 1) { int8_t d = (int8_t)**pp; (*pp)++; o.addr += (uint64_t)(int64_t)d; }
    else if (mod == 2) { int32_t d; memcpy(&d, *pp, 4); *pp += 4; o.addr += (uint64_t)(int64_t)d; }
    if (seg_fs) o.addr = DF_TP + o.addr;
    return o;
}
#define MODRM(imm) (o = dec_modrm(&p, rex, &reg, seg_fs, (imm)))

static int jcc(int cc) {
    int t;
    switch (cc >> 1) {
    case 0: t = of; break; case 1: t = cf; break; case 2: t = zf; break; case 3: t = cf | zf; break;
    case 4: t = sf; break; case 5: t = pf; break; case 6: t = sf ^ of; break; default: t = zf | (sf ^ of); break;
    }
    return (cc & 1) ? !t : t;
}

static uint64_t alu(int opn, uint64_t a, uint64_t b, int w, int *wb) {
    *wb = 1;
    switch (opn) {
    case 0: return fl_add(a, b, 0, w);
    case 1: return fl_logic(a | b, w);
    case 2: return fl_add(a, b, cf, w);
    case 3: return fl_sub(a, b, cf, w);
    case 4: return fl_logic(a & b, w);
    case 5: return fl_sub(a, b, 0, w);
    case 6: return fl_logic(a ^ b, w);
    default: *wb = 0; fl_sub(a, b, 0, w); return 0;
    }
}

static void xmm_ld(uint8_t *dst, const op_t *o, int n) { if (o->is_mem) memcpy(dst, MEM(o->addr), (size_t)n); else memcpy(dst, XMM[o->reg], (size_t)n); }

static void set_ucomi(double a, double b) {
    of = sf = af = az = 0;
    if (isnan(a) || isnan(b)) { zf = pf = cf = 1; }
    else { pf = 0; zf = (a == b); cf = (a < b); }
}

static uint64_t step(uint64_t pc) {
    uint8_t *p = MEM(pc);
    int rex = 0, seg_fs = 0, op66 = 0, opf3 = 0, opf2 = 0, w;
    for (;;) {
        uint8_t b = *p;
        if (b >= 0x40 && b <= 0x4f) { rex = b; p++; break; }   /* REX must be last */
        if (b == 0x66) { op66 = 1; p++; continue; }
        if (b == 0x64) { seg_fs = 1; p++; continue; }
        if (b == 0x2e || b == 0x3e || b == 0x26 || b == 0x36) { p++; continue; }  /* cs/ds(notrack)/es/ss */
        if (b == 0xf3) { opf3 = 1; p++; continue; }
        if (b == 0xf2) { opf2 = 1; p++; continue; }
        if (b == 0x65) die(pc, "gs: prefix");
        if (b == 0x67) die(pc, "address-size prefix");
        if (b == 0xf0) { p++; continue; }        /* DF: lock prefix - atomic under the lifted-code lock (gil.c) */
        break;
    }
    g_rexp = rex != 0;
    w = (rex & 8) ? 8 : (op66 ? 2 : 4);
    uint8_t op = *p++;
    int reg; op_t o;

    if (op < 0x40 && (op & 7) < 6) {                       /* 00-3f ALU block */
        int opn = op >> 3, form = op & 7, wb, ww = (form & 1) ? w : 1;
        if (form < 4) {
            MODRM(0); op_t r = R(reg);
            const op_t *dst = (form & 2) ? &r : &o, *src = (form & 2) ? &o : &r;
            uint64_t v = alu(opn, rd(dst, ww), rd(src, ww), ww, &wb);
            if (wb) wr(dst, ww, v);
        } else {
            uint64_t imm;
            if (form == 4) imm = *p++; else { int32_t s; if (w == 2) { int16_t h; memcpy(&h, p, 2); p += 2; s = h; } else { memcpy(&s, p, 4); p += 4; } imm = (uint64_t)(int64_t)s; }
            op_t a = R(0); int keep = g_rexp; g_rexp = 1;   /* al, not ah */
            uint64_t v = alu(opn, rd(&a, ww), imm, ww, &wb);
            if (wb) wr(&a, ww, v);
            g_rexp = keep;
        }
        return NEXT;
    }
    if (op >= 0x50 && op <= 0x57) { int r = (op - 0x50) | ((rex & 1) << 3); uint64_t v = *REG[r]; rsp -= 8; memcpy(MEM(rsp), &v, 8); return NEXT; }
    if (op >= 0x58 && op <= 0x5f) { int r = (op - 0x58) | ((rex & 1) << 3); uint64_t v; memcpy(&v, MEM(rsp), 8); rsp += 8; *REG[r] = v; return NEXT; }
    if (op >= 0x70 && op <= 0x7f) { int8_t d = (int8_t)*p++; return jcc(op & 0xf) ? NEXT + (uint64_t)(int64_t)d : NEXT; }
    if (op >= 0xb0 && op <= 0xb7) { op_t r = R((op - 0xb0) | ((rex & 1) << 3)); wr(&r, 1, *p++); return NEXT; }
    if (op >= 0xb8 && op <= 0xbf) { int r = (op - 0xb8) | ((rex & 1) << 3); uint64_t v = 0;
        if (rex & 8) { memcpy(&v, p, 8); p += 8; *REG[r] = v; }
        else if (op66) { memcpy(&v, p, 2); p += 2; op_t d = R(r); wr(&d, 2, v); }
        else { memcpy(&v, p, 4); p += 4; *REG[r] = v & 0xffffffffu; }
        return NEXT; }
    if (op >= 0x91 && op <= 0x97) { op_t a = R((op & 7) | ((rex & 1) << 3)), b = R(0); uint64_t va = rd(&a, w), vb = rd(&b, w); wr(&a, w, vb); wr(&b, w, va); return NEXT; }

    switch (op) {
    case 0x90: return NEXT;
    case 0xa4: case 0xa5: case 0xaa: case 0xab: case 0xa6: case 0xa7: case 0xae: case 0xaf: {
        if (df) die(pc, "string op with DF=1");
        int ew = (op & 1) ? w : 1; int rep = opf3 || opf2;
        for (;;) {
            if (rep && rcx == 0) break;
            if (op == 0xaa || op == 0xab) { uint64_t v = rax; memcpy(MEM(rdi), &v, (size_t)ew); rdi += (uint64_t)ew; }
            else if (op == 0xa4 || op == 0xa5) { memmove(MEM(rdi), MEM(rsi), (size_t)ew); rdi += (uint64_t)ew; rsi += (uint64_t)ew; }
            else if (op == 0xa6 || op == 0xa7) { uint64_t a = 0, b = 0; memcpy(&a, MEM(rsi), (size_t)ew); memcpy(&b, MEM(rdi), (size_t)ew); fl_sub(a, b, 0, ew); rsi += (uint64_t)ew; rdi += (uint64_t)ew; }
            else { uint64_t b = 0; memcpy(&b, MEM(rdi), (size_t)ew); fl_sub(rax, b, 0, ew); rdi += (uint64_t)ew; }
            if (!rep) break;
            rcx--;
            if ((op == 0xa6 || op == 0xa7 || op == 0xae || op == 0xaf) && ((opf3 && !zf) || (opf2 && zf))) break;
        }
        return NEXT; }
    case 0x68: { int32_t v; memcpy(&v, p, 4); p += 4; uint64_t s = (uint64_t)(int64_t)v; rsp -= 8; memcpy(MEM(rsp), &s, 8); return NEXT; }
    case 0x6a: { int8_t v = (int8_t)*p++; uint64_t s = (uint64_t)(int64_t)v; rsp -= 8; memcpy(MEM(rsp), &s, 8); return NEXT; }
    case 0x88: case 0x89: { MODRM(0); op_t s = R(reg); int ww = op == 0x88 ? 1 : w; wr(&o, ww, rd(&s, ww)); return NEXT; }
    case 0x8a: case 0x8b: { MODRM(0); op_t d = R(reg); int ww = op == 0x8a ? 1 : w; wr(&d, ww, rd(&o, ww)); return NEXT; }
    case 0x8d: { int keep = seg_fs; seg_fs = 0; MODRM(0); seg_fs = keep; if (!o.is_mem) die(pc, "lea reg"); op_t d = R(reg); wr(&d, w, o.addr); return NEXT; }
    case 0x8f: { MODRM(0); if ((reg & 7) != 0) die(pc, "8f grp"); uint64_t v; memcpy(&v, MEM(rsp), 8); rsp += 8; wr(&o, 8, v); return NEXT; }
    case 0xc6: case 0xc7: { int iw = op == 0xc6 ? 1 : (w == 2 ? 2 : 4); MODRM(iw); if ((reg & 7) != 0) die(pc, "c6/c7 grp");
        uint64_t v = 0; memcpy(&v, p, (size_t)iw); p += iw;
        if (op == 0xc6) wr(&o, 1, v); else wr(&o, w, (uint64_t)sext(v, iw)); return NEXT; }
    case 0x80: case 0x81: case 0x83: { int ww = op == 0x80 ? 1 : w; int iw = op == 0x81 ? (w == 2 ? 2 : 4) : 1; MODRM(iw);
        uint64_t v = 0; memcpy(&v, p, (size_t)iw); p += iw; v = (uint64_t)sext(v, iw);
        int wb; uint64_t r = alu(reg & 7, rd(&o, ww), v, ww, &wb); if (wb) wr(&o, ww, r); return NEXT; }
    case 0x84: case 0x85: { MODRM(0); op_t s = R(reg); int ww = op == 0x84 ? 1 : w; fl_logic(rd(&o, ww) & rd(&s, ww), ww); return NEXT; }
    case 0x86: case 0x87: { int ww = op == 0x86 ? 1 : w; MODRM(0); op_t r2 = R(reg); uint64_t va = rd(&o, ww), vb = rd(&r2, ww); wr(&o, ww, vb); wr(&r2, ww, va); return NEXT; }
    case 0xa8: { uint8_t v = *p++; fl_logic((rax & v) & 0xff, 1); return NEXT; }
    case 0xa9: { uint64_t v = 0; int iw = w == 2 ? 2 : 4; memcpy(&v, p, (size_t)iw); p += iw; fl_logic(rax & (uint64_t)sext(v, iw), w); return NEXT; }
    case 0x98: if (w == 8) rax = (uint64_t)(int64_t)(int32_t)rax; else if (w == 4) rax = (uint32_t)(int32_t)(int16_t)rax;
        else rax = (rax & ~0xffffull) | (uint16_t)(int16_t)(int8_t)rax; return NEXT;
    case 0x99: if (w == 8) rdx = ((int64_t)rax < 0) ? ~0ull : 0; else if (w == 4) rdx = ((int32_t)rax < 0) ? 0xffffffffu : 0;
        else rdx = (rdx & ~0xffffull) | (((int16_t)rax < 0) ? 0xffff : 0); return NEXT;
    case 0xf6: case 0xf7: { int ww = op == 0xf6 ? 1 : w; int sub; { uint8_t m = *p; sub = (m >> 3) & 7; }
        int iw = (sub == 0 || sub == 1) ? (ww == 1 ? 1 : (ww == 2 ? 2 : 4)) : 0; MODRM(iw); (void)reg;
        switch (sub) {
        case 0: case 1: { uint64_t v = 0; memcpy(&v, p, (size_t)iw); p += iw; fl_logic(rd(&o, ww) & (uint64_t)sext(v, iw), ww); return NEXT; }
        case 2: wr(&o, ww, ~rd(&o, ww)); return NEXT;
        case 3: { uint64_t a = rd(&o, ww); wr(&o, ww, fl_sub(0, a, 0, ww)); return NEXT; }
        default: {
            if (ww == 1 || ww == 2) die(pc, "mul/div 8/16-bit");
            uint64_t m = rd(&o, ww); int sg = (sub == 5 || sub == 7);
            if (sub <= 5) {
                if (ww == 8) { unsigned __int128 r = sg ? (unsigned __int128)((__int128)(int64_t)rax * (int64_t)m) : (unsigned __int128)rax * m;
                    rax = (uint64_t)r; rdx = (uint64_t)(r >> 64);
                    cf = of = sg ? (uint8_t)((__int128)(int64_t)rax != (__int128)r) : (uint8_t)(rdx != 0); }
                else { uint64_t r = sg ? (uint64_t)((int64_t)(int32_t)rax * (int64_t)(int32_t)m) : (uint64_t)(uint32_t)rax * (uint32_t)m;
                    rax = (uint32_t)r; rdx = (uint32_t)(r >> 32);
                    cf = of = sg ? (uint8_t)((int64_t)(int32_t)rax != (int64_t)r) : (uint8_t)(rdx != 0); }
            } else {
                if (ww == 8) { if (!m) die(pc, "div by 0");
                    if (sg) { __int128 n = (__int128)(((unsigned __int128)rdx << 64) | rax); int64_t d = (int64_t)m; rax = (uint64_t)(int64_t)(n / d); rdx = (uint64_t)(int64_t)(n % d); }
                    else { unsigned __int128 n = ((unsigned __int128)rdx << 64) | rax; rax = (uint64_t)(n / m); rdx = (uint64_t)(n % m); } }
                else { if (!(uint32_t)m) die(pc, "div by 0");
                    if (sg) { int64_t n = (int64_t)(((uint64_t)(uint32_t)rdx << 32) | (uint32_t)rax); int32_t d = (int32_t)m; rax = (uint32_t)(int32_t)(n / d); rdx = (uint32_t)(int32_t)(n % d); }
                    else { uint64_t n = ((uint64_t)(uint32_t)rdx << 32) | (uint32_t)rax; rax = (uint32_t)(n / (uint32_t)m); rdx = (uint32_t)(n % (uint32_t)m); } }
            }
            return NEXT; } } }
    case 0x63: { MODRM(0); op_t d = R(reg); uint64_t v = rd(&o, 4); if (rex & 8) *REG[reg] = (uint64_t)(int64_t)(int32_t)v; else wr(&d, 4, v); return NEXT; }
    case 0x69: case 0x6b: { int iw = op == 0x6b ? 1 : (w == 2 ? 2 : 4); MODRM(iw); uint64_t iv = 0; memcpy(&iv, p, (size_t)iw); p += iw;
        int64_t im = sext(iv, iw), a = sext(rd(&o, w), w); __int128 r = (__int128)a * im; uint64_t lo = (uint64_t)r;
        op_t d = R(reg); wr(&d, w, lo); cf = of = (uint8_t)((__int128)sext(lo, w) != r); return NEXT; }
    case 0xfe: { MODRM(0); uint64_t a = rd(&o, 1); uint8_t oc = cf;
        if ((reg & 7) == 0) wr(&o, 1, fl_add(a, 1, 0, 1)); else if ((reg & 7) == 1) wr(&o, 1, fl_sub(a, 1, 0, 1)); else die(pc, "fe grp");
        cf = oc; return NEXT; }
    case 0xff: { MODRM(0);
        switch (reg & 7) {
        case 0: case 1: { uint64_t a = rd(&o, w); uint8_t oc = cf; wr(&o, w, (reg & 7) ? fl_sub(a, 1, 0, w) : fl_add(a, 1, 0, w)); cf = oc; return NEXT; }
        case 2: { uint64_t t = rd(&o, 8); rsp -= 8; uint64_t n = NEXT; memcpy(MEM(rsp), &n, 8); return t; }
        case 4: return rd(&o, 8);
        case 6: { uint64_t t = rd(&o, 8); rsp -= 8; memcpy(MEM(rsp), &t, 8); return NEXT; }
        default: die(pc, "ff grp"); } }
    case 0xe8: { int32_t d; memcpy(&d, p, 4); p += 4; uint64_t t = NEXT + (uint64_t)(int64_t)d, n = NEXT; rsp -= 8; memcpy(MEM(rsp), &n, 8); return t; }
    case 0xe9: { int32_t d; memcpy(&d, p, 4); p += 4; return NEXT + (uint64_t)(int64_t)d; }
    case 0xeb: { int8_t d = (int8_t)*p++; return NEXT + (uint64_t)(int64_t)d; }
    case 0xc3: { uint64_t t; memcpy(&t, MEM(rsp), 8); rsp += 8; return t; }
    case 0xc2: { uint16_t im; memcpy(&im, p, 2); uint64_t t; memcpy(&t, MEM(rsp), 8); rsp += 8 + im; return t; }
    case 0xc9: rsp = rbp; memcpy(&rbp, MEM(rsp), 8); rsp += 8; return NEXT;
    case 0xc0: case 0xc1: case 0xd0: case 0xd1: case 0xd2: case 0xd3: {
        int ww = (op & 1) ? w : 1; MODRM((op == 0xc0 || op == 0xc1) ? 1 : 0);
        int cnt = (op <= 0xc1) ? *p++ : (op <= 0xd1 ? 1 : (int)(rcx & 0xff));
        cnt &= (ww == 8) ? 63 : 31;
        if (!cnt) return NEXT;
        uint64_t m = wmask(ww), a = rd(&o, ww) & m, r = a; int bits = ww * 8;
        switch (reg & 7) {
        case 0: { int c = cnt % bits; r = c ? ((a << c) | (a >> (bits - c))) & m : a; cf = (uint8_t)(r & 1); if (cnt == 1) of = (uint8_t)(((r >> (bits - 1)) ^ cf) & 1); wr(&o, ww, r); return NEXT; }
        case 1: { int c = cnt % bits; r = c ? ((a >> c) | (a << (bits - c))) & m : a; cf = (uint8_t)((r >> (bits - 1)) & 1); if (cnt == 1) of = (uint8_t)(((r >> (bits - 1)) ^ (r >> (bits - 2))) & 1); wr(&o, ww, r); return NEXT; }
        case 4: case 6: r = cnt < 64 ? (a << cnt) & m : 0; cf = (uint8_t)(cnt <= bits ? (a >> (bits - cnt)) & 1 : 0); of = (uint8_t)(((r >> (bits - 1)) & 1) ^ cf); break;
        case 5: r = a >> cnt; cf = (uint8_t)((a >> (cnt - 1)) & 1); of = (uint8_t)((a >> (bits - 1)) & 1); break;
        case 7: { int64_t sa = sext(a, ww); r = (uint64_t)(sa >> (cnt > 63 ? 63 : cnt)) & m; cf = (uint8_t)((sa >> (cnt - 1)) & 1); of = 0; break; }
        default: die(pc, "rcl/rcr");
        }
        set_szp(r, ww); wr(&o, ww, r); return NEXT; }
    case 0xf4: die(pc, "hlt");
    case 0xcc: die(pc, "int3");
    case 0x0f: break;
    default: die(pc, "opcode");
    }

    /* ---- 0f escape ---- */
    uint8_t op2 = *p++;
    if (op2 >= 0x80 && op2 <= 0x8f) { int32_t d; memcpy(&d, p, 4); p += 4; return jcc(op2 & 0xf) ? NEXT + (uint64_t)(int64_t)d : NEXT; }
    if (op2 >= 0x40 && op2 <= 0x4f) { MODRM(0); uint64_t v = rd(&o, w); op_t d = R(reg);
        if (jcc(op2 & 0xf)) wr(&d, w, v); else if (w == 4) wr(&d, 4, rd(&d, 4)); return NEXT; }
    if (op2 >= 0x90 && op2 <= 0x9f) { MODRM(0); wr(&o, 1, (uint64_t)jcc(op2 & 0xf)); return NEXT; }
    if (op2 >= 0xc8 && op2 <= 0xcf) { int r = (op2 - 0xc8) | ((rex & 1) << 3);
        if (rex & 8) *REG[r] = __builtin_bswap64(*REG[r]); else *REG[r] = __builtin_bswap32((uint32_t)*REG[r]); return NEXT; }
    switch (op2) {
    case 0x1e: if (opf3 && *p == 0xfa) { p++; return NEXT; } die(pc, "0f 1e");          /* endbr64 */
    case 0x1f: MODRM(0); return NEXT;                                                    /* nop r/m */
    case 0x0b: die(pc, "ud2");
    case 0xa2: die(pc, "cpuid");
    case 0xb6: case 0xb7: case 0xbe: case 0xbf: { MODRM(0); int sw = (op2 & 1) ? 2 : 1; uint64_t v = rd(&o, sw);
        if (op2 >= 0xbe) v = (uint64_t)sext(v, sw);
        op_t d = R(reg); wr(&d, w, v); return NEXT; }                                   /* L17: 32-bit dest zero-extends */
    case 0xaf: { MODRM(0); op_t d = R(reg); int64_t a = sext(rd(&d, w), w), b = sext(rd(&o, w), w);
        __int128 r = (__int128)a * b; uint64_t lo = (uint64_t)r; wr(&d, w, lo); cf = of = (uint8_t)((__int128)sext(lo, w) != r); return NEXT; }
    case 0xa3: { MODRM(0); op_t s = R(reg); uint64_t bit = rd(&s, w) & (uint64_t)(w * 8 - 1);
        if (o.is_mem) die(pc, "bt mem,reg"); cf = (uint8_t)((rd(&o, w) >> bit) & 1); return NEXT; }
    case 0xba: { MODRM(1); uint8_t im = *p++; if ((reg & 7) != 4) die(pc, "bts/btr/btc imm");
        cf = (uint8_t)((rd(&o, w) >> (im & (w * 8 - 1))) & 1); return NEXT; }
    case 0xbc: case 0xbd: { if (opf3) die(pc, "lzcnt/tzcnt"); MODRM(0); uint64_t v = rd(&o, w);
        if (!v) zf = 1; else { zf = 0; op_t d = R(reg); wr(&d, w, (op2 == 0xbd) ? (uint64_t)(63 - __builtin_clzll(v)) : (uint64_t)__builtin_ctzll(v)); }
        return NEXT; }
    case 0xa4: case 0xa5: case 0xac: case 0xad: { MODRM((op2 & 1) ? 0 : 1); int c = (op2 & 1) ? (int)(rcx & 0xff) : *p++; c &= (w == 8) ? 63 : 31;
        if (!c) return NEXT; op_t s = R(reg); uint64_t m = wmask(w), a = rd(&o, w), b = rd(&s, w), r; int bits = w * 8;
        if (op2 <= 0xa5) { r = ((a << c) | (b >> (bits - c))) & m; cf = (uint8_t)((a >> (bits - c)) & 1); }
        else { r = ((a >> c) | (b << (bits - c))) & m; cf = (uint8_t)((a >> (c - 1)) & 1); }
        of = (uint8_t)(((r ^ a) >> (bits - 1)) & 1); set_szp(r, w); wr(&o, w, r); return NEXT; }
    default: break;
    }

    /* ---- SSE ---- */
    if (op2 == 0x10 || op2 == 0x11) {
        MODRM(0);
        if (opf3 || opf2) {                                   /* movss / movsd */
            int n = opf3 ? 4 : 8;
            if (op2 == 0x10) { if (o.is_mem) { memset(XMM[reg], 0, 16); memcpy(XMM[reg], MEM(o.addr), (size_t)n); } else memcpy(XMM[reg], XMM[o.reg], (size_t)n); }
            else { if (o.is_mem) memcpy(MEM(o.addr), XMM[reg], (size_t)n); else memcpy(XMM[o.reg], XMM[reg], (size_t)n); }
        } else {                                              /* movups / movupd */
            if (op2 == 0x10) xmm_ld(XMM[reg], &o, 16); else { if (o.is_mem) memcpy(MEM(o.addr), XMM[reg], 16); else memcpy(XMM[o.reg], XMM[reg], 16); }
        }
        return NEXT; }
    if (op2 == 0x28 || op2 == 0x29 || ((op66 || opf3) && (op2 == 0x6f || op2 == 0x7f))) {   /* movaps/apd/dqa/dqu */
        MODRM(0);
        if (op2 == 0x28 || op2 == 0x6f) xmm_ld(XMM[reg], &o, 16);
        else { if (o.is_mem) memcpy(MEM(o.addr), XMM[reg], 16); else memcpy(XMM[o.reg], XMM[reg], 16); }
        return NEXT; }
    if (op2 == 0x2e || op2 == 0x2f) {                         /* (u)comiss / (u)comisd */
        MODRM(0); uint8_t sb[8];
        if (op66) { double a, b; xmm_ld(sb, &o, 8); memcpy(&a, XMM[reg], 8); memcpy(&b, sb, 8); set_ucomi(a, b); }
        else { float a, b; xmm_ld(sb, &o, 4); memcpy(&a, XMM[reg], 4); memcpy(&b, sb, 4); set_ucomi(a, b); }
        return NEXT; }
    if ((opf3 || opf2) && (op2 == 0x2a || op2 == 0x2c || op2 == 0x2d || op2 == 0x51 || op2 == 0x58 || op2 == 0x59 ||
                           op2 == 0x5a || op2 == 0x5c || op2 == 0x5d || op2 == 0x5e || op2 == 0x5f)) {   /* scalar fp */
        MODRM(0); int dbl = opf2;
        if (op2 == 0x2a) { int64_t iv = (rex & 8) ? (int64_t)rd(&o, 8) : (int64_t)(int32_t)rd(&o, 4);
            if (dbl) { double d = (double)iv; memcpy(XMM[reg], &d, 8); } else { float f = (float)iv; memcpy(XMM[reg], &f, 4); }
            return NEXT; }
        uint8_t sb[16]; xmm_ld(sb, &o, dbl ? 8 : 4);
        if (op2 == 0x2c || op2 == 0x2d) { double v; if (dbl) memcpy(&v, sb, 8); else { float f; memcpy(&f, sb, 4); v = f; }
            v = (op2 == 0x2d) ? nearbyint(v) : trunc(v);
            int64_t r; if (rex & 8) r = (v >= -9.223372036854775808e18 && v < 9.223372036854775808e18) ? (int64_t)v : INT64_MIN;
            else r = (v >= -2147483648.0 && v < 2147483648.0) ? (int64_t)(int32_t)v : (int64_t)(uint32_t)INT32_MIN;
            op_t d = R(reg); wr(&d, (rex & 8) ? 8 : 4, (uint64_t)r); return NEXT; }
        if (op2 == 0x5a) { if (dbl) { double v; memcpy(&v, sb, 8); float f = (float)v; memcpy(XMM[reg], &f, 4); }
            else { float f; memcpy(&f, sb, 4); double v = f; memcpy(XMM[reg], &v, 8); } return NEXT; }
        if (dbl) { double a, b, r; memcpy(&a, XMM[reg], 8); memcpy(&b, sb, 8);
            switch (op2) { case 0x58: r = a + b; break; case 0x59: r = a * b; break; case 0x5c: r = a - b; break; case 0x5e: r = a / b; break;
                case 0x5d: r = (a < b) ? a : b; break; case 0x5f: r = (a > b) ? a : b; break; default: r = sqrt(b); }
            memcpy(XMM[reg], &r, 8); }
        else { float a, b, r; memcpy(&a, XMM[reg], 4); memcpy(&b, sb, 4);
            switch (op2) { case 0x58: r = a + b; break; case 0x59: r = a * b; break; case 0x5c: r = a - b; break; case 0x5e: r = a / b; break;
                case 0x5d: r = (a < b) ? a : b; break; case 0x5f: r = (a > b) ? a : b; break; default: r = sqrtf(b); }
            memcpy(XMM[reg], &r, 4); }
        return NEXT; }
    if (!opf3 && !opf2 && (op2 == 0x14 || op2 == 0x15 || (op2 >= 0x51 && op2 <= 0x5f && op2 != 0x52 && op2 != 0x53 && op2 != 0x5a))) {  /* packed fp */
        MODRM(0); uint8_t sv[16], dv[16], rv[16]; memcpy(dv, XMM[reg], 16); xmm_ld(sv, &o, 16);
        if (op2 >= 0x54 && op2 <= 0x57) { for (int i = 0; i < 16; i++) rv[i] = op2 == 0x54 ? (uint8_t)(dv[i] & sv[i]) : op2 == 0x55 ? (uint8_t)(~dv[i] & sv[i]) : op2 == 0x56 ? (uint8_t)(dv[i] | sv[i]) : (uint8_t)(dv[i] ^ sv[i]); }
        else if (op2 == 0x14 || op2 == 0x15) { int hi = op2 == 0x15 ? 1 : 0;
            if (op66) { memcpy(rv, dv + 8 * hi, 8); memcpy(rv + 8, sv + 8 * hi, 8); }
            else { memcpy(rv, dv + 8 * hi, 4); memcpy(rv + 4, sv + 8 * hi, 4); memcpy(rv + 8, dv + 8 * hi + 4, 4); memcpy(rv + 12, sv + 8 * hi + 4, 4); } }
        else if (op2 == 0x5b) { if (op66) { for (int i = 0; i < 4; i++) { float f; memcpy(&f, sv + 4 * i, 4); double v = nearbyint((double)f);
                    int32_t r = (v >= -2147483648.0 && v < 2147483648.0) ? (int32_t)v : INT32_MIN; memcpy(rv + 4 * i, &r, 4); } }
            else for (int i = 0; i < 4; i++) { int32_t v; memcpy(&v, sv + 4 * i, 4); float f = (float)v; memcpy(rv + 4 * i, &f, 4); } }
        else if (op66) { for (int i = 0; i < 2; i++) { double a, b, r; memcpy(&a, dv + 8 * i, 8); memcpy(&b, sv + 8 * i, 8);
                switch (op2) { case 0x58: r = a + b; break; case 0x59: r = a * b; break; case 0x5c: r = a - b; break; case 0x5e: r = a / b; break;
                    case 0x5d: r = (a < b) ? a : b; break; case 0x5f: r = (a > b) ? a : b; break; case 0x51: r = sqrt(b); break; default: die(pc, "packed pd op"); }
                memcpy(rv + 8 * i, &r, 8); } }
        else { for (int i = 0; i < 4; i++) { float a, b, r; memcpy(&a, dv + 4 * i, 4); memcpy(&b, sv + 4 * i, 4);
                switch (op2) { case 0x58: r = a + b; break; case 0x59: r = a * b; break; case 0x5c: r = a - b; break; case 0x5e: r = a / b; break;
                    case 0x5d: r = (a < b) ? a : b; break; case 0x5f: r = (a > b) ? a : b; break; case 0x51: r = sqrtf(b); break; default: die(pc, "packed ps op"); }
                memcpy(rv + 4 * i, &r, 4); } }
        memcpy(XMM[reg], rv, 16); return NEXT; }
    if (op2 == 0x5b && opf3) { MODRM(0); uint8_t sv[16]; xmm_ld(sv, &o, 16);         /* cvttps2dq */
        for (int i = 0; i < 4; i++) { float f; memcpy(&f, sv + 4 * i, 4); double v = trunc((double)f);
            int32_t r = (v >= -2147483648.0 && v < 2147483648.0) ? (int32_t)v : INT32_MIN; memcpy(XMM[reg] + 4 * i, &r, 4); }
        return NEXT; }
    if (op2 == 0xc6) { MODRM(1); uint8_t im = *p++; uint8_t sv[16], dv[16]; memcpy(dv, XMM[reg], 16); xmm_ld(sv, &o, 16);
        if (op66) { memcpy(XMM[reg], dv + ((im & 1) ? 8 : 0), 8); memcpy(XMM[reg] + 8, sv + ((im & 2) ? 8 : 0), 8); }
        else { memcpy(XMM[reg], dv + 4 * (im & 3), 4); memcpy(XMM[reg] + 4, dv + 4 * ((im >> 2) & 3), 4);
               memcpy(XMM[reg] + 8, sv + 4 * ((im >> 4) & 3), 4); memcpy(XMM[reg] + 12, sv + 4 * ((im >> 6) & 3), 4); }
        return NEXT; }
    if (op2 == 0x7e && opf3) { MODRM(0); uint8_t t[8]; xmm_ld(t, &o, 8); memset(XMM[reg], 0, 16); memcpy(XMM[reg], t, 8); return NEXT; }  /* movq x, x/m64 */
    if (op2 == 0xd6 && op66) { MODRM(0); if (o.is_mem) memcpy(MEM(o.addr), XMM[reg], 8); else { memset(XMM[o.reg], 0, 16); memcpy(XMM[o.reg], XMM[reg], 8); } return NEXT; }
    if (op2 == 0x6e && op66) { MODRM(0); int ww = (rex & 8) ? 8 : 4; uint64_t v = rd(&o, ww); memset(XMM[reg], 0, 16); memcpy(XMM[reg], &v, (size_t)ww); return NEXT; }
    if (op2 == 0x7e && op66) { MODRM(0); int ww = (rex & 8) ? 8 : 4; uint64_t v = 0; memcpy(&v, XMM[reg], (size_t)ww); wr(&o, ww, v); return NEXT; }
    if (op2 == 0xd7 && op66) { MODRM(0); uint32_t m = 0; for (int i = 0; i < 16; i++) m |= (uint32_t)(XMM[o.reg][i] >> 7) << i; op_t d = R(reg); wr(&d, 4, m); return NEXT; }
    if ((op2 == 0x16 || op2 == 0x17 || op2 == 0x12 || op2 == 0x13) && ((p[0] >> 6) != 3)) {   /* movhps/movlps/movhpd/movlpd m64 */
        MODRM(0); int off = (op2 == 0x16 || op2 == 0x17) ? 8 : 0;
        if (op2 == 0x16 || op2 == 0x12) memcpy(XMM[reg] + off, MEM(o.addr), 8); else memcpy(MEM(o.addr), XMM[reg] + off, 8);
        return NEXT; }
    if (op66 && (op2 == 0x71 || op2 == 0x72 || op2 == 0x73)) {                            /* SSE2 shift by imm */
        MODRM(1); uint8_t im = *p++; uint8_t *x = XMM[o.reg]; int sub = reg & 7;
        if (op2 == 0x73 && (sub == 3 || sub == 7)) { uint8_t t[16] = {0}; int n = im > 16 ? 16 : im;
            if (sub == 3) memcpy(t, x + n, (size_t)(16 - n)); else memcpy(t + n, x, (size_t)(16 - n)); memcpy(x, t, 16); return NEXT; }
        int es = op2 == 0x71 ? 2 : (op2 == 0x72 ? 4 : 8);
        for (int i = 0; i < 16 / es; i++) { uint64_t v = 0; memcpy(&v, x + es * i, (size_t)es);
            if (sub == 2) v = im >= es * 8 ? 0 : v >> im; else if (sub == 6) v = im >= es * 8 ? 0 : (v << im) & wmask(es);
            else if (sub == 4 && es != 8) v = (uint64_t)(sext(v, es) >> (im >= es * 8 ? es * 8 - 1 : im)) & wmask(es); else die(pc, "sse2 shift grp");
            memcpy(x + es * i, &v, (size_t)es); }
        return NEXT; }
    if (op66 && (op2 == 0x60 || op2 == 0x61 || op2 == 0x62 || op2 == 0x68 || op2 == 0x69 || op2 == 0x6a || op2 == 0x6c || op2 == 0x6d ||
                 op2 == 0xef || op2 == 0xeb || op2 == 0xdb || op2 == 0xdf || op2 == 0xfe || op2 == 0xd4 || op2 == 0xfa || op2 == 0xfb ||
                 op2 == 0xfc || op2 == 0xfd || op2 == 0xf8 || op2 == 0xf9 || op2 == 0x74 || op2 == 0x75 || op2 == 0x76 || op2 == 0x70)) {
        MODRM(op2 == 0x70 ? 1 : 0); uint8_t sv[16], dv[16], rv[16]; memcpy(dv, XMM[reg], 16); xmm_ld(sv, &o, 16);
        if (op2 == 0x70) { uint8_t im = *p++; for (int i = 0; i < 4; i++) memcpy(rv + 4 * i, sv + 4 * ((im >> (2 * i)) & 3), 4); }
        else if (op2 >= 0x60 && op2 <= 0x6d) { int hi = (op2 >= 0x68) ? 8 : 0; int es = (op2 == 0x60 || op2 == 0x68) ? 1 : (op2 == 0x61 || op2 == 0x69) ? 2 : (op2 == 0x62 || op2 == 0x6a) ? 4 : 8;
            if (op2 == 0x6c) hi = 0; if (op2 == 0x6d) hi = 8;
            for (int i = 0; i < 8 / es; i++) { memcpy(rv + 2 * es * i, dv + hi + es * i, (size_t)es); memcpy(rv + 2 * es * i + es, sv + hi + es * i, (size_t)es); } }
        else if (op2 == 0xef) for (int i = 0; i < 16; i++) rv[i] = dv[i] ^ sv[i];
        else if (op2 == 0xeb) for (int i = 0; i < 16; i++) rv[i] = dv[i] | sv[i];
        else if (op2 == 0xdb) for (int i = 0; i < 16; i++) rv[i] = dv[i] & sv[i];
        else if (op2 == 0xdf) for (int i = 0; i < 16; i++) rv[i] = (uint8_t)(~dv[i] & sv[i]);
        else if (op2 >= 0x74 && op2 <= 0x76) { int es = op2 == 0x74 ? 1 : op2 == 0x75 ? 2 : 4;
            for (int i = 0; i < 16 / es; i++) { int eq = !memcmp(dv + es * i, sv + es * i, (size_t)es); memset(rv + es * i, eq ? 0xff : 0, (size_t)es); } }
        else { int es = (op2 == 0xfc || op2 == 0xf8) ? 1 : (op2 == 0xfd || op2 == 0xf9) ? 2 : (op2 == 0xfe || op2 == 0xfa) ? 4 : 8; int sub = (op2 >= 0xf8 && op2 <= 0xfb);
            for (int i = 0; i < 16 / es; i++) { uint64_t x = 0, y = 0; memcpy(&x, dv + es * i, (size_t)es); memcpy(&y, sv + es * i, (size_t)es); x = sub ? x - y : x + y; memcpy(rv + es * i, &x, (size_t)es); } }
        memcpy(XMM[reg], rv, 16); return NEXT; }
    die(pc, "0f escape");
}

static int is_ret_at(uint64_t pc, int *imm16) {
    const uint8_t *b = MEM(pc);
    while (*b == 0xf3 || *b == 0xf2 || *b == 0x3e) b++;    /* rep ret / bnd ret */
    if (*b == 0xc3) { *imm16 = 0; return 1; }
    if (*b == 0xc2) { uint16_t im; memcpy(&im, b + 1, 2); *imm16 = im; return 1; }
    return 0;
}

uint64_t __x86_interp(uint64_t vma) {
    if (g_tr < 0) g_tr = cd_env_on("INTERP_TRACE");
    if (g_nforce < 0) force_init();
    uint64_t entry_rsp = rsp;
    if (g_tr) cd_log("I enter B+0x%llx entry_rsp=%llx", (unsigned long long)(vma - CD_B), (unsigned long long)entry_rsp);
    uint64_t pc = vma;
    for (;;) {
        if (!CD_IN_IMAGE(pc)) {        /* native target (adapter/shim passes through; library code -> thunk) */
            uint64_t nxt; memcpy(&nxt, MEM(rsp), 8);
            uint64_t (*f)(void) = (uint64_t (*)(void))__ij_resolve(pc);
            if (g_tr) cd_log("I native %llx nxt=%llx rsp=%llx", (unsigned long long)pc, (unsigned long long)nxt, (unsigned long long)rsp);
            uint64_t r = f();
            if (rsp > entry_rsp) return r;
            pc = nxt; continue;
        }
        void *f = (g_nforce && in_force(pc)) ? 0 : __ij_lookup(pc);
        if (f && f != (void *)__cd_interp_tramp) {
            uint64_t nxt; memcpy(&nxt, MEM(rsp), 8);
            if (g_tr) cd_log("I call B+0x%llx -> %p nxt=%llx rsp=%llx", (unsigned long long)(pc - CD_B), f, (unsigned long long)nxt, (unsigned long long)rsp);
            uint64_t r = ((uint64_t (*)(void))f)();
            if (rsp > entry_rsp) return r;
            pc = nxt; continue;
        }
        if (!CD_IN_TEXT(pc)) die(pc, "pc outside x86 text");
        int im;
        if (is_ret_at(pc, &im) && rsp >= entry_rsp) {
            uint64_t t; memcpy(&t, MEM(rsp), 8); rsp += 8 + (uint64_t)im;
            if (g_tr) cd_log("I exit at B+0x%llx popped=%llx rsp=%llx rax=%llx", (unsigned long long)(pc - CD_B), (unsigned long long)t, (unsigned long long)rsp, (unsigned long long)rax);
            return rax;
        }
        if (g_tr) cd_log("I step B+0x%llx rsp=%llx", (unsigned long long)(pc - CD_B), (unsigned long long)rsp);
        _asm_program_counter = pc;
        pc = step(pc);
    }
}
