/* resolver.c - indirect-transfer resolver for the four lifted images (from projects/chocolate-doom/src/resolver.c).
 *
 * __ij_resolve(addr) returns a lifted-convention entry for any address lifted code can call/jump to:
 *   1. exact hit in src/gen/ij_table.S (lifted defines of every image + PLT stub labels unknown_<stub>)
 *   2. IMPV(k) = DF_IMPV_BASE + 16k (native import k: GOT slots and function pointers) -> __df_impv_table[k]
 *   3. other address inside an executable segment of an image -> the x86 interpreter (L11/L12/L16)
 *   4. native lifted-convention entry (section cd_x86entry) -> passthrough
 *   5. NULL / x86 data -> fatal with the lifted pc
 *   6. any other native code pointer -> x86_native_thunk (R9)
 * RECOMP_IJTRACE=1 logs every resolve that is not a table hit.
 */
#include "df_rt.h"
#include <stdlib.h>

struct ij_ent { uint64_t vma; void *fn; };
extern const struct ij_ent __ij_table[] CD_HIDDEN;
extern const struct ij_ent __ij_table_end[] CD_HIDDEN;
extern void *const __df_impv_table[] CD_HIDDEN;
extern const char __start_cd_x86entry[] CD_HIDDEN;
extern const char __stop_cd_x86entry[] CD_HIDDEN;

uint64_t g_native_tgt CD_HIDDEN;
static __thread uint64_t g_interp_vma;
static int g_trace = -1;

int cd_is_x86entry(uint64_t a) {
    return a >= (uint64_t)(uintptr_t)__start_cd_x86entry && a < (uint64_t)(uintptr_t)__stop_cd_x86entry;
}

static void *table_find(uint64_t v) {
    size_t lo = 0, hi = (size_t)(__ij_table_end - __ij_table);
    while (lo < hi) { size_t m = (lo + hi) / 2; if (__ij_table[m].vma < v) lo = m + 1; else hi = m; }
    if (lo < (size_t)(__ij_table_end - __ij_table) && __ij_table[lo].vma == v) return __ij_table[lo].fn;
    return 0;
}

void *__ij_lookup(uint64_t vma) {
    void *f = table_find(vma);
    if (f) return f;
    if (df_in_impv(vma) && (vma & 15) == 0) {
        void *e = __df_impv_table[(vma - df_impv_base) >> 4];
        if (!e) cd_fatal("call through a native DATA import (IMPV 0x%llx)", (unsigned long long)vma);
        return e;
    }
    return 0;
}

CD_X86ENTRY uint64_t __cd_interp_tramp(void) { uint64_t v = g_interp_vma; return __x86_interp(v); }

void *__ij_resolve(uint64_t vma) {
    void *f = __ij_lookup(vma);
    if (f) return f;
    if (g_trace < 0) g_trace = cd_env_on("RECOMP_IJTRACE");
    if (df_in_text(vma)) {
        if (g_trace) { uint64_t o; const char *n = df_addr_name(vma, &o);
                       cd_log("ij_resolve: no lifted entry for %s+0x%llx, interpreting (last lifted pc 0x%llx)",
                              n, (unsigned long long)o, (unsigned long long)_asm_program_counter); }
        g_interp_vma = vma;
        return (void *)__cd_interp_tramp;
    }
    if (cd_is_x86entry(vma)) return (void *)(uintptr_t)vma;
    if (vma == 0) cd_fatal("indirect call/jmp to NULL from lifted pc 0x%llx", (unsigned long long)_asm_program_counter);
    if (df_image_of(vma) >= 0 || df_in_impv(vma))
        cd_fatal("indirect transfer into x86 non-code address 0x%llx (lifted pc 0x%llx)",
                 (unsigned long long)vma, (unsigned long long)_asm_program_counter);
    if (g_trace) cd_log("ij_resolve: native pointer 0x%llx -> x86_native_thunk", (unsigned long long)vma);
    g_native_tgt = vma;
    return (void *)x86_native_thunk;
}

uint64_t __ij_resolve_call(uint64_t vma) { uint64_t (*f)(void) = (uint64_t (*)(void))__ij_resolve(vma); return f(); }
