/* df_rt.h - shared declarations of the Dwarf Fortress recompilation runtime (aarch64 Linux glibc; bionic later).
 * Derived from projects/chocolate-doom/src/cd_rt.h (single PIE image) for FOUR lifted x86 images (CONVENTIONS.md 1):
 *   dwarfort at its ET_EXEC VMAs (B=0), libg_src_lib.so @0x2000000000, libstdc++ @0x2100000000, libgcc_s @0x2200000000.
 * scripts/gen_link.py pre-links them (relocations baked into build/run/img_<n>.bin); the runtime maps the blobs,
 * applies the few native fixups (stdio FILE*, __libc_single_threaded), and runs the init arrays.
 *
 * Execution model (unchanged from Chocolate Doom):
 *  - Lifted functions are `uint64_t f(void)`; arguments/results in the register globals (globals.ll).
 *  - Emulated stack: caller pushes the x86 return address, callee pops it. Every native entry reachable from lifted
 *    code (PLT entries, IMPV entries, raw shims, x86_native_thunk, interpreter) pops exactly once.
 *  - Native functions are reached through IMPV(k) = DF_IMPV_BASE + 16*k (GOT slots, function pointers) or through a
 *    PLT stub label unknown_<stub> (direct calls); both go to the same adapter for import k.
 *  - TLS: x86 thread pointer TP = &__tls_arena[DF_TPOFF_ARENA] (pass_tls.py); static blocks below TP
 *    (dwarfort -0x128, libstdc++ -0x148); TP[0] = TP, TP[0x28] = canary. The arena is process-global and is swapped
 *    per thread at lifted-code-lock transitions (gil.c), like the callee-saved registers.
 */
#pragma once
#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include "gen/link_gen.h"

#define CD_RET_SENTINEL 0xCBCB0000CBCB0000ULL
#define CD_HIDDEN   __attribute__((visibility("hidden")))
#define CD_X86ENTRY __attribute__((section("cd_x86entry"), used, noinline, visibility("hidden")))

/* ---- image table (generated: src/gen/link_gen.c) ---- */
struct df_seg { uint64_t vaddr, memsz; uint32_t flags; };
struct df_image {
    const char *name;
    uint64_t B, lo, hi_file, hi_mem;      /* link VMAs; runtime address = B + v */
    int nsegs;
    struct df_seg segs[6];
    uint64_t relro_lo, relro_hi;
    uint64_t dt_init, dt_init_array; uint64_t dt_init_arraysz;
    uint64_t dt_fini, dt_fini_array; uint64_t dt_fini_arraysz;
    long tls_off; uint64_t tls_memsz; int tls_module;
};
extern const int df_nimages;
extern const struct df_image df_images[];
#define DF_FIX_DLSYM 1
#define DF_FIX_COPY  2
struct df_fixup { int image; uint64_t addr; int kind; const char *sym; long addend; uint64_t size; };
extern const unsigned df_fixups_n;
extern const struct df_fixup df_fixups[];
extern const long df_static_tls_size;
extern const uint64_t df_impv_base;
extern const int df_import_n;
extern const char *const df_import_names[];
extern const unsigned char df_import_is_func[];
extern void *__cd_import_ptrs[];

int df_image_of(uint64_t a);              /* index of the image whose [B+lo, B+hi_mem) contains a, or -1 */
int df_in_text(uint64_t a);               /* inside an executable PT_LOAD of some image */
int df_in_impv(uint64_t a);               /* DF_IMPV_BASE <= a < DF_IMPV_BASE + 16*N */
const char *df_addr_name(uint64_t a, uint64_t *off);   /* "image" + offset for logs */

/* ---- register bank (src/globals.ll) ---- */
extern uint64_t rax, rbx, rcx, rdx, rsi, rdi, rsp, rbp;
extern uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
extern uint8_t cf, af, pf, az, zf, sf, of, df, tf;
extern uint8_t xmm0[16], xmm1[16], xmm2[16], xmm3[16], xmm4[16], xmm5[16], xmm6[16], xmm7[16];
extern uint8_t xmm8[16], xmm9[16], xmm10[16], xmm11[16], xmm12[16], xmm13[16], xmm14[16], xmm15[16];
extern unsigned char __tls_arena[65536];
extern volatile uint64_t _asm_program_counter;
#define DF_TP ((uint64_t)(uintptr_t)&__tls_arena[DF_TPOFF_ARENA])

/* ---- loader (loader.c) ---- */
int  cd_image_load(void);
int  cd_image_loaded(void);

/* ---- imports (imports.c) ---- */
void cd_imports_init(void);
void *cd_dlsym(const char *name);

/* ---- resolver (resolver.c + generated ij_table.S) ---- */
void *__ij_resolve(uint64_t vma);
void *__ij_lookup(uint64_t vma);
uint64_t __ij_resolve_call(uint64_t vma);
int  cd_is_x86entry(uint64_t addr);
extern uint64_t g_native_tgt;
uint64_t x86_native_thunk(void);
uint64_t __cd_interp_tramp(void);
uint64_t __x86_interp(uint64_t vma);

/* ---- start / estack (start.c) ---- */
#define CD_ESTACK_SIZE (16u << 20)
extern uint64_t cd_estack_lo, cd_estack_hi;
void cd_runtime_init(void);
void df_tls_thread_init(unsigned char *arena);   /* TP self pointer + canary in a fresh per-thread copy */
uint64_t cd_x86_call(uint64_t vma);
uint64_t cd_x86_call3(uint64_t vma, uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t cd_x86_call4(uint64_t vma, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3);
int  cd_run_x86_start(int argc, char **argv, char **envp);
extern int cd_exit_without_destructors;
__attribute__((noreturn)) void cd_exit(int status);
void df_run_x86_atexit(void);

/* ---- lifted-code lock (gil.c) ---- */
void cd_gil_init_boot_thread(void);
void cd_gil_enter(void);
void cd_gil_leave(void);
int  cd_gil_held(void);

/* ---- debug (debug.c) ---- */
void cd_raw_write(const char *s, size_t n);
void cd_raw_str(const char *s);
void cd_raw_hex(const char *tag, uint64_t v);
void cd_install_fatal_handler(void);
void cd_dump_x86_state(const char *why);
__attribute__((noreturn)) void cd_fatal(const char *fmt, ...);
void cd_log(const char *fmt, ...);
int  cd_env_on(const char *name);
