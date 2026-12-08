/* x86raw.c - lifted-convention ("raw") entries for DF imports whose x86 ABI cannot go through the generic adapter:
 * they read the register bank / estack directly while holding the lifted-code lock, pop the caller's return slot,
 * and return rax. Wired by scripts/gen_link.py (RAW set) to the PLT stub labels and IMPV entries.
 *   __tls_get_addr     tls_index {module, offset} -> TP + tls_off[module] + offset (static TLS, gen_link layout)
 *   __cxa_atexit / atexit  x86 destructor registry (start.c), run by exit in reverse order
 *   __cxa_thread_atexit_impl  thread_local destructors: recorded only for the boot thread's exit (not run per thread)
 *   __cxa_finalize     no-op (x86 __do_global_dtors_aux)
 *   _dl_find_object    -1 (libgcc_s unwinder: no FDE lookup -> a C++ throw terminates; skill R14, 03 s5)
 *   printf family with x86 variadic register state (x86va.c translation, R15)
 * __libc_start_main lives in start.c.
 */
#include "cd_rt.h"
#include "x86va.h"
#include <stdio.h>
#include <string.h>

#define POP_RET(v) do { rsp += 8; rax = (uint64_t)(v); return rax; } while (0)

CD_X86ENTRY uint64_t __x86raw___tls_get_addr(void) {
    const uint64_t *ti = (const uint64_t *)(uintptr_t)rdi;
    uint64_t mod = ti[0], off = ti[1];
    for (int i = 0; i < df_nimages; i++)
        if (df_images[i].tls_module == (int)mod) POP_RET(DF_TP + (uint64_t)df_images[i].tls_off + off);
    cd_fatal("__tls_get_addr: unknown TLS module %llu", (unsigned long long)mod);
}

void df_register_atexit(uint64_t fn, uint64_t arg, int cxa);
CD_X86ENTRY uint64_t __x86raw___cxa_atexit(void) { df_register_atexit(rdi, rsi, 1); POP_RET(0); }
CD_X86ENTRY uint64_t __x86raw_atexit(void) { df_register_atexit(rdi, 0, 0); POP_RET(0); }
CD_X86ENTRY uint64_t __x86raw___cxa_thread_atexit_impl(void) {
    static int said;
    if (!said++ && cd_env_on("RECOMP_IMPTRACE")) cd_log("__cxa_thread_atexit_impl: thread_local destructors are not run");
    POP_RET(0);
}
CD_X86ENTRY uint64_t __x86raw___cxa_finalize(void) { POP_RET(0); }
CD_X86ENTRY uint64_t __x86raw__dl_find_object(void) { POP_RET((uint64_t)-1); }
CD_X86ENTRY uint64_t __x86raw_dl_iterate_phdr(void) { POP_RET(0); }
CD_X86ENTRY uint64_t __x86raw___register_frame_info(void) { POP_RET(0); }
CD_X86ENTRY uint64_t __x86raw___deregister_frame_info(void) { POP_RET(0); }

/* ---- printf family (variadic register state) ---- */
#define RAW_BEGIN(nfixed) uint64_t rsa[22]; struct x86_va_list ap; cd_x86va_from_regs(&ap, rsa, nfixed)
CD_X86ENTRY uint64_t __x86raw_printf(void) {
    RAW_BEGIN(1); int r = cd_x86_vfprintf(stdout, (const char *)(uintptr_t)rsa[0], &ap); POP_RET((int64_t)r);
}
CD_X86ENTRY uint64_t __x86raw_fprintf(void) {
    RAW_BEGIN(2); int r = cd_x86_vfprintf((FILE *)(uintptr_t)rsa[0], (const char *)(uintptr_t)rsa[1], &ap); POP_RET((int64_t)r);
}
CD_X86ENTRY uint64_t __x86raw_sprintf(void) {
    RAW_BEGIN(2); int r = cd_x86_vsnprintf((char *)(uintptr_t)rsa[0], (size_t)1 << 30, (const char *)(uintptr_t)rsa[1], &ap);
    POP_RET((int64_t)r);
}
CD_X86ENTRY uint64_t __x86raw___sprintf_chk(void) {
    RAW_BEGIN(4); int r = cd_x86_vsnprintf((char *)(uintptr_t)rsa[0], (size_t)rsa[2], (const char *)(uintptr_t)rsa[3], &ap);
    POP_RET((int64_t)r);
}
CD_X86ENTRY uint64_t __x86raw_snprintf(void) {
    RAW_BEGIN(3); int r = cd_x86_vsnprintf((char *)(uintptr_t)rsa[0], (size_t)rsa[1], (const char *)(uintptr_t)rsa[2], &ap);
    POP_RET((int64_t)r);
}
CD_X86ENTRY uint64_t __x86raw___snprintf_chk(void) {
    RAW_BEGIN(5);
    if (rsa[3] < rsa[1]) cd_fatal("*** buffer overflow detected ***: __snprintf_chk maxlen %llu > object size %llu",
                                  (unsigned long long)rsa[1], (unsigned long long)rsa[3]);
    int r = cd_x86_vsnprintf((char *)(uintptr_t)rsa[0], (size_t)rsa[1], (const char *)(uintptr_t)rsa[4], &ap);
    POP_RET((int64_t)r);
}

/* ---- setjmp / longjmp: x86 jmp_buf (200 B) != aarch64 (312 B) and a native setjmp cannot capture lifted state.
   _setjmp returns 0 (normal path); a longjmp is fatal until a real implementation is needed (Lua errors). ---- */
CD_X86ENTRY uint64_t __x86raw__setjmp(void) {
    static int said;
    if (!said++ && cd_env_on("RECOMP_IMPTRACE")) cd_log("_setjmp: no context saved (longjmp would be fatal)");
    POP_RET(0);
}
CD_X86ENTRY uint64_t __x86raw___longjmp_chk(void) {
    cd_fatal("longjmp from x86 code (env 0x%llx, val %lld): not implemented", (unsigned long long)rdi, (long long)rsi);
}
