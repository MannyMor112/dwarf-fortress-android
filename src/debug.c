/* debug.c - async-safe diagnostics (skill references/05, 08; android-pic/0_early.c, repo runtime.c segv_h).
 *
 * Fatal-signal handler (SEGV/BUS/ILL/FPE/TRAP/ABRT, own alt stack, no libc beyond write/sigaction): native
 * pc/lr/sp/x0-x3, the last lifted pc (_asm_program_counter, also as x86 link VMA), the x86 register bank, and an
 * estack walk printing every word that looks like an x86 code address (B+text) as "B+v" - the x86 call chain.
 * Then the default action is restored and the signal re-raised (core/exit status unchanged).
 * RECOMP_NO_FATAL=1 disables the handler (e.g. to get a raw qemu core).
 */
#include "cd_rt.h"
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucontext.h>
#include <dlfcn.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <time.h>
#include "df_rt.h"

void cd_raw_write(const char *s, size_t n) {
    while (n) { long r = syscall(SYS_write, 2, s, n); if (r <= 0) return; s += r; n -= (size_t)r; }
}
void cd_raw_str(const char *s) { cd_raw_write(s, strlen(s)); }
void cd_raw_hex(const char *tag, uint64_t v) {
    char b[64]; int n = 0;
    while (*tag && n < 24) b[n++] = *tag++;
    b[n++] = '='; b[n++] = '0'; b[n++] = 'x';
    int started = 0;
    for (int i = 60; i >= 0; i -= 4) { int d = (int)((v >> i) & 15); if (d || started || i == 0) { b[n++] = "0123456789abcdef"[d]; started = 1; } }
    b[n++] = ' ';
    cd_raw_write(b, (size_t)n);
}

int cd_env_on(const char *name) { const char *e = getenv(name); return e && *e && strcmp(e, "0") != 0; }

void cd_log(const char *fmt, ...) {
    char b[1024]; int n = snprintf(b, sizeof b, "[recomp] ");
    va_list ap; va_start(ap, fmt); n += vsnprintf(b + n, sizeof b - (size_t)n, fmt, ap); va_end(ap);
    if (n > (int)sizeof b - 2) n = (int)sizeof b - 2;
    b[n++] = '\n'; cd_raw_write(b, (size_t)n);
}

void cd_dump_x86_state(const char *why) {
    cd_raw_str("[recomp] x86 state ("); cd_raw_str(why); cd_raw_str("): ");
    uint64_t pc = _asm_program_counter;
    cd_raw_hex("lifted_pc", pc);
    if (CD_IN_IMAGE(pc)) cd_raw_hex("x86_vma", pc - CD_B);
    cd_raw_str("\n[recomp]  ");
    static const char *const nm[16] = {"rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15"};
    uint64_t *const rv[16] = {&rax,&rbx,&rcx,&rdx,&rsi,&rdi,&rbp,&rsp,&r8,&r9,&r10,&r11,&r12,&r13,&r14,&r15};
    for (int i = 0; i < 16; i++) { cd_raw_hex(nm[i], *rv[i]); if (i == 7) cd_raw_str("\n[recomp]  "); }
    cd_raw_str("\n[recomp] estack x86 return addresses (slot offset from rsp: B+vma):");
    uint64_t sp = rsp & ~7ull;
    int shown = 0;
    uint64_t lo = cd_estack_lo, hi = cd_estack_hi;
    if (!(lo && sp >= lo && sp < hi)) {                      /* secondary thread: its own estack (gil.c) */
        void cd_gil_thread_estack(uint64_t *, uint64_t *);
        cd_gil_thread_estack(&lo, &hi);
        if (lo && sp >= lo && sp < hi) cd_raw_str(" (thread estack)");
    }
    if (lo && sp >= lo && sp < hi) {
        for (uint64_t a = sp; a < hi && a < sp + 8 * 4096 && shown < 48; a += 8) {
            uint64_t v = *(const uint64_t *)(uintptr_t)a;
            if (CD_IN_TEXT(v)) { cd_raw_str("\n[recomp]   "); cd_raw_hex("+off", a - sp); cd_raw_hex("vma", v - CD_B); shown++; }
            else if (v == CD_RET_SENTINEL) { cd_raw_str("\n[recomp]   "); cd_raw_hex("+off", a - sp); cd_raw_str("<native caller>"); shown++; }
        }
    } else cd_raw_str(" (rsp outside estack)");
    cd_raw_str("\n");
}

static void fatal_h(int sig, siginfo_t *si, void *ucv) {
    ucontext_t *uc = ucv;
    cd_raw_str("\n[recomp] FATAL signal ");
    cd_raw_hex("sig", (uint64_t)sig); cd_raw_hex("code", (uint64_t)si->si_code); cd_raw_hex("addr", (uint64_t)(uintptr_t)si->si_addr);
#ifdef __aarch64__
    cd_raw_hex("pc", uc->uc_mcontext.pc); cd_raw_hex("lr", uc->uc_mcontext.regs[30]); cd_raw_hex("sp", uc->uc_mcontext.sp);
    cd_raw_str("\n[recomp]  ");
    for (int i = 0; i < 4; i++) { char t[4] = {'x', (char)('0' + i), 0, 0}; cd_raw_hex(t, uc->uc_mcontext.regs[i]); }
#else
    (void)uc;
#endif
    if (CD_IN_IMAGE((uint64_t)(uintptr_t)si->si_addr)) cd_raw_hex(" fault_in_x86_image_vma", (uint64_t)(uintptr_t)si->si_addr - CD_B);
    cd_raw_str("\n");
#ifdef __aarch64__
    {   /* name the native code (dladdr is not async-signal-safe; acceptable after a fatal signal) */
        uint64_t addrs[2] = {uc->uc_mcontext.pc, uc->uc_mcontext.regs[30]};
        for (int i = 0; i < 2; i++) {
            Dl_info di;
            if (dladdr((void *)(uintptr_t)addrs[i], &di) && di.dli_fname) {
                cd_raw_str(i ? "[recomp]  lr in " : "[recomp]  pc in "); cd_raw_str(di.dli_fname);
                cd_raw_str(" "); cd_raw_str(di.dli_sname ? di.dli_sname : "?");
                cd_raw_hex(" +off", addrs[i] - (uint64_t)(uintptr_t)(di.dli_saddr ? di.dli_saddr : di.dli_fbase)); cd_raw_str("\n");
            }
        }
    }
#endif
    cd_dump_x86_state("fatal signal");
    signal(sig, SIG_DFL);
    raise(sig);
}

void cd_install_fatal_handler(void) {
    static int done;
    if (done) return;
    done = 1;
    if (cd_env_on("RECOMP_NO_FATAL")) return;
#ifdef CD_SHARED_OBJECT
    /* In-app .so: the host process (ART) owns SIGSEGV/SIGBUS - ART's implicit null checks fault on purpose and
       recover in its own handler. Replacing them would turn ART's own faults into process crashes. The PIE keeps
       the handler: it is its own process with no other owner of those signals. */
    return;
#endif
    static char altst[64 * 1024];
    stack_t ss; memset(&ss, 0, sizeof ss); ss.ss_sp = altst; ss.ss_size = sizeof altst; sigaltstack(&ss, 0);
    struct sigaction sa; memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = fatal_h; sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER | SA_RESETHAND;
    sigemptyset(&sa.sa_mask);
    static const int sigs[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGABRT};
    for (unsigned i = 0; i < sizeof sigs / sizeof sigs[0]; i++) sigaction(sigs[i], &sa, 0);
}

void cd_fatal(const char *fmt, ...) {
    char b[1024]; int n = snprintf(b, sizeof b, "[recomp] FATAL: ");
    va_list ap; va_start(ap, fmt); n += vsnprintf(b + n, sizeof b - (size_t)n, fmt, ap); va_end(ap);
    if (n > (int)sizeof b - 2) n = (int)sizeof b - 2;
    b[n++] = '\n'; cd_raw_write(b, (size_t)n);
    cd_dump_x86_state("cd_fatal");
    signal(SIGABRT, SIG_DFL);
    abort();
}

/* Early markers (RECOMP_EARLY=1): self-locating startup failures (07 section 3). The preinit marker is printed by
   the loader's preinit hook (loader.c), which runs first. */
__attribute__((constructor(101))) static void cd_early_ctor(void) {
    if (cd_env_on("RECOMP_EARLY")) cd_raw_str("[early] constructor(101) reached\n");
}
void cd_early_main_mark(void) { if (cd_env_on("RECOMP_EARLY")) cd_raw_str("[early] main() entered\n"); }

/* ---- debug only: lifted PLT-stub trace (build with CD_TRACE_STUBS=sym,... ; run with RECOMP_STUB_TRACE=1).
   Logs a call when (rsi argument, return value) differs from the last logged pair for that stub. ---- */
extern const int cd_stubtrace_n; extern const char cd_stubtrace_names[];
static int g_st_on = -1; static uint64_t g_st_arg[64], g_st_last[64]; static unsigned g_st_calls[64]; static uint64_t g_st_cur[64];
static unsigned st_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (unsigned)(t.tv_sec * 1000 + t.tv_nsec / 1000000); }
static const char *st_name(int i) { const char *p = cd_stubtrace_names; while (i-- > 0) p += strlen(p) + 1; return p; }
void cd_stubtrace_enter(int i) {
    if (g_st_on < 0) { const char *e = getenv("RECOMP_STUB_TRACE"); g_st_on = e && *e == '1'; for (int k = 0; k < 64; k++) g_st_last[k] = g_st_arg[k] = ~0ull; }
    if (!g_st_on || i < 0 || i >= 64 || i >= cd_stubtrace_n) return;
    g_st_calls[i]++; g_st_cur[i] = rsi;
}
void cd_stubtrace_leave(int i) {
    if (!g_st_on || i < 0 || i >= 64 || i >= cd_stubtrace_n) return;
    const char *nm = st_name(i); size_t L = strlen(nm);
    if (L > 2 && !strcmp(nm + L - 2, "Ev")) g_st_cur[i] = 0;   /* no-argument function: rsi is not an argument */
    uint64_t r = rax; if (strstr(nm, "start") || strstr(nm, "stop") || strstr(nm, "playsound")) r = 0;   /* void: rax is junk */
    if (g_st_calls[i] % 1000 == 0) cd_log("stubtrace t=%u %s: %u calls, rax=0x%llx", st_ms(), nm, g_st_calls[i], (unsigned long long)rax);
    if (g_st_cur[i] == g_st_arg[i] && r == g_st_last[i]) return;
    static unsigned logged[64]; if (++logged[i] > 400) return;
    g_st_arg[i] = g_st_cur[i]; g_st_last[i] = r;
    cd_log("stubtrace t=%u %s(rsi=0x%llx) -> rax=0x%llx (call #%u)", st_ms(), st_name(i), (unsigned long long)g_st_cur[i],
           (unsigned long long)rax, g_st_calls[i]);
}
