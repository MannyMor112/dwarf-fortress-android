/* gil.c - one lock for "running lifted code" (skill 08 option b, R13), so SDL audio / helper threads can run lifted
 * callbacks safely although the x86 register bank (globals.ll) is process-global.
 *
 * Rule: a thread may touch the register globals or its estack only while it holds the lock ("is in lifted code").
 *  - __cd_x86_call_native (every import / native code pointer) reads its arguments, then cd_gil_leave(), calls the
 *    native function, cd_gil_enter(), writes the results. So a thread blocked in SDL_CondWait / SDL_Delay /
 *    Mix_* never holds the lock (no deadlock through SDL's own locks: the binary has no lock-prefixed instruction,
 *    all synchronisation goes through imported SDL calls - analysis/imports-callbacks.md).
 *  - cd_x86_call (native -> lifted: callbacks, png, init/main) enters the lock if this thread does not hold it.
 *  - Per thread state saved at leave and restored at enter: rsp (each thread has its own estack) and the SysV
 *    callee-saved rbx, rbp, r12-r15. Caller-saved registers and flags are dead across a call by the ABI, and
 *    rax/rdx/xmm0 are rewritten from the native result, so another thread may clobber them meanwhile.
 *  - Nesting (native -> lifted -> native -> lifted on one thread) is LIFO: the single save slot always holds the
 *    state of the last leave, and the ABI restores callee-saved registers on every lifted return.
 * Fairness: a FIFO ticket lock (futex wait/wake). A thread that releases the lock and re-enters while another thread
 * waits queues behind it. The earlier mutex + "yield once" re-took the lock before the woken waiter ran: DF's
 * simulation thread starved the render thread (DEVLOG 2026-12-07 14:30, graphics 4 FPS, zoom ~10 s late).
 * RECOMP_GIL_TRACE=1 logs the first enter of every new thread.
 * DF: the x86 TLS window [TP - static TLS, TP + 0x40) of __tls_arena is part of the per-thread state (copied out at
 * leave, back in at enter), so every thread sees its own thread_locals (errorlog_prefix, std::__once_call, ...).
 */
#define DF_TLS_WIN_LO (DF_TPOFF_ARENA - 0x400)
#define DF_TLS_WIN_SZ 0x440
#include "cd_rt.h"
#include <string.h>
#include <pthread.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <limits.h>
#include <errno.h>
#include <unistd.h>

struct cd_tstate {
    int held, inited;
    uint64_t rsp, rbx, rbp, r12, r13, r14, r15;
    uint64_t estack_lo, estack_hi;
    unsigned char tls[DF_TLS_WIN_SZ];
};
static __thread struct cd_tstate ts;
static uint32_t g_next, g_serving;          /* ticket lock: holder = the thread whose ticket == g_serving */
static volatile int g_threads = 1;

#define CD_THREAD_ESTACK_SIZE (1u << 20)

static void alloc_thread_estack(struct cd_tstate *t) {
    long pg = sysconf(_SC_PAGESIZE); if (pg <= 0) pg = 4096;
    size_t sz = CD_THREAD_ESTACK_SIZE + (size_t)pg;
    void *p = mmap(0, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) cd_fatal("thread estack mmap failed");
    mprotect(p, (size_t)pg, PROT_NONE);
    t->estack_lo = (uint64_t)(uintptr_t)p + (uint64_t)pg;
    t->estack_hi = t->estack_lo + CD_THREAD_ESTACK_SIZE;
    t->rsp = (t->estack_hi - 4096) & ~15ull;      /* slack above: adapters read [rsp+8..rsp+152] */
    t->rbx = t->rbp = t->r12 = t->r13 = t->r14 = t->r15 = 0;
    memset(t->tls, 0, sizeof t->tls);
    uint64_t tp = DF_TP;                                       /* TP[0] = TP, TP[0x28] = canary (start.c) */
    memcpy(&t->tls[0x400], &tp, 8);
    uint64_t can = 0x2f8e6b1d4c3a5900ULL; memcpy(&t->tls[0x428], &can, 8);
}

static void lock_fair(void) {
    uint32_t t = __atomic_fetch_add(&g_next, 1, __ATOMIC_ACQ_REL);
    for (int spin = 0; spin < 200; spin++) {
        if (__atomic_load_n(&g_serving, __ATOMIC_ACQUIRE) == t) return;
#if defined(__aarch64__)
        __asm__ volatile("yield");
#endif
    }
    int e = errno;           /* the futex syscall sets errno (EAGAIN): the lifted caller reads the errno of the native
                                call it just made (stat -> std::filesystem::status threw on a clobbered ENOENT) */
    for (;;) {
        uint32_t s = __atomic_load_n(&g_serving, __ATOMIC_ACQUIRE);
        if (s == t) { errno = e; return; }
        syscall(SYS_futex, &g_serving, FUTEX_WAIT_PRIVATE, s, 0, 0, 0);
    }
}
static void unlock_fair(void) {
    uint32_t s = __atomic_add_fetch(&g_serving, 1, __ATOMIC_ACQ_REL);
    if (__atomic_load_n(&g_next, __ATOMIC_ACQUIRE) != s) {         /* someone holds a later ticket: wake the queue */
        int e = errno;
        syscall(SYS_futex, &g_serving, FUTEX_WAKE_PRIVATE, INT_MAX, 0, 0, 0);
        errno = e;
    }
}

/* Called once by cd_runtime_init on the thread that boots the program: it owns the lock from now on and its
   estack is the main one (start.c). */
void cd_gil_init_boot_thread(void) {
    if (ts.inited) return;
    lock_fair();
    ts.inited = 1; ts.held = 1;
    ts.estack_lo = cd_estack_lo; ts.estack_hi = cd_estack_hi;
}

int cd_gil_held(void) { return ts.held; }
void cd_gil_thread_estack(uint64_t *lo, uint64_t *hi) { *lo = ts.estack_lo; *hi = ts.estack_hi; }   /* debug.c */

void cd_gil_enter(void) {
    if (!ts.inited) {
        ts.inited = 1;
        alloc_thread_estack(&ts);
        int n = __atomic_add_fetch(&g_threads, 1, __ATOMIC_SEQ_CST);
        static int trace = -1; if (trace < 0) trace = cd_env_on("RECOMP_GIL_TRACE");
        if (trace) cd_log("gil: thread #%d enters lifted code (own estack %p, %u KiB)", n,
                          (void *)(uintptr_t)ts.estack_lo, CD_THREAD_ESTACK_SIZE >> 10);
    }
    lock_fair();
    ts.held = 1;
    rsp = ts.rsp; rbx = ts.rbx; rbp = ts.rbp;
    r12 = ts.r12; r13 = ts.r13; r14 = ts.r14; r15 = ts.r15;
    memcpy(&__tls_arena[DF_TLS_WIN_LO], ts.tls, DF_TLS_WIN_SZ);
}

void cd_gil_leave(void) {
    memcpy(ts.tls, &__tls_arena[DF_TLS_WIN_LO], DF_TLS_WIN_SZ);
    ts.rsp = rsp; ts.rbx = rbx; ts.rbp = rbp;
    ts.r12 = r12; ts.r13 = r13; ts.r14 = r14; ts.r15 = r15;
    ts.held = 0;
    unlock_fair();
}
