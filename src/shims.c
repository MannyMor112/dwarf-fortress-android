/* shims.c - native-ABI import overrides for DF (arguments arrive marshaled x86 SysV -> AAPCS64 by the generic adapter,
 * which has RELEASED the lifted-code lock; callbacks into lifted code re-take it through cd_x86_call*).
 * Derived from projects/chocolate-doom/src/shims.c. Layout facts are x86-64 glibc vs aarch64 glibc (both LP64):
 *   pthread_mutex_t 40 B vs 48 B  -> x86 object holds {native mutex *, magic}; created lazily (zero-initialized
 *                                    std::mutex); kind (recursive) read from x86 __kind at +16
 *   pthread_cond_t / rwlock_t / once_t / key_t / pthread_t: same size, only native code reads them -> pass through
 *   struct stat 144 B vs 128 B    -> converted (R7)
 *   O_* flags differ               -> translated (R8)
 *   syscall numbers differ         -> translated (futex/gettid/getrandom; others fatal)
 *   x86 va_list (24 B struct)      -> x86va.c (R15)
 */
#include "cd_rt.h"
#include "x86va.h"
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* ---- stat family ---- */
struct x86_stat {
    uint64_t st_dev, st_ino, st_nlink;
    uint32_t st_mode, st_uid, st_gid; int32_t pad0;
    uint64_t st_rdev; int64_t st_size, st_blksize, st_blocks;
    int64_t st_atime_s, st_atime_ns, st_mtime_s, st_mtime_ns, st_ctime_s, st_ctime_ns;
    int64_t reserved[3];
};
_Static_assert(sizeof(struct x86_stat) == 144, "x86-64 struct stat is 144 bytes");
static void stat_to_x86(const struct stat *s, void *out) {
    struct x86_stat x; memset(&x, 0, sizeof x);
    x.st_dev = (uint64_t)s->st_dev; x.st_ino = (uint64_t)s->st_ino; x.st_nlink = (uint64_t)s->st_nlink;
    x.st_mode = (uint32_t)s->st_mode; x.st_uid = (uint32_t)s->st_uid; x.st_gid = (uint32_t)s->st_gid;
    x.st_rdev = (uint64_t)s->st_rdev; x.st_size = (int64_t)s->st_size; x.st_blksize = (int64_t)s->st_blksize;
    x.st_blocks = (int64_t)s->st_blocks;
    x.st_atime_s = (int64_t)s->st_atim.tv_sec; x.st_atime_ns = (int64_t)s->st_atim.tv_nsec;
    x.st_mtime_s = (int64_t)s->st_mtim.tv_sec; x.st_mtime_ns = (int64_t)s->st_mtim.tv_nsec;
    x.st_ctime_s = (int64_t)s->st_ctim.tv_sec; x.st_ctime_ns = (int64_t)s->st_ctim.tv_nsec;
    memcpy(out, &x, sizeof x);
}
static int x86_stat(const char *p, void *b) { struct stat s; int r = stat(p, &s); if (!r) stat_to_x86(&s, b); return r; }
static int x86_lstat(const char *p, void *b) { struct stat s; int r = lstat(p, &s); if (!r) stat_to_x86(&s, b); return r; }
static int x86_fstat(int fd, void *b) { struct stat s; int r = fstat(fd, &s); if (!r) stat_to_x86(&s, b); return r; }

/* ---- open flags ---- */
static int xlate_oflags(int f) {
    int out = f & ~(0x10000 | 0x20000 | 0x4000 | 0x8000);
    if (f & 0x10000) out |= O_DIRECTORY;
    if (f & 0x20000) out |= O_NOFOLLOW;
    if (f & 0x4000)  out |= O_DIRECT;
    if (f & 0x8000)  out |= O_LARGEFILE;
    return out;
}
static int x86_open(const char *path, int flags, unsigned mode) { return open(path, xlate_oflags(flags), mode); }
static int x86_openat(int dfd, const char *path, int flags, unsigned mode) { return openat(dfd, path, xlate_oflags(flags), mode); }

/* ---- pthread mutex (x86 40-byte object -> native mutex pointer) ---- */
#define DF_MTX_MAGIC 0x4d54584e44465845ULL     /* "EXFDNXTM" */
static pthread_mutex_t *native_mutex(void *x86m) {
    uint64_t *w = (uint64_t *)x86m;
    pthread_mutex_t *m = (pthread_mutex_t *)(uintptr_t)__atomic_load_n(&w[0], __ATOMIC_ACQUIRE);
    if (m && __atomic_load_n(&w[1], __ATOMIC_ACQUIRE) == DF_MTX_MAGIC) return m;
    int kind = *(int *)((char *)x86m + 16);   /* x86 __kind: 0 normal, 1 recursive, 2 errorcheck, 3 adaptive */
    pthread_mutex_t *n = malloc(sizeof *n);
    pthread_mutexattr_t a; pthread_mutexattr_init(&a);
    if (kind == 1) pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
    else if (kind == 2) pthread_mutexattr_settype(&a, PTHREAD_MUTEX_ERRORCHECK);
    pthread_mutex_init(n, &a); pthread_mutexattr_destroy(&a);
    uint64_t expect = 0;
    if (__atomic_compare_exchange_n(&w[0], &expect, (uint64_t)(uintptr_t)n, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&w[1], DF_MTX_MAGIC, __ATOMIC_RELEASE);
        return n;
    }
    pthread_mutex_destroy(n); free(n);                       /* another thread won */
    while (__atomic_load_n(&w[1], __ATOMIC_ACQUIRE) != DF_MTX_MAGIC) sched_yield();
    return (pthread_mutex_t *)(uintptr_t)__atomic_load_n(&w[0], __ATOMIC_ACQUIRE);
}
static int x86_pthread_mutex_lock(void *m) { return pthread_mutex_lock(native_mutex(m)); }
static int x86_pthread_mutex_trylock(void *m) { return pthread_mutex_trylock(native_mutex(m)); }
static int x86_pthread_mutex_unlock(void *m) { return pthread_mutex_unlock(native_mutex(m)); }
static int x86_pthread_cond_wait(pthread_cond_t *c, void *m) { return pthread_cond_wait(c, native_mutex(m)); }

/* ---- callbacks into lifted code ---- */
static __thread uint64_t t_once_fn;
static void once_tramp(void) { cd_x86_call(t_once_fn); }
static int x86_pthread_once(pthread_once_t *o, uint64_t fn) {
    uint64_t save = t_once_fn; t_once_fn = fn;
    int r = pthread_once(o, once_tramp);
    t_once_fn = save; return r;
}
static int x86_pthread_key_create(pthread_key_t *k, uint64_t dtor) {
    if (dtor && cd_env_on("RECOMP_IMPTRACE")) cd_log("pthread_key_create: x86 destructor 0x%llx not run at thread exit", (unsigned long long)dtor);
    return pthread_key_create(k, 0);
}
struct thr_tramp { uint64_t fn, arg; };
static void *thread_tramp(void *p) {
    struct thr_tramp t = *(struct thr_tramp *)p; free(p);
    return (void *)(uintptr_t)cd_x86_call3(t.fn, t.arg, 0, 0);
}
static int x86_pthread_create(pthread_t *th, const void *attr, uint64_t fn, uint64_t arg) {
    if (attr) cd_log("pthread_create: x86 attributes ignored");
    struct thr_tramp *t = malloc(sizeof *t); t->fn = fn; t->arg = arg;
    if (cd_env_on("RECOMP_GIL_TRACE")) cd_log("pthread_create(fn=0x%llx) -> lifted thread", (unsigned long long)fn);
    int r = pthread_create(th, 0, thread_tramp, t);
    if (r) free(t);
    return r;
}
static int sdl_thread_tramp(void *p) {
    struct thr_tramp t = *(struct thr_tramp *)p; free(p);
    return (int)(uint32_t)cd_x86_call3(t.fn, t.arg, 0, 0);
}
static void *x86_SDL_CreateThread(uint64_t fn, const char *name, uint64_t data) {
    void *(*real)(int (*)(void *), const char *, void *) = (void *(*)(int (*)(void *), const char *, void *))cd_dlsym("SDL_CreateThread");
    if (!real) cd_fatal("SDL_CreateThread not found");
    struct thr_tramp *t = malloc(sizeof *t); t->fn = fn; t->arg = data;
    if (cd_env_on("RECOMP_GIL_TRACE")) cd_log("SDL_CreateThread(fn=0x%llx, \"%s\") -> lifted thread", (unsigned long long)fn, name ? name : "");
    void *th = real(sdl_thread_tramp, name, t);
    if (!th) free(t);
    return th;
}
static __thread uint64_t t_qsort_cmp;
static int qsort_tramp(const void *a, const void *b) {
    return (int)(uint32_t)cd_x86_call3(t_qsort_cmp, (uint64_t)(uintptr_t)a, (uint64_t)(uintptr_t)b, 0);
}
static void x86_qsort(void *base, size_t n, size_t sz, uint64_t cmp) {
    uint64_t save = t_qsort_cmp; t_qsort_cmp = cmp;
    qsort(base, n, sz, qsort_tramp);
    t_qsort_cmp = save;
}
static int x86_glob(const char *pat, int flags, uint64_t errfn, glob_t *g) {
    if (errfn) cd_log("glob: x86 error callback ignored");
    return glob(pat, flags, 0, g);
}

/* ---- syscall (x86-64 numbers) ---- */
static long x86_syscall(long nr, long a, long b, long c, long d, long e, long f) {
    switch (nr) {
    case 202: return syscall(SYS_futex, a, b, c, d, e, f);       /* futex (libstdc++ atomic wait / semaphores) */
    case 186: return syscall(SYS_gettid);
    case 318: return syscall(SYS_getrandom, a, b, c);
    case 39:  return syscall(SYS_getpid);
    default: cd_fatal("syscall(%ld): x86-64 syscall number not translated", nr);
    }
}

/* ---- v*printf with an x86 va_list ---- */
static int x86_vsnprintf(char *s, size_t n, const char *fmt, struct x86_va_list *ap) { return cd_x86_vsnprintf(s, n, fmt, ap); }
static int x86___vsnprintf_chk(char *s, size_t maxlen, int flag, size_t slen, const char *fmt, struct x86_va_list *ap) {
    (void)flag;
    if (slen < maxlen) cd_fatal("*** buffer overflow detected ***: __vsnprintf_chk maxlen %zu > object size %zu", maxlen, slen);
    return cd_x86_vsnprintf(s, maxlen, fmt, ap);
}

int x86___vfprintf_chk(FILE *fp, int flag, const char *fmt, struct x86_va_list *ap);   /* x86va.c */

/* ---- fatal / process ---- */
static __attribute__((noreturn)) void x86___stack_chk_fail(void) {
    cd_gil_enter();
    uint64_t ra = *(const uint64_t *)(uintptr_t)rsp;
    cd_fatal("*** stack smashing detected *** (__stack_chk_fail from x86 0x%llx, lifted pc 0x%llx)",
             (unsigned long long)ra, (unsigned long long)_asm_program_counter);
}
static __attribute__((noreturn)) void x86___assert_fail(const char *e, const char *f, unsigned l, const char *fn) {
    cd_fatal("assertion failed: %s:%u: %s: %s", f ? f : "?", l, fn ? fn : "?", e ? e : "?");
}
static __attribute__((noreturn)) void x86_abort(void) {
    cd_gil_enter();
    cd_fatal("abort() called by x86 code (return address 0x%llx)", (unsigned long long)*(const uint64_t *)(uintptr_t)rsp);
}
static __attribute__((noreturn)) void x86_exit(int status) { cd_gil_enter(); cd_exit(status); }
static int x86_system(const char *cmd) {
    if (!cmd) return 0;
    cd_log("system(\"%s\") refused", cmd);
    errno = ENOSYS; return -1;
}

/* ---- glibc >= 2.36 functions missing on older hosts (OL9 glibc 2.34) ---- */
#include <sys/random.h>
static uint32_t x86_arc4random(void) {
    uint32_t r = 0;
    while (getrandom(&r, sizeof r, 0) != (ssize_t)sizeof r) {}
    return r;
}

/* ---- SDL_GetBasePath: DF looks for data/ next to the executable. The recompiled binary lives elsewhere (build/run,
   an APK lib dir), so the game directory is $RECOMP_BASE_PATH, else the current directory (DEVLOG 2026-12-06). ---- */
static char *x86_SDL_GetBasePath(void) {
    char buf[4096];
    const char *e = getenv("RECOMP_BASE_PATH");
    if (e && *e) snprintf(buf, sizeof buf, "%s%s", e, e[strlen(e) - 1] == '/' ? "" : "/");
    else if (getcwd(buf, sizeof buf - 2)) strcat(buf, "/");
    else strcpy(buf, "./");
    void *(*sdl_malloc)(size_t) = (void *(*)(size_t))cd_dlsym("SDL_malloc");
    size_t n = strlen(buf) + 1;
    char *out = sdl_malloc ? sdl_malloc(n) : malloc(n);
    if (out) memcpy(out, buf, n);
    return out;
}

struct df_override { const char *name; void *fn; };
const struct df_override df_shim_overrides[] = {
    {"stat", x86_stat}, {"lstat", x86_lstat}, {"fstat64", x86_fstat}, {"fstat", x86_fstat},
    {"open", x86_open}, {"openat", x86_openat},
    {"pthread_mutex_lock", x86_pthread_mutex_lock}, {"pthread_mutex_trylock", x86_pthread_mutex_trylock},
    {"pthread_mutex_unlock", x86_pthread_mutex_unlock}, {"pthread_cond_wait", x86_pthread_cond_wait},
    {"pthread_once", x86_pthread_once}, {"pthread_key_create", x86_pthread_key_create},
    {"pthread_create", x86_pthread_create}, {"SDL_CreateThread", x86_SDL_CreateThread},
    {"qsort", x86_qsort}, {"glob", x86_glob}, {"syscall", x86_syscall},
    {"vsnprintf", x86_vsnprintf}, {"__vsnprintf_chk", x86___vsnprintf_chk},
    {"__vfprintf_chk", x86___vfprintf_chk},
    {"__stack_chk_fail", x86___stack_chk_fail}, {"__assert_fail", x86___assert_fail}, {"abort", x86_abort},
    {"exit", x86_exit}, {"system", x86_system}, {"arc4random", x86_arc4random},
    {"SDL_GetBasePath", x86_SDL_GetBasePath},
    {0, 0},
};
