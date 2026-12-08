/* loader.c - map the four pre-linked x86 images (scripts/gen_link.py) at their fixed bases.
 * Derived from projects/chocolate-doom/src/loader.c (one PIE image + RELATIVE relocs at run time). Here relocation
 * already happened at build time; the runtime:
 *   1. reserves [B+lo, B+page_up(hi_mem)) of every image with MAP_FIXED_NOREPLACE (collision = fatal, never clobber)
 *   2. copies the image bytes (build/run/img_<name>.bin; path from $RECOMP_IMG_DIR, default build/run beside the
 *      binary's working directory, or embedded blobs when built with DF_EMBED_IMAGES)
 *   3. native fixups: DLSYM (slot = address of a native data object: stdout/stderr/stdin/__libc_single_threaded)
 *      and COPY (bytes of a native object)
 *   4. read-only protection of R/RX segments and RELRO (page-rounded inward)
 * Runs from .preinit_array before any other code touches image data; idempotent.
 */
#include "df_rt.h"
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static int g_loaded;
int cd_image_loaded(void) { return g_loaded; }

static void die(const char *what, long a, long b) {
    cd_raw_str("[recomp] FATAL loader: "); cd_raw_str(what); cd_raw_str(" ");
    cd_raw_hex("a", (uint64_t)a); cd_raw_hex("b", (uint64_t)b); cd_raw_hex("errno", (uint64_t)errno); cd_raw_str("\n");
    _exit(70);
}

/* Bionic runs the executable's .preinit_array before libc.so's own initialisers, so `environ` (and getenv) is not set
   up yet when the images are loaded: on the S23 RECOMP_IMG_DIR was invisible and the build-host default path was used
   (DEVLOG 2026-12-07). cd_preinit passes the kernel-provided envp; look variables up there first. */
static char **g_early_envp;
static const char *early_getenv(const char *name) {
    size_t n = strlen(name);
    for (char **e = g_early_envp; e && *e; e++)
        if (!strncmp(*e, name, n) && (*e)[n] == '=') return *e + n + 1;
    return getenv(name);
}

static uint64_t pgsz(void) { long p = sysconf(_SC_PAGESIZE); return p > 0 ? (uint64_t)p : 4096; }
static uint64_t up(uint64_t v, uint64_t a) { return (v + a - 1) & ~(a - 1); }
static uint64_t dn(uint64_t v, uint64_t a) { return v & ~(a - 1); }

int df_image_of(uint64_t a) {
    for (int i = 0; i < df_nimages; i++) {
        const struct df_image *m = &df_images[i];
        if (a >= m->B + m->lo && a < m->B + m->hi_mem) return i;
    }
    return -1;
}
int df_in_text(uint64_t a) {
    int i = df_image_of(a);
    if (i < 0) return 0;
    const struct df_image *m = &df_images[i];
    for (int s = 0; s < m->nsegs; s++)
        if ((m->segs[s].flags & 1) && a >= m->B + m->segs[s].vaddr && a < m->B + m->segs[s].vaddr + m->segs[s].memsz) return 1;
    return 0;
}
int df_in_impv(uint64_t a) { return a >= df_impv_base && a < df_impv_base + 16ull * (uint64_t)df_import_n; }
const char *df_addr_name(uint64_t a, uint64_t *off) {
    int i = df_image_of(a);
    if (i < 0) { *off = a; return "?"; }
    *off = a - df_images[i].B;
    return df_images[i].name;
}

static void *find_native_object(const char *name) {
    void *p = dlsym(RTLD_NEXT, name);
    if (!p) p = cd_dlsym(name);
    if (p) return p;
    if (!strcmp(name, "stdout")) return (void *)&stdout;
    if (!strcmp(name, "stderr")) return (void *)&stderr;
    if (!strcmp(name, "stdin")) return (void *)&stdin;
#ifdef __BIONIC__
    if (!strcmp(name, "__libc_single_threaded")) { extern char df_libc_single_threaded_fallback; return &df_libc_single_threaded_fallback; }
#endif
    return 0;
}

static void read_file(const char *path, unsigned char *dst, uint64_t n) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { cd_raw_str("[recomp] cannot open "); cd_raw_str(path); cd_raw_str("\n"); die("image blob missing", 0, 0); }
    uint64_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, dst + got, n - got);
        if (r <= 0) die("short read of image blob", (long)got, (long)n);
        got += (uint64_t)r;
    }
    char extra;
    if (read(fd, &extra, 1) != 0) die("image blob larger than expected (stale build/run/img_*.bin?)", (long)n, 0);
    close(fd);
}

static void protect_ro(void) {
    if (early_getenv("RECOMP_NO_PROTECT")) return;
    uint64_t pg = pgsz();
    for (int i = 0; i < df_nimages; i++) {
        const struct df_image *m = &df_images[i];
        for (int s = 0; s < m->nsegs + 1; s++) {
            uint64_t lo, hi;
            if (s < m->nsegs) { if (m->segs[s].flags & 2) continue; lo = m->segs[s].vaddr; hi = lo + m->segs[s].memsz; }
            else { if (!m->relro_hi) continue; lo = m->relro_lo; hi = m->relro_hi; }
            uint64_t a = up(m->B + lo, pg), b = dn(m->B + hi, pg);
            if (b > a && mprotect((void *)(uintptr_t)a, b - a, PROT_READ) != 0) die("mprotect", (long)a, (long)b);
        }
    }
}

int cd_image_load(void) {
    if (g_loaded) return 0;
    uint64_t pg = pgsz();
    const char *dir = early_getenv("RECOMP_IMG_DIR");
    if (!dir || !*dir) {
#ifdef __BIONIC__
        die("RECOMP_IMG_DIR not set (the app sets it to files/payload/img)", 0, 0);
#endif
        dir = DF_DEFAULT_IMG_DIR;
    }
    for (int i = 0; i < df_nimages; i++) {
        const struct df_image *m = &df_images[i];
        uint64_t lo = dn(m->B + m->lo, pg), hi = up(m->B + m->hi_mem, pg);
        void *want = (void *)(uintptr_t)lo;
        void *p = mmap(want, hi - lo, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (p == MAP_FAILED) { cd_raw_str("[recomp] image "); cd_raw_str(m->name); cd_raw_str("\n");
                               die("cannot reserve x86 image window (MAP_FIXED_NOREPLACE): something is mapped there", (long)lo, (long)(hi - lo)); }
        if (p != want) {
            /* kernel < 4.17 or qemu-user with a guest base: the hint was ignored. Map MAP_FIXED only if every page
               of the window is provably unmapped (mincore -> ENOMEM), so nothing is ever clobbered (R11). */
            munmap(p, hi - lo);
            unsigned char vec[256];
            for (uint64_t a = lo; a < hi; a += 256 * pg) {
                uint64_t n = hi - a < 256 * pg ? hi - a : 256 * pg;
                for (uint64_t q = a; q < a + n; q += pg)
                    if (mincore((void *)(uintptr_t)q, pg, vec) == 0 || errno != ENOMEM)
                        die("x86 image window is (partly) mapped and MAP_FIXED_NOREPLACE is not honoured", (long)q, (long)lo);
            }
            p = mmap(want, hi - lo, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (p != want) die("MAP_FIXED of a free x86 image window failed", (long)(uintptr_t)p, (long)lo);
        }
        char path[4096];
        snprintf(path, sizeof path, "%s/img_%s.bin", dir, m->name);
        read_file(path, (unsigned char *)(uintptr_t)(m->B + m->lo), m->hi_file - m->lo);
    }
    for (unsigned i = 0; i < df_fixups_n; i++) {
        const struct df_fixup *f = &df_fixups[i];
        if (!f->kind) continue;
        void *p = find_native_object(f->sym);
        if (!p) { cd_raw_str("[recomp] loader: unresolved native data import "); cd_raw_str(f->sym); cd_raw_str("\n"); }
        if (f->kind == DF_FIX_DLSYM) *(uint64_t *)(uintptr_t)f->addr = (uint64_t)(uintptr_t)p + (uint64_t)f->addend;
        else if (f->kind == DF_FIX_COPY) { if (!p) die("COPY reloc: native object not found", (long)f->addr, 0);
                                           memcpy((void *)(uintptr_t)f->addr, p, f->size ? f->size : 8); }
    }
    protect_ro();
    g_loaded = 1;
    return 0;
}

#ifdef __BIONIC__
#include <malloc.h>
#endif
static void cd_preinit(int argc, char **argv, char **envp) {
    (void)argc; (void)argv;
    g_early_envp = envp;
#ifdef __BIONIC__
    /* Android 11+ tags heap pointers in the top byte (0xb4...). x86 code assumes canonical 48-bit pointers
       (pointer arithmetic/comparisons/hashing in lifted code): turn tagging off before any lifted allocation.
       M_BIONIC_SET_HEAP_TAGGING_LEVEL = -204, M_HEAP_TAGGING_LEVEL_NONE = 0. */
    mallopt(-204, 0);
#endif
    for (char **e = envp; e && *e; e++)
        if (!strcmp(*e, "RECOMP_EARLY=1")) { cd_raw_str("[early] preinit_array: loading x86 images\n"); break; }
    cd_image_load();
}
__attribute__((section(".preinit_array"), used)) static void (*const cd_preinit_p)(int, char **, char **) = cd_preinit;
