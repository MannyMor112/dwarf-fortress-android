/* imports.c - native targets for the DF native imports (from projects/chocolate-doom/src/imports.c).
 *
 * __cd_import_ptrs[k] = native function the generic adapter (native_thunk.S) calls for import k (names from
 * src/gen/link_gen.c). Resolution: override table (shims.c: marshaling, callbacks, struct layouts; fmod_sdl.c: FMOD
 * emulation), then dlsym(RTLD_NEXT), then the NEEDED native libraries dlopen'd lazily. Raw lifted-convention entries
 * (x86raw.c) are wired directly by gen_link.py and never use their slot.
 * Unresolved entries stay NULL: the adapter then calls __cd_import_missing(k) (loud, names the import).
 */
#include "df_rt.h"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const needed_libs[] = {
#ifdef __BIONIC__
    "libSDL2.so", "libSDL2_image.so", "libSDL2_mixer.so", "libm.so", "libc.so",
#else
    "libSDL2-2.0.so.0", "libSDL2_image-2.0.so.0", "libSDL2_mixer-2.0.so.0", "libm.so.6", "libc.so.6",
#endif
};
#define NLIBS (sizeof needed_libs / sizeof needed_libs[0])
static void *lib_handles[NLIBS];
static char lib_errors[NLIBS][192];
static int libs_tried;

void *cd_dlsym(const char *name) {
    void *p = dlsym(RTLD_NEXT, name);
    if (p) return p;
    if (!libs_tried) {
        libs_tried = 1;
        for (unsigned i = 0; i < NLIBS; i++) {
            lib_handles[i] = dlopen(needed_libs[i], RTLD_NOW | RTLD_GLOBAL);
            if (!lib_handles[i]) {
                const char *e = dlerror();
                snprintf(lib_errors[i], sizeof lib_errors[i], "%s", e ? e : "unknown error");
            }
        }
    }
    for (unsigned i = 0; i < NLIBS; i++)
        if (lib_handles[i] && (p = dlsym(lib_handles[i], name))) return p;
    return 0;
}

/* overrides: name -> native-ABI implementation (shims.c / fmod_sdl.c) */
struct df_override { const char *name; void *fn; };
extern const struct df_override df_shim_overrides[];     /* shims.c, NULL-terminated */
extern const struct df_override df_fmod_overrides[];     /* fmod_sdl.c, NULL-terminated */
extern const struct df_override df_io_overrides[];       /* df_io.c: frame capture / input injection */
extern const struct df_override df_bionic_overrides[];   /* bionic_shims.c (empty on glibc) */
int df_fmod_unimplemented(void);                          /* fmod_sdl.c: FMOD_ERR_*, touches no argument */

static void *find_override(const char *n) {
    const struct df_override *tabs[4] = {df_bionic_overrides, df_shim_overrides, df_fmod_overrides, df_io_overrides};
    for (int t = 0; t < 4; t++)
        for (const struct df_override *o = tabs[t]; o->name; o++)
            if (!strcmp(o->name, n)) return o->fn;
    return 0;
}

/* Imports that keep the lifted-code lock across the native call (native_thunk.S checks __cd_import_keeplock[k]).
   Only leaf functions qualify: they never block on anything another lifted thread could be holding, never call back
   into lifted code, and return quickly. Releasing the lock at these (thousands per rendered frame: SDL_RenderCopy,
   memcpy, malloc) let DF's simulation thread take it at every call and starved the render thread (DEVLOG
   2026-12-07 14:30: graphics 4 FPS, zoom applied ~10 s late). RECOMP_GIL_KEEP=0 turns the list off (A/B runs). */
static const char *const keeplock_names[] = {
    "free", "malloc", "calloc", "realloc", "aligned_alloc",
    "memcpy", "memmove", "memset", "memcmp", "memchr", "strlen", "strcmp", "strncmp", "strchr", "strrchr", "strstr",
    "strspn", "strpbrk", "strcpy", "strncpy", "strcat", "stpcpy", "strcoll",
    "wmemcpy", "wmemmove", "wmemset", "wmemcmp", "wmemchr", "wcslen", "wcscmp",
    "__memcpy_chk", "__memmove_chk", "__memset_chk", "__wmemcpy_chk", "__wmemmove_chk", "__wmemset_chk",
    "__strcpy_chk", "__strcat_chk", "__stpcpy_chk",
    "__errno_location", "__ctype_b_loc", "__ctype_toupper_loc", "__ctype_tolower_loc", "tolower", "isspace",
    "pthread_getspecific", "pthread_self",
    "sqrt", "sqrtf", "sin", "cos", "tan", "sincos", "atan2", "acos", "asin", "pow", "exp", "log", "log2", "log10",
    "log10f", "fmod", "fmodf", "frexp", "lroundf", "rand",
    "clock_gettime", "gettimeofday", "time", "SDL_GetTicks", "SDL_ThreadID",
    "SDL_RenderCopy", "SDL_SetTextureAlphaMod", "SDL_SetRenderDrawColor", "SDL_MapRGB", "SDL_GetRGBA",
    "SDL_SetSurfaceColorMod", "SDL_SetSurfaceAlphaMod", "SDL_SetSurfaceBlendMode", "SDL_GetSurfaceAlphaMod",
    "SDL_GetSurfaceBlendMode", "SDL_UpperBlit", "SDL_FillRect", "SDL_LockSurface", "SDL_UnlockSurface",
    0,
};
unsigned char __cd_import_keeplock[1024];

static int g_imports_done;
void cd_imports_init(void) {
    if (g_imports_done) return;
    g_imports_done = 1;
    int trace = cd_env_on("RECOMP_IMPTRACE"), unresolved = 0;
    for (int k = 0; k < df_import_n; k++) {
        if (!df_import_is_func[k]) continue;
        const char *n = df_import_names[k];
        void *p = find_override(n);
        if (!p && strstr(n, "FMOD")) p = (void *)df_fmod_unimplemented;
        if (!p) p = cd_dlsym(n);
        __cd_import_ptrs[k] = p;
        if (!p) { unresolved++; if (trace) cd_log("import %s unresolved (fatal if called)", n); }
    }
    if (df_import_n > (int)sizeof __cd_import_keeplock) cd_fatal("imports: keeplock table too small");
    const char *kl = getenv("RECOMP_GIL_KEEP");
    int nkeep = 0;
    if (!kl || strcmp(kl, "0"))
        for (int k = 0; k < df_import_n; k++)
            for (const char *const *q = keeplock_names; *q; q++)
                if (df_import_is_func[k] && __cd_import_ptrs[k] && !strcmp(*q, df_import_names[k])) { __cd_import_keeplock[k] = 1; nkeep++; break; }
    if (trace) cd_log("imports: %d entries, %d unresolved, %d keep the lock", df_import_n, unresolved, nkeep);
}

__attribute__((noreturn)) void __cd_import_missing(int k) {
    for (unsigned i = 0; i < NLIBS; i++)
        if (lib_errors[i][0]) cd_log("dlopen %s failed: %s", needed_libs[i], lib_errors[i]);
    if (k >= 0 && k < df_import_n)
        cd_fatal("called import '%s' (k=%d) but no native implementation was found", df_import_names[k], k);
    cd_fatal("native thunk called with a NULL target (g_native_tgt=0)");
}

/* ---- optional native call trace (RECOMP_CALLTRACE=1 all imports | =name1,name2,...): called from native_thunk.S
   with the lifted-code lock released ---- */
int cd_calltrace_on;
static const char *g_trace_list;
static int trace_match(int k) {
    if (!g_trace_list || !strcmp(g_trace_list, "1")) return 1;
    const char *n = df_import_names[k]; size_t L = strlen(n);
    for (const char *p = g_trace_list; p && *p; ) {
        const char *e = strchr(p, ',');
        size_t m = e ? (size_t)(e - p) : strlen(p);
        if (m == L && !strncmp(p, n, L)) return 1;
        p = e ? e + 1 : 0;
    }
    return 0;
}
void cd_calltrace_enter(int k, const uint64_t *a) {
    if (k < 0 || k >= df_import_n || !trace_match(k)) return;
    const char *n = df_import_names[k];
    int str0 = (strstr(n, "open") || strstr(n, "Load") || strstr(n, "stat") || strstr(n, "RWFrom") || !strcmp(n, "getenv")
                || strstr(n, "mkdir") || strstr(n, "puts") || strstr(n, "chdir") || strstr(n, "Hint"));
    if (str0 && a[0]) cd_log("call %s(\"%.200s\", 0x%llx, 0x%llx)", n, (const char *)(uintptr_t)a[0], (unsigned long long)a[1], (unsigned long long)a[2]);
    else cd_log("call %s(0x%llx, 0x%llx, 0x%llx, 0x%llx)", n, (unsigned long long)a[0], (unsigned long long)a[1],
                (unsigned long long)a[2], (unsigned long long)a[3]);
}
void cd_calltrace_leave(int k, uint64_t r) {
    if (k < 0 || k >= df_import_n || !trace_match(k)) return;
    cd_log("  ret %s = 0x%llx", df_import_names[k], (unsigned long long)r);
}
__attribute__((constructor(102))) static void calltrace_init(void) {
    const char *e = getenv("RECOMP_CALLTRACE");
    if (e && *e && strcmp(e, "0")) { cd_calltrace_on = 1; g_trace_list = e; }
}
