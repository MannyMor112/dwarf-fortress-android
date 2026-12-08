/* bionic_shims.c - glibc-only imports of the lifted x86 images, provided on Android (bionic). Native-ABI overrides,
 * consulted by imports.c before dlsym (empty table on glibc hosts). DEVLOG 2026-12-06 (Android).
 *   - libstdc++ (x86, lifted) uses the GNU locale model: it reads glibc's __locale_struct fields (__ctype_b,
 *     __ctype_tolower/upper) from locale_t. Bionic's locale_t is opaque, so __newlocale/__duplocale/__uselocale return
 *     a static glibc-layout "C" locale whose tables come from ctype_compat.c, and every *_l function ignores its
 *     locale argument (DF runs in the C locale; LANG=C on the device too).
 *   - glibc ctype tables (__ctype_b_loc ...), __errno_location, secure_getenv, gettext family, wmem*_chk.
 *   - Android SDL: SDL_GetPrefPath / SDL_ShowMessageBox / SDL_OpenURL use JNI; the exec'd game process has no JVM.
 */
#include "df_rt.h"
#ifdef __BIONIC__
#include <errno.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#include <langinfo.h>
#include <unistd.h>

const unsigned short **cd_compat_ctype_b_loc(void);
const int32_t **cd_compat_ctype_tolower_loc(void);
const int32_t **cd_compat_ctype_toupper_loc(void);

/* glibc x86-64 struct __locale_struct (LP64): __locales[13], __ctype_b, __ctype_tolower, __ctype_toupper, __names[13] */
struct glibc_locale { void *locales[13]; const unsigned short *ctype_b; const int32_t *ctype_tolower;
                      const int32_t *ctype_toupper; const char *names[13]; };
static struct glibc_locale g_c_locale;
static void *c_locale(void) {
    if (!g_c_locale.ctype_b) {
        g_c_locale.ctype_b = *cd_compat_ctype_b_loc();
        g_c_locale.ctype_tolower = *cd_compat_ctype_tolower_loc();
        g_c_locale.ctype_toupper = *cd_compat_ctype_toupper_loc();
        for (int i = 0; i < 13; i++) g_c_locale.names[i] = "C";
    }
    return &g_c_locale;
}
static void *b_newlocale(int mask, const char *name, void *base) { (void)mask; (void)name; (void)base; return c_locale(); }
static void *b_duplocale(void *l) { (void)l; return c_locale(); }
static void b_freelocale(void *l) { (void)l; }
static void *b_uselocale(void *l) { (void)l; return c_locale(); }
static int b_strcoll_l(const char *a, const char *b, void *l) { (void)l; return strcmp(a, b); }
static size_t b_strxfrm_l(char *d, const char *s, size_t n, void *l) { (void)l; size_t k = strlen(s); if (n) { strncpy(d, s, n); if (k >= n) d[n - 1] = 0; } return k; }
static int b_wcscoll_l(const wchar_t *a, const wchar_t *b, void *l) { (void)l; return wcscmp(a, b); }
static size_t b_wcsxfrm_l(wchar_t *d, const wchar_t *s, size_t n, void *l) { (void)l; size_t k = wcslen(s); if (n) { wcsncpy(d, s, n); if (k >= n) d[n - 1] = 0; } return k; }
static double b_strtod_l(const char *s, char **e, void *l) { (void)l; return strtod(s, e); }
static float b_strtof_l(const char *s, char **e, void *l) { (void)l; return strtof(s, e); }
static size_t b_strftime_l(char *s, size_t n, const char *f, const struct tm *t, void *l) { (void)l; return strftime(s, n, f, t); }
static size_t b_wcsftime_l(wchar_t *s, size_t n, const wchar_t *f, const struct tm *t, void *l) { (void)l; return wcsftime(s, n, f, t); }
static int b_iswctype_l(wint_t c, wctype_t t, void *l) { (void)l; return iswctype(c, t); }
static wctype_t b_wctype_l(const char *n, void *l) { (void)l; return wctype(n); }
static wint_t b_towlower_l(wint_t c, void *l) { (void)l; return towlower(c); }
static wint_t b_towupper_l(wint_t c, void *l) { (void)l; return towupper(c); }
static char *b_nl_langinfo_l(int item, void *l) { (void)l; return nl_langinfo(item); }
static const void *b_ctype_b_loc(void) { return cd_compat_ctype_b_loc(); }
static const void *b_ctype_tolower_loc(void) { return cd_compat_ctype_tolower_loc(); }
static const void *b_ctype_toupper_loc(void) { return cd_compat_ctype_toupper_loc(); }
static size_t b_ctype_get_mb_cur_max(void) { return 1; }               /* C locale */
static int *b_errno_location(void) { return &errno; }
static char *b_secure_getenv(const char *n) { return getenv(n); }
static char *b_gettext(const char *m) { return (char *)m; }
static char *b_dgettext(const char *d, const char *m) { (void)d; return (char *)m; }
static char *b_bindtextdomain(const char *d, const char *dir) { (void)dir; return (char *)d; }
static char *b_bind_textdomain_codeset(const char *d, const char *c) { (void)d; return (char *)c; }
static wchar_t *b_wmemcpy_chk(wchar_t *d, const wchar_t *s, size_t n, size_t dl) { (void)dl; return wmemcpy(d, s, n); }
static wchar_t *b_wmemmove_chk(wchar_t *d, const wchar_t *s, size_t n, size_t dl) { (void)dl; return wmemmove(d, s, n); }
static wchar_t *b_wmemset_chk(wchar_t *d, wchar_t c, size_t n, size_t dl) { (void)dl; return wmemset(d, c, n); }
static long double b_strtold_l(const char *s, char **e, void *l) { (void)l; return strtold(s, e); }

/* ---- SDL pieces that use JNI on Android ---- */
static char *b_SDL_GetPrefPath(const char *org, const char *app) {
    (void)org;
    const char *home = getenv("HOME"); char buf[1024];
    snprintf(buf, sizeof buf, "%s/.local/share/%s/%s/", home && *home ? home : ".", org && *org ? org : "Bay 12 Games",
             app && *app ? app : "Dwarf Fortress");
    for (char *p = buf + 1; *p; p++) if (*p == '/') { *p = 0; mkdir(buf, 0777); *p = '/'; }
    void *(*sdl_malloc)(size_t) = (void *(*)(size_t))cd_dlsym("SDL_malloc");
    size_t n = strlen(buf) + 1; char *out = sdl_malloc ? sdl_malloc(n) : malloc(n);
    if (out) memcpy(out, buf, n);
    return out;
}
static int b_SDL_ShowMessageBox(const void *data, int *button) {
    const char *const *d = (const char *const *)data;     /* SDL_MessageBoxData: flags, window, title, message, ... */
    cd_log("SDL_ShowMessageBox (not shown on Android): %s: %s", d && d[2] ? d[2] : "", d && d[3] ? d[3] : "");
    if (button) *button = -1;
    return -1;
}
/* Android SDL_RWFromFile opens RELATIVE paths as APK assets through JNI (no JVM in the game process -> crash in
   the world-export BMP save); absolute paths use stdio. Make relative paths absolute against the cwd. */
static void *b_SDL_RWFromFile(const char *file, const char *mode) {
    void *(*real)(const char *, const char *) = (void *(*)(const char *, const char *))cd_dlsym("SDL_RWFromFile");
    if (!real) return 0;
    if (!file || file[0] == '/') return real(file, mode);
    char cwd[2048], buf[4096];
    if (!getcwd(cwd, sizeof cwd)) return real(file, mode);
    snprintf(buf, sizeof buf, "%s/%s", cwd, file);
    return real(buf, mode);
}
static int b_SDL_OpenURL(const char *url) { cd_log("SDL_OpenURL(%s) ignored", url ? url : ""); return -1; }

struct df_override { const char *name; void *fn; };
const struct df_override df_bionic_overrides[] = {
    {"__newlocale", b_newlocale}, {"newlocale", b_newlocale}, {"__duplocale", b_duplocale}, {"duplocale", b_duplocale},
    {"__freelocale", b_freelocale}, {"freelocale", b_freelocale}, {"__uselocale", b_uselocale}, {"uselocale", b_uselocale},
    {"__strcoll_l", b_strcoll_l}, {"__strxfrm_l", b_strxfrm_l}, {"__wcscoll_l", b_wcscoll_l}, {"__wcsxfrm_l", b_wcsxfrm_l},
    {"__strtod_l", b_strtod_l}, {"__strtof_l", b_strtof_l}, {"strtold_l", b_strtold_l}, {"__strftime_l", b_strftime_l},
    {"__wcsftime_l", b_wcsftime_l}, {"__iswctype_l", b_iswctype_l}, {"__wctype_l", b_wctype_l},
    {"__towlower_l", b_towlower_l}, {"__towupper_l", b_towupper_l}, {"__nl_langinfo_l", b_nl_langinfo_l},
    {"__ctype_b_loc", b_ctype_b_loc}, {"__ctype_tolower_loc", b_ctype_tolower_loc}, {"__ctype_toupper_loc", b_ctype_toupper_loc},
    {"__ctype_get_mb_cur_max", b_ctype_get_mb_cur_max}, {"__errno_location", b_errno_location},
    {"secure_getenv", b_secure_getenv}, {"gettext", b_gettext}, {"dgettext", b_dgettext},
    {"bindtextdomain", b_bindtextdomain}, {"bind_textdomain_codeset", b_bind_textdomain_codeset},
    {"__wmemcpy_chk", b_wmemcpy_chk}, {"__wmemmove_chk", b_wmemmove_chk}, {"__wmemset_chk", b_wmemset_chk},
    {"SDL_GetPrefPath", b_SDL_GetPrefPath}, {"SDL_ShowMessageBox", b_SDL_ShowMessageBox}, {"SDL_OpenURL", b_SDL_OpenURL},
    {"SDL_RWFromFile", b_SDL_RWFromFile},
    {0, 0},
};
char df_libc_single_threaded_fallback;                 /* glibc data import __libc_single_threaded (0 = threaded) */
#else
struct df_override { const char *name; void *fn; };
const struct df_override df_bionic_overrides[] = { {0, 0} };
#endif
