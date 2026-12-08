/* df_io.c - display capture and input injection for headless / emulated / Android runs (skill 08 s2-3).
 * Native-ABI overrides of two imports (shims.c table), called with the lifted-code lock released:
 *   SDL_RenderPresent(r): before presenting, optionally
 *       RECOMP_FRAME_DUMP=<dir>      save the frame as PNG every RECOMP_FRAME_EVERY ms (default 1000) and on `shot`
 *       RECOMP_FRAME_SHM=<file>      Android exec'd model: 64-byte header {magic "1MFR", w, h, seq (odd while
 *                                    writing), pitch, change counter} + ARGB8888 pixels, rewritten only when changed
 *   SDL_PollEvent(ev): before polling, inject due events from
 *       RECOMP_INPUT_SCRIPT=<file>   lines "<ms> <cmd> [arg]" (ms since the first poll): key NAME | down NAME |
 *                                    up NAME | text STRING | shot NAME | quit     (NAME = SDL key name, e.g. Return)
 *       RECOMP_INPUT_FIFO=<file>     same commands without the time column, read non-blocking (Android app)
 *   `key X` = SDL_KEYDOWN + SDL_TEXTINPUT (printable) + SDL_KEYUP, like a real keyboard.
 *   mouse: move X Y | click X Y | rclick X Y | press X Y | release X Y | wheel DY  (window pixels). SDL does not update
 *   its own mouse state for pushed events, so SDL_GetMouseState is overridden to report the injected position once
 *   any mouse command was used.
 * SDL is reached through cd_dlsym (the runtime does not link SDL); SDL headers are used for types only.
 */
#include "df_rt.h"
#include <SDL2/SDL.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define SYM(ret, name, args) static ret (*p_##name) args
SYM(int, SDL_RenderPresent_, (SDL_Renderer *));
SYM(int, SDL_PollEvent_, (SDL_Event *));
SYM(int, SDL_RenderReadPixels, (SDL_Renderer *, const SDL_Rect *, Uint32, void *, int));
SYM(int, SDL_GetRendererOutputSize, (SDL_Renderer *, int *, int *));
SYM(SDL_Surface *, SDL_CreateRGBSurfaceWithFormatFrom, (void *, int, int, int, int, Uint32));
SYM(void, SDL_FreeSurface, (SDL_Surface *));
SYM(int, IMG_SavePNG, (SDL_Surface *, const char *));
SYM(int, SDL_PushEvent, (SDL_Event *));
SYM(SDL_Keycode, SDL_GetKeyFromName, (const char *));
SYM(SDL_Scancode, SDL_GetScancodeFromKey, (SDL_Keycode));
SYM(Uint32, SDL_GetTicks, (void));
static int g_init;
static void io_init(void) {
    if (g_init) return;
    g_init = 1;
    p_SDL_RenderPresent_ = (__typeof__(p_SDL_RenderPresent_))cd_dlsym("SDL_RenderPresent");
    p_SDL_PollEvent_ = (__typeof__(p_SDL_PollEvent_))cd_dlsym("SDL_PollEvent");
#define L(n) p_##n = (__typeof__(p_##n))cd_dlsym(#n)
    L(SDL_RenderReadPixels); L(SDL_GetRendererOutputSize); L(SDL_CreateRGBSurfaceWithFormatFrom); L(SDL_FreeSurface);
    L(IMG_SavePNG); L(SDL_PushEvent); L(SDL_GetKeyFromName); L(SDL_GetScancodeFromKey); L(SDL_GetTicks);
#undef L
}

/* ---------------- frames ---------------- */
static const char *g_dump_dir; static unsigned g_dump_every = 1000, g_last_dump, g_nframe, g_ndump;
static char g_shot_name[256];
static int g_shm_fd = -1; static uint8_t *g_shm; static size_t g_shm_size; static uint64_t g_shm_hash;
static uint32_t *g_pix; static size_t g_pix_cap;

static uint64_t hash_pix(const uint32_t *p, size_t n) { uint64_t h = 1469598103934665603ull; for (size_t i = 0; i < n; i += 7) h = (h ^ p[i]) * 1099511628211ull; return h; }

static void frame_out(SDL_Renderer *r) {
    int w = 0, h = 0;
    if (!p_SDL_GetRendererOutputSize || p_SDL_GetRendererOutputSize(r, &w, &h) || w <= 0 || h <= 0) return;
    size_t need = (size_t)w * (size_t)h;
    if (need > g_pix_cap) { free(g_pix); g_pix = malloc(need * 4); g_pix_cap = g_pix ? need : 0; if (!g_pix) return; }
    if (p_SDL_RenderReadPixels(r, 0, SDL_PIXELFORMAT_ARGB8888, g_pix, w * 4)) return;
    unsigned now = p_SDL_GetTicks ? p_SDL_GetTicks() : 0;
    if (g_dump_dir && (g_shot_name[0] || now - g_last_dump >= g_dump_every)) {
        char path[1024];
        if (g_shot_name[0]) snprintf(path, sizeof path, "%s/%s.png", g_dump_dir, g_shot_name);
        else snprintf(path, sizeof path, "%s/frame_%05u.png", g_dump_dir, g_ndump++);
        SDL_Surface *s = p_SDL_CreateRGBSurfaceWithFormatFrom(g_pix, w, h, 32, w * 4, SDL_PIXELFORMAT_ARGB8888);
        if (s) { if (p_IMG_SavePNG) p_IMG_SavePNG(s, path); p_SDL_FreeSurface(s); }
        g_last_dump = now; g_shot_name[0] = 0;
    }
    if (g_shm_fd >= 0) {
        uint64_t hh = hash_pix(g_pix, need) ^ ((uint64_t)w << 32 | (uint64_t)h);
        size_t sz = 64 + need * 4;
        if (sz > g_shm_size) {
            if (g_shm) munmap(g_shm, g_shm_size);
            if (ftruncate(g_shm_fd, (off_t)sz) == 0) { g_shm = mmap(0, sz, PROT_READ | PROT_WRITE, MAP_SHARED, g_shm_fd, 0); g_shm_size = sz; }
            if (g_shm == MAP_FAILED) { g_shm = 0; g_shm_size = 0; }
        }
        if (g_shm && hh != g_shm_hash) {
            uint32_t *hd = (uint32_t *)g_shm;
            uint32_t seq = hd[3];
            hd[0] = 0x52464d31u; hd[1] = (uint32_t)w; hd[2] = (uint32_t)h; hd[4] = (uint32_t)(w * 4);
            __atomic_store_n(&hd[3], seq | 1, __ATOMIC_RELEASE);
            memcpy(g_shm + 64, g_pix, need * 4);
            hd[5]++;
            __atomic_store_n(&hd[3], (seq | 1) + 1, __ATOMIC_RELEASE);
            g_shm_hash = hh;
        }
    }
    g_nframe++;
}

static int x86_SDL_RenderPresent(SDL_Renderer *r) {
    io_init();
    static int cfg;
    if (!cfg) {
        cfg = 1;
        g_dump_dir = getenv("RECOMP_FRAME_DUMP");
        if (g_dump_dir && !*g_dump_dir) g_dump_dir = 0;
        if (g_dump_dir) mkdir(g_dump_dir, 0777);
        const char *e = getenv("RECOMP_FRAME_EVERY"); if (e) g_dump_every = (unsigned)atoi(e);
        const char *shm = getenv("RECOMP_FRAME_SHM");
        if (shm && *shm) g_shm_fd = open(shm, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    }
    if (g_dump_dir || g_shm_fd >= 0) frame_out(r);
    return p_SDL_RenderPresent_ ? p_SDL_RenderPresent_(r) : 0;
}

/* ---------------- input ---------------- */
struct ev { unsigned t; char cmd[8]; char arg[200]; };
static struct ev *g_ev; static int g_nev, g_iev; static unsigned g_t0; static int g_script_done;
static int g_fifo = -1; static char g_fbuf[4096]; static size_t g_flen;

static void push_key(Uint32 type, const char *name) {
    SDL_Keycode k = p_SDL_GetKeyFromName(name);
    if (k == SDLK_UNKNOWN && strlen(name) == 1) k = (SDL_Keycode)(unsigned char)name[0];
    SDL_Event e; memset(&e, 0, sizeof e);
    e.type = type; e.key.timestamp = p_SDL_GetTicks(); e.key.windowID = 1;
    e.key.state = type == SDL_KEYDOWN ? SDL_PRESSED : SDL_RELEASED;
    e.key.keysym.sym = k; e.key.keysym.scancode = p_SDL_GetScancodeFromKey(k);
    int r = p_SDL_PushEvent(&e);
    if (cd_env_on("RECOMP_INPUT_TRACE")) cd_log("input: push %s %s sym=0x%x scan=%d -> %d", type == SDL_KEYDOWN ? "KEYDOWN" : "KEYUP", name, k, e.key.keysym.scancode, r);
}
static void push_text(const char *s) {
    SDL_Event e; memset(&e, 0, sizeof e);
    e.type = SDL_TEXTINPUT; e.text.timestamp = p_SDL_GetTicks(); e.text.windowID = 1;
    snprintf(e.text.text, sizeof e.text.text, "%s", s);
    p_SDL_PushEvent(&e);
}
static int g_mouse_used, g_mx, g_my; static Uint32 g_mbuttons;
static void push_motion(int x, int y) {
    SDL_Event e; memset(&e, 0, sizeof e);
    e.type = SDL_MOUSEMOTION; e.motion.timestamp = p_SDL_GetTicks(); e.motion.windowID = 1;
    e.motion.x = x; e.motion.y = y; e.motion.xrel = x - g_mx; e.motion.yrel = y - g_my; e.motion.state = g_mbuttons;
    g_mx = x; g_my = y; g_mouse_used = 1; p_SDL_PushEvent(&e);
}
static void push_button(Uint32 type, int button, int x, int y) {
    SDL_Event e; memset(&e, 0, sizeof e);
    e.type = type; e.button.timestamp = p_SDL_GetTicks(); e.button.windowID = 1; e.button.button = (Uint8)button;
    e.button.state = type == SDL_MOUSEBUTTONDOWN ? SDL_PRESSED : SDL_RELEASED; e.button.clicks = 1; e.button.x = x; e.button.y = y;
    if (type == SDL_MOUSEBUTTONDOWN) g_mbuttons |= SDL_BUTTON(button); else g_mbuttons &= ~SDL_BUTTON(button);
    g_mouse_used = 1; p_SDL_PushEvent(&e);
}
static struct { unsigned due; char name[32]; } g_defer[32]; static int g_ndefer;
static void defer_keyup(const char *name, unsigned ms) {
    if (g_ndefer == 32) { push_key(SDL_KEYUP, name); return; }
    g_defer[g_ndefer].due = p_SDL_GetTicks() + ms; snprintf(g_defer[g_ndefer].name, sizeof g_defer[0].name, "%s", name); g_ndefer++;
}
static void run_deferred(void) {
    unsigned now = p_SDL_GetTicks();
    for (int i = 0; i < g_ndefer; )
        if ((int)(now - g_defer[i].due) >= 0) { push_key(SDL_KEYUP, g_defer[i].name); g_defer[i] = g_defer[--g_ndefer]; }
        else i++;
}
static void run_cmd(const char *cmd, const char *arg) {
    int x = 0, y = 0;
    if (!strcmp(cmd, "move") || !strcmp(cmd, "click") || !strcmp(cmd, "rclick") || !strcmp(cmd, "press") || !strcmp(cmd, "release")) {
        if (sscanf(arg, "%d %d", &x, &y) != 2) return;
        if (cd_env_on("RECOMP_INPUT_TRACE")) cd_log("input: %s %d %d", cmd, x, y);
        push_motion(x, y);
        int b = !strcmp(cmd, "rclick") ? SDL_BUTTON_RIGHT : SDL_BUTTON_LEFT;
        if (!strcmp(cmd, "click") || !strcmp(cmd, "rclick") || !strcmp(cmd, "press")) push_button(SDL_MOUSEBUTTONDOWN, b, x, y);
        if (!strcmp(cmd, "click") || !strcmp(cmd, "rclick") || !strcmp(cmd, "release")) push_button(SDL_MOUSEBUTTONUP, b, x, y);
        return;
    }
    if (!strcmp(cmd, "focus")) {             /* DF needs SDL_WINDOWEVENT_ENTER before it accepts mouse input */
        SDL_Event e; memset(&e, 0, sizeof e); e.type = SDL_WINDOWEVENT; e.window.windowID = 1;
        e.window.event = SDL_WINDOWEVENT_ENTER; p_SDL_PushEvent(&e);
        e.window.event = SDL_WINDOWEVENT_FOCUS_GAINED; p_SDL_PushEvent(&e);
        return;
    }
    if (!strcmp(cmd, "wheel")) {
        SDL_Event e; memset(&e, 0, sizeof e); e.type = SDL_MOUSEWHEEL; e.wheel.windowID = 1; e.wheel.y = atoi(arg);
        e.wheel.direction = SDL_MOUSEWHEEL_NORMAL; p_SDL_PushEvent(&e); return;
    }
    if (cd_env_on("RECOMP_INPUT_TRACE")) cd_log("input: t=%u %s %s", p_SDL_GetTicks(), cmd, arg);
    if (!strcmp(cmd, "key")) {
        /* DF drops a press whose release arrives before the game thread consumed it (enabler_input.cpp timeline):
           release ~120 ms later, like a real keystroke */
        push_key(SDL_KEYDOWN, arg);
        if (strlen(arg) == 1 && arg[0] > ' ' && arg[0] < 127) push_text(arg);
        else if (!strcmp(arg, "Space")) push_text(" ");
        defer_keyup(arg, 120);
    } else if (!strcmp(cmd, "down")) push_key(SDL_KEYDOWN, arg);
    else if (!strcmp(cmd, "up")) push_key(SDL_KEYUP, arg);
    else if (!strcmp(cmd, "text")) push_text(arg);
    else if (!strcmp(cmd, "shot")) snprintf(g_shot_name, sizeof g_shot_name, "%s", arg);
    else if (!strcmp(cmd, "quit")) { SDL_Event e; memset(&e, 0, sizeof e); e.type = SDL_QUIT; p_SDL_PushEvent(&e); }
}
static void load_script(void) {
    const char *p = getenv("RECOMP_INPUT_SCRIPT");
    if (!p || !*p) { g_script_done = 1; return; }
    FILE *f = fopen(p, "r");
    if (!f) { cd_log("input script %s: %s", p, strerror(errno)); g_script_done = 1; return; }
    char line[256]; int cap = 0;
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '#' || line[0] == '\n') continue;
        if (g_nev == cap) { cap = cap ? 2 * cap : 64; g_ev = realloc(g_ev, (size_t)cap * sizeof *g_ev); }
        struct ev *e = &g_ev[g_nev]; e->arg[0] = 0;
        line[strcspn(line, "\n")] = 0;
        int n = 0;
        if (sscanf(line, "%u %7s %n", &e->t, e->cmd, &n) >= 2) { snprintf(e->arg, sizeof e->arg, "%s", line + n); g_nev++; }
    }
    fclose(f);
    cd_log("input script: %d events", g_nev);
}
static void poll_fifo(void) {
    if (g_fifo < 0) return;
    ssize_t r = read(g_fifo, g_fbuf + g_flen, sizeof g_fbuf - 1 - g_flen);
    if (r > 0) g_flen += (size_t)r;
    char *nl;
    while ((nl = memchr(g_fbuf, '\n', g_flen))) {
        *nl = 0;
        char cmd[8] = {0}; int n = 0;
        if (sscanf(g_fbuf, "%7s %n", cmd, &n) >= 1) run_cmd(cmd, g_fbuf + n);
        size_t used = (size_t)(nl - g_fbuf) + 1;
        memmove(g_fbuf, g_fbuf + used, g_flen - used); g_flen -= used;
    }
}

static int x86_SDL_PollEvent(SDL_Event *e) {
    io_init();
    static int cfg;
    if (!cfg) {
        cfg = 1; load_script(); g_t0 = p_SDL_GetTicks();
        const char *ff = getenv("RECOMP_INPUT_FIFO");
        if (ff && *ff) { mkfifo(ff, 0666); g_fifo = open(ff, O_RDONLY | O_NONBLOCK | O_CLOEXEC); }
        if (g_nev || g_fifo >= 0) run_cmd("focus", "");   /* injected input: the (dummy) window has the pointer */
    }
    if (!g_script_done) {
        unsigned now = p_SDL_GetTicks() - g_t0;
        while (g_iev < g_nev && g_ev[g_iev].t <= now) { run_cmd(g_ev[g_iev].cmd, g_ev[g_iev].arg); g_iev++; }
        if (g_iev >= g_nev) g_script_done = 1;
    }
    poll_fifo();
    if (g_ndefer) run_deferred();
    int r = p_SDL_PollEvent_ ? p_SDL_PollEvent_(e) : 0;
    if (r && e && (e->type == SDL_KEYDOWN || e->type == SDL_KEYUP || e->type == SDL_TEXTINPUT) && cd_env_on("RECOMP_INPUT_TRACE"))
        cd_log("input: poll -> type 0x%x sym=0x%x", e->type, e->type == SDL_TEXTINPUT ? 0 : e->key.keysym.sym);
    return r;
}

static Uint32 x86_SDL_GetMouseState(int *x, int *y) {
    io_init();
    if (g_mouse_used) { if (x) *x = g_mx; if (y) *y = g_my; return g_mbuttons; }
    Uint32 (*real)(int *, int *) = (Uint32 (*)(int *, int *))cd_dlsym("SDL_GetMouseState");
    return real ? real(x, y) : 0;
}

/* RECOMP_RC_TRACE=1: once per second log the most common SDL_RenderCopy destination size (tile size actually drawn) */
static unsigned g_rc_last, g_rc_n; static int g_rc_w[8], g_rc_h[8]; static unsigned g_rc_c[8];
static int x86_SDL_RenderCopy(SDL_Renderer *r, SDL_Texture *t, const SDL_Rect *s, const SDL_Rect *d) {
    io_init();
    static int (*real)(SDL_Renderer *, SDL_Texture *, const SDL_Rect *, const SDL_Rect *);
    static int on = -1;
    if (!real) real = (__typeof__(real))cd_dlsym("SDL_RenderCopy");
    if (on < 0) on = cd_env_on("RECOMP_RC_TRACE");
    if (on && d) {
        int i; for (i = 0; i < 8 && g_rc_c[i] && !(g_rc_w[i] == d->w && g_rc_h[i] == d->h); i++) ;
        if (i < 8) { if (!g_rc_c[i]) { g_rc_w[i] = d->w; g_rc_h[i] = d->h; } g_rc_c[i]++; }
        static int lw, lh;
        if (d->w < 64 && d->h < 64 && (d->w != lw || d->h != lh)) { cd_log("rc: t=%u tile size now %dx%d", p_SDL_GetTicks(), d->w, d->h); lw = d->w; lh = d->h; }
        g_rc_n++;
        unsigned now = p_SDL_GetTicks();
        if (now - g_rc_last >= 1000) {
            char b[256]; int o = 0;
            for (i = 0; i < 8 && g_rc_c[i]; i++) o += snprintf(b + o, sizeof b - o, " %dx%d:%u", g_rc_w[i], g_rc_h[i], g_rc_c[i]);
            cd_log("rc: t=%u %u copies,%s", now, g_rc_n, b);
            memset(g_rc_c, 0, sizeof g_rc_c); g_rc_n = 0; g_rc_last = now;
        }
    }
    return real(r, t, s, d);
}
static int x86_SDL_RenderSetLogicalSize(SDL_Renderer *r, int w, int h) {
    io_init();
    int (*real)(SDL_Renderer *, int, int) = (int (*)(SDL_Renderer *, int, int))cd_dlsym("SDL_RenderSetLogicalSize");
    if (cd_env_on("RECOMP_RC_TRACE")) cd_log("rc: SDL_RenderSetLogicalSize %d %d", w, h);
    return real(r, w, h);
}

struct df_override { const char *name; void *fn; };
const struct df_override df_io_overrides[] = {
    {"SDL_RenderPresent", x86_SDL_RenderPresent}, {"SDL_PollEvent", x86_SDL_PollEvent},
    {"SDL_GetMouseState", x86_SDL_GetMouseState},
    {"SDL_RenderCopy", x86_SDL_RenderCopy}, {"SDL_RenderSetLogicalSize", x86_SDL_RenderSetLogicalSize}, {0, 0},
};
