/* fmod_sdl.c - FMOD emulation for DF on SDL2_mixer (the shipped x86 libfmod.so.14 / libfmodstudio.so.14 cannot run
 * on ARM; DEVLOG 2026-12-06). Native-ABI functions called through the generic adapter: C++ member functions are
 * plain functions with `this` first (x86 rdi -> x0), floats in xmm -> v regs, bool in the low byte.
 *
 * What DF Classic 53.17 has: data/sound/song_title.ogg and song_game.ogg (no FMOD Studio banks; the x86 reference
 * logs "could not initialize FMOD studio system" and missing banks). So:
 *   Studio::System::create  OK (dummy object)        Studio::System::initialize  FMOD_ERR_OUTPUT_INIT (as x86 ref)
 *   other Studio calls      FMOD_ERR_INVALID_HANDLE  (never reached when initialize fails)
 *   Core: System/Sound/Channel/ChannelGroup/DSP subset:
 *     createStream(path) -> Mix_LoadMUS (one music voice: SDL_mixer plays one Mix_Music at a time)
 *     playSound -> Mix_PlayMusic (paused flag honoured), Channel volume * group volume -> Mix_VolumeMusic
 *     fade points / setDelay applied on System::update against a 48 kHz DSP clock from SDL_GetTicks
 *     setCallback: END callback invoked from System::update when the music stopped (lifted callback, cd_x86_call)
 *     DSP objects are inert placeholders (reverb/low-pass not emulated)
 * RECOMP_FMOD_TRACE=1 logs every call. RECOMP_NO_AUDIO=1 makes System::init fail (silent game).
 * Audio PCM tee for the emulated/Android rigs: RECOMP_AUDIO_WAV=<file> records the mix (Mix_SetPostMix).
 */
#include "df_rt.h"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

enum { FMOD_OK = 0, FMOD_ERR_FILE_NOTFOUND = 18, FMOD_ERR_INVALID_HANDLE = 30, FMOD_ERR_INVALID_PARAM = 31,
       FMOD_ERR_OUTPUT_INIT = 41, FMOD_ERR_INITIALIZATION = 34 };
#define DSP_RATE 48000ULL

/* ---- SDL / SDL_mixer entry points (dlsym: the runtime does not link SDL directly) ---- */
typedef struct Mix_Music Mix_Music;
static int (*p_SDL_InitSubSystem)(uint32_t);
static uint32_t (*p_SDL_GetTicks)(void);
static int (*p_Mix_OpenAudio)(int, uint16_t, int, int);
static Mix_Music *(*p_Mix_LoadMUS)(const char *);
static void (*p_Mix_FreeMusic)(Mix_Music *);
static int (*p_Mix_PlayMusic)(Mix_Music *, int);
static int (*p_Mix_VolumeMusic)(int);
static void (*p_Mix_PauseMusic)(void);
static void (*p_Mix_ResumeMusic)(void);
static int (*p_Mix_HaltMusic)(void);
static int (*p_Mix_PlayingMusic)(void);
static double (*p_Mix_GetMusicPosition)(Mix_Music *);
static double (*p_Mix_MusicDuration)(Mix_Music *);
static void (*p_Mix_SetPostMix)(void (*)(void *, uint8_t *, int), void *);
static const char *(*p_SDL_GetError)(void);
static int g_trace = -1;
#define TR(...) do { if (g_trace < 0) g_trace = cd_env_on("RECOMP_FMOD_TRACE"); if (g_trace) cd_log("fmod: " __VA_ARGS__); } while (0)

static int load_sdl(void) {
    static int done = 0;
    if (done) return done > 0;
#define L(sym) if (!(p_##sym = (__typeof__(p_##sym))cd_dlsym(#sym))) { cd_log("fmod: %s missing", #sym); done = -1; return 0; }
    L(SDL_InitSubSystem) L(SDL_GetTicks) L(SDL_GetError) L(Mix_OpenAudio) L(Mix_LoadMUS) L(Mix_FreeMusic) L(Mix_PlayMusic)
    L(Mix_VolumeMusic) L(Mix_PauseMusic) L(Mix_ResumeMusic) L(Mix_HaltMusic) L(Mix_PlayingMusic)
#undef L
    p_Mix_GetMusicPosition = (__typeof__(p_Mix_GetMusicPosition))cd_dlsym("Mix_GetMusicPosition");
    p_Mix_MusicDuration = (__typeof__(p_Mix_MusicDuration))cd_dlsym("Mix_MusicDuration");
    p_Mix_SetPostMix = (__typeof__(p_Mix_SetPostMix))cd_dlsym("Mix_SetPostMix");
    done = 1; return 1;
}

/* ---- objects ---- */
#define MAXFADE 8
struct fsys;
struct fgroup { uint32_t magic; float volume; struct fgroup *parent; };
struct fsound { uint32_t magic; Mix_Music *mus; int loops; void *user; char path[512]; };
struct fchan {
    uint32_t magic; struct fsound *snd; struct fgroup *group;
    float volume; int paused, playing, ended_reported;
    void *user; uint64_t cb;                                  /* x86 FMOD_CHANNELCONTROL_CALLBACK */
    int nfade; uint64_t fclock[MAXFADE]; float fvol[MAXFADE];
    uint64_t delay_end;                                       /* stop at this DSP clock (0 = none) */
};
struct fdsp { uint32_t magic; int active; int type; };
struct fsys { uint32_t magic; int inited; struct fgroup master; struct fchan *music; };
struct fstudio { uint32_t magic; };
#define M_SYS 0x53595346u
#define M_GRP 0x47525046u
#define M_SND 0x534e4446u
#define M_CHN 0x43484e46u
#define M_DSP 0x44535046u
#define M_STU 0x53545546u
static struct fsys *g_sys;

static uint64_t dsp_clock(void) { return load_sdl() ? (uint64_t)p_SDL_GetTicks() * DSP_RATE / 1000ULL : 0; }
static float group_vol(struct fgroup *g) { float v = 1.0f; for (int i = 0; g && i < 8; g = g->parent, i++) v *= g->volume; return v; }
static float fade_vol(struct fchan *c, uint64_t now) {
    if (!c->nfade) return 1.0f;
    if (now <= c->fclock[0]) return c->fvol[0];
    for (int i = 1; i < c->nfade; i++)
        if (now <= c->fclock[i]) {
            double t = (double)(now - c->fclock[i - 1]) / (double)(c->fclock[i] - c->fclock[i - 1] ? c->fclock[i] - c->fclock[i - 1] : 1);
            return (float)(c->fvol[i - 1] + (c->fvol[i] - c->fvol[i - 1]) * t);
        }
    return c->fvol[c->nfade - 1];
}
static void apply_music_volume(struct fchan *c) {
    if (!c || !g_sys || g_sys->music != c || !load_sdl()) return;
    float v = c->volume * group_vol(c->group) * fade_vol(c, dsp_clock());
    if (v < 0) v = 0;
    if (v > 1) v = 1;
    int mv = (int)(v * 128.0f + 0.5f);
    static int last = -1; if (mv != last) { TR("music volume -> %d/128", mv); last = mv; }
    p_Mix_VolumeMusic(mv);
}
static int chan_playing(struct fchan *c) {
    return c && g_sys && g_sys->music == c && c->playing && load_sdl() && p_Mix_PlayingMusic();
}

/* ---- PCM tee (RECOMP_AUDIO_WAV): raw s16le stereo 44.1 kHz with a WAV header patched at exit ---- */
static FILE *g_wav; static uint32_t g_wav_bytes;
/* RECOMP_AUDIO_FIFO=<path>: Android exec'd model - the same PCM goes to a FIFO the app plays with AudioTrack.
   Non-blocking: opened lazily once a reader exists (ENXIO before), data dropped when the pipe is full. */
static const char *g_fifo_path; static int g_fifo_fd = -1; static unsigned g_fifo_retry;
static unsigned long long g_fifo_ok, g_fifo_drop; static unsigned g_fifo_calls; static int g_fifo_peak;
static void fifo_write(const uint8_t *b, int len) {
    /* diagnostics (device has no listener here): every 430 callbacks (~10 s at 1024-frame chunks) log bytes written / dropped and the peak */
    const int16_t *s16 = (const int16_t *)b;
    for (int i = 0; i < len / 2; i++) { int v = s16[i] < 0 ? -s16[i] : s16[i]; if (v > g_fifo_peak) g_fifo_peak = v; }
    if (++g_fifo_calls % 430 == 0) {
        cd_log("fmod: fifo %s, %llu KB written, %llu KB dropped, peak %d/32767", g_fifo_fd < 0 ? "not open" : "open",
               g_fifo_ok / 1024, g_fifo_drop / 1024, g_fifo_peak);
        g_fifo_peak = 0;
    }
    if (g_fifo_fd < 0) {
        g_fifo_drop += (unsigned)len;
        if (++g_fifo_retry % 8) return;                       /* retry ~ every 8 callbacks */
        g_fifo_fd = open(g_fifo_path, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
        if (g_fifo_fd < 0) return;
        cd_log("fmod: audio FIFO opened (app is reading)");
    }
    ssize_t r = write(g_fifo_fd, b, (size_t)len);
    if (r > 0) g_fifo_ok += (unsigned long long)r;
    if (r < len) g_fifo_drop += (unsigned long long)(len - (r > 0 ? r : 0));
    if (r < 0 && errno == EPIPE) { close(g_fifo_fd); g_fifo_fd = -1; }
}
static void postmix(void *u, uint8_t *stream, int len) {
    (void)u;
    if (g_wav) { fwrite(stream, 1, (size_t)len, g_wav); g_wav_bytes += (uint32_t)len; }
    if (g_fifo_path) fifo_write(stream, len);
}
static void wav_close(void) {
    if (!g_wav) return;
    uint32_t h[11] = {0x46464952u, 36 + g_wav_bytes, 0x45564157u, 0x20746d66u, 16, 0x00020001u, 44100, 44100 * 4, 0x00100004u,
                      0x61746164u, g_wav_bytes};
    fseek(g_wav, 0, SEEK_SET); fwrite(h, 4, 11, g_wav); fclose(g_wav); g_wav = 0;
}

/* ---- C API + System ---- */
static int FMOD_System_Create(struct fsys **out, unsigned ver) {
    TR("FMOD_System_Create(ver=0x%x)", ver);
    if (!out) return FMOD_ERR_INVALID_PARAM;
    struct fsys *s = calloc(1, sizeof *s); s->magic = M_SYS; s->master.magic = M_GRP; s->master.volume = 1.0f;
    g_sys = s; *out = s; return FMOD_OK;
}
static int System_init(struct fsys *s, int maxch, unsigned flags, void *extra) {
    TR("System::init(maxch=%d, flags=0x%x)", maxch, flags); (void)extra;
    if (!s || s->magic != M_SYS) return FMOD_ERR_INVALID_HANDLE;
    if (cd_env_on("RECOMP_NO_AUDIO") || !load_sdl()) return FMOD_ERR_OUTPUT_INIT;
    if (p_SDL_InitSubSystem(0x10 /* SDL_INIT_AUDIO */) != 0) { cd_log("fmod: SDL audio init failed: %s", p_SDL_GetError()); return FMOD_ERR_OUTPUT_INIT; }
    if (p_Mix_OpenAudio(44100, 0x8010 /* AUDIO_S16SYS */, 2, 2048) != 0) { cd_log("fmod: Mix_OpenAudio failed: %s", p_SDL_GetError()); return FMOD_ERR_OUTPUT_INIT; }
    const char *fifo = getenv("RECOMP_AUDIO_FIFO");
    if (fifo && *fifo && p_Mix_SetPostMix) {
        mkfifo(fifo, 0666); signal(SIGPIPE, SIG_IGN); g_fifo_path = fifo; p_Mix_SetPostMix(postmix, 0);
        cd_log("fmod: streaming mix (s16le stereo 44100) to FIFO %s", fifo);
    }
    const char *wav = getenv("RECOMP_AUDIO_WAV");
    if (wav && *wav && p_Mix_SetPostMix && (g_wav = fopen(wav, "wb"))) {
        uint8_t z[44] = {0}; fwrite(z, 1, 44, g_wav); p_Mix_SetPostMix(postmix, 0); atexit(wav_close);
        cd_log("fmod: recording mix to %s", wav);
    }
    s->inited = 1; return FMOD_OK;
}
static int System_release(struct fsys *s) { TR("System::release"); if (load_sdl() && s && s->inited) p_Mix_HaltMusic(); wav_close(); return FMOD_OK; }
static void fire_end(struct fchan *c) {
    if (c->ended_reported) return;
    c->ended_reported = 1;
    if (c->cb) {
        TR("END callback 0x%llx for channel %p", (unsigned long long)c->cb, (void *)c);
        /* FMOD_RESULT cb(FMOD_CHANNELCONTROL *, CONTROLTYPE=0 channel, CALLBACK_END=0, void *, void *) */
        cd_x86_call4(c->cb, (uint64_t)(uintptr_t)c, 0, 0, 0);
    }
}
static int System_update(struct fsys *s) {
    if (!s || s->magic != M_SYS) return FMOD_ERR_INVALID_HANDLE;
    struct fchan *c = s->music;
    if (c && c->playing) {
        uint64_t now = dsp_clock();
        if (c->delay_end && now >= c->delay_end) {
            TR("delayed stop of channel %p", (void *)c);
            if (load_sdl()) p_Mix_HaltMusic();
            c->playing = 0; c->delay_end = 0; fire_end(c);
        } else if (!c->paused && load_sdl() && !p_Mix_PlayingMusic()) {
            c->playing = 0; fire_end(c);
        } else apply_music_volume(c);
    }
    return FMOD_OK;
}
static int System_createStream(struct fsys *s, const char *name, unsigned mode, void *exinfo, struct fsound **out) {
    TR("System::createStream(\"%s\", mode=0x%x)", name ? name : "(null)", mode); (void)exinfo;
    if (!s || !out || !name) return FMOD_ERR_INVALID_PARAM;
    if (!load_sdl()) return FMOD_ERR_OUTPUT_INIT;
    /* Classic ships 2 of the songs its raws name; a missing file must fail here: on Android SDL_RWFromFile falls
       back to the Java asset manager, and the exec'd game process has no Java VM (device crash, build 6). */
    if (access(name, R_OK) != 0) { cd_log("fmod: stream %s missing -> FMOD_ERR_FILE_NOTFOUND", name); *out = 0; return FMOD_ERR_FILE_NOTFOUND; }
    Mix_Music *m = p_Mix_LoadMUS(name);
    if (!m) { cd_log("fmod: cannot load %s: %s", name, p_SDL_GetError()); *out = 0; return FMOD_ERR_FILE_NOTFOUND; }
    struct fsound *x = calloc(1, sizeof *x); x->magic = M_SND; x->mus = m;
    x->loops = (mode & 0x2 /* FMOD_LOOP_NORMAL */) ? -1 : 0;
    snprintf(x->path, sizeof x->path, "%s", name);
    *out = x; return FMOD_OK;
}
static int System_createChannelGroup(struct fsys *s, const char *name, struct fgroup **out) {
    TR("System::createChannelGroup(\"%s\")", name ? name : ""); (void)s;
    struct fgroup *g = calloc(1, sizeof *g); g->magic = M_GRP; g->volume = 1.0f; g->parent = g_sys ? &g_sys->master : 0;
    *out = g; return FMOD_OK;
}
static int System_getMasterChannelGroup(struct fsys *s, struct fgroup **out) { *out = &s->master; return FMOD_OK; }
static int System_playSound(struct fsys *s, struct fsound *snd, struct fgroup *g, int paused, struct fchan **out) {
    paused &= 0xff;
    TR("System::playSound(%s, paused=%d)", snd ? snd->path : "(null)", paused);
    if (!s || !snd || snd->magic != M_SND) return FMOD_ERR_INVALID_PARAM;
    struct fchan *c = calloc(1, sizeof *c); c->magic = M_CHN; c->snd = snd; c->group = g ? g : &s->master;
    c->volume = 1.0f; c->paused = paused; c->playing = 1;
    if (s->music && s->music != c) { s->music->playing = 0; }
    s->music = c;
    if (load_sdl()) {
        p_Mix_HaltMusic();
        if (p_Mix_PlayMusic(snd->mus, snd->loops) != 0) { cd_log("fmod: Mix_PlayMusic failed: %s", p_SDL_GetError()); c->playing = 0; }
        if (paused) p_Mix_PauseMusic();
        apply_music_volume(c);
    }
    if (out) *out = c;
    return FMOD_OK;
}
static int System_getSoftwareFormat(struct fsys *s, int *rate, int *spk, int *raw) {
    (void)s; if (rate) *rate = 44100; if (spk) *spk = 3 /* STEREO */; if (raw) *raw = 0; return FMOD_OK;
}
static int System_setReverbProperties(struct fsys *s, int i, const void *p) { (void)s; (void)i; (void)p; return FMOD_OK; }
static int System_createDSPByType(struct fsys *s, int type, struct fdsp **out) {
    (void)s; struct fdsp *d = calloc(1, sizeof *d); d->magic = M_DSP; d->type = type; d->active = 1; *out = d; return FMOD_OK;
}

/* ---- ChannelControl / Channel ---- */
#define CH(c) do { if (!(c) || (c)->magic != M_CHN) return FMOD_ERR_INVALID_HANDLE; } while (0)
static int CC_isPlaying(struct fchan *c, uint8_t *b) { CH(c); *b = (uint8_t)chan_playing(c); return FMOD_OK; }
static int CC_stop(struct fchan *c) {
    CH(c); TR("Channel::stop %p", (void *)c);
    if (chan_playing(c) && load_sdl()) p_Mix_HaltMusic();
    c->playing = 0; fire_end(c); return FMOD_OK;
}
static int CC_setVolume(struct fchan *c, float v) { CH(c); c->volume = v; apply_music_volume(c); return FMOD_OK; }
static int CC_getVolume(struct fchan *c, float *v) { CH(c); *v = c->volume; return FMOD_OK; }
static int CC_getAudibility(struct fchan *c, float *v) { CH(c); *v = chan_playing(c) ? c->volume * group_vol(c->group) * fade_vol(c, dsp_clock()) : 0; return FMOD_OK; }
static int CC_setPaused(struct fchan *c, int p) {
    CH(c); p &= 0xff; c->paused = p;
    if (g_sys && g_sys->music == c && load_sdl()) { if (p) p_Mix_PauseMusic(); else p_Mix_ResumeMusic(); }
    return FMOD_OK;
}
static int CC_setPan(struct fchan *c, float p) { (void)c; (void)p; return FMOD_OK; }
static int CC_setLowPassGain(struct fchan *c, float g) { (void)c; (void)g; return FMOD_OK; }
static int CC_getLowPassGain(struct fchan *c, float *g) { (void)c; *g = 1.0f; return FMOD_OK; }
static int CC_setReverbProperties(struct fchan *c, int i, float w) { (void)c; (void)i; (void)w; return FMOD_OK; }
static int CC_setVolumeRamp(struct fchan *c, int r) { (void)c; (void)r; return FMOD_OK; }
static int CC_setUserData(struct fchan *c, void *u) { CH(c); c->user = u; return FMOD_OK; }
static int CC_getUserData(struct fchan *c, void **u) { CH(c); *u = c->user; return FMOD_OK; }
static int CC_getSystemObject(struct fchan *c, struct fsys **s) { (void)c; *s = g_sys; return FMOD_OK; }
static int CC_setCallback(struct fchan *c, uint64_t cb) { CH(c); c->cb = cb; TR("Channel::setCallback 0x%llx", (unsigned long long)cb); return FMOD_OK; }
static int CC_getDSPClock(struct fchan *c, uint64_t *dsp, uint64_t *parent) { (void)c; uint64_t n = dsp_clock(); if (dsp) *dsp = n; if (parent) *parent = n; return FMOD_OK; }
static int CC_setDelay(struct fchan *c, uint64_t start, uint64_t end, int stopch) {
    CH(c); (void)start; TR("Channel::setDelay(end=%llu, stop=%d)", (unsigned long long)end, stopch & 0xff);
    c->delay_end = (stopch & 0xff) ? end : 0; return FMOD_OK;
}
static int CC_addFadePoint(struct fchan *c, uint64_t clock, float vol) {
    CH(c);
    if (c->nfade >= MAXFADE) { memmove(c->fclock, c->fclock + 1, sizeof c->fclock[0] * (MAXFADE - 1));
                               memmove(c->fvol, c->fvol + 1, sizeof c->fvol[0] * (MAXFADE - 1)); c->nfade--; }
    int i = c->nfade;
    while (i > 0 && c->fclock[i - 1] > clock) { c->fclock[i] = c->fclock[i - 1]; c->fvol[i] = c->fvol[i - 1]; i--; }
    c->fclock[i] = clock; c->fvol[i] = vol; c->nfade++;
    apply_music_volume(c); return FMOD_OK;
}
static int CC_removeFadePoints(struct fchan *c, uint64_t a, uint64_t b) {
    CH(c); int j = 0;
    for (int i = 0; i < c->nfade; i++) if (c->fclock[i] < a || c->fclock[i] > b) { c->fclock[j] = c->fclock[i]; c->fvol[j] = c->fvol[i]; j++; }
    c->nfade = j; return FMOD_OK;
}
static int CC_getFadePoints(struct fchan *c, unsigned *n, uint64_t *clk, float *vol) {
    CH(c); if (n) *n = (unsigned)c->nfade;
    for (int i = 0; i < c->nfade; i++) { if (clk) clk[i] = c->fclock[i]; if (vol) vol[i] = c->fvol[i]; }
    return FMOD_OK;
}
static int CC_removeDSP(struct fchan *c, struct fdsp *d) { (void)c; (void)d; return FMOD_OK; }
static int CC_getNumDSPs(struct fchan *c, int *n) { (void)c; *n = 0; return FMOD_OK; }
static int CC_getDSP(struct fchan *c, int i, struct fdsp **d) { (void)c; (void)i; *d = 0; return FMOD_ERR_INVALID_PARAM; }
static int Channel_getCurrentSound(struct fchan *c, struct fsound **s) { CH(c); *s = c->snd; return FMOD_OK; }
static int Channel_getPosition(struct fchan *c, unsigned *pos, unsigned unit) {
    CH(c); double sec = (chan_playing(c) && p_Mix_GetMusicPosition) ? p_Mix_GetMusicPosition(c->snd->mus) : 0;
    if (sec < 0) sec = 0;
    *pos = unit == 1 /* MS */ ? (unsigned)(sec * 1000.0) : unit == 2 /* PCM */ ? (unsigned)(sec * 44100.0) : (unsigned)(sec * 1000.0);
    return FMOD_OK;
}
static int Channel_setChannelGroup(struct fchan *c, struct fgroup *g) { CH(c); c->group = g; apply_music_volume(c); return FMOD_OK; }

/* ---- ChannelGroup (shares ChannelControl entry points by name; group objects carry M_GRP) ---- */
static int CG_getNumChannels(struct fgroup *g, int *n) { (void)g; *n = (g_sys && g_sys->music && g_sys->music->group == g && chan_playing(g_sys->music)) ? 1 : 0; return FMOD_OK; }
static int CG_getChannel(struct fgroup *g, int i, struct fchan **c) { (void)g; *c = (i == 0 && g_sys) ? g_sys->music : 0; return *c ? FMOD_OK : FMOD_ERR_INVALID_PARAM; }
static int CG_release(struct fgroup *g) { (void)g; return FMOD_OK; }
/* group-aware wrappers for ChannelControl calls that DF also makes on groups */
static int CCx_setVolume(void *o, float v) {
    if (o && ((struct fgroup *)o)->magic == M_GRP) { ((struct fgroup *)o)->volume = v; if (g_sys) apply_music_volume(g_sys->music); return FMOD_OK; }
    return CC_setVolume(o, v);
}
static int CCx_getVolume(void *o, float *v) {
    if (o && ((struct fgroup *)o)->magic == M_GRP) { *v = ((struct fgroup *)o)->volume; return FMOD_OK; }
    return CC_getVolume(o, v);
}
#define GRPOK(fn, ...) if (o && ((struct fgroup *)o)->magic == M_GRP) return FMOD_OK; return fn(__VA_ARGS__)
static int CCx_stop(void *o) { if (o && ((struct fgroup *)o)->magic == M_GRP) { if (g_sys && g_sys->music) CC_stop(g_sys->music); return FMOD_OK; } return CC_stop(o); }
static int CCx_isPlaying(void *o, uint8_t *b) { if (o && ((struct fgroup *)o)->magic == M_GRP) { *b = g_sys && chan_playing(g_sys->music); return FMOD_OK; } return CC_isPlaying(o, b); }
static int CCx_setPaused(void *o, int p) { if (o && ((struct fgroup *)o)->magic == M_GRP) { if (g_sys && g_sys->music) CC_setPaused(g_sys->music, p); return FMOD_OK; } return CC_setPaused(o, p); }
static int CCx_addDSP(void *o, int i, struct fdsp *d) { (void)o; (void)i; (void)d; return FMOD_OK; }
static int CCx_setUserData(void *o, void *u) { GRPOK(CC_setUserData, o, u); }
static int CCx_getUserData(void *o, void **u) { if (o && ((struct fgroup *)o)->magic == M_GRP) { *u = 0; return FMOD_OK; } return CC_getUserData(o, u); }
static int CCx_setCallback(void *o, uint64_t cb) { GRPOK(CC_setCallback, o, cb); }
static int CCx_getDSPClock(void *o, uint64_t *a, uint64_t *b) { return CC_getDSPClock(o, a, b); }
static int CCx_addFadePoint(void *o, uint64_t c, float v) { GRPOK(CC_addFadePoint, o, c, v); }
static int CCx_removeFadePoints(void *o, uint64_t a, uint64_t b) { GRPOK(CC_removeFadePoints, o, a, b); }
static int CCx_getFadePoints(void *o, unsigned *n, uint64_t *c, float *v) { if (o && ((struct fgroup *)o)->magic == M_GRP) { if (n) *n = 0; return FMOD_OK; } return CC_getFadePoints(o, n, c, v); }
static int CCx_setDelay(void *o, uint64_t a, uint64_t b, int s) { GRPOK(CC_setDelay, o, a, b, s); }
static int CCx_getAudibility(void *o, float *v) { if (o && ((struct fgroup *)o)->magic == M_GRP) { *v = ((struct fgroup *)o)->volume; return FMOD_OK; } return CC_getAudibility(o, v); }

/* ---- Sound ---- */
#define SN(s) do { if (!(s) || (s)->magic != M_SND) return FMOD_ERR_INVALID_HANDLE; } while (0)
static int Sound_release(struct fsound *s) { SN(s); TR("Sound::release %s", s->path);
    if (g_sys && g_sys->music && g_sys->music->snd == s) { if (load_sdl()) p_Mix_HaltMusic(); g_sys->music->playing = 0; g_sys->music = 0; }
    if (load_sdl()) p_Mix_FreeMusic(s->mus);
    s->magic = 0; free(s); return FMOD_OK; }
static int Sound_getLength(struct fsound *s, unsigned *len, unsigned unit) {
    SN(s); double d = p_Mix_MusicDuration ? p_Mix_MusicDuration(s->mus) : 0; if (d < 0) d = 0;
    *len = unit == 2 ? (unsigned)(d * 44100.0) : (unsigned)(d * 1000.0); return FMOD_OK;
}
static int Sound_getLoopCount(struct fsound *s, int *n) { SN(s); *n = s->loops; return FMOD_OK; }
static int Sound_setLoopCount(struct fsound *s, int n) { SN(s); s->loops = n; return FMOD_OK; }
static int Sound_getOpenState(struct fsound *s, int *st, unsigned *pct, uint8_t *starving, uint8_t *busy) {
    SN(s); if (st) *st = 0 /* READY */; if (pct) *pct = 100; if (starving) *starving = 0; if (busy) *busy = 0; return FMOD_OK;
}
static int Sound_setUserData(struct fsound *s, void *u) { SN(s); s->user = u; return FMOD_OK; }
static int Sound_getUserData(struct fsound *s, void **u) { SN(s); *u = s->user; return FMOD_OK; }

/* ---- DSP ---- */
static int DSP_getActive(struct fdsp *d, uint8_t *a) { *a = d ? (uint8_t)d->active : 0; return FMOD_OK; }
static int DSP_setActive(struct fdsp *d, int a) { if (d) d->active = a & 0xff; return FMOD_OK; }
static int DSP_getInfo(struct fdsp *d, char *name, unsigned *ver, int *ch, int *cw, int *ch2) {
    (void)d; if (name) strcpy(name, "emulated"); if (ver) *ver = 0; if (ch) *ch = 2; if (cw) *cw = 0; if (ch2) *ch2 = 0; return FMOD_OK;
}
static int DSP_getNumInputs(struct fdsp *d, int *n) { (void)d; *n = 0; return FMOD_OK; }
static int DSP_getNumOutputs(struct fdsp *d, int *n) { (void)d; *n = 0; return FMOD_OK; }
static int DSP_getWetDryMix(struct fdsp *d, float *a, float *b, float *c) { (void)d; if (a) *a = 1; if (b) *b = 1; if (c) *c = 0; return FMOD_OK; }

/* ---- Studio (no banks in DF Classic: initialize fails like on the x86 reference) ---- */
static int Studio_create(struct fstudio **out, unsigned ver) {
    TR("Studio::System::create(ver=0x%x)", ver);
    struct fstudio *s = calloc(1, sizeof *s); s->magic = M_STU; *out = s; return FMOD_OK;
}
static int Studio_initialize(struct fstudio *s, int maxch, unsigned sf, unsigned f, void *x) {
    (void)s; (void)maxch; (void)sf; (void)f; (void)x;
    /* A real PC with an audio device initializes the Studio system (the qemu reference fails only for lack of a
       device); bank/event lookups then fail on their own (Classic ships no banks). RECOMP_NO_AUDIO=1 = qemu-like. */
    if (cd_env_on("RECOMP_NO_AUDIO")) { TR("Studio::System::initialize -> FMOD_ERR_OUTPUT_INIT (RECOMP_NO_AUDIO)"); return FMOD_ERR_OUTPUT_INIT; }
    TR("Studio::System::initialize -> FMOD_OK");
    return FMOD_OK;
}
static int Studio_ok(void) { return FMOD_OK; }
/* Studio calls with an out-pointer: NULL it and fail (FMOD does the same on an uninitialized system) */
/* Banks: Classic ships none. songs.bank alone is reported loaded (a dummy handle): DF's dfaudio looks a song up
   through its loaded-bank table, so with that bank missing is_song_playing() is always false, start_song never
   reaches getEvent in fortress mode, and DF retries loadBankFile every frame (DEVLOG 2026-12-07 16:30). */
static struct { uint32_t magic; } g_songs_bank = { 0x4b4e4142u };
static int Studio_loadBankFile(void *s, const char *p, unsigned f, void **out) {
    (void)s; (void)f;
    size_t n = p ? strlen(p) : 0;
    if (n >= 10 && !strcmp(p + n - 10, "songs.bank") && !cd_env_on("RECOMP_NO_AUDIO")) {
        TR("Studio::System::loadBankFile(\"%s\") -> FMOD_OK (emulated, no data)", p);
        if (out) *out = &g_songs_bank; return FMOD_OK;
    }
    TR("Studio::System::loadBankFile(\"%s\") -> FMOD_ERR_FILE_NOTFOUND", p ? p : "");
    if (out) *out = 0; return FMOD_ERR_FILE_NOTFOUND; }
/* ---- Studio song events -> the two .ogg files Classic ships (deliberate deviation, DEVLOG 2026-12-06 19:40):
   DF asks for "event:/Songs/<Name>" (songs.bank is not shipped). The first song of the session plays
   data/sound/song_title.ogg, later ones data/sound/song_game.ogg. Buses carry volume. Other events stay missing. */
#define M_EVD 0x44564546u
#define M_EVI 0x49564546u
#define M_BUS 0x53554246u
struct fevdesc { uint32_t magic; char path[128]; };
struct fevinst { uint32_t magic; struct fevdesc *d; struct fchan *ch; struct fsound *snd; };
struct fbus { uint32_t magic; char path[64]; float volume; };
static struct fevdesc *g_evd[64]; static int g_nevd;
static struct fbus *g_bus[16]; static int g_nbus;
static int g_songs_started;
static float bus_music_volume(void) {
    float v = 1.0f;
    for (int i = 0; i < g_nbus; i++)
        if (!strcmp(g_bus[i]->path, "bus:/") || !strcmp(g_bus[i]->path, "bus:/Music") || !strcmp(g_bus[i]->path, "bus:/Music/Songs"))
            v *= g_bus[i]->volume;                 /* songs: master -> Music -> Songs (Cards is a sibling bus) */
    return v;
}
static int Studio_getEvent(void *s, const char *p, void **out) {
    (void)s;
    if (!p || strncmp(p, "event:/Songs/", 13) || cd_env_on("RECOMP_NO_AUDIO")) {
        TR("Studio::getEvent(%s) -> not emulated", p ? p : "(null)");
        if (out) *out = 0; return FMOD_ERR_INVALID_HANDLE;
    }
    for (int i = 0; i < g_nevd; i++) if (!strcmp(g_evd[i]->path, p)) { *out = g_evd[i]; return FMOD_OK; }
    if (g_nevd == 64) { *out = 0; return FMOD_ERR_INVALID_HANDLE; }
    struct fevdesc *d = calloc(1, sizeof *d); d->magic = M_EVD; snprintf(d->path, sizeof d->path, "%s", p);
    g_evd[g_nevd++] = d; *out = d; cd_log("fmod: song event %s -> emulated", p);
    return FMOD_OK;
}
static int Studio_getBus(void *s, const char *p, void **out) {
    (void)s;
    for (int i = 0; i < g_nbus; i++) if (!strcmp(g_bus[i]->path, p)) { *out = g_bus[i]; return FMOD_OK; }
    if (g_nbus == 16 || !p) { *out = 0; return FMOD_ERR_INVALID_HANDLE; }
    struct fbus *b = calloc(1, sizeof *b); b->magic = M_BUS; b->volume = 1.0f; snprintf(b->path, sizeof b->path, "%s", p);
    g_bus[g_nbus++] = b; *out = b; return FMOD_OK;
}
static int Bus_setVolume(struct fbus *b, float v) {
    if (!b || b->magic != M_BUS) return FMOD_ERR_INVALID_HANDLE;
    TR("Bus::setVolume(%s, %.3f)", b->path, v);
    b->volume = v; if (g_sys && g_sys->music) { g_sys->music->volume = bus_music_volume(); apply_music_volume(g_sys->music); } return FMOD_OK;
}
static int Studio_createInstance(struct fevdesc *d, void **out) {
    if (!d || d->magic != M_EVD) { if (out) *out = 0; return FMOD_ERR_INVALID_HANDLE; }
    struct fevinst *e = calloc(1, sizeof *e); e->magic = M_EVI; e->d = d; *out = e; TR("EventDescription::createInstance(%s) -> %p", d->path, (void *)e); return FMOD_OK;
}
static int EvD_false(void *d, uint8_t *b) { (void)d; if (b) *b = 0; return FMOD_OK; }
static int EvI_start(struct fevinst *e) {
    if (!e || e->magic != M_EVI) return FMOD_ERR_INVALID_HANDLE;
    if (!g_sys) { struct fsys *s; FMOD_System_Create(&s, 0); if (System_init(s, 32, 0, 0) != FMOD_OK) return FMOD_ERR_OUTPUT_INIT; }
    const char *file = g_songs_started++ ? "data/sound/song_game.ogg" : "data/sound/song_title.ogg";
    cd_log("fmod: song start %s -> %s (bus volume %.2f)", e->d->path, file, bus_music_volume());
    if (!e->snd && System_createStream(g_sys, file, 0, 0, &e->snd) != FMOD_OK) return FMOD_ERR_FILE_NOTFOUND;
    System_playSound(g_sys, e->snd, &g_sys->master, 0, &e->ch);
    if (e->ch) { e->ch->volume = bus_music_volume(); apply_music_volume(e->ch); }
    return FMOD_OK;
}
static int EvI_stop(struct fevinst *e, int mode) {
    (void)mode;
    if (!e || e->magic != M_EVI) return FMOD_ERR_INVALID_HANDLE;
    cd_log("fmod: song stop %s", e->d->path);
    if (e->ch && chan_playing(e->ch)) CC_stop(e->ch);
    return FMOD_OK;
}
static int EvI_getPlaybackState(struct fevinst *e, int *st) {
    if (!e || e->magic != M_EVI) { TR("EventInstance::getPlaybackState(%p) -> INVALID_HANDLE", (void *)e); return FMOD_ERR_INVALID_HANDLE; }
    *st = (e->ch && chan_playing(e->ch)) ? 0 /* PLAYING */ : 2 /* STOPPED */;
    static void *last_e; static int last_st = -1;
    if (e != last_e || *st != last_st) { TR("EventInstance::getPlaybackState(%p %s) -> %d", (void *)e, e->d->path, *st); last_e = e; last_st = *st; }
    return FMOD_OK;
}
static int EvI_release(struct fevinst *e) { TR("EventInstance::release(%p)", (void *)e); if (e && e->magic == M_EVI) e->magic = 0; return FMOD_OK; }
static int EvI_ok(void *e) { (void)e; return FMOD_OK; }

/* ---- Classic themes (deliberate deviation, DEVLOG 2026-12-07 19:00). Classic's music raws map the title to
   CLASSIC_TITLE_THEME (song id 101) and fortress mode to CLASSIC_MAIN_THEME (102, CONTEXT:EXCLUSIVE_MAIN). DF asks for
   them with musicsoundst::startbackgroundmusic(id) every frame, but its dfaudio code never turns 101/102 into an
   FMOD call here (traced: no getEvent/createStream). At the title DF then falls back to a random event song; in
   fortress mode there is no fallback, so the game was silent. This native pre-hook (gen_link.py PRE_HOOKS) plays the
   shipped .ogg for 101/102 on the one music channel, at DF's Songs-bus volume, and restarts it when it ends; any
   other song id stops it (DF's own event songs then play as before). RECOMP_CLASSIC_MUSIC=0 disables it. ---- */
extern uint64_t rsi;
static struct fsound *g_classic_snd[2]; static struct fchan *g_classic_ch; static int g_classic_id = -1;
void cd_hook_startbackgroundmusic(void) {
    int id = (int)(uint32_t)rsi;
    static int off = -1; if (off < 0) off = cd_env_on("RECOMP_NO_AUDIO") || (getenv("RECOMP_CLASSIC_MUSIC") && !strcmp(getenv("RECOMP_CLASSIC_MUSIC"), "0"));
    if (off) return;
    if (id != 101 && id != 102) {
        if (g_classic_id >= 0) {
            cd_log("fmod: classic theme %d stops (DF asks for song %d)", g_classic_id, id);
            if (chan_playing(g_classic_ch)) CC_stop(g_classic_ch);
            g_classic_id = -1;
        }
        return;
    }
    if (id == g_classic_id && chan_playing(g_classic_ch)) return;
    if (g_sys && g_sys->music && g_sys->music != g_classic_ch && chan_playing(g_sys->music)) return;  /* an event song plays */
    if (!g_sys) { struct fsys *sy; FMOD_System_Create(&sy, 0); if (System_init(sy, 32, 0, 0) != FMOD_OK) { off = 1; return; } }
    int k = id - 101;
    const char *file = k ? "data/sound/song_game.ogg" : "data/sound/song_title.ogg";
    if (!g_classic_snd[k] && System_createStream(g_sys, file, 0, 0, &g_classic_snd[k]) != FMOD_OK) { off = 1; return; }
    System_playSound(g_sys, g_classic_snd[k], &g_sys->master, 0, &g_classic_ch);
    if (g_classic_ch) { g_classic_ch->volume = bus_music_volume(); apply_music_volume(g_classic_ch); }
    cd_log("fmod: classic theme %d starts -> %s (bus volume %.2f)", id, file, bus_music_volume());
    g_classic_id = id;
}
static int Studio_update(void *s) { (void)s; if (g_sys) System_update(g_sys); return FMOD_OK; }


struct df_override { const char *name; void *fn; };
const struct df_override df_fmod_overrides[] = {
    {"FMOD_System_Create", FMOD_System_Create},
    {"_ZN4FMOD6System4initEijPv", System_init},
    {"_ZN4FMOD6System7releaseEv", System_release},
    {"_ZN4FMOD6System6updateEv", System_update},
    {"_ZN4FMOD6System12createStreamEPKcjP22FMOD_CREATESOUNDEXINFOPPNS_5SoundE", System_createStream},
    {"_ZN4FMOD6System18createChannelGroupEPKcPPNS_12ChannelGroupE", System_createChannelGroup},
    {"_ZN4FMOD6System21getMasterChannelGroupEPPNS_12ChannelGroupE", System_getMasterChannelGroup},
    {"_ZN4FMOD6System9playSoundEPNS_5SoundEPNS_12ChannelGroupEbPPNS_7ChannelE", System_playSound},
    {"_ZN4FMOD6System17getSoftwareFormatEPiP16FMOD_SPEAKERMODES1_", System_getSoftwareFormat},
    {"_ZN4FMOD6System19setReverbPropertiesEiPK22FMOD_REVERB_PROPERTIES", System_setReverbProperties},
    {"_ZN4FMOD6System15createDSPByTypeE13FMOD_DSP_TYPEPPNS_3DSPE", System_createDSPByType},
    {"_ZN4FMOD14ChannelControl9isPlayingEPb", CCx_isPlaying},
    {"_ZN4FMOD14ChannelControl4stopEv", CCx_stop},
    {"_ZN4FMOD14ChannelControl9setVolumeEf", CCx_setVolume},
    {"_ZN4FMOD14ChannelControl9getVolumeEPf", CCx_getVolume},
    {"_ZN4FMOD14ChannelControl13getAudibilityEPf", CCx_getAudibility},
    {"_ZN4FMOD14ChannelControl9setPausedEb", CCx_setPaused},
    {"_ZN4FMOD14ChannelControl6setPanEf", CC_setPan},
    {"_ZN4FMOD14ChannelControl14setLowPassGainEf", CC_setLowPassGain},
    {"_ZN4FMOD14ChannelControl14getLowPassGainEPf", CC_getLowPassGain},
    {"_ZN4FMOD14ChannelControl19setReverbPropertiesEif", CC_setReverbProperties},
    {"_ZN4FMOD14ChannelControl13setVolumeRampEb", CC_setVolumeRamp},
    {"_ZN4FMOD14ChannelControl11setUserDataEPv", CCx_setUserData},
    {"_ZN4FMOD14ChannelControl11getUserDataEPPv", CCx_getUserData},
    {"_ZN4FMOD14ChannelControl15getSystemObjectEPPNS_6SystemE", CC_getSystemObject},
    {"_ZN4FMOD14ChannelControl11setCallbackEPF11FMOD_RESULTP19FMOD_CHANNELCONTROL24FMOD_CHANNELCONTROL_TYPE33FMOD_CHANNELCONTROL_CALLBACK_TYPEPvS6_E", CCx_setCallback},
    {"_ZN4FMOD14ChannelControl11getDSPClockEPyS1_", CCx_getDSPClock},
    {"_ZN4FMOD14ChannelControl8setDelayEyyb", CCx_setDelay},
    {"_ZN4FMOD14ChannelControl12addFadePointEyf", CCx_addFadePoint},
    {"_ZN4FMOD14ChannelControl16removeFadePointsEyy", CCx_removeFadePoints},
    {"_ZN4FMOD14ChannelControl13getFadePointsEPjPyPf", CCx_getFadePoints},
    {"_ZN4FMOD14ChannelControl6addDSPEiPNS_3DSPE", CCx_addDSP},
    {"_ZN4FMOD14ChannelControl9removeDSPEPNS_3DSPE", CC_removeDSP},
    {"_ZN4FMOD14ChannelControl10getNumDSPsEPi", CC_getNumDSPs},
    {"_ZN4FMOD14ChannelControl6getDSPEiPPNS_3DSPE", CC_getDSP},
    {"_ZN4FMOD7Channel15getCurrentSoundEPPNS_5SoundE", Channel_getCurrentSound},
    {"_ZN4FMOD7Channel11getPositionEPjj", Channel_getPosition},
    {"_ZN4FMOD7Channel15setChannelGroupEPNS_12ChannelGroupE", Channel_setChannelGroup},
    {"_ZN4FMOD12ChannelGroup14getNumChannelsEPi", CG_getNumChannels},
    {"_ZN4FMOD12ChannelGroup10getChannelEiPPNS_7ChannelE", CG_getChannel},
    {"_ZN4FMOD12ChannelGroup7releaseEv", CG_release},
    {"_ZN4FMOD5Sound7releaseEv", Sound_release},
    {"_ZN4FMOD5Sound9getLengthEPjj", Sound_getLength},
    {"_ZN4FMOD5Sound12getLoopCountEPi", Sound_getLoopCount},
    {"_ZN4FMOD5Sound12setLoopCountEi", Sound_setLoopCount},
    {"_ZN4FMOD5Sound12getOpenStateEP14FMOD_OPENSTATEPjPbS4_", Sound_getOpenState},
    {"_ZN4FMOD5Sound11setUserDataEPv", Sound_setUserData},
    {"_ZN4FMOD5Sound11getUserDataEPPv", Sound_getUserData},
    {"_ZN4FMOD3DSP9getActiveEPb", DSP_getActive},
    {"_ZN4FMOD3DSP9setActiveEb", DSP_setActive},
    {"_ZN4FMOD3DSP7getInfoEPcPjPiS3_S3_", DSP_getInfo},
    {"_ZN4FMOD3DSP12getNumInputsEPi", DSP_getNumInputs},
    {"_ZN4FMOD3DSP13getNumOutputsEPi", DSP_getNumOutputs},
    {"_ZN4FMOD3DSP12getWetDryMixEPfS1_S1_", DSP_getWetDryMix},
    {"_ZN4FMOD6Studio6System6createEPPS1_j", Studio_create},
    {"_ZN4FMOD6Studio6System10initializeEijjPv", Studio_initialize},
    {"_ZN4FMOD6Studio6System7releaseEv", Studio_ok},
    {"_ZN4FMOD6Studio6System19setAdvancedSettingsEP28FMOD_STUDIO_ADVANCEDSETTINGS", Studio_ok},
    {"_ZN4FMOD6Studio6System12loadBankFileEPKcjPPNS0_4BankE", Studio_loadBankFile},
    {"_ZNK4FMOD6Studio6System6getBusEPKcPPNS0_3BusE", Studio_getBus},
    {"_ZNK4FMOD6Studio6System8getEventEPKcPPNS0_16EventDescriptionE", Studio_getEvent},
    {"_ZN4FMOD6Studio3Bus9setVolumeEf", Bus_setVolume},
    {"_ZNK4FMOD6Studio16EventDescription4is3DEPb", EvD_false},
    {"_ZNK4FMOD6Studio16EventDescription9isOneshotEPb", EvD_false},
    {"_ZN4FMOD6Studio13EventInstance5startEv", EvI_start},
    {"_ZN4FMOD6Studio13EventInstance4stopE21FMOD_STUDIO_STOP_MODE", EvI_stop},
    {"_ZNK4FMOD6Studio13EventInstance16getPlaybackStateEP26FMOD_STUDIO_PLAYBACK_STATE", EvI_getPlaybackState},
    {"_ZN4FMOD6Studio13EventInstance7releaseEv", EvI_release},
    {"_ZN4FMOD6Studio13EventInstance15set3DAttributesEPK18FMOD_3D_ATTRIBUTES", EvI_ok},
    {"_ZN4FMOD6Studio13EventInstance18setParameterByNameEPKcfb", EvI_ok},
    {"_ZN4FMOD6Studio6System18setParameterByNameEPKcfb", EvI_ok},
    {"_ZN4FMOD6Studio6System27setParameterByNameWithLabelEPKcS3_b", EvI_ok},
    {"_ZN4FMOD6Studio6System21setListenerAttributesEiPK18FMOD_3D_ATTRIBUTESPK11FMOD_VECTOR", EvI_ok},
    {"_ZN4FMOD6Studio4Bank6unloadEv", EvI_ok},
    {"_ZNK4FMOD6Studio16EventDescription14createInstanceEPPNS0_13EventInstanceE", Studio_createInstance},
    {"_ZN4FMOD6Studio6System9unloadAllEv", Studio_ok},
    {"_ZN4FMOD6Studio6System6updateEv", Studio_update},
    {0, 0},
};
int df_fmod_unimplemented(void) { return FMOD_ERR_INVALID_HANDLE; }

