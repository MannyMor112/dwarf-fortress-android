#!/usr/bin/env python3
"""Patch SDL2's Android core for a game process WITHOUT a Java VM (exec'd-process model): JNI entry points reached
from audio/thread/video code return early when mJavaVM is NULL instead of dereferencing a NULL JNIEnv.
Idempotent (marker). Usage: patch_sdl_nojvm.py <SDL2 source dir>"""
import re, sys
p = sys.argv[1] + "/src/core/android/SDL_android.c"
s = open(p).read()
if "DF-NOJVM3" in s:
    print("already patched"); sys.exit(0)
fixes = {
    "int Android_JNI_SetupThread(void)\n{": "    if (!mJavaVM) return 1; /* DF-NOJVM */\n",
    "SDL_bool Android_JNI_ShouldMinimizeOnFocusLoss(void)\n{": "    if (!mJavaVM) return SDL_FALSE; /* DF-NOJVM */\n",
    "void Android_JNI_AudioSetThreadPriority(int iscapture, int device_id)\n{": "    if (!mJavaVM) return; /* DF-NOJVM */\n",
    # relative paths in SDL_RWFromFile: "<internal storage>/<file>" -> "./<file>" (cwd = game dir)
    "const char *SDL_AndroidGetInternalStoragePath(void)\n{": "    if (!mJavaVM) return \".\"; /* DF-NOJVM2 */\n",
    # file not on disk: SDL_RWFromFile falls back to the APK asset manager (JNI) -> NULL JNIEnv crash on device
    "int Android_JNI_FileOpen(SDL_RWops *ctx,\n                         const char *fileName, const char *mode)\n{": "    if (!mJavaVM) return SDL_SetError(\"%s: no such file (no Java VM for assets)\", fileName); /* DF-NOJVM3 */\n",
}
fixes = {k: v for k, v in fixes.items() if (k + "\n" + v) not in s}   # only the ones not yet applied
for head, add in fixes.items():
    assert head in s, head
    s = s.replace(head, head + "\n" + add, 1)
open(p, "w").write(s)
print("patched", len(fixes), "functions")
