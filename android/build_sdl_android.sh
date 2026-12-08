#!/bin/bash
# Build SDL2 2.30.9 for bionic arm64 (from SDL's Android.mk source list) + the dummy video driver (exec'd game
# process has no Android window; same fix as Chocolate Doom CI run 46635549645). Output: $AOUT/lib/libSDL2.so
set -euo pipefail
. "$(dirname "$0")/ndk_env.sh"
ROOTDIR="$(cd "$(dirname "$0")/.." && pwd)"
S=$A/src/SDL2-2.30.9; O=$A/obj/sdl; mkdir -p $O
cd $S
python3 -I "$ROOTDIR/android/patch_sdl_nojvm.py" $S
grep -q "SDL_HIDAPI_DISABLED 1" include/SDL_config_android.h || sed -i 's/^#define SDL_JOYSTICK_HIDAPI     1/#define SDL_HIDAPI_DISABLED 1/' include/SDL_config_android.h
FILES=$(ls src/*.c src/audio/*.c src/audio/android/*.c src/audio/dummy/*.c src/audio/aaudio/*.c src/audio/openslES/*.c \
  src/atomic/*.c src/core/android/*.c src/cpuinfo/*.c src/dynapi/*.c src/events/*.c src/file/*.c src/haptic/*.c \
  src/haptic/android/*.c src/hidapi/*.c src/joystick/*.c src/joystick/android/*.c src/joystick/hidapi/*.c \
  src/joystick/virtual/*.c src/loadso/dlopen/*.c src/locale/*.c src/locale/android/*.c src/misc/*.c src/misc/android/*.c \
  src/power/*.c src/power/android/*.c src/filesystem/android/*.c src/sensor/*.c src/sensor/android/*.c src/render/*.c \
  src/render/*/*.c src/stdlib/*.c src/thread/*.c src/thread/pthread/*.c src/timer/*.c src/timer/unix/*.c src/video/*.c \
  src/video/android/*.c src/video/yuv2rgb/*.c src/video/dummy/*.c)
OBJS=()
for f in $FILES; do
  o=$O/$(echo $f | tr / _).o; OBJS+=($o)
  [ -f $o ] || $ACC -O2 -fPIC -Iinclude -DGL_GLEXT_PROTOTYPES -DSDL_VIDEO_DRIVER_DUMMY=1 -w -c $f -o $o &
  while [ $(jobs -r | wc -l) -ge 2 ]; do sleep 0.2; done
done
# hidapi: disabled in include/SDL_config_android.h (its C++ part needs the NDK's clang 18 libc++ headers)
wait
$ACC $ALD -shared -o $AOUT/lib/libSDL2.so -Wl,-soname,libSDL2.so "${OBJS[@]}" -Wl,--no-undefined \
  -ldl -lGLESv1_CM -lGLESv2 -lOpenSLES -llog -landroid -lm -lc
cp -r include/* $AOUT/include/ 2>/dev/null; mkdir -p $AOUT/include/SDL2 && cp include/*.h $AOUT/include/SDL2/
ls -la $AOUT/lib/libSDL2.so
