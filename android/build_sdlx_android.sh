#!/bin/bash
# SDL2_image 2.8.2 (PNG/JPG via stb_image, BMP, PNG save via miniz) and SDL2_mixer 2.8.0 (OGG via stb_vorbis, WAV)
# for bionic arm64, no external codec libraries. Output: $AOUT/lib/libSDL2_image.so, libSDL2_mixer.so
set -euo pipefail
. "$(dirname "$0")/ndk_env.sh"
INC="-I$AOUT/include/SDL2 -I$AOUT/include"
O=$A/obj/sdlx; mkdir -p $O
cd $A/src/SDL2_image-2.8.2
IOBJ=()
for f in src/*.c; do o=$O/img_$(basename $f).o; IOBJ+=($o)
  $ACC -O2 -fPIC $INC -Iinclude -DLOAD_PNG -DLOAD_JPG -DLOAD_BMP -DLOAD_GIF -DLOAD_TGA -DUSE_STBIMAGE -DSDL_IMAGE_SAVE_PNG=1 -w -c $f -o $o; done
$ACC $ALD -shared -o $AOUT/lib/libSDL2_image.so -Wl,-soname,libSDL2_image.so "${IOBJ[@]}" -L$AOUT/lib -lSDL2 -lm -lc -Wl,--no-undefined
cp include/SDL_image.h $AOUT/include/SDL2/
cd $A/src/SDL2_mixer-2.8.0
MOBJ=()
for f in src/*.c src/codecs/music_ogg_stb.c src/codecs/music_wav.c src/codecs/music_ogg.c src/codecs/load_aiff.c src/codecs/load_voc.c src/codecs/mp3utils.c; do
  o=$O/mix_$(basename $f).o; MOBJ+=($o)
  $ACC -O2 -fPIC $INC -Iinclude -Isrc -Isrc/codecs -DMUSIC_WAV -DMUSIC_OGG -DOGG_USE_STB -w -c $f -o $o; done
$ACC $ALD -shared -o $AOUT/lib/libSDL2_mixer.so -Wl,-soname,libSDL2_mixer.so "${MOBJ[@]}" -L$AOUT/lib -lSDL2 -lm -lc -Wl,--no-undefined
cp include/SDL_mixer.h $AOUT/include/SDL2/
ls -la $AOUT/lib
