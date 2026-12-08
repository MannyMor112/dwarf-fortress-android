#!/bin/bash
# Android (bionic arm64) build of the DF recompilation: same lifted chunk objects as the Linux build (they contain no
# libc- or TLS-specific code), runtime recompiled for bionic, linked as a PIE for the exec'd-process model
# (dwarfort must sit at 0x400000..0x2fb7000, which ART's heap occupies inside an app process; CONVENTIONS 1).
# Prereq: scripts/build_runtime.sh gen (generated tables), android/build_sdl_android.sh, android/build_sdlx_android.sh
# Output: build/android/dwarfort-android${LIFT_OPT:+-$LIFT_OPT} (PIE, interpreter /system/bin/linker64)
set -euo pipefail
. "$(dirname "$0")/ndk_env.sh"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
OBJ=build/android/obj; mkdir -p $OBJ
CFLAGS="-O2 -g -fPIC -std=gnu11 -Wall -Wno-unused-parameter -fno-strict-aliasing -Isrc -I$AOUT/include -D__BIONIC_HOST_BUILD=1"
RT_C="loader debug imports resolver interp x86va shims x86raw fmod_sdl start gil intrinsics_rt intrinsics_df x87_rt df_io bionic_shims ctype_compat"
OBJS=()
for f in $RT_C; do $ACC $CFLAGS -c src/$f.c -o $OBJ/$f.o; OBJS+=($OBJ/$f.o); done
$ACC $CFLAGS -c src/gen/link_gen.c -o $OBJ/link_gen.o; OBJS+=($OBJ/link_gen.o)
for s in src/native_thunk.S src/gen/plt_entries.S src/gen/ij_table.S; do o=$OBJ/$(basename $s .S).o; $ACC -fPIC -c $s -o $o; OBJS+=($o); done
for l in src/globals.ll src/intrinsics.ll src/cpuid.ll; do o=$OBJ/$(basename $l .ll).o; $ACC -fPIC -O1 -Wno-override-module -c $l -o $o; OBJS+=($o); done
# LIFT_OPT=O1 links the objects of `lift_chunks.py run ... --opt -O1` (<chunk>/O1/) into <output>-O1; default -O0
LIFTED=$(ls build/ir/*/c*/${LIFT_OPT:+$LIFT_OPT/}*_c*.o)
NCH=$(ls -d build/ir/*/c*/ | wc -l); [ "$(echo "$LIFTED" | wc -l)" = "$NCH" ] || { echo "expected $NCH lifted objects for OPT=${LIFT_OPT:-O0}"; exit 1; }
mkdir -p build/android
$ACC $ALD -pie -Wl,-z,text -Wl,-z,noexecstack -Wl,--no-undefined -o build/android/dwarfort-android${LIFT_OPT:+-$LIFT_OPT} $LIFTED "${OBJS[@]}" \
    -ldl -lm -llog -lc
B=build/android/dwarfort-android${LIFT_OPT:+-$LIFT_OPT}
readelf -d $B | grep -q TEXTREL && { echo "FAIL: TEXTREL"; exit 1; }
if readelf --dyn-syms -W $B | awk '$7!="UND" && $5=="GLOBAL"' | grep -E 'unknown_|function_|__x86raw|__cd_|__ij_' ; then echo "FAIL: exported (R3)"; exit 1; fi
readelf -lW $B | awk '/LOAD/{print $3}' | while read v; do v=$((v)); if { [ $v -ge $((0x400000)) ] && [ $v -lt $((0x2fb7000)) ]; } || { [ $v -ge $((0x2000000000)) ] && [ $v -lt $((0x2400000000)) ]; }; then echo "FAIL: segment in x86 window"; exit 1; fi; done
echo "built $B ($(stat -c %s $B) bytes); NEEDED: $(readelf -d $B | grep NEEDED | sed 's/.*\[//;s/\]//' | tr '\n' ' ')"
