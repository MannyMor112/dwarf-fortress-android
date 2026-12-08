#!/usr/bin/env bash
# build_runtime.sh - build the DF recompilation runtime and link the lifted images (native ARM64 Linux host).
#   scripts/build_runtime.sh gen      generators only (gen_link.py, gen_resolver.py, gen_intrinsics.py)
#   scripts/build_runtime.sh          generators + runtime objects
#   scripts/build_runtime.sh lifted   + link build/ir/*/c*/*.o -> build/run/dwarfort-arm64${LIFT_OPT:+-$LIFT_OPT} (+ layout gates)
# Env: CC (gcc), CLANG (clang-14), LDLLD (ld.lld-14), OPT (-O0 for intrinsics).
# Derived from projects/chocolate-doom/scripts/build_runtime.sh (one image, qemu tests); DEVLOG 2026-12-06.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
CC=${CC:-gcc}
CLANG=${CLANG:-clang-14}
OBJ=build/run/obj
mkdir -p "$OBJ" src/gen
CFLAGS="-O2 -g -fPIC -std=gnu11 -Wall -Wextra -Wno-unused-parameter -Wno-misleading-indentation -fno-strict-aliasing -Isrc"
HOSTLIB=$ROOT/build/host-libs/lib

echo "== generators"
python3 -I scripts/gen_link.py
if ls build/ir/*/c*/defines.tsv >/dev/null 2>&1; then python3 -I scripts/gen_resolver.py; else python3 -I scripts/gen_resolver.py --plt-only; cp src/gen/ij_table_pltonly.S src/gen/ij_table.S; fi
cat build/ir/*/c*/intrinsics-needed.txt 2>/dev/null | grep -v '^#' > build/run/intrinsics-needed.txt || true
python3 -I scripts/gen_intrinsics.py -o src/intrinsics.ll --report build/run/intrinsics-report.txt build/run/intrinsics-needed.txt || {
    echo "gen_intrinsics: gaps (see build/run/intrinsics-report.txt)"; [ "${STRICT:-0}" = 1 ] && exit 1; }
[ "${1:-}" = gen ] && exit 0

echo "== compile runtime"
RT_C="loader debug imports resolver interp x86va shims x86raw fmod_sdl start gil intrinsics_rt intrinsics_df x87_rt df_io bionic_shims ctype_compat"
OBJS=()
for f in $RT_C; do $CC $CFLAGS -c src/$f.c -o $OBJ/$f.o; OBJS+=($OBJ/$f.o); done
$CC $CFLAGS -c src/gen/link_gen.c -o $OBJ/link_gen.o; OBJS+=($OBJ/link_gen.o)
$CC -fPIC -c src/native_thunk.S -o $OBJ/native_thunk.o; OBJS+=($OBJ/native_thunk.o)
$CC -fPIC -c src/gen/plt_entries.S -o $OBJ/plt_entries.o; OBJS+=($OBJ/plt_entries.o)
$CC -fPIC -c src/gen/ij_table.S -o $OBJ/ij_table.o; OBJS+=($OBJ/ij_table.o)
$CLANG --target=aarch64-linux-gnu -fPIC -O0 -c src/globals.ll -o $OBJ/globals.o; OBJS+=($OBJ/globals.o)
$CLANG --target=aarch64-linux-gnu -Wno-override-module -fPIC -O1 -c src/intrinsics.ll -o $OBJ/intrinsics.o; OBJS+=($OBJ/intrinsics.o)
$CLANG --target=aarch64-linux-gnu -Wno-override-module -fPIC -O1 -c src/cpuid.ll -o $OBJ/cpuid.o; OBJS+=($OBJ/cpuid.o)
printf '%s\n' "${OBJS[@]}" > build/run/runtime-objs.txt
echo "runtime objects: ${#OBJS[@]}"
[ "${1:-}" = lifted ] || exit 0

echo "== link lifted images + runtime -> build/run/dwarfort-arm64"
# LIFT_OPT=O1 links the objects of `lift_chunks.py run ... --opt -O1` (<chunk>/O1/) into <output>-O1; default -O0
LIFTED=$(ls build/ir/*/c*/${LIFT_OPT:+$LIFT_OPT/}*_c*.o)
NCH=$(ls -d build/ir/*/c*/ | wc -l); [ "$(echo "$LIFTED" | wc -l)" = "$NCH" ] || { echo "expected $NCH lifted objects for OPT=${LIFT_OPT:-O0}"; exit 1; }
echo "lifted objects: $(echo "$LIFTED" | wc -l) ($(du -cb $LIFTED | tail -1 | cut -f1) bytes)"
python3 -I scripts/check_dup_defs.py --objs $LIFTED "${OBJS[@]}"
$CC -pie -B"$ROOT/build/tools/" -fuse-ld=lld -Wl,-z,text -Wl,-z,noexecstack -Wl,-z,now -Wl,--no-undefined \
    -o build/run/dwarfort-arm64${LIFT_OPT:+-$LIFT_OPT} $LIFTED "${OBJS[@]}" -L"$HOSTLIB" -Wl,-rpath,"$HOSTLIB" -ldl -lm -lpthread
B=build/run/dwarfort-arm64${LIFT_OPT:+-$LIFT_OPT}
readelf -d $B | grep -q TEXTREL && { echo "FAIL: TEXTREL"; exit 1; }
readelf -d $B | grep -qE 'FLAGS_1.*\bPIE\b' || { echo "FAIL: not PIE"; exit 1; }
if readelf --dyn-syms -W $B | awk '$7!="UND" && $5=="GLOBAL"' | grep -E 'unknown_|function_|__x86raw|__cd_|__ij_' ; then echo "FAIL: runtime/lifted symbols exported (R3)"; exit 1; fi
# no ARM load segment inside an x86 image window (they are mapped with MAP_FIXED_NOREPLACE at startup)
readelf -lW $B | awk '/LOAD/{print $3}' | while read v; do
  v=$((v)); if { [ $v -ge $((0x400000)) ] && [ $v -lt $((0x2fb7000)) ]; } || { [ $v -ge $((0x2000000000)) ] && [ $v -lt $((0x2400000000)) ]; }; then
    echo "FAIL: ARM segment at $v inside an x86 window"; exit 1; fi; done
echo "linked $B ($(stat -c %s $B) bytes)"
