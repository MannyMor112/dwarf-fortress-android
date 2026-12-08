#!/bin/bash
# Run the Android build under qemu-aarch64 user mode with a real Android 14 bionic root (emulated Android, G7-style).
# Usage: run_bionic.sh <workdir> <timeout_s> -- <dwarfort args...>   (env passthrough: RUNENV="A=1 B=2")
# MODE=native (default): run Android's own linker64 from the root directly on this ARM64 Linux kernel (bionic
#   libc/libm/libdl of Android 14, our Android build, native speed). MODE=qemu: qemu-aarch64 user mode -L root.
set -uo pipefail
W=$1; TMO=$2; shift 3
P=$(cd "$(dirname "$0")/.." && pwd); R=${BIONIC_ROOT:-$P/build/android/bionic-root}
DF=$P/originals/df53
mkdir -p "$W/prefs"; [ -e "$W/data" ] || ln -s "$DF/data" "$W/data"
[ -f "$W/prefs/init.txt" ] || cp "$P/oracle/init_play.txt" "$W/prefs/init.txt"
cd "$W"
E=(-E LD_LIBRARY_PATH=/apex/com.android.runtime/lib64/bionic:/system/lib64:/apex/com.android.i18n/lib64:/data/app_libs
   -E HOME="$W" -E SDL_VIDEODRIVER=dummy -E SDL_AUDIODRIVER=dummy -E SDL_RENDER_DRIVER=software -E LANG=C -E TZ=UTC
   -E RECOMP_IMG_DIR="$P/build/run")
for e in ${RUNENV:-}; do E+=(-E "$e"); done
start=$(date +%s)
if [ "${MODE:-native}" = qemu ]; then
  timeout -s KILL "$TMO" qemu-aarch64-static -B 0x4000000000 -L "$R" "${E[@]}" "${BIN:-$P/build/android/dwarfort-android}" "$@" >stdout.txt 2>stderr.txt
else
  NE=(); for ((i=0; i<${#E[@]}; i+=2)); do NE+=("${E[i+1]}"); done
  NE[0]="LD_LIBRARY_PATH=$R/apex/com.android.runtime/lib64/bionic:$R/system/lib64:$R/apex/com.android.i18n/lib64:$R/data/app_libs"
  env -i "${NE[@]}" timeout -s KILL "$TMO" "$R/apex/com.android.runtime/bin/linker64" "${BIN:-$P/build/android/dwarfort-android}" "$@" >stdout.txt 2>stderr.txt
fi
rc=$?
echo "rc=$rc secs=$(( $(date +%s) - start ))" | tee run.txt
