#!/bin/bash
# Interactive DF run on the host, headless (SDL dummy video): frames to PNG, scripted input.
# Usage: run_game.sh <outdir> <timeout_s> [input_script] [extra env...]
set -uo pipefail
OUT=$1; TMO=$2; SCRIPT=${3:-}; shift 3 || shift $#
P=$(cd "$(dirname "$0")/.." && pwd)
DF=$P/originals/df53
mkdir -p "$OUT/prefs" "$OUT/frames"
[ -e "$OUT/data" ] || ln -s "$DF/data" "$OUT/data"
[ -f "$OUT/prefs/init.txt" ] || cp "$P/oracle/init_play.txt" "$OUT/prefs/init.txt"   # SOUND:YES
cd "$OUT"
start=$(date +%s)
env SDL_VIDEODRIVER=dummy SDL_RENDER_DRIVER=software SDL_AUDIODRIVER=${SDL_AUDIODRIVER:-dummy} HOME="$OUT" LANG=C LC_ALL=C TZ=UTC \
    RECOMP_IMG_DIR="$P/build/run" LD_LIBRARY_PATH="$P/build/host-libs/lib" RECOMP_FRAME_DUMP="$OUT/frames" \
    ${SCRIPT:+RECOMP_INPUT_SCRIPT="$SCRIPT"} "$@" \
    timeout -s KILL "$TMO" "${BIN:-$P/build/run/dwarfort-arm64}" >stdout.txt 2>stderr.txt
rc=$?
echo "rc=$rc secs=$(( $(date +%s) - start )) frames=$(ls frames | wc -l)" | tee run.txt
