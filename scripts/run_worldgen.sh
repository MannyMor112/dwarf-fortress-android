#!/bin/bash
# Pocket-world generation run, x86 reference (qemu-x86_64, harness only) or lifted ARM64 binary.
# Usage: run_worldgen.sh x86|arm64 <outdir> [timeout_s] [extra env...]
# Same prefs for both: init.txt from the reference run, POCKET ISLAND params with four pinned seeds in the per-user
# prefs dir ($HOME/.local/share/Bay 12 Games/Dwarf Fortress/prefs/world_gen.txt) - DEVLOG 2026-12-05 19:10.
set -uo pipefail
MODE=$1; OUT=$2; TMO=${3:-900}; shift 3 || true
P=$(cd "$(dirname "$0")/.." && pwd)
DF=$P/originals/df53
rm -rf "$OUT"; mkdir -p "$OUT/prefs"
ln -s "$DF/data" "$OUT/data"
cp "$P/oracle/init.txt" "$OUT/prefs/init.txt"
UP="$OUT/.local/share/Bay 12 Games/Dwarf Fortress/prefs"; mkdir -p "$UP"; cp "$P/oracle/init.txt" "$UP/init.txt"
python3 -I - "$P/oracle/pocket_island_param.txt" "$UP/world_gen.txt" <<'PY'
import re, sys
t = open(sys.argv[1], "rb").read().decode("latin1")
t = re.sub(r"\[TITLE:[^\]]*\]", "[TITLE:POCKET ORACLE]", t)
for k, v in (("SEED", "OracleSeedWorld00001"), ("HISTORY_SEED", "OracleSeedHistory001"), ("NAME_SEED", "OracleSeedNames00001"), ("CREATURE_SEED", "OracleSeedCreature01")):
    t = re.sub(r"\[%s:[^\]]*\]" % k, "[%s:%s]" % (k, v), t)
open(sys.argv[2], "wb").write(t.encode("latin1"))
PY
cd "$OUT"
COMMON=(SDL_VIDEODRIVER=dummy SDL_AUDIODRIVER=dummy SDL_RENDER_DRIVER=software HOME="$OUT" LANG=C LC_ALL=C TZ=UTC)
start=$(date +%s)
if [ "$MODE" = x86 ]; then
  XROOT=${X86_LIBS_ROOT:-$P/build/x86_64-libs/root}
  LDPATH="$DF:$XROOT/usr/lib/x86_64-linux-gnu:$XROOT/usr/lib/x86_64-linux-gnu/pulseaudio:$XROOT/lib/x86_64-linux-gnu:/opt/x86_64-sysroot/usr/lib/x86_64-linux-gnu"
  ENVARGS=(); for e in "${COMMON[@]}" "$@"; do ENVARGS+=(-E "$e"); done
  timeout "$TMO" /usr/local/bin/qemu-x86_64-static -L /opt/x86_64-sysroot -E "LD_LIBRARY_PATH=$LDPATH" "${ENVARGS[@]}" \
    "$DF/dwarfort" -gen 1 RANDOM "POCKET ORACLE" >stdout.txt 2>stderr.txt
else
  env "${COMMON[@]}" RECOMP_IMG_DIR="$P/build/run" LD_LIBRARY_PATH="$P/build/host-libs/lib" "$@" \
    timeout "$TMO" "${BIN:-$P/build/run/dwarfort-arm64}" -gen 1 RANDOM "POCKET ORACLE" >stdout.txt 2>stderr.txt
fi
rc=$?
echo "rc=$rc secs=$(( $(date +%s) - start ))" | tee run.txt
