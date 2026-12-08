# Dwarf Fortress on Android (static recompilation)

Dwarf Fortress Classic 53.17 has no Android version and no public source code. This repository translates the
**shipped x86-64 Linux binary** into native ARM64 code ahead of time (x86 machine code -> LLVM IR -> ARM64), links it
with a small runtime, and packages it as an Android app with touch controls and sound. No emulator runs at play time.

**The game itself is not included** - see [NOTICE.md](NOTICE.md). You download the free Classic edition from
bay12games.com yourself (`scripts/fetch_target.sh` does it and checks the SHA-256), and the scripts build your own APK.

## Status (labels: built / executed / functionally tested / device-run - nothing here is "guaranteed to work")
| What | Level |
|---|---|
| Native ARM64 Linux: title -> world creation -> embark -> fortress, scripted input | executed (headless) |
| World generation vs the original x86 game | functionally tested: inside the x86 run-to-run band (DF worldgen is itself thread-timing dependent) |
| Android 14 bionic (Android's own linker and libraries on an ARM64 Linux host) | executed: worldgen, app-path frames/input/audio |
| Samsung Galaxy S23 (Android 17) | **device-run** by the maintainer: title, world creation, fortress tutorial, Adventurer mode with walking; music on the title |
| Fortress-mode music on a phone | emulated only |
| Rebuilding from a clean machine with only this repository | **not yet tested** (the build was developed inside a larger research repo; see TOOLCHAIN.md) |

Known limits: C++ exceptions thrown inside the game abort (none hit on the tested paths); `[` zoom-in has no room at
phone window sizes (DF's minimum grid); Adventure mode is silent (Classic ships no adventure music). History of every
finding: [DEVLOG.md](DEVLOG.md); decisions and gates: [PROJECT_STATE.md](PROJECT_STATE.md); lessons: [RETRO.md](RETRO.md).

## How it works (short)
- Four x86 images are lifted: `dwarfort` (34 MB, 6.6 M instructions, in 21 chunks), `libg_src_lib.so`, and the
  matching x86 `libstdc++`/`libgcc_s` (so C++ objects keep their x86 layout on both sides of every call).
- The runtime maps the original data sections, resolves indirect jumps, routes imports to native libc/SDL2, runs
  DF's two game threads under a fair lifted-code lock, and replaces FMOD with an SDL_mixer-based emulation.
- On Android the translated game runs as its own process; the app shows its frames, sends touch/keys through a FIFO
  and plays its audio from another FIFO. Buttons sit in side columns; a 3x3 pad switches between Map (W/A/S/D view)
  and Walk (8 directions + Wait) for Adventure mode.

## Building (outline - expect a day of setup and several hours of compute)
Requirements: an **ARM64 Linux** host (developed on Oracle Linux 9, 2 CPUs, 10 GB RAM + swap, ~60 GB disk), clang/LLVM
14, RetDec v5.0 + `mini_lifter` (run under qemu-x86_64), Python 3 with capstone and pyelftools, Android NDK r27c
(sysroot only), Android SDK build-tools, a JDK. Details and versions: [TOOLCHAIN.md](TOOLCHAIN.md).
1. `bash scripts/fetch_target.sh` - downloads DF 53.17 from bay12games.com into `originals/` and verifies it.
2. `python3 scripts/stage_a_df.py` - binary analysis into `analysis/` (minutes).
3. `python3 scripts/lift_chunks.py prep` then `python3 scripts/lift_chunks.py run all --opt -O1` (and once per extra
   image with `--image gsrc|stdcxx|gcc_s`) - lift and compile (hours; resumable per chunk).
4. `LIFT_OPT=O1 bash scripts/build_runtime.sh lifted` - link `build/run/dwarfort-arm64` (Linux) with the gates.
5. Android: `bash android/build_sdl_android.sh`, `bash android/build_sdlx_android.sh`, `LIFT_OPT=O1 bash
   android/build_android.sh`, `LIFT_OPT=O1 bash android/build_apk.sh` -> `build/android/df-recompiled-debug.apk`.
6. Check before installing: `APK=build/android/df-recompiled-debug.apk python3 android/emulate_app.py <dir> 120
   <script>` runs the APK's own files under Android's bionic on the host.
Install the APK on your own phone only. Never publish it (NOTICE.md).

## Credits
Dwarf Fortress by Tarn and Zach Adams (Bay 12 Games). Uses SDL2, SDL2_image, SDL2_mixer (zlib licence; patched
for a process without a Java VM by `android/patch_sdl_nojvm.py`), RetDec (MIT), LLVM. Built with the static
recompilation method from the maintainer's PortingExperiment project.
