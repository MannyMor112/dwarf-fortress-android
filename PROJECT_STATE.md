# PROJECT_STATE: Dwarf Fortress Classic 53.17 -> ARM64 Linux, then Android (Galaxy S23)

Skill version used: 0.4 (`deliverables/pipeline-skill/`). Updated: 2026-12-07 19:10 UTC.
Purpose: run 3 of the skill — large closed-source C++ + multi-DSO + multi-threaded + atomic-using x86-64 game never natively ported to Android.

**Ground rule: we port the shipped binaries (`dwarfort` + `libg_src_lib.so`), never the source.** `g_src/` is read-only documentation to understand engine/SDL interactions and is never compiled into the target.

## Target
- Source URL: `https://www.bay12games.com/dwarves/df_53_17_linux.tar.bz2` (19,300,686 bytes, SHA-256 `86dbf2030805f891e8b3e9b4d0de405abc1c477b343d2959ee5f205b79b69ca3`).
- **`dwarfort`**: SHA-256 `b76f50453751ec01c8df9ea89a8cb2cb53f7d2f0eea435d6d899fec0a4df0bbf`, `ET_EXEC` (non-PIE, 34.3 MB, entry `0x580020`, `.text` 30.0 MB `0x426c20..0x20bf4a6`, 25,624 FDEs, 6.59M insns, 2,315 `lock` insns, 18 x87, 0 AVX, 2,707 `notrack jmp`).
- **`libg_src_lib.so`**: SHA-256 `2399baeed2fc1bdb11faca8790943c7742f85c43afa8dd458fbdb5a0016268da`, `ET_DYN` PIE (1.5 MB, `.text` 1.0 MB `0x389b0..0x1377cc`, 275 `lock` insns, 187 `notrack jmp`).
- Cross-DSO boundary: 330 `dwarfort -> libg_src_lib.so` symbols (Lua + `g_src` graphics/input/audio wrappers); 59 `libg_src_lib.so -> dwarfort` symbols (`gamemode`, `gview`, `init`, zlib, etc.).
- NEEDED libs (external to DF pair): `libSDL2-2.0.so.0`, `libSDL2_image-2.0.so.0`, `libstdc++.so.6` (up to `GLIBCXX_3.4.30`), `libm.so.6`, `libgcc_s.so.1`, `libc.so.6`, plus `libfmod.so.14`/`libfmodstudio.so.14` (replaced via `dfaudio::musicsound_info::*` -> native `libSDL2_mixer-2.0.so.0` + safe FMOD stubs).
- Zero OpenGL imports (pure SDL2 `SDL_Renderer` + software rendering supported natively).
- Threads: `g_src/enabler.cpp:1289` spawns `SDL_CreateThread(call_loop)` concurrently with the SDL/renderer thread + DF `lock` atomics + `std::thread` / `std::mutex` / `std::condition_variable`.

## Decisions (skill references/01 section 6) - as built (the first plan of 2026-12-04 is superseded, see RETRO.md)
| Decision | Choice | Why |
|---|---|---|
| Lifter | RetDec v5.0 decoder-only `mini_lifter`, selected-range mode, 21 dwarfort chunks (union-find of cold-fragment groups) | 6.59 M insns: one lift would need 30+ GB of IR |
| Register file | Process-global (Chocolate Doom) + lifted-code lock `src/gil.c` + per-thread swap of the x86 TLS window | DF threads only block in native mutex/condvar/futex calls; `lock` prefixes are atomic under the lock |
| Address layout | dwarfort at its VMAs (B=0, 0x400000..0x2fb7000); libg_src_lib.so B=0x2000000000; x86 libstdc++ 0x2100000000; libgcc_s 0x2200000000; native imports IMPV 0x2300000000+16k | Pre-linked at build time by `scripts/gen_link.py` |
| Unknown targets | Resolver table + x86 interpreter fallback | Skill rule 5 |
| C++ runtime | **x86 libstdc++.so.6.0.30 + libgcc_s lifted as images** (Debian bookworm) | All C++ objects stay x86-layout; native boundary = libc/libm/SDL (C ABI) |
| TLS | TP = &__tls_arena[0x8000]; fs:X -> TP+X; dwarfort block TP-0x128, libstdc++ TP-0x148 | One model for all images and the interpreter |
| Audio | FMOD (77/77 imports) emulated on SDL2_mixer (`src/fmod_sdl.c`); Studio song events -> the two shipped .ogg | Classic ships no FMOD banks (deliberate deviation) |
| Exceptions | Not supported (R14); none thrown on the paths tested | |
| Android process model | Exec'd process + dummy video + software renderer + frame shm + input/audio FIFOs | dwarfort's low VMAs collide with ART |
| Delivery | Local debug APK `org.recomp.df`; never a public release (contains Bay 12 data). Owner copy: LFS file on private branch `private-apk-df` (delete after install) | Tarn Adams retains all rights |

## Gate status (skill references/04)
| Gate | Status | Label | Evidence |
|---|---|---|---|
| Phase 0: Setup & Stage A | **done** (both binaries; streaming Stage A) | executed | DEVLOG 2026-12-05 18:50 |
| x86 worldgen oracle | in_progress: seeds pinned, 2/97 history lines still differ run to run | executed (qemu-x86_64) | DEVLOG 2026-12-05 19:10 |
| Phase 1: Pilot (decoder/clang cost) | done | executed | DEVLOG 2026-12-06 14:15 |
| G0 IR valid | **PASS** (21 dwarfort chunks + 3 libraries, every stage llvm-as verified) | built | DEVLOG 2026-12-06 |
| G1 Link clean + dup_defs | **PASS** (457.5 MB PIE, 0 undefined, 0 dup) | linked | DEVLOG 2026-12-06 18:40 |
| G2 Reaches lifted main | **PASS** (init of all 4 images, main, worldgen) | executed (native ARM64) | DEVLOG 2026-12-06 18:40 |
| G3/G4 Startup logs | pending | - | |
| G5/G6 Worldgen differential | **partial**: 1 of 2 lifted runs within the x86 noise band; oracle definition open | functionally tested (partial) | DEVLOG 2026-12-06 18:40 |
| Interactive Emulation (Video/Controls/Audio) | **PASS (host)**: title -> world creation -> embark -> fortress running; mouse + keys; music recorded | executed (native ARM64, headless) | DEVLOG 2026-12-06 19:10-19:55 |
| G7 Android bionic headless + interactive | **PASS (emulated)**: worldgen within x86 noise under Android 14 bionic; app-path emulation (frames shm, input FIFO, audio FIFO) | functionally tested (emulated bionic) | DEVLOG 2026-12-06 20:20 |
| G8/G9 Device headless + interactive | **partial PASS (device-run)**: plays on the S23 (owner): title, world creation, fortress tutorial, Adventurer (build 7: crash fixed; build 8: walking with the Map/Walk pad). Fortress music (build 6 hook) not yet confirmed on the device; Adventure mode silent (Classic ships no adventure music) | device-run (builds 2-8) | DEVLOG 2026-12-07 17:45 .. 2026-12-08 08:10 |
| G10 Benchmark | pending | - | |

## Deliberate deviations
- FMOD emulated on SDL2_mixer at the FMOD import boundary (`src/fmod_sdl.c`); Studio song events mapped to the shipped .ogg files; songs.bank reported loaded (no data).
- Classic themes: a native pre-hook on the `musicsoundst::startbackgroundmusic` PLT stub (gen_link.py PRE_HOOKS) plays song_title.ogg / song_game.ogg for song ids 101/102, which DF's audio code never hands to FMOD (DEVLOG 2026-12-07 19:00). `RECOMP_CLASSIC_MUSIC=0` disables it.
- Lifted-code lock: FIFO ticket lock; 86 leaf imports keep the lock (`RECOMP_GIL_KEEP=0` disables) - DEVLOG 2026-12-07 17:45.
- x87 values carried as double (`fix_f80_double.py`, `src/x87_rt.c`); cpuid canned as a baseline SSE2 CPU.

## Open items
- Device: confirm fortress music on the S23; owner decision on adventure-mode music (deviation) and zoom-in room.
- Fortress calendar: advances (new fortress 1st -> 19th Granite in ~85 s, -O1, DEVLOG 2026-12-07 19:00 run m3). The earlier "15th Granite" stall is not reproduced.
- Zoom-in: DF's minimum grid 114x46 vs the 123x50 phone window leaves almost no zoom-in room; options would be a larger DF window (smaller text) - owner's call.
- `-O1` build done (240 MB binary, 2.7x main loop on the title, worldgen in the x86 band; DEVLOG 2026-12-07 12:30); device FPS before/after still to measure.
- x86 worldgen nondeterminism (oracle = noise band); ~113 estack audit FAILs believed false positives; longjmp and C++ exceptions not implemented.
