# RETRO: Dwarf Fortress Classic 53.17, phases 0-6 up to the APK (2026-12-04 .. 2026-12-07)

Run 3 of the skill (v0.4). First large closed C++ target: 34 MB ET_EXEC + 1.5 MB PIE library, 6.59 M instructions,
multi-threaded, 2,590 `lock` instructions, C++ runtime with GLIBCXX_3.4.30, FMOD audio. Never ported to Android before.

## Outcome
- G0/G1/G2 PASS (built / linked / executed, native ARM64 Linux): 4 images (dwarfort, libg_src_lib.so, x86 libstdc++,
  x86 libgcc_s) lifted in 24 chunk objects, one 457.6 MB `-O0` PIE, 0 undefined, 0 duplicate definitions.
- Worldgen: functionally tested within the x86 run-to-run distribution (x86 worldgen itself is thread-timing dependent:
  10 runs, 10 different histories; lifted runs fall in the same band). No bit-exact oracle exists for this game.
- Interactive (executed, native ARM64 headless, scripted mouse + keys, frames captured): title -> create world ->
  embark -> fortress mode running; music through the FMOD-on-SDL_mixer emulation (recorded mix, not listened to).
- G7 (functionally tested, emulated): the Android build under Android 14's own bionic (linker64 run directly on this
  ARM64 kernel): worldgen in the noise band; app-path emulation (frames, input FIFO, audio FIFO).
- G8/G9: APK built (140.9 MB, debug key); not device-run yet.
- Time (wall clock, ~3.5 days): (1) Stage A stuck 32 h before it was rewritten to stream; (2) chunked lift + per-chunk
  pass fixes ~6 h of compute on 2 CPUs; (3) interactive bring-up (focus, key timing, audio) ~2 h.

## For the skill (one line each; see IMPROVING.md section 2)
| Item | Type | Proposed change to which file |
|---|---|---|
| Stage A must stream (compact arrays, detail on demand) above ~1 M insns | new class T12 | 06, 01 s4 |
| Cold fragments far from parents: chunk by union-find of mid-function jumps | new class L26 + procedure | 06, 02 s3c |
| Selected-range decoding invents mid-instruction function pieces | new class L27 | 06 (pass_chunkfix) |
| Per-module intrinsic `.N` suffixes mean different signatures across chunks | new class L28 | 06 (canon_asm) |
| Images above 4 GiB: decoder truncates operand-size-prefixed call targets to 32 bits | new class L29 | 06 |
| EA parser: capstone omits `*1` on a scale-1 index | new class L30 | 06 |
| x87 `fp_to_sint f80` not selectable on AArch64 -> carry x87 as double | new class L31 | 06 |
| Jump tables with no bound / targets the decoder never decoded | instance L12 (+ L12b) | 06 |
| Lift the x86 C++ runtime (libstdc++, libgcc_s) as images instead of a native glibc-ABI libstdc++ | procedure | SKILL rule 11, 01 s6, 03 |
| Multi-image TLS: one TP, every image's static block below it, fs:X -> TP+X | procedure | 02 s2, 03 |
| `lock`-prefixed instructions are safe under the lifted-code lock (only one thread runs lifted code) | procedure (rule 1 corrected) | SKILL rule 1, 08 s1 |
| pyelftools reports STB_GNU_UNIQUE as STB_LOOS | new class T13 | 06 |
| Lifted libstdc++ reads glibc `locale_t` fields: bionic needs a glibc-layout C locale | new class A20 | 06, 07 s6 |
| qemu-user ignores MAP_FIXED_NOREPLACE: mincore-proven MAP_FIXED fallback | new class A21 | 06 |
| Android SDL in a process without a JVM (JNI calls crash) | new class A22 | 06, 07 s12b |
| Run Android's linker64 directly on an ARM64 host: native-speed bionic rig | procedure | 07 s2 |
| Gradle-less APK (javac + d8 + aapt2 + apksigner) | tool | 07 s12 |
| Headless input: focus events, hold durations, deferred key-up | new class R16 | 06, 08 s3 |
| Game reads config from a per-user prefs dir, not the cwd | new class R17 | 06, 04 |
| Oracle nondeterminism inside the x86 reference: measure the band first | procedure | 04 |
| FMOD Studio without banks: emulate events on SDL_mixer | game-specific | 10 |
| `pkill -f <pattern>` killed the agent's own shell | new class T14 | 06 |
| A proprietary APK cannot be a public release; private delivery path needed | procedure | 07 s12 |

## What the skill got wrong or did not say
- Rule 1 said the lock is valid only when the binary has no `lock` instructions. Under the lock only one thread runs
  lifted code, so lifted atomics are atomic with respect to each other; the real risk is a lifted spin-wait (deadlock).
- 01 s6 recommended a native glibc-ABI libstdc++. With 170+ C++ runtime imports and x86-layout objects crossing the
  boundary (mutex, filebuf, locale ids, typeinfo), lifting the x86 libstdc++ made the native boundary C-only.
  PROJECT_STATE's first decisions table (TLS register file, pass_atomics, native libstdc++) was planned and then
  abandoned; it is corrected now.
- Nothing about binaries too big for one lift: the single-run pipeline would have needed 30+ GB of IR.
- The bionic rig section assumed qemu-aarch64; on an ARM64 host linker64 runs natively, ~100x faster than qemu.

## What the skill said that saved time
- The Chocolate Doom pass chain ran per chunk almost unchanged (15 passes copied as-is).
- Lifted-code lock (gil.c) reused as-is; DF's helper threads only block in native futex/pthread calls.
- Exec'd process model chosen on day 1 from the low image VMAs (rule 8); the SDL Android notes (A16-A18) applied directly.
- Interpreter fallback absorbed the Lua VM computed-goto dispatch and the undecoded jump-table targets.

## Scripts edited for this game (to generalize)
- `cdconf.py`: per-image and per-chunk config through env (DF_IMAGE, DF_CHUNK_DIR); ET_EXEC file offsets.
- `pass_merge.py`: cold->parent pairs from the chunk plan instead of the code-pointer heuristic.
- `pass_tls.py`: rewritten for the general TP model; `pass_d.py`: addrspace(257) destinations.
- `check_estack.py`: C++ noreturn imports + cross-chunk noreturn file.
- `pass_ab.py`: EA parser; `fix_repstr.py`: i32 fill values; `pass_jt.py`/`jt_check.py`: unguarded tables, file offsets.

## Device phase addendum (2026-12-07 .. 12-08, S23 builds 2-8, device-run)
- Outcome: the lifted game plays on the owner's S23 as an exec'd process: title, world creation, fortress tutorial,
  Adventurer character creation and walking (owner: "it works", build 8). Music on the title; fortress music emulated only.
- What the skill missed (now in v0.6): the lock must be fair (R19), runtime must preserve errno (R20), missing data
  must fail like the library (R21, A22 correction), only the scripted mode was emulated (T19), stale binaries/classes
  in the emulation and APK (T17, T18), SDL key names (A25), touch layout guidance (08 s3).
- What saved time: the persistent log + Log button (every device report came with a log), the APK-faithful emulation
  (reproduced the Adventurer crash at the same SDL offset), the audio FIFO counters on both sides.

