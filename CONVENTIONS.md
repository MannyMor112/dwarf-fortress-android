# CONVENTIONS: Dwarf Fortress Classic 53.17 (x86-64 -> ARM64 -> Android)

Decided 2026-12-04 (Phase 0). Changing any binding convention requires a DEVLOG entry and PROJECT_STATE update.

## 1. Dual-Image Address Layout
We lift BOTH shipped x86-64 ELF binaries into one unified ARM64 runtime:
- **`dwarfort`** (`ET_EXEC`, non-PIE): mapped at its fixed original link VMAs **`0x400000 .. 0x2fb7000`** (`B_DF = 0`).
  - `PT_LOAD` segments: R `0x400000` (0x21aa8), R E `0x422000` (0x1c9d4b5), R `0x20c0000` (0x38f5a4), RW `0x24512d8` (filesz 0x6ade8, memsz 0xb65d20).
  - Span: `[0x400000, 0x2fb7000)`.
- **`libg_src_lib.so`** (`ET_DYN` PIE, link base 0): rebased at **`B_GSRC = 0x2000000000`** (128 GiB).
- **x86 `libstdc++.so.6.0.30`** (Debian bookworm, lifted too, DEVLOG 2026-12-06 15:20): `0x2100000000`;
  **x86 `libgcc_s.so.1`**: `0x2200000000`. Native imports get IMPV(k) = `0x2300000000 + 16k`.
- All four images are pre-linked by `scripts/gen_link.py` (lookup scope dwarfort, gsrc, libstdc++, libgcc_s, native).
  - Every link VMA `v` in `libg_src_lib.so` becomes `0x2000000000 + v`.
  - Span: `[0x2000000000, 0x2000500000)` (memsz `0x4a0370`, rounded up to 5 MiB).
- Both windows are reserved at startup with `MAP_FIXED_NOREPLACE` in `.preinit_array` (`src/loader.c`).
- Because `dwarfort` occupies `[0x400000, 0x2fb7000)` (which collides with Android ART's Java heap `[0x2000000, ...)` inside an app process), on Android the lifted game runs as a **fresh fork+exec'd PIE (`libdwarfort_exe.so`)** with frame sharing (`RECOMP_FRAME_SHM`), input FIFO (`RECOMP_INPUT_FIFO`), and audio PCM FIFO (`RECOMP_AUDIO_FIFO`).
- ARM64 link layout:
  - Linux ARM64 binary: `-pie -Wl,-z,text` (or safe segment placement avoiding `0x400000..0x2fb7000` and `0x2000000000..0x2000500000`; `-pie` loads at high kernel PIE base `0x55...` or `0xaaa...` on native ARM64 and `0x4000000000` under `qemu-aarch64-static -B 0x4000000000`).
  - Android ARM64 PIE: `-pie -Wl,-Bsymbolic -Wl,-z,text`.
  - Zero TEXTREL, zero `SHN_ABS` dynamic symbols, zero duplicate strong definitions (L21).

## 2. Lifted Function Naming & Slices
- `dwarfort` lifted functions: `function_<hex(v)>` (e.g., `function_580020` for `_start`, `function_426c20`...).
- `libg_src_lib.so` lifted functions: `function_<hex(B_GSRC + v)>` (e.g., `function_20000e25c0`).
- Because `B_DF = 0` (`< 0x10000000`) and `B_GSRC = 0x2000000000`, the two VMA spaces and function names never collide!
- All lifted functions have signature `i64 @function_<hex>()` with `hidden` visibility.
- `mini_lifter` slice end addresses are exclusive.

## 3. Threads, registers and TLS (REVISED 2026-12-06, DEVLOG 2026-12-06 16:20)
- **Register model: lifted-code lock (skill 08 option b, Chocolate Doom `src/gil.c`)**, not per-thread `__thread`
  registers. One process-global register bank (`src/globals.ll`); a thread runs lifted code only while holding the lock;
  the lock is released inside every native call (adapter `native_thunk.S`) and re-taken after; per-thread state saved
  at release: rsp (own estack), rbx/rbp/r12-r15, and the x86 TLS window (below). `lock`-prefixed instructions are
  lifted as plain read-modify-write (no other lifted thread can run concurrently). Precondition checked in `g_src`:
  DF synchronises through std::mutex / condition_variable / C++20 semaphore only (native pthread/futex calls).
- **TLS:** x86 thread pointer TP = `&__tls_arena[0x8000]` (`scripts/pass_tls.py`): `fs:X` = TP + X.
  TP[0] = TP (self pointer), TP[0x28] = canary `0x2f8e6b1d4c3a5900`. Static TLS blocks below TP, laid out by
  `scripts/gen_link.py` (x86-64 variant II): dwarfort module 1 at TP-0x128 (0x128 bytes), libstdc++ module 2 at
  TP-0x148 (0x20 bytes). TPOFF64/DTPMOD64/DTPOFF64 baked at build time; `__tls_get_addr` = TP + tls_off[m] + off.
  The window [TP-0x400, TP+0x40) is swapped per thread at lock transitions.
- x87 80-bit values are carried as IEEE double (`scripts/fix_f80_double.py`, `src/x87_rt.c`): deliberate deviation.

## 4. Cross-DSO & Import Boundary
- **Cross-DSO (`dwarfort` <-> `libg_src_lib.so`):**
  - `dwarfort` PLT/GOT calls to symbols exported by `libg_src_lib.so` (330 symbols, including Lua 5.4 and `g_src` wrappers) are fixed up in `relocs_gen.c` / `pass_plt.py` to point directly to the lifted `libg_src_lib.so` VMA (`B_GSRC + val`), and vice versa for the 59 symbols `libg_src_lib.so` imports from `dwarfort` (including `gamemode`, `gview`, `init`, `zlib`, etc.) -> `val` in `dwarfort`!
  - Zero marshaling needed across `dwarfort` <-> `libg_src_lib.so`!
- **Audio boundary:**
  - `dwarfort` links against `FMOD` (77 imports) and defines `dfaudio::musicsound_info::*` (25 methods used by `libg_src_lib.so`).
  - Rather than shipping proprietary x86 FMOD, we intercept the 25 `dfaudio::musicsound_info::*` symbols into native C++ (`src/audio_sdl.cpp`) backed by ARM64 `libSDL2_mixer-2.0.so.0` (matching `g_src/music_and_sound_sdl.cpp` + `Mix_SetPostMix` PCM tee to `RECOMP_AUDIO_WAV` / `RECOMP_AUDIO_FIFO`), and stub the 77 `FMOD::*` imports safely.
- **Native imports:**
  - Remaining libc / libstdc++ / libm / SDL2 / SDL2_image imports go through generated 5-insn PLT adapters (`unknown_<hex>`) -> `thunk_bridge.c` (`__df_x86_call_native` / `__df_x86_call_native_sret`) -> `aapcs64_invoke.S`.
  - Any import returning a struct > 16 B (`sret`: `std::string`, `std::filesystem::path`, `filest`, etc.) passes `x8` instead of `rdi`.

## 5. Ground Rules
- Never compile DF's `g_src/*.cpp` into the target binary (only inspect `g_src/` as documentation).
- Never commit `originals/`, `build/`, `tools/`, `ir/`, `oracle/`, or `.apk`/`.tar.bz2`/`.wav`/`.png` files.
- Keep `dfconf.py` and `src/dfconf.h` as the single source of truth for VMAs and paths.
- Every IR pass is function-scoped, idempotent via `; PASS <name>`, verified with `llvm-as-14` before moving into place, and prints counts.
