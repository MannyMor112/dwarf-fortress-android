# DEVLOG: Dwarf Fortress Classic 53.17 (x86-64 -> ARM64 -> Android)

## 2026-12-04 10:21 UTC - Phase 0 Host Inventory & Target Selection
- Label: verified (host environment + binary inspection)
- Symptom: Initial Phase 0 inventory and Stage A binary triage of Dwarf Fortress Classic 53.17 (`df_53_17_linux.tar.bz2`).
- Class: setup
- Evidence:
  - Host: Oracle Linux Server 9.8 aarch64, 2 CPU, 10 GiB RAM + 4 GiB swap, `/` has 3.6 GiB free, `/var/oled` has 15 GiB free (`build` symlinked to `/var/oled/df-build`; `tools` symlinked to `../chocolate-doom/tools`).
  - Toolchain: GCC/G++ 11.5.0, Clang/LLVM 14.0.6 (`/usr/local/bin/clang-14`, `llvm-as-14`, `lld-14`), `qemu-x86_64-static`, `qemu-aarch64-static`, Python 3.9.25 (`capstone 5.0.7`, `pyelftools`), Gradle 9.9.3, Android SDK (`build-tools/36.0.0`, `platforms/android-36`; NDK not yet installed).
  - Target archive: `df_53_17_linux.tar.bz2`, 19,300,686 bytes, SHA-256 `86dbf2030805f891e8b3e9b4d0de405abc1c477b343d2959ee5f205b79b69ca3`.
  - `originals/df53/dwarfort`: SHA-256 `b76f50453751ec01c8df9ea89a8cb2cb53f7d2f0eea435d6d899fec0a4df0bbf`, `ET_EXEC`, 34,323,048 bytes, entry `0x580020`, `.text` 30.0 MB (`0x426c20..0x20bf4a6`), 25,624 FDEs, 6.59M disasm lines, 0 GL imports, 0 AVX/AVX-512, 18 x87, 2,315 `lock` insns (`1591 xadd, 680 addl, 41 cmpxchg, 3 subl`), 2,707 `notrack jmp` sites, 3 `R_X86_64_TPOFF64`.
  - `originals/df53/libg_src_lib.so`: SHA-256 `2399baeed2fc1bdb11faca8790943c7742f85c43afa8dd458fbdb5a0016268da`, `ET_DYN` PIE, 1,517,512 bytes, `.text` 1.0 MB (`0x389b0..0x1377cc`), 275 `lock` insns (`200 xadd, 67 addl, 7 cmpxchg, 1 orl`), 187 `notrack jmp` sites, 3 TLS DTPOFF/DTPMOD relocs.
  - Cross-DSO boundary: 330 `dwarfort -> libg_src_lib.so` symbols, 59 `libg_src_lib.so -> dwarfort` symbols.
  - Required GLIBCXX up to `GLIBCXX_3.4.30` (sole 3.4.30 symbol: `_ZNSt18condition_variable4waitERSt11unique_lockISt5mutexE`).
  - `g_src/enabler.cpp:1289` spawns `SDL_CreateThread(call_loop, ...)` unconditionally; `g_src/renderer_2d.hpp` uses pure SDL2 `SDL_Renderer` + `SDL2_image` (zero OpenGL).
- Fix: Created `projects/dwarf-fortress/` structure, `.gitignore` (proprietary binaries/assets excluded), `CONVENTIONS.md`, `scripts/fetch_target.sh`.
- Next: Finish host `SDL2_image` + `x86_64` SDL2 sysroot overlay, run native x86-64 oracle under `qemu-x86_64-static`, and run Stage A deep analysis (`scripts/stage_a_df.py`).

## 2026-12-05 18:50 UTC - Stage A for the 30 MB executable was stuck for 32 h; rewritten to stream; done in 2.4 min
- Label: executed (host analysis; no lifting yet)
- Symptom: `stage_a_df.py` (run started 2026-12-04 10:36) was still running 32 h later: 5.0 GB RSS, 4 GB swap full,
  state D, nothing written for `dwarfort` except `report.json`. A concurrent x86 worldgen (`x86_det1`) was starved too.
- Cause: (1) every one of the 6.59 M instructions kept as a full-detail capstone `CsInsn` object; (2) the uncovered-range
  pass filtered the whole instruction list once per range (quadratic).
- Class: NEW (tooling scale: Stage A must stream for binaries above ~1 M insns). Candidate skill note for 01/Stage A.
- Fix: lite sweep (`disasm_lite`) into compact arrays (addr Q, size B, mnemonic id H); `insn-map.tsv`, `%fs` refs and
  `lock` sites written during the sweep; full-detail decode on demand (`D(k)`, LRU 8192) only for indirect sites,
  jump-table windows and `lea rip`. Also: a jump table whose bound runs past its section is now recorded
  (`jump_tables_truncated`) instead of crashing the run.
- Evidence: regression on `libg_src_lib.so`: all 12 output files byte-identical to the old version (4.8 s, 247 MB).
  `dwarfort`: exit 0, 2:23.8 wall, 3.69 GB max RSS. Summary: 6,592,438 insns, 25,624 FDE functions (0 bad starts,
  3 outside .text), 1 uncovered range with real code, 610 PLT stubs, **2,571 PIC jump tables** (2,475 with cmp bound,
  76,465 entries, 2,565 all-targets-OK, 1 truncated at 0xb3ba0d, 0 overlaps), 2,315 lock insns, 7,479 FDEs with LSDA
  (340 with real catch clauses, 1,159 catch sites), 45,945 code-pointer slots in data, 1,190 distinct `lea rip` code addresses.
- Command: `python3 -I scripts/stage_a_df.py df` (or `gsrc`; no argument = both + `cross-dso.json`).
- Next: look at the 6 jump tables with bad targets and the truncated one before any lift.

## 2026-12-05 19:10 UTC - x86 worldgen oracle: prefs location, pinned seeds, residual nondeterminism
- Label: executed (native x86-64 binary under qemu-x86_64; harness, reference only)
- Finding 1 (correction of the 2026-12-04 plan): `-gen 1 3498 <title>` does not pin the world. `x86_test1` vs
  `x86_test2` (same command) differ in 15/79 history lines. The exported param file stores the four seeds as byte 0xAA.
- Finding 2: `./prefs/world_gen.txt` is ignored; DF reads `$HOME/.local/share/Bay 12 Games/Dwarf Fortress/prefs/world_gen.txt`.
  The 2026-12-04 `x86_det1` run therefore fell back to MEDIUM ISLAND ("parameter set ... not found -- using default")
  and was not hung, just a much larger worldgen on a swapping host. Killed.
- Fix: `scripts/oracle_worldgen_x86.sh <out> [timeout]`: POCKET ISLAND params (`oracle/pocket_island_param.txt`,
  exported by DF itself) with title `POCKET ORACLE` and four pinned string seeds, written to the per-user prefs dir.
- Evidence: `x86_seedA` rc=0 127 s, `x86_seedB` rc=0 92 s; gamelog shows the four seeds and "parameter set located".
  A vs B: `world_gen_param` identical; `world_history` 2/97 lines differ (generated names/titles of two rulers);
  `world_sites_and_pops` 1/859 (`25 dead Guardians` vs `25 diseased Guardians`); `detailed.bmp` 3,401 bytes differ;
  15/33 save files differ.
- Class: NEW for the oracle (DF worldgen keeps a random source that the four seeds do not cover; time or thread timing).
- Next: find the unseeded source (look for time()/clock_gettime/rdtsc/std::random_device feeding an RNG, and the
  worldgen threads) before defining the allowlist. If it is the clock, an LD_PRELOAD fixed clock on the x86 side and a
  runtime shim on the lifted side make the oracle bit-exact; otherwise compare structure (line counts, site and civ
  counts, population totals) with a measured allowlist.

## 2026-12-05 19:15 UTC - Scale estimate for the lift (decision input)
- Label: estimate (extrapolated from Chocolate Doom measurements, not measured on DF)
- Doom: 90,644 insns -> `whole.dec.ll` 28 MB, final `s15` 30 MB, `build/ir` 520 MB with all pass copies.
  DF: 6.59 M insns = 73x -> roughly 2.0-2.2 GB of IR per full copy; the Doom layout (one whole-module file, ~15
  sequential full copies) would need 30+ GB. Host: `/var/oled` 15 GB free, `/` 3.2 GB free, 10 GB RAM, 2 CPUs.
- Decision: lift in chunks (function ranges of ~0.3-0.5 M insns, ~15-25 chunks); run the pass chain per chunk,
  keep only the last pass output and the `.o` per chunk, delete intermediates. Measure on a pilot chunk first
  (lift time, peak RSS, clang -O0 time per MB) before the full run.
- Next: Phase 1 pilot: lift one ~2,000-function chunk with `mini_lifter`, run the pass chain, compile, record numbers.

## 2026-12-06 14:15 UTC - Phase 1 pilot numbers (decoder + clang on real DF code)
- Label: executed (host tooling; IR not run)
- Evidence (`scripts/lift_pilot.py`, functions 10000.. of dwarfort): 200 fns / 41 KB code -> 3.3 MB IR in 1.5 s
  (82 MB RSS); 2,000 fns / 1.53 MB -> 108 MB IR in 38.3 s (1.17 GB RSS), llvm-as OK (6.3 s), 3,540 defines;
  `clang-14 -O0 --target=aarch64-linux-gnu -fPIC` on the raw decoder IR: 29.9 s, 1.0 GB RSS, 53 MB object.
  Extrapolated full dwarfort: ~2.1 GB IR, ~13 min decode, ~10 min compile at -O0, ~1 GB of -O0 objects.
- Next: chunking (below).

## 2026-12-06 14:40 UTC - mini_lifter selected-range mode; chunks = cold-fragment groups (decision)
- Label: built + executed (host)
- Finding: dwarfort has 26,695 direct `jmp` into the MIDDLE of another FDE function (26,166 of them > 2 MB away):
  GCC `.text.unlikely` cold fragments jumping back into their parents. Contiguous address chunks would split 1,806
  parent/cold pairs across modules. Lifting a function subset out of the whole 30 MB segment with the stock
  mini_lifter took > 10 min for 200 functions (decoder sweeps the whole blob).
- Fix: `scripts/mini_lifter.cpp` (DF copy) + env `MINI_LIFTER_SELECTED=1`: RetDec `selectedRanges` = listed function
  ranges + `setIsSelectedDecodeOnly(true)`. Cross-built for x86-64 on this ARM host
  (`clang++-14 --target=x86_64-linux-gnu --sysroot=chocolate-doom/tools/sysroot-x86_64 -fuse-ld=lld`), run under
  qemu-x86_64 (`build/tools/mini_lifter_sel`).
- Evidence: option off -> output byte-identical to the stock binary on the 200-fn slice. Option on, whole segment:
  2.8 s; all 231 defines present; differences: (a) out-of-selection targets become 1-block `ret undef` stub defines
  instead of `declare @unknown_X` (handled by new `pass_chunkfix.py`), (b) 31 functions lose the instructions after a
  call to `__stack_chk_fail` (22), `std::__throw_length_error` (8), `_Unwind_Resume` (1) - all genuinely noreturn.
- Chunk plan (`scripts/plan_chunks.py`): union-find of functions linked by mid-function jmp/jcc -> 23,815 groups
  (1,806 pairs, none larger); cold member = no endbr64 + never a direct call target, tiebreak "start jumped to by the
  other member", last tiebreak lower address (all 1,806 cold parts lie in 0x426c20..0x5332cd). 21 chunks <= 1.5 MB.
- Class: NEW (L-class candidate: "cold fragments far from parent force group-aware chunking").

## 2026-12-06 15:00 UTC - Chocolate Doom pass chain runs per chunk unchanged except: pass_merge cold source,
## jt_check file offsets, check_estack noreturn set, pass_d addrspace, pass_tls general fs model
- Label: built (IR valid) for chunk 20 end-to-end incl. clang -O0 object; others running
- Copied unchanged: pass_cfrepair, pass_ab, fix_tailjmp_push, pass_c, fix_repstr, pass_e, fix_movsx32, pass_f,
  fix_shadow_labels, pass_jtlabels, pass_jt, fix_idiv_sext, fix_detectors, check_dup_defs, lift_split, lift_common.
  `cdconf.py` (DF) serves per-chunk IRDIR/ANALYSIS and per-image B/BIN/PLT (env DF_IMAGE, DF_CHUNK_DIR).
- Changes: pass_merge reads cold->parent from the chunk plan (Doom heuristic needed code-pointer groups);
  jt_check maps VMA -> file offset through program headers (ET_EXEC offset = VMA - 0x400000);
  check_estack knows C++ noreturn imports (__cxa_throw, _Unwind_Resume, std::__throw_*, terminate) and reads/emits a
  global noreturn-function file (cross-chunk), per-chunk audit non-fatal until the global gate;
  pass_d accepts `addrspace(257)` (TLS) destinations (first failure on chunk 1: `movups fs:[rax+8], xmm0`);
  pass_tls rewritten: x86 thread pointer TP = &__tls_arena[0x8000], fs:X -> TP+X for constant, null and computed
  addresses (chunk 1: 342 canary, 9 fs:0 self-pointer reads, 83 other constant offsets, 42 computed pointers).
  CONVENTIONS section 3 revised accordingly (TP[0] = TP, TP[0x28] = canary, static TLS blocks below TP).
- Evidence c20: 121 functions, every stage verified, estack OK=117 NORETURN=4 FAIL=0, final.ll 5.5 MB, c20.o 3.5 MB.

## 2026-12-06 15:20 UTC - Decision: lift x86 libstdc++.so.6 and libgcc_s.so.1 as images (not native libstdc++)
- Label: decision (+ Stage A executed on both)
- Why: DF calls 169 libstdc++/CXXABI functions (gsrc 174) and passes x86-layout C++ objects (mutex 40 B vs 48 B,
  filebuf, locale ids, typeinfo for dynamic_cast); OpenTTD needed a per-type shim for each. Lifting the matching x86
  libstdc++ keeps every C++ object in x86 layout on both sides; the native boundary becomes libc/libm/SDL only (C ABI).
  On Android it also removes the need for a GNU libstdc++ built for bionic.
- Inputs: Debian bookworm x86-64 `libstdc++.so.6.0.30` (GLIBCXX_3.4.30 = what DF needs), SHA-256
  e7848e32af4932840ba775169041759a2a8dd5a008af360e5c55bce506eebcf4; `libgcc_s.so.1` SHA-256
  2bd1552c47799ef67e701e81d4383061fd76059868e446e63560f0dd0d5ec14e (copied to originals/x86libs/, gitignored).
  Bases: libstdc++ B=0x2100000000, libgcc_s B=0x2200000000.
- Stage A: libstdc++ 263,546 insns, 4,867 FDE fns, 39 jump tables, 630 lock insns, 1,062 PLT stubs, TLS via
  __tls_get_addr; libgcc_s 22,603 insns, 215 fns, 14 jump tables (7 with heuristic-bound mismatches: unwinder).
- Exceptions stay a known limit (skill R14); plan in 03 s5 (setjmp wrappers around catching functions).

## 2026-12-06 16:10 UTC - Chunk pipeline fixes found on real chunks (each class fixed for all chunks)
- Label: built (IR valid) - chunks 0 and 20 end-to-end incl. -O0 objects; others in progress
- pass_chunkfix: decoder made "pieces" starting mid-instruction (16 in chunk 5, e.g. function_4934b1, garbage decode
  with calls to bogus addresses like 0x49492dcb); dropped when unreferenced (hard error otherwise). Class: NEW
  (selected-range decoding invents function starts from data/immediates). All chunks re-run from dec.ll.
- fix_repstr: `rep stosd` passes an i32 fill value (Doom had only i64/movs) -> regex accepts i8/i16/i32/i64.
- pass_jt / jt_check: 96 of 2,571 dwarfort tables have no cmp/ja bound in the binary (heuristic size in Stage A).
  Unguarded tables: 64-bit index, out-of-table -> interpreter at the real jmp target (no default edge).
  5 heuristic tables ran past the real table (targets mid-instruction / outside the function group): truncated at the
  first bad target in prep. Chunk 1: 85/85 tables native, 2,132 entries, jt_check 0 failures.
- lift_split per chunk (1 module): without it every chunk object kept PRIVATE `internal` register globals - each
  chunk would have had its own rax/rsp. Class: R1 (one register bank) - caught before the first link.
- Chunk 0 (the 0.96 MB mega-function group, 119 FDEs -> 77 after cold merge): estack OK=44 NORETURN=33 FAIL=0;
  pass_merge 310 s (quadratic in the mega-function), clang -O0 53 s / 2.0 GB RSS, object 50 MB.

## 2026-12-06 16:20 UTC - Runtime for four images (built: objects compile; not linked yet)
- Label: built (runtime objects), generators executed
- `scripts/gen_link.py` = static ld.so for fixed bases: lookup scope dwarfort, libg_src_lib.so, libstdc++, libgcc_s,
  then native. Bakes RELATIVE, symbol relocs to lifted definitions, 60 COPY relocs (libstdc++ typeinfo/vtables
  copied into dwarfort after the libraries were relocated, like ld.so), TPOFF64/DTPMOD64/DTPOFF64 (TLS modules:
  dwarfort -0x128, libstdc++ -0x148 below TP) into build/run/img_<n>.bin. Native imports: 382 functions (each gets
  IMPV(k) = 0x2300000000 + 16k for GOT slots/function pointers, and an entry label), 4 data objects
  (stdin/stdout/stderr/__libc_single_threaded: 7 runtime fixups). 2,568 PLT stubs: 2,081 branch straight to the lifted
  function in another image, 470 native adapters, 17 raw entries.
  Bug found while writing it: pyelftools reports STB_GNU_UNIQUE as STB_LOOS -> 90 locale facet ids looked native.
- Runtime (src/): loader.c (4 windows, MAP_FIXED_NOREPLACE, blobs, native fixups, RO protect), resolver.c (table +
  IMPV + interpreter + native thunk), start.c (estack 16 MiB, __libc_start_main emulation, init order libgcc_s ->
  libstdc++ -> gsrc -> dwarfort, x86 atexit registry), gil.c (Chocolate Doom lock + per-thread swap of the x86 TLS
  window [TP-0x400, TP+0x40)), x86raw.c (__tls_get_addr, __cxa_atexit, printf family, _setjmp=0/longjmp fatal,
  _dl_find_object=-1), shims.c (stat x3, open/openat flags, pthread_mutex via native pointer in the 40-byte x86 object,
  pthread_once/create, SDL_CreateThread, qsort, glob, syscall number translation (futex/gettid/getrandom), v*printf
  with x86 va_list), fmod_sdl.c (63 of 77 FMOD imports emulated on SDL2_mixer; Studio::initialize fails like the x86
  reference since Classic ships no banks; other Studio calls return INVALID_HANDLE), copies of Doom's debug.c,
  interp.c, x86va.c, native_thunk.S, intrinsics (79 canonical forms, 0 gaps so far).
- Threading decision (08 option b, lock): DF synchronises only through std::mutex / condition_variable / C++20
  semaphore (g_src/mail.hpp, enabler.cpp), all ending in native pthread/futex calls where the lock is released.
  Risk recorded: a pure lifted spin-wait on an atomic would deadlock (none seen in g_src).

## 2026-12-06 18:40 UTC - G1 link, G2 lifted main, first complete lifted world generation (native ARM64 Linux)
- Label: linked; executed (native ARM64 Linux, no emulator); functionally tested (worldgen, 1 of 2 lifted runs within
  the x86 run-to-run noise band - see below)
- Link (G1): 4 images, 24 chunk objects (1.40 GB of -O0 objects), 21 runtime objects -> build/run/dwarfort-arm64
  457.5 MB PIE, 0 undefined, 0 duplicate strong definitions (34,154 symbols), no TEXTREL, no runtime symbols exported,
  no ARM segment inside an x86 window.
- Fixes on the way (each is a class, applied to all chunks):
  * intrinsic names: per-module `.N` suffixes mean different signatures in different chunks (25 CONFLICTs) ->
    `scripts/canon_asm.py` renames every call/declare to the canonical `cdx.<base>.<sig>`; gen_intrinsics emits every
    form even for conflicting exact names. NEW class (multi-module lifts).
  * 68 intrinsic gaps (SSE packed/scalar/conversions, pinsrw/shufpd/movmskpd, tzcnt, rdrand, rep stosb/stosd/movsb,
    CET/MXCSR/x87-env no-ops) -> rules + `src/intrinsics_df.c`; cpuid -> canned baseline x86-64 (`src/cpuid.ll`).
  * x87: `Cannot select fp_to_sint f80` (chunks 9, 10, 18) -> `scripts/fix_f80_double.py` + `src/x87_rt.c`
    (deliberate precision deviation: x87 values as double).
  * pass_c: `jmp rdx` that the decoder constant-propagated into a direct call (+ Pass A push) -> generic resolver tail
    (decoder guess dropped, SSA slots kept). pass_jtlabels/pass_jt: targets the selected-range decoder never decoded
    (reachable only through the table; 1 in dwarfort chunk 13) -> interpreter case, listed in jt-undecoded.tsv.
  * libraries (B >= 2^32): decoder computes operand-size-prefixed call targets in 32 bits (TLS GD
    `data16 ... call __tls_get_addr@PLT` -> unknown_38240 instead of 0x2000038240; 99 in gsrc, 9 in libstdc++) ->
    rebased in pass_chunkfix; PLT range compared against B + PLT_LO.
  * gen_link: COPY relocations into .bss appended past the blob end (bytearray slice semantics) -> zero-extend first.
  * runtime: arc4random shim (host glibc 2.34); SDL_GetBasePath -> game dir ($RECOMP_BASE_PATH or cwd; DF looks for
    data/ beside the executable); interpreter used the Doom TLS mapping (fs:X -> arena[X&0xffff]) -> TP + X (Lua VM
    computed-goto dispatch runs in the interpreter; canary check failed); interpreter accepts `lock` prefixes.
  * pass_ab EA parser: capstone prints a scale-1 index without "*1" (`[rdx + rax + 8]`): the second register
    overwrote the base. 1 site in all four images (dwarfort 0x20b585c, call through a vtable-like array) -> fixed
    parser + that site patched. Class: L-new (operand parser).
  * native call trace: RECOMP_CALLTRACE=1|name,name (adapter logs name, args, result).
- Worldgen (`scripts/run_worldgen.sh arm64 <dir>`, pocket world, 4 pinned seeds): run 1 rc=0 97 s, run 2 rc=0 100 s
  (x86 reference under qemu-x86_64: 92-127 s). Gamelog identical in content to x86 ("World exported").
  Comparison (differing lines; x86 A vs x86 B = noise band):
    world_gen_param: identical in all runs
    detailed.bmp bytes: A-B 3,401; A-arm1 3,423; A-arm2 ~3,4xx (same band)
    world_history: A-B 2; A-arm2 2; B-arm2 1 (arm2: 97 lines like x86)  | arm1: 89 lines, 24 differ
    world_sites_and_pops: A-B 1; A-arm2 2; B-arm2 1 (arm2: 859 lines)  | arm1: 816 lines, 147 differ
  arm2 differs from x86 only in the lines that also differ between the two x86 runs (two demon ruler names,
  "dead/diseased Guardians", one shrine name). arm1 took a larger divergent branch: open question whether x86 also
  does that with more samples (only 2 x86 runs so far) or whether the lifted build has a semantic difference.
- Next: more x86 + lifted samples to define the oracle; then interactive emulation (frame capture + scripted input),
  FMOD/SDL_mixer audio check, then Android.

## 2026-12-06 19:10 UTC - Interactive emulation: title -> world creation -> embark screen (headless, native ARM64)
- Label: executed (native ARM64 Linux, SDL dummy video + software renderer, scripted mouse input)
- New: `src/df_io.c` overrides SDL_RenderPresent (RECOMP_FRAME_DUMP -> PNG via IMG_SavePNG; RECOMP_FRAME_SHM for the
  Android exec'd model), SDL_PollEvent (RECOMP_INPUT_SCRIPT timed commands / RECOMP_INPUT_FIFO: key/down/up/text,
  move/click/press/release/rclick/wheel, shot, quit, focus) and SDL_GetMouseState (pushed events do not update SDL's
  own mouse state). `scripts/run_game.sh <dir> <timeout> [script]`.
- Finding: DF ignores mouse input until SDL_WINDOWEVENT_ENTER sets `mouse_focus` (g_src/enabler.cpp:1020); a dummy
  window never gets one -> injected `focus` (ENTER + FOCUS_GAINED) on the first poll. A press+release in one poll is
  also too short for DF's per-frame mouse sampling: scripts hold buttons ~300 ms.
- Evidence (frames in docs/screens/): title menu (v53.17); click "Create new world" -> parameters screen + welcome
  dialog; Pocket / 5 years / Create world -> "Omon Thran, The Realm of Dawn", 152 historical figures, map drawn;
  "Play now" -> world saved; restart -> "Start new game in existing world" -> load (~60 s) -> game type menu ->
  Fortress -> embark screen ("The Grizzly Gulf", region info, map, tutorial dialog). No fatal signal in any run.
- Also: SIGTERM is turned into SDL_QUIT by SDL and the title screen ignores it -> run_game.sh uses SIGKILL.
- Worldgen oracle (more samples): x86 runs C/D/E differ from A by 9/23/24 history lines (D/E: 91 lines), i.e. x86
  worldgen is strongly thread-timing dependent; lifted runs 1-5 differ from A by 24/2/23/3/23 - same distribution.
  All 10 world_history files are unique. Worldgen parity is therefore "within the x86 run-to-run distribution".

## 2026-12-06 19:20 UTC - Fortress mode reached: embark -> "Strike the earth!" (lifted, headless, native ARM64)
- Label: executed (native ARM64 Linux, scripted mouse input, frames captured)
- Path (scripts in tests/play/s5..s12.txt, world saved in the run dir): Start new game in existing world -> world
  load (~60 s) -> Fortress -> embark map (dialog Okay) -> zoom to a tile (local map, aquifer/metals/neighbours) ->
  Embark -> place 4x4 area -> warnings dialog Confirm -> "Prepare for the Journey to Mafolgatin" -> Play now! ->
  fortress created (~2 min) -> "Igathdeduk, Scrapedmanor Outpost, Pop 7, 15th Granite Early Spring Year 5",
  arrival message, full toolbar, minimap. docs/screens/05..07. No fatal signal.
- Next: unpause and check that game time advances (simulation thread), audio path (FMOD emulation + PCM tee),
  then the Android build.

## 2026-12-06 19:55 UTC - Keyboard, music, running fortress (headless, native ARM64)
- Label: executed (native ARM64 Linux); audio = recorded mix (no listener yet)
- Keyboard: injected KEYDOWN+KEYUP in one poll is dropped (enabler_input.cpp timeline removes the press on release
  before the game thread consumed it) -> `key` releases 120 ms later. Escape on the world-creation screen returns to
  the title (frame hash equals the title frame). The title menu itself does not react to Return/Down (DF UI).
- Music: oracle init had [SOUND:NO]; play runs use oracle/init_play.txt ([SOUND:YES], [FPS:YES]). DF 53 uses FMOD
  Studio only ("Complete migration of the audio system into FMOD Studio"); Classic ships no banks, only
  data/sound/song_title.ogg + song_game.ogg. DF asks for "event:/Songs/<Name>" and buses "bus:/Music/Songs" etc.
  fmod_sdl.c now emulates Studio::initialize OK, getEvent for event:/Songs/* (first song -> song_title.ogg, later ->
  song_game.ogg), createInstance/start/stop/getPlaybackState/release, buses with volume (songs = master * Music *
  Music/Songs; Cards bus is separate), setAdvancedSettings OK. 77/77 FMOD imports covered. Deliberate deviation.
  Evidence: RECOMP_AUDIO_WAV mix of a 40 s title run: RMS 5 -> ~950, peaks to ~5000 (DF fades the Songs bus in).
- Fortress: Space unpauses (pause icon changes); FPS counter 40 (6) then 99 (20) = game ticks / graphics frames;
  dwarves and animals move between frames 5 s and 90 s apart. Open: the date stayed "15th Granite" over 85 s
  (should advance ~6 days at 99 ticks/s) - to check (maybe the FPS counter counts paused loop iterations).
- Next: Android. NDK r27c sysroot + clang-14 bionic toolchain verified (hello PIE); Android 14 arm64 bionic root
  assembled from the emulator system image (GPT -> super -> system ext4 via debugfs, runtime + i18n APEX) at
  build/android/bionic-root; bionic hello runs under qemu-aarch64 -L root.

## 2026-12-06 20:20 UTC - Android build, emulated Android (real Android 14 bionic), app-path emulation, debug APK
- Label: built (APK); executed (Android 14 bionic libc/linker on this ARM64 Linux kernel, native speed);
  functionally tested (worldgen within the x86 noise band). NOT device-run yet.
- Toolchain on this ARM64 host (no x86 NDK tools): system clang-14/lld-14 + NDK r27c sysroot + compiler-rt
  (android/ndk_env.sh; API 29 for native ELF TLS). SDL2 2.30.9 / SDL2_image 2.8.2 (stb + miniz) / SDL2_mixer 2.8.0
  (stb_vorbis) compiled from their source lists (android/build_sdl_android.sh, build_sdlx_android.sh): hidapi off (its
  C++ needs NDK clang 18 headers), dummy video driver added, and a no-JVM patch (android/patch_sdl_nojvm.py): the
  exec'd game process has no Java VM, so Android_JNI_SetupThread / AudioSetThreadPriority /
  ShouldMinimizeOnFocusLoss return early and SDL_AndroidGetInternalStoragePath returns "." (relative SDL_RWFromFile
  paths otherwise go to JNI asset code: crash in Mix_LoadMUS and in the world-export BMP save).
- Android runtime (android/build_android.sh): the 24 lifted chunk objects of the Linux build are linked unchanged
  (no libc/TLS-specific code in them); runtime recompiled for bionic. src/bionic_shims.c: glibc-layout "C" locale for
  the lifted libstdc++ (its GNU locale model reads __ctype_b/__ctype_tolower/upper out of locale_t; bionic locale_t is
  opaque), *_l functions, __ctype_*_loc (ctype_compat.c), __errno_location, secure_getenv, gettext, wmem*_chk,
  __libc_single_threaded fallback, SDL_GetPrefPath/ShowMessageBox/OpenURL/RWFromFile without JNI. Loader: when
  MAP_FIXED_NOREPLACE is not honoured (qemu-user with -B), MAP_FIXED only after mincore proves the window unmapped.
  Heap pointer tagging (0xb4..) is requested off (mallopt -204); the pointers were still tagged and harmless so far.
- Android 14 root (build/android/bionic-root, from the official arm64 emulator system image: GPT -> super ->
  system ext4 via debugfs + runtime/i18n APEX payloads; no root/sudo needed). Runs: android/run_bionic.sh
  (MODE=native: Android's linker64 invoked directly; MODE=qemu: qemu-aarch64 -L root, too slow for worldgen in 15 min).
- Evidence: pocket worldgen under bionic rc=0 102 s, "World exported"; world_history 97 lines, 3 differ from x86 A;
  sites 859 lines, 2 differ (x86 A-B noise: 2/1). First tries crashed in SDL_RWFromFile (relative path -> JNI).
- App-path emulation (android/emulate_app.py = DFActivity stand-in: same env, FIFOs, frame file): 249 distinct frames
  via RECOMP_FRAME_SHM, audio FIFO 5.2 MB in 30 s with RMS 46..1073 (title music), touch-equivalent commands
  (move/press/release) open "Create new world" and close its dialog, `key Escape` returns to the title (shots).
- APK (android/build_apk.sh, no Gradle: javac + d8 + aapt2/zipalign under qemu-x86_64 + apksigner, debug key):
  build/android/df-recompiled-debug.apk 140.9 MB, sha256 b6ba7458a438afbf148394c3a3660913e0994334106518b2c68f06949cd234f6.
  App org.recomp.df (android/java/.../DFActivity.java): exec'd game process from nativeLibraryDir, SurfaceView frames,
  touch -> mouse (1 finger left, 2nd finger or long press right), button row (Esc, Enter, Pause, WASD, <, >, Tab,
  soft keyboard, Log with Share), hardware keys, AudioTrack from the PCM FIFO. Contains DF data + x86-derived image
  blobs: local use only, not published.
- Open: device run (G8/G9) by the owner; -O0 binary is 455 MB extracted on device; fortress calendar question.

## 2026-12-07 10:05 UTC - First S23 start: "image blob missing" at a build-host path; getenv is dead in bionic preinit
- Label: device-run (owner's S23: fatal at start); fix built + executed (emulated, APK-faithful)
- Symptom (owner): `[recomp] cannot open /home/opc/PortingExperiment-/projects/dwarf-fortress/build/run/img_df.bin`,
  `FATAL loader: image blob missing` - the build-time default DF_DEFAULT_IMG_DIR, although DFActivity sets RECOMP_IMG_DIR.
- Cause: the loader runs from the executable's .preinit_array; bionic's linker calls it before libc.so's initialisers,
  so `environ` is not set up and getenv() returns NULL. The emulated test hid it: emulate_app.py passed exactly the
  default path (build/run) as RECOMP_IMG_DIR, so the fallback happened to be right.
- Class: NEW A24 (no getenv in bionic preinit) + T15 (emulation fed the same value as the baked-in default).
- Fix: src/loader.c reads variables from the envp argument of the preinit function (early_getenv); on bionic a missing
  RECOMP_IMG_DIR is now fatal with a clear message instead of a build-host default.
  android/emulate_app.py APK=<apk> mode: extracts lib/arm64-v8a/* and assets/payload.zip like the installed app and
  runs the stripped libdwarfort_exe.so from the APK with the payload image dir (nothing from build/run).
- Evidence: APK mode, 75 s: title screen, 277 distinct frames, audio FIFO 13.1 MB RMS 88..1594, click + Escape shots.
  New APK 140714893 bytes, sha256 38aac14533023864c6495509d97572f6dfdface91f9f66247f56536dc9483083.
- Next: owner installs the new APK over the old one (same debug key) and retries.

## 2026-12-07 10:45 UTC - First S23 session (owner): game runs, no sound, brackets do nothing, camera slow
- Label: device-run (owner's S23, build 2 / 38aac145): title, world creation, tutorial reached; frames + touch OK.
  Log: SDL bindings loaded, window 912x600, "fmod: streaming mix ... to FIFO /data/user/0/org.recomp.df/files/audio.fifo".
- Reports: (1) no sound; (2) tutorial step "press [ and ]" (ZOOM_IN/ZOOM_OUT, interface.txt) does nothing from the
  soft keyboard; (3) camera moves one step at a time.
- Analysis on the host: (1) audio path in APK-faithful emulation delivers PCM (written 3.4 MB/30 s, 64 KB dropped while
  the reader started, peak 7084/32767, RMS 50-1500; Songs bus fades 0 -> 1.0, music volume 128/128). The title song is
  quiet (-13 dBFS peak) but not silent; the device-side cause is unknown -> diagnostics. (2) "key [" pushes KEYDOWN
  sym 0x5b scan 47 + TEXTINPUT exactly like "w" (which works on the device); a fortress-mode zoom check failed because
  the timed script drifted into world creation (inconclusive). (3) the W/A/S/D buttons sent one key per tap
  (press + release 120 ms later), so DF's key repeat never started.
- Changes (build 3, sha256 c1cfef62153b7336607028150babba3b06b377870cfba26d945e15f4ac922951): W/A/S/D buttons send down on touch / up on release (DF repeat while held); + / -
  buttons and two-finger pinch send mouse wheel (DF zoom; a second finger right-clicks only when it did not pinch);
  hardware keys send down/up; app.log (AudioTrack state, media volume, KB received, peak, playback head every 10 s)
  shown in the Log dialog; game side logs FIFO bytes written/dropped + peak every ~10 s; RECOMP_INPUT_TRACE=1 in the
  app (key/text events in recomp.log).
- Evidence (APK-faithful emulation, build 3): title, 198 frames/30 s, "fmod: fifo open, 3376 KB written, 64 KB dropped".
  Hold-to-repeat, pinch and wheel zoom are NOT verified in fortress mode (no reliable script there yet).
- Next: owner's log from build 3 (app.log section + fifo lines + input trace around [ ]), and the FPS counter values.

## 2026-12-07 11:20 UTC - S23 screenshot (build 2): button bar covers DF's toolbar; graphics at 6 fps
- Label: device-run (owner's screenshot, fortress mode, tutorial "Stockpiles (3 of 8)")
- Findings: the bottom button bar overlays DF's own bottom toolbar; the 912x600 frame is letterboxed with wide unused
  side bars; FPS counter "35 (6)" = 35 simulation ticks/s but 6 graphics frames/s (host: ~99 (20) in fortress,
  100 (49) on the title) - the slow camera is mostly rendering speed, not just the one-key-per-tap buttons.
- Change (build 4, sha256 f97eee192bf13d1de7683fb59eb004fb6528457e8690ab9672ad75b4182383e0): buttons in two side columns (12% of the screen width each: Esc/Enter/Pause/Tab/</>
  left; W, A D, S as a cross, +/- zoom, Kbd/Log right); the game area in the middle; DF's window width is set each
  start from that area's aspect (height 600, width multiple of 8; S23 2340x1080 -> 984x600) in prefs/init.txt.
- Evidence: APK-faithful emulation with WINDOWEDX 984: "New window size: 984x600", "Resizing grid to 123x50", title
  frame 984x600 drawn correctly. The Java layout itself is NOT verified (no Android UI here).
- Next: -O1 build of the lifted chunks (rendering in lifted -O0 code) and an S23 FPS comparison.

## 2026-12-07 11:40 UTC - S23 session (build 4): layout OK, music only in the menu, < > dead, zoom mapping wrong
- Label: device-run (owner's log, build 4): DF window 984x600 / grid 123x50 as planned; touch, Esc/Enter, held W/A/S/D
  reach DF (KEYDOWN/KEYUP polled). Owner: "everything seems to work well", sound only in the menu.
- Audio: game-side FIFO counters show music in the menu (peak 3849..9933) and then peak 0/32767 for every 10 s window
  in the game while ~340 KB/s keep flowing -> the app/AudioTrack path is fine; the mix is silent. DF requests in-game
  songs as event:/Songs/<Name> (30 names in dwarfort: StrikeTheEarth, FirstYear, Mountainhome, ...); the emulation
  maps any of them to song_game.ogg, so either DF has not started one yet (DF leaves gaps between songs) or a start
  fails. Song event/start/stop are now logged unconditionally (fmod_sdl.c) to tell which.
- Buttons "<"/">" sent key names "Less"/"Greater": SDL_GetKeyFromName -> 0 (sym=0x0 in the trace), DF got nothing.
- interface.txt (53.17): CURSOR_UP_Z = e / plain mouse wheel up, CURSOR_DOWN_Z = c / wheel down; ZOOM_IN = [ /
  wheel with modifier 1, ZOOM_OUT = ]. Build 3/4's +/- buttons and pinch sent a plain wheel = z-level change, not zoom.
  Fix: + / - / pinch send [ and ]; the left column's "<" ">" became Z-up / Z-down sending e / c.
- -O1 rebuild: lift_chunks.py writes non-O0 objects to <chunk>/O1/, build_runtime.sh / build_android.sh /
  build_apk.sh take LIFT_OPT=O1. Odd chunks ~5-10 min each at -O1 (c01 42.7 MB vs ~60 MB at -O0); c00 (mega-function
  group) > 30 min in clang -O1, left running alone. Incident: `pgrep -f "lift_chunks.py run 0,2,4"` + kill also hit
  the agent's shell (pattern in its own command line; T14 again) - only the even driver died as intended.

## 2026-12-07 12:30 UTC - -O1 build: 2.7x main loop, half the size; a lost hand patch found by the -O1 rebuild
- Label: built + linked (gates PASS on the -O1 binaries); executed (native ARM64); functionally tested (worldgen in the
  x86 band); emulated (APK-faithful). NOT device-run yet.
- Compile: all 24 chunk objects at -O1 (`lift_chunks.py run ... --opt -O1`, objects in <chunk>/O1/): odd/even streams
  ~5-10 min per 110-126 MB chunk, c00 (mega-function group) ~50 min alone. Objects 865 MB vs 1.40 GB at -O0.
  Binary 240.2 MB vs 457.6 MB (Linux); Android 240.3 MB; APK 112616333 bytes (was 140.9 MB).
- First -O1 worldgen: SIGSEGV addr 0x98 at lifted_pc 0x20b585c = `call qword ptr [rdx + rax + 8]`, IR computed rax + 8.
  This is the L30 site of 2026-12-06: its hand patch lived only in an intermediate (mod0.ll) that was deleted; c20's
  final.ll kept the wrong EA, so any rebuild from final.ll lost the fix. NEW T16 (hand patch outside the
  reproducible chain). Fix: scripts/fix_ea_index.py (site list, function-scoped, idempotent, llvm-as verified) runs in
  the chunk chain after fix_f80_double; c20 rebuilt.
- Also fixed: the post-link gates in build_runtime.sh/build_android.sh checked $B = the -O0 path when LIFT_OPT=O1.
- Evidence: -O1 worldgen rc=0 67 s (-O0: 97-100 s); world_gen_param identical; history 97 lines, diff vs x86 A/B/C/D
  4/2/18/42 (x86 A-B 4); sites 859 lines, 4/2/133/266 (x86 A-B 2) -> inside the x86 band. Title screen uncapped:
  FPS 128,244 (-O1) vs 47,583 (-O0) loop iterations/s (graphics capped at 50 in both). APK-faithful emulation:
  title music, click opens world creation, Escape back to the title, song events logged.
- Build 5 (sha256 f2a5df0fff3e7fee275ef3b113025bcdc30567446c649763d086da2dbe3ea1a0): -O1 + zoom [ ] / Z up-down e c / song logging.

## 2026-12-07 17:45 UTC - S23 build 5: "zoom does nothing" = late zoom + DF's own zoom-in limit; lifted-code lock starved the render thread
- Label: device-run (owner's build-5 log: `[`/`]` reach DF, no visible change; loads much faster) -> reproduced and
  fixed on native ARM64 Linux (executed, functionally tested headless) and in emulated Android 14 bionic. Fix NOT device-run.
- Finding 1 (NEW R19, unfair lifted-code lock): DF renders on the main thread (eventLoop_SDL -> do_frame -> render)
  while the simulation runs lifted code on its own thread; both share the lifted-code lock (gil.c), released at every
  native import. With a plain mutex + "yield once" the simulation thread re-took the lock almost every time: in
  fortress mode ~22k SDL_RenderCopy/s (~4 graphics frames/s, FPS counter "32 (4)") and a zoom command (async_zoom,
  handled at the top of eventLoop_SDL) applied ~10 s after the key. Fix: (a) FIFO ticket lock (gil.c: fetch-add ticket,
  200 spins then futex wait; unlock wakes waiters); (b) 86 leaf imports keep the lock (imports.c keeplock list:
  malloc/free/mem*/str*/math/clock/SDL_RenderCopy/...; native_thunk.S fast path; RECOMP_GIL_KEEP=0 disables).
  Evidence: ~145k RenderCopy/s (~25 frames/s), FPS counter 41 (12) / 55 (17) / 72 (22) in fortress, zoom-out applied
  75 ms after the key (RECOMP_RC_TRACE=1 tile-size log).
- Finding 2 (NEW R20, errno clobbered by runtime code): the first ticket-lock build aborted on world load
  ("abort() called by x86 code (return address 0x22000033a6)"). The futex syscall overwrote errno between
  stat(".../vanilla_descriptors/sound") = ENOENT and libstdc++'s errno check, so std::filesystem::status threw;
  C++ throws are unsupported here (_dl_find_object returns -1) -> abort. Fix: save/restore errno around both futex
  calls. Found by A/B (RECOMP_GIL_KEEP=0 aborted too), RECOMP_CALLTRACE, and a new thread-estack backtrace fallback in
  debug.c. Rule: runtime code that runs between two lifted-visible libc calls must preserve errno.
- Finding 3 (not a bug): DF's interface zoom is bounded by MIN_GRID_X=114 / MIN_GRID_Y=46 (g_src g_basics.h). The
  phone window 984x600 = 123x50 grid is already ~ the maximum zoom-in, so `[` does nothing on the S23; `]` (zoom out)
  does (7x10 tiles headless). A larger-grid window (more zoom-in room) would need a bigger DF window than the screen.
- Also: rc trace (RECOMP_RC_TRACE=1), timestamps on the input trace, run_bionic.sh takes BIN=.
- Lift/regression: -O1 Linux worldgen 46 s (was 67 s), world_gen_param identical, history/sites inside the x86 band;
  bionic worldgen rc=0 51 s; APK-faithful emulation title -> Create world -> Okay -> Escape -> title, audio unchanged.
- Next: music in fortress mode (below), then build 6 for the owner.

## 2026-12-07 19:00 UTC - No music in fortress mode: DF Classic asks for CLASSIC_MAIN_THEME, which never reaches FMOD
- Label: executed + functionally tested (native ARM64 Linux, headless, fortress mode, PCM tee). NOT device-run.
- Symptom (owner, builds 4/5): title music, then silence in the game (FIFO peak 0 for every 10 s window).
- Tools: new debug-only stub trace (CD_TRACE_STUBS=sym,... at build time -> gen_link.py wraps those lifted PLT targets
  with cd_stubtrace_enter/leave in debug.c; RECOMP_STUB_TRACE=1 logs argument/result changes + call counts), FMOD
  trace of getEvent misses, createInstance/getPlaybackState/release.
- Findings, in order:
  1. Only UI/ambience events (event:/UI/Menus/*, event:/Ambiance/*) miss in getEvent - not music.
  2. DF retried loadBankFile("songs.bank") ~16k times: dfaudio::is_song_playing looks the song up through its
     loaded-bank table. Fix: the emulation reports songs.bank loaded (dummy handle, no data). Effect: one load, the
     title song is seen as playing (DF no longer re-requests it every frame). Music in fortress still silent.
  3. Stub trace: the title asks musicsoundst::startbackgroundmusic(101), then (nothing plays) falls back to a random
     event song (e.g. 0x71 IntoThePits), which the emulation maps to song_title.ogg. In fortress mode DF asks
     startbackgroundmusic(102) ~100x/s and stop_song ~100x/s for the whole session; get_song_playing = -1.
     g_src enum: 101 = SONG_CLASSIC_TITLE_THEME, 102 = SONG_CLASSIC_MAIN_THEME; Classic's music raws:
     [MUSIC:CLASSIC_MAIN][FILE:CLASSIC_MAIN_THEME][CONTEXT:EXCLUSIVE_MAIN]. dfaudio::start_song(101/102) makes no
     FMOD call at all (no getEvent, no createStream), so nothing the FMOD emulation sees can be mapped.
  4. x86 reference check inconclusive: real FMOD under qemu-x86_64 fails ("could not initialize FMOD studio system",
     no audio device even with an ALSA null pcm), so how real Classic plays 101/102 is not observed here.
- Fix (deliberate deviation, NEW R21 "game asks a library for data the release does not ship; emulate at the call
  that names it"): gen_link.py PRE_HOOKS adds a native pre-hook on the startbackgroundmusic PLT stub
  (cd_hook_startbackgroundmusic in fmod_sdl.c; reads rsi, then the lifted function runs unchanged). 101/102 play
  data/sound/song_title.ogg / song_game.ogg on the music channel at the Songs-bus volume and restart when they end;
  any other song id stops it so DF's event songs play as before. RECOMP_CLASSIC_MUSIC=0 disables it.
- Evidence (m11, init identical to the APK's): "classic theme 102 starts -> data/sound/song_game.ogg (bus volume
  1.00)" when the fortress loads; PCM tee in fortress: peak 5.7k-24k, RMS 0.9k-3.5k per 15 s window (was 0).
  Title unchanged (theme 101, then DF's own fallback event song). Between the title song's end and the fortress the
  output is silent for ~75 s (DF does not ask for a song on the embark screens).
- Next: APK build 6 for the owner (fair lock, zoom-out, fortress music).

## 2026-12-07 19:40 UTC - Build 6 (APK) checked in the APK-faithful emulation; harness pitfall found
- Label: built + emulated (Android 14 bionic linker64, the APK's own lib + payload, DFActivity's env). NOT device-run.
- Pitfall (NEW T17): emulate_app.py runs build/android/dwarfort-android (the old -O0 binary from 10:32) unless
  APK=<apk> is set; two runs (app13/app14) silently tested the old build (songs.bank -> NOTFOUND). Always pass APK=.
  Also: the harness log is now opened O_APPEND (bionic stdio may flush at its own cached offset over stderr lines).
- Build 6 (sha256 1af69a0e734270527ae5af5268cd026eba5c45bad9d1933ab8158d4d9a7b36e6, 112,636,813 bytes): -O1, FIFO
  lifted-code lock + keep-lock leaf imports, errno-safe futex, songs.bank emulated, Classic theme pre-hook.
- Evidence (app15, APK=, 420 s, saved world -> embark -> fortress): "classic theme 101" on the title, DF's fallback
  event song, "classic theme 102 starts -> data/sound/song_game.ogg" in fortress and restarted when it ended; FIFO
  peak 7k-24k in fortress, app-side RMS 982-2152 per second over the last 20 s (build 5 path: 0); fortress running
  (16th Granite), FPS counter 29 (9) under the emulation on a shared host.

## 2026-12-08 07:00 UTC - Device crash on world load (build 6, Adventurer) fixed: SDL asset fallback without a Java VM
- Label: device-run (owner's S23, build 6: crash) -> reproduced + fixed + emulated (APK-faithful). Build 7 NOT device-run.
- Evidence (owner log): FATAL SIGSEGV addr 0 in libSDL2.so +0x626b8 = Internal_Android_Create_AssetManager right after
  Android_JNI_GetEnv() returned NULL; lifted_pc 0x1a6fee2 = DF's call of FMOD::System::createStream. The owner's
  taps: Start playing -> world -> Adventurer (534,240). Adventure mode streams files the Classic release does not ship
  (./data/sound/audio/ambiance/layers/character-creation/outside.ogg, ./data/sound/audio/songs/or/*.ogg).
  Our createStream -> Mix_LoadMUS -> SDL_RWFromFile: on Android a file missing on disk falls back to the APK asset
  manager via JNI, and the exec'd game process has no Java VM -> NULL JNIEnv deref. (On desktop the load just fails.)
- Repro: standalone bionic test (Mix_LoadMUS of a missing file) under linker64: build 6 libs SIGSEGV, patched libs
  "Couldn't open". Emulated app, owner's taps + Adventurer: build 6 (app18) FATAL at the same SDL offset 0x626b8;
  build 7 (app17) logs 5 "stream ... missing -> FMOD_ERR_FILE_NOTFOUND" and reaches "Adventurer, choose your destiny!".
- Fix: (1) android/patch_sdl_nojvm.py DF-NOJVM3: Android_JNI_FileOpen fails with SDL_SetError when mJavaVM is NULL
  (patcher now applies each missing fix individually, idempotent); (2) fmod_sdl.c createStream checks access() first
  and returns FMOD_ERR_FILE_NOTFOUND (what real FMOD returns for a missing file), logging the name.
- Bug class: R-class "Android library falls back to a JNI path in a process without a Java VM" - same family as the
  existing DF-NOJVM patches (NEW R22 candidate). Lesson: test every game mode's entry, not only the fortress path.
- Build 7 sha256 644e6e4f09cba0ca46c91650846d1727cc4aff2be2fef543fa51bb88aab5f7a5 (112,645,005 bytes, -O1).
- Next: owner installs build 7, tries Adventurer and Fortress.

## 2026-12-08 07:40 UTC - Build 7 device-run: Adventurer path no longer crashes
- Label: device-run (owner's S23, build 7). Log (truncated by the owner's paste, no FATAL in it): world load,
  Adventurer, character creation ("start-new-adventure" click stream requested), then gameplay touch/drag input.
  DF requested 13 more missing Steam-only streams (ui/clicks/*, ui/tab/*): each -> FMOD_ERR_FILE_NOTFOUND, no crash.
- Audio: FIFO peak 0 from character creation on. Adventure mode asks only for files Classic does not ship and never
  calls startbackgroundmusic(101/102), so the Classic theme hook does not fire. Likely the same silence as desktop
  Classic (not verified against x86: the x86 FMOD does not initialise on this host). Fortress music not retested on device.
- Next: owner's decision whether to play song_game.ogg in adventure mode too (deviation); fortress check on device.

## 2026-12-08 08:10 UTC - Build 8: Map/Walk direction pad (adventure movement without the soft keyboard)
- Owner (device): no arrow keys; the soft keyboard covers most of the screen, so typing digits is unusable.
- Change (DFActivity): the W/A/S/D cross becomes a 3x3 pad with a mode button next to Kbd/Log. "Map" = W/A/S/D held
  keys as before (fortress view). "Walk" = held Keypad 7 8 9 4 6 1 2 3 (DF binds A_MOVE_* to [SYM:0:Numpad N];
  g_src keybindings.cpp maps SDLK_KP_8 <-> "Numpad 8", SDL_GetKeyFromName("Keypad 8") = SDLK_KP_8) and a centre
  "Wait" tap = full keystroke "." (A_WAIT [KEY:.]). Mode persists (activity preferences).
- Also: build_apk.sh ignored javac failures (`| grep -v ... || true`) and packed stale classes; now fatal, classes
  dir cleared first (caught when the first build 8 attempt "succeeded" with a compile error).
- Label: built only (APK). The Java UI is not exercised by emulate_app.py; walking in adventure mode not tested.
- Build 8 sha256 938b0403dcf09077173251b84761884ddfe6201ec3c973143ff8d4e8e767cb40 (same native code as build 7).
