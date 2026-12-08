# Toolchain used for the maintainer's build (not yet scripted for a clean machine)

| Tool | Version / source | Used for |
|---|---|---|
| Host | Oracle Linux 9.8 aarch64, 2 CPUs, 10 GiB RAM + 4 GiB swap | everything |
| clang/LLVM/lld | 14.0.6 (aarch64 release build) | compile lifted IR, runtime, Android build (`android/ndk_env.sh`) |
| RetDec | v5.0 Linux x86-64 release (avast/retdec) | decoder library linked into `mini_lifter` |
| mini_lifter | `scripts/mini_lifter.cpp`, built for x86-64 against RetDec with `clang++-14 --target=x86_64-linux-gnu` and an x86-64 sysroot; installed as `build/tools/mini_lifter_sel` (wrapper running it under qemu-x86_64) | x86 bytes -> LLVM IR |
| qemu-user | `qemu-x86_64-static`, `qemu-aarch64-static` | run mini_lifter; x86 reference runs of the original game |
| Python | 3.9+, `capstone` 5.0.x, `pyelftools` | analysis and IR passes |
| x86 C++ runtime to lift | Debian bookworm x86-64 `libstdc++.so.6.0.30` (sha256 e7848e32af4932840ba775169041759a2a8dd5a008af360e5c55bce506eebcf4), `libgcc_s.so.1` (sha256 2bd1552c47799ef67e701e81d4383061fd76059868e446e63560f0dd0d5ec14e) in `originals/x86libs/` | lifted as images |
| Android NDK | r27c (sysroot + compiler-rt builtins only; the NDK's own clang is x86-64) | bionic build |
| Android SDK | build-tools 36.0.0, platform android-36, JDK 17+ | `android/build_apk.sh` (javac, d8, aapt2/zipalign under qemu-x86_64, apksigner) |
| SDL2 / SDL2_image / SDL2_mixer sources | 2.30.9 / 2.8.2 / 2.8.0 in `build/android/src/` | Android libraries |
| Android 14 root (optional, for host tests) | arm64 emulator system image: system + runtime/i18n APEX extracted to `build/android/bionic-root` | `android/run_bionic.sh`, `android/emulate_app.py` |

Environment overrides: `DF_ANDROID_WORK` (default `build/android`), `BIONIC_ROOT`, `X86_LIBS_ROOT`, `LIFT_OPT=O1`.
A one-command setup script and a clean-machine rebuild are the next work items; until then expect to adapt paths.
