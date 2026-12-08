# ndk_env.sh - bionic cross toolchain on this ARM64 host: system clang-14 + lld-14 + the NDK r27c sysroot
# (only the architecture-independent sysroot and compiler-rt archives are used; the NDK's own clang is x86-64 only).
_DFROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
A=${DF_ANDROID_WORK:-$_DFROOT/build/android}   # NDK, SDL sources, bionic root, outputs
NDK=$A/android-ndk-r27c
SR=$NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot
RES=$A/clang14-res                    # clang-14 headers + NDK libclang_rt.builtins-aarch64-android.a
API=29   # >= 29: native ELF TLS (__thread in gil.c/resolver.c), no emutls
TGT="--target=aarch64-linux-android$API --sysroot=$SR -resource-dir=$RES"
ACC="clang-14 $TGT"
ACXX="clang++-14 $TGT"
ALD="-fuse-ld=lld -B$_DFROOT/build/tools/ -rtlib=compiler-rt -unwindlib=none"
AOUT=$A/out; mkdir -p $AOUT/lib $AOUT/include
