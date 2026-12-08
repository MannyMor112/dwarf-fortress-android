#!/bin/bash
# Build the local debug APK org.recomp.df on this ARM64 host (no Gradle): javac + d8 + aapt2 (x86-64, under
# qemu-x86_64) + zipalign (same) + apksigner. Contains proprietary DF data and the x86-derived image blobs:
# LOCAL USE ONLY, never published (PROJECT_STATE "Delivery").
# Prereq: android/build_android.sh (build/android/dwarfort-android${LIFT_OPT:+-$LIFT_OPT}), SDL libs in $AOUT/lib, build/run/img_*.bin
set -euo pipefail
. "$(dirname "$0")/ndk_env.sh"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
SDK=/opt/android-sdk; BT=$SDK/build-tools/36.0.0; JAR=$SDK/platforms/android-36/android.jar
QX="/usr/local/bin/qemu-x86_64-static -L /opt/x86_64-sysroot"
W=build/android/apk; rm -rf $W; mkdir -p $W/classes $W/stage/lib/arm64-v8a $W/stage/assets $W/payload/payload/img
# 1. payload (unpacked by the app into filesDir on first start)
cp build/run/img_*.bin $W/payload/payload/img/
cp -rL originals/df53/data $W/payload/payload/data
cp oracle/init_play.txt $W/payload/payload/init_play.txt
(cd $W/payload && zip -qr -1 ../stage/assets/payload.zip payload)
# 2. native libraries
strip -o $W/stage/lib/arm64-v8a/libdwarfort_exe.so build/android/dwarfort-android${LIFT_OPT:+-$LIFT_OPT}
cp $AOUT/lib/libSDL2.so $AOUT/lib/libSDL2_image.so $AOUT/lib/libSDL2_mixer.so $W/stage/lib/arm64-v8a/
# 3. code
rm -rf $W/classes; mkdir -p $W/classes   # stale classes must not survive a failed compile (build 8 near-miss)
if ! javac -source 11 -target 11 -nowarn -cp $JAR -d $W/classes $(find android/java -name '*.java') > $W/javac.log 2>&1; then
  grep -v "bootstrap class path" $W/javac.log; echo "build_apk: javac FAILED" >&2; exit 1; fi
grep -v "bootstrap class path" $W/javac.log || true
java -cp $BT/lib/d8.jar com.android.tools.r8.D8 --release --min-api 29 --lib $JAR --output $W/stage $(find $W/classes -name '*.class')
# 4. manifest -> binary (aapt2 link, no resources)
$QX $BT/aapt2 link --manifest android/apk/AndroidManifest.xml -I $JAR -o $W/base.apk
# 5. add dex, libs, assets
cp $W/base.apk $W/unsigned.apk
(cd $W/stage && zip -q -r ../unsigned.apk classes.dex lib assets)
$QX $BT/zipalign -f -p 4 $W/unsigned.apk $W/aligned.apk
KS=$HOME/.android-df-debug.keystore
[ -f $KS ] || keytool -genkeypair -keystore $KS -storepass android -keypass android -alias dfdebug -keyalg RSA -keysize 2048 \
    -validity 10000 -dname "CN=DF recompiled debug" >/dev/null 2>&1
java -jar $BT/lib/apksigner.jar sign --ks $KS --ks-pass pass:android --key-pass pass:android --out build/android/df-recompiled-debug.apk $W/aligned.apk
java -jar $BT/lib/apksigner.jar verify build/android/df-recompiled-debug.apk && ls -la build/android/df-recompiled-debug.apk
