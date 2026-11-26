#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
: "${ANDROID_HOME:?set Android SDK path}" "${ANDROID_NDK_HOME:?set NDK path}" "${JAVA_HOME:?set JDK path}"
out=${1:-"$PWD/build"}
mkdir -p "$out"
out=$(cd "$out" && pwd)
ndks=("$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*)
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${ndks[0]}/bin/aarch64-linux-android28-clang"
export CC_aarch64_linux_android="${ndks[0]}/bin/clang"
export CFLAGS_aarch64_linux_android="--target=aarch64-linux-android28 ${CFLAGS_aarch64_linux_android:-}"
export CXX_aarch64_linux_android="${ndks[0]}/bin/clang++"
export CXXFLAGS_aarch64_linux_android="--target=aarch64-linux-android28 ${CXXFLAGS_aarch64_linux_android:-}"
if [[ -x "$ANDROID_HOME/cmake/3.22.1/bin/cmake" ]]; then
    export PATH="$ANDROID_HOME/cmake/3.22.1/bin:$PATH"
fi
export AR_aarch64_linux_android="${ndks[0]}/bin/llvm-ar"
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$PWD/target"}
export RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384"
cargo build --locked --release --target aarch64-linux-android
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/classes" "$stage/aar/jni/arm64-v8a"
so="$stage/aar/jni/arm64-v8a/libmeow_rust_tunnel.so"
cp "$CARGO_TARGET_DIR/aarch64-linux-android/release/libmeow_rust_tunnel.so" "$so"
cp "${ndks[0]}/sysroot/usr/lib/aarch64-linux-android/libc++_shared.so" "$stage/aar/jni/arm64-v8a/"
"${ndks[0]}/bin/llvm-nm" -D --defined-only "$so" | awk '{print $NF}' | sort >"$stage/exports"
diff -u <(printf '%s\n' Java_com_meowx_rustcore_RustTunnel_rebind Java_com_meowx_rustcore_RustTunnel_reload Java_com_meowx_rustcore_RustTunnel_start Java_com_meowx_rustcore_RustTunnel_stop meow_action meow_free meow_subscribe) "$stage/exports"
"$JAVA_HOME/bin/javac" --release 8 -classpath "$ANDROID_HOME/platforms/android-35/android.jar" -d "$stage/classes" java/com/meowx/rustcore/*.java
"$JAVA_HOME/bin/jar" cf "$stage/aar/classes.jar" -C "$stage/classes" .
printf '%s\n' '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.meowx.rustcore"><uses-sdk android:minSdkVersion="28"/></manifest>' >"$stage/aar/AndroidManifest.xml"
printf '%s\n' '-keep class com.meowx.rustcore.RustTunnel { *; }' >"$stage/aar/proguard.txt"
(cd "$stage/aar" && zip -q -r "$stage/core.aar" .)
mv "$stage/core.aar" "$out/MeowRustTunnel-arm64.aar"

