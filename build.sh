#!/usr/bin/env bash
# 缺省出手机版要的 arm64、最低 API 28。安卓 TV 版要兼容 32 位系统与安卓 6：
#   MEOWX_ANDROID_API=23 MEOWX_ANDROID_ABIS="armeabi-v7a arm64-v8a" bash build.sh
set -euo pipefail
cd "$(dirname "$0")"
: "${ANDROID_HOME:?set Android SDK path}" "${ANDROID_NDK_HOME:?set NDK path}" "${JAVA_HOME:?set JDK path}"
api=${MEOWX_ANDROID_API:-28}
abis=${MEOWX_ANDROID_ABIS:-arm64-v8a}
out=${1:-"$PWD/build"}
mkdir -p "$out"
out=$(cd "$out" && pwd)
ndks=("$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*)
bin="${ndks[0]}/bin"
if [[ -x "$ANDROID_HOME/cmake/3.22.1/bin/cmake" ]]; then
    export PATH="$ANDROID_HOME/cmake/3.22.1/bin:$PATH"
fi
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$PWD/target"}
extra_rustflags=${RUSTFLAGS:-}
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/classes" "$stage/aar"
for abi in $abis; do
    # clang 与 Rust 对 32 位 ARM 的叫法不一样；sysroot 目录又是第三种
    case $abi in
        arm64-v8a) target=aarch64-linux-android clang=aarch64-linux-android$api sysroot=$target flags="-C link-arg=-Wl,-z,max-page-size=16384" ;;
        armeabi-v7a) target=armv7-linux-androideabi clang=armv7a-linux-androideabi$api sysroot=arm-linux-androideabi flags="" ;;
        *) echo "unsupported ABI: $abi" >&2; exit 1 ;;
    esac
    lower=${target//-/_}
    upper=$(printf '%s' "$lower" | tr '[:lower:]' '[:upper:]')
    cflags="CFLAGS_$lower" cxxflags="CXXFLAGS_$lower"
    export "CARGO_TARGET_${upper}_LINKER=$bin/$clang-clang"
    export "CC_$lower=$bin/clang" "CXX_$lower=$bin/clang++" "AR_$lower=$bin/llvm-ar"
    export "$cflags=--target=$clang${!cflags:+ ${!cflags}}" "$cxxflags=--target=$clang${!cxxflags:+ ${!cxxflags}}"
    rustflags="$extra_rustflags${extra_rustflags:+${flags:+ }}$flags"
    RUSTFLAGS="$rustflags" cargo build --locked --release --target "$target"
    mkdir -p "$stage/aar/jni/$abi"
    so="$stage/aar/jni/$abi/libmeow_rust_tunnel.so"
    cp "$CARGO_TARGET_DIR/$target/release/libmeow_rust_tunnel.so" "$so"
    cp "${ndks[0]}/sysroot/usr/lib/$sysroot/libc++_shared.so" "$stage/aar/jni/$abi/"
    "$bin/llvm-nm" -D --defined-only "$so" | awk '{print $NF}' | sort >"$stage/exports"
    diff -u <(printf '%s\n' Java_com_meowx_rustcore_RustCore_action Java_com_meowx_rustcore_RustTunnel_rebind Java_com_meowx_rustcore_RustTunnel_reload Java_com_meowx_rustcore_RustTunnel_start Java_com_meowx_rustcore_RustTunnel_stop meow_action meow_free meow_subscribe) "$stage/exports"
done
"$JAVA_HOME/bin/javac" --release 8 -classpath "$ANDROID_HOME/platforms/android-35/android.jar" -d "$stage/classes" java/com/meowx/rustcore/*.java
"$JAVA_HOME/bin/jar" cf "$stage/aar/classes.jar" -C "$stage/classes" .
printf '%s\n' "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"com.meowx.rustcore\"><uses-sdk android:minSdkVersion=\"$api\"/></manifest>" >"$stage/aar/AndroidManifest.xml"
printf '%s\n' '-keep class com.meowx.rustcore.RustTunnel { *; }' '-keep class com.meowx.rustcore.RustCore { *; }' >"$stage/aar/proguard.txt"
(cd "$stage/aar" && zip -q -r "$stage/core.aar" .)
if [[ $abis == arm64-v8a ]]; then name=arm64; else name=multi; fi
mv "$stage/core.aar" "$out/MeowRustTunnel-$name.aar"
