#!/usr/bin/env bash
set -euo pipefail

JAVA_HOME="${JAVA_HOME:-$HOME/.local/opt/jdk17}"
export PATH="$JAVA_HOME/bin:$PATH"
ANDROID_HOME="${ANDROID_HOME:-$HOME/Android/Sdk}"
BT="$ANDROID_HOME/build-tools/34.0.0"
PLATFORM="$ANDROID_HOME/platforms/android-34/android.jar"
ROOT="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$ROOT/.." && pwd)"
BUILD="$ROOT/build"
BIN="$REPO/target/aarch64-unknown-linux-musl/release/ffimzo"

if [ ! -f "$BIN" ]; then
  echo "Missing ARM64 ffimzo binary at $BIN" >&2
  exit 1
fi

rm -rf "$BUILD"
mkdir -p "$BUILD/res-flat" "$BUILD/gen" "$BUILD/classes" "$BUILD/dex" "$BUILD/apk-stage/lib/arm64-v8a"

"$BT/aapt2" compile --dir "$ROOT/res" -o "$BUILD/res-flat/resources.zip"
"$BT/aapt2" link \
  -I "$PLATFORM" \
  --manifest "$ROOT/AndroidManifest.xml" \
  --java "$BUILD/gen" \
  -o "$BUILD/base.apk" \
  "$BUILD/res-flat/resources.zip"

"$JAVA_HOME/bin/javac" \
  -source 11 -target 11 \
  -classpath "$PLATFORM" \
  -d "$BUILD/classes" \
  "$BUILD/gen/com/ffimzo/app/R.java" \
  $(find "$ROOT/src" -name "*.java")

"$BT/d8" --min-api 26 --lib "$PLATFORM" --output "$BUILD/dex" $(find "$BUILD/classes" -name "*.class")

cp "$BUILD/base.apk" "$BUILD/unsigned.apk"
cp "$BUILD/dex/classes.dex" "$BUILD/apk-stage/classes.dex"
cp "$BIN" "$BUILD/apk-stage/lib/arm64-v8a/libffimzo.so"
chmod 755 "$BUILD/apk-stage/lib/arm64-v8a/libffimzo.so"

python3 - "$BUILD/unsigned.apk" "$BUILD/apk-stage/classes.dex" "$BUILD/apk-stage/lib/arm64-v8a/libffimzo.so" <<'PY'
import sys, zipfile
apk, dex, so = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(apk, "a") as zf:
    zf.write(dex, "classes.dex", compress_type=zipfile.ZIP_DEFLATED)
    zf.write(so, "lib/arm64-v8a/libffimzo.so", compress_type=zipfile.ZIP_DEFLATED)
PY

"$BT/zipalign" -f -p 4 "$BUILD/unsigned.apk" "$BUILD/aligned.apk"

KEYSTORE="$HOME/.android/ffimzo-debug.jks"
if [ ! -f "$KEYSTORE" ]; then
  "$JAVA_HOME/bin/keytool" -genkeypair -v \
    -keystore "$KEYSTORE" \
    -storepass android -keypass android \
    -alias ffimzo -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=ffimzo, O=ffimzo, C=US" >/dev/null 2>&1
fi

OUT_APK="$BUILD/ffimzo.apk"
"$BT/apksigner" sign \
  --ks "$KEYSTORE" \
  --ks-key-alias ffimzo \
  --ks-pass pass:android \
  --key-pass pass:android \
  --out "$OUT_APK" \
  "$BUILD/aligned.apk"

"$BT/apksigner" verify --verbose "$OUT_APK"
ls -lh "$OUT_APK"
sha256sum "$OUT_APK"
