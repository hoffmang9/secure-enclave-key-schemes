#!/bin/bash
#
# Build the Android Keystore probe APK.
#
# Environment:
#   JAVA_HOME            JDK 17 (optional if javac/keytool are on PATH)
#   ANDROID_HOME         Android SDK root (or use ANDROID_SDK_ROOT)
#   ANDROID_SDK_ROOT     Android SDK root (fallback for ANDROID_HOME)
#   ANDROID_PLATFORM     SDK platform API level (default: 36)
#   ANDROID_BUILD_TOOLS  Build-tools version (default: 36.0.0)
#   KEYSTORE             Optional signing keystore (a throwaway debug
#                        keystore is generated in the temporary work
#                        directory when this is unset)
#   KEYSTORE_PASSWORD    Keystore password (default: android)
#   KEY_PASSWORD         Key password (default: android)
#   KEY_ALIAS            Key alias (default: androiddebugkey)
#
# The signed APK is written to android-probe/out/keystore-probe.apk.
set -euo pipefail

cd "$(dirname "$0")"
HERE=$PWD

if [ -n "${JAVA_HOME:-}" ]; then
    export PATH="$JAVA_HOME/bin:$PATH"
fi

command -v javac >/dev/null 2>&1 || {
    echo "error: javac not found; set JAVA_HOME or add a JDK 17 to PATH" >&2
    exit 1
}
command -v keytool >/dev/null 2>&1 || {
    echo "error: keytool not found; set JAVA_HOME or add a JDK 17 to PATH" >&2
    exit 1
}

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$SDK" ]; then
    echo "error: set ANDROID_HOME or ANDROID_SDK_ROOT to the Android SDK" >&2
    exit 1
fi

PLATFORM="${ANDROID_PLATFORM:-36}"
BUILD_TOOLS="${ANDROID_BUILD_TOOLS:-36.0.0}"
AJ="$SDK/platforms/android-$PLATFORM/android.jar"
BT="$SDK/build-tools/$BUILD_TOOLS"

[ -f "$AJ" ] || { echo "error: missing $AJ" >&2; exit 1; }
[ -f "$BT/core-lambda-stubs.jar" ] || {
    echo "error: missing $BT/core-lambda-stubs.jar" >&2
    exit 1
}
[ -x "$BT/d8" ] || { echo "error: missing build-tools $BUILD_TOOLS in $SDK" >&2; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/classes" "$WORK/dex" "$HERE/out"

# android.jar has no LambdaMetafactory; d8 desugars the lambdas, so compile
# against the core lambda stubs.
# shellcheck disable=SC2046  # find emits repo-controlled paths
javac -Xlint:-options -nowarn -source 8 -target 8 \
    -bootclasspath "$AJ:$BT/core-lambda-stubs.jar" \
    -d "$WORK/classes" $(find src -name '*.java')
test -f "$WORK/classes/org/example/keystoreprobe/MainActivity.class"

# shellcheck disable=SC2046  # find emits repo-controlled paths
"$BT/d8" --min-api 33 --lib "$AJ" --output "$WORK/dex" \
    $(find "$WORK/classes" -name '*.class')

"$BT/aapt2" link -o "$WORK/base.apk" -I "$AJ" \
    --manifest src/AndroidManifest.xml \
    --min-sdk-version 33 --target-sdk-version 36

# aapt2 link only packages the manifest and resources; append classes.dex before zipalign.
python3 -c 'import sys, zipfile; z = zipfile.ZipFile(sys.argv[1], "a"); z.write(sys.argv[2], "classes.dex"); z.close()' \
    "$WORK/base.apk" "$WORK/dex/classes.dex"

"$BT/zipalign" -f 4 "$WORK/base.apk" "$WORK/aligned.apk"

KS_PASS="${KEYSTORE_PASSWORD:-android}"
KEY_PASS="${KEY_PASSWORD:-android}"
KEY_ALIAS="${KEY_ALIAS:-androiddebugkey}"
export KP_KS_PASS="$KS_PASS"
export KP_KEY_PASS="$KEY_PASS"
if [ -n "${KEYSTORE:-}" ]; then
    KS="$KEYSTORE"
else
    KS="$WORK/debug.keystore"
    keytool -genkeypair -keystore "$KS" -storepass:env KP_KS_PASS \
        -keypass:env KP_KEY_PASS -alias "$KEY_ALIAS" -keyalg RSA -keysize 2048 \
        -validity 3650 -dname "CN=KeystoreProbe Debug" >/dev/null 2>&1
fi

"$BT/apksigner" sign --ks "$KS" --ks-key-alias "$KEY_ALIAS" \
    --ks-pass env:KP_KS_PASS --key-pass env:KP_KEY_PASS \
    --out "$HERE/out/keystore-probe.apk" "$WORK/aligned.apk"

"$BT/apksigner" verify "$HERE/out/keystore-probe.apk"
ls -l "$HERE/out/keystore-probe.apk"
