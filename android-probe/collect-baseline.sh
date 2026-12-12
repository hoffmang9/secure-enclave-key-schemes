#!/bin/bash
#
# Collect a hardware-backed keystore baseline from a single connected device.
#
# Usage: ./android-probe/collect-baseline.sh [output-file]
#
# The output file defaults to device-baseline.txt in the current directory.
# ANDROID_SERIAL is honoured implicitly through adb and is never printed.
#
# Review the output before sharing it. The script redacts common identifiers,
# but device-specific values may still be sensitive.
set -euo pipefail

OUT=${1:-device-baseline.txt}

command -v adb >/dev/null 2>&1 || {
    echo "error: adb not found; add platform-tools to PATH" >&2
    exit 1
}

if [ -n "${ANDROID_SERIAL:-}" ]; then
    state=$(adb get-state 2>/dev/null | tr -d '\r' || true)
    if [ "$state" != "device" ]; then
        echo "error: the device selected by ANDROID_SERIAL is not in the 'device' state" >&2
        exit 1
    fi
else
    device_count=$(adb devices | awk 'NR > 1 && $2 == "device" { n++ } END { print n + 0 }')
    if [ "$device_count" -ne 1 ]; then
        echo "error: exactly one connected device is required (found $device_count)" >&2
        exit 1
    fi
fi

scrub() {
    { grep -Eiv 'serialno|ro\.serial|imei|meid|usb[[:space:]]*:|wlan|bluetooth_address|mac_address' || true; } \
        | sed -E -e ':a' -e 's/(^|[^0-9A-Fa-f])([0-9A-Fa-f]{2}([:-]?[0-9A-Fa-f]{2}){5})([^0-9A-Fa-f]|$)/\1<redacted>\4/' -e 'ta'
}

{
    for prop in \
        ro.product.manufacturer \
        ro.product.model \
        ro.product.device \
        ro.build.version.release \
        ro.build.version.sdk \
        ro.build.version.security_patch \
        ro.vendor.build.security_patch \
        ro.boot.vbmeta.device_state \
        ro.boot.verifiedbootstate \
        ro.build.fingerprint \
        ro.soc.manufacturer \
        ro.soc.model \
        ro.hardware \
        ro.product.first_api_level \
        ro.vendor.api_level
    do
        value=$(adb shell getprop "$prop" | tr -d '\r')
        printf '%s=%s\n' "$prop" "$value"
    done

    echo '---FEAT'
    adb shell pm list features | tr -d '\r' \
        | grep -E 'keystore|strongbox|biometrics|fingerprint|security\.model' || true

    echo '---SVC'
    adb shell service list | tr -d '\r' \
        | grep -E 'keymint|keystore|gatekeeper|weaver|secureclock|sharedsecret|key_att' || true

    echo '---PROP'
    adb shell getprop | tr -d '\r' \
        | grep -E 'gatekeeper|keystore|remote_provisioning|_for_attestation|strongbox' \
        | grep -Eiv 'serial|imei|meid|mac|wifi|bt|bluetooth|android_id' || true

    echo '---DUMP'
    adb shell dumpsys keystore2 | tr -d '\r' | awk '
        /^keystore2 running/ { print; next }
        /^Device info for / { in_dev = 1; print; next }
        in_dev {
            if ($0 ~ /^[[:space:]]*(HAL version|Implementation name|Implementation author|Timestamp token required):/) {
                print
                next
            }
            if ($0 ~ /^[[:space:]]*$/) {
                in_dev = 0
                print
                next
            }
            if ($0 !~ /^[[:space:]]/) {
                in_dev = 0
            } else {
                next
            }
        }
        /^Attested module information/ { in_att = 1; print; next }
        in_att {
            if ($0 ~ /^[[:space:]]*$/) {
                in_att = 0
                print
                next
            }
            print
        }
    '

    echo '---VINTF'
    files=$(adb shell "grep -l -r -E 'keymint|gatekeeper|weaver' /vendor/etc/vintf 2>/dev/null" | tr -d '\r' || true)
    if [ -n "$files" ]; then
        while IFS= read -r file; do
            [ -n "$file" ] || continue
            adb shell "cat '$file'" | tr -d '\r' || true
        done <<< "$files"
    fi
} | scrub > "$OUT"

echo "Baseline written to $OUT"
echo "Review it for sensitive or device-specific values before sharing."
