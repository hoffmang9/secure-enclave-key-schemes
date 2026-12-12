# Android Keystore probe

This is a small Android app that probes what the Android Keystore will
actually generate and do on a device, through the public
`KeyGenParameterSpec` and `KeyStore` APIs. It runs the same set of tests
against the TEE-backed keystore and, where the device exposes it, the
StrongBox keystore.

## What it tests

For each tier (StrongBox and TEE) the probe attempts:

- **EC signing and ECDH:** P-256, P-384, P-521 and secp256k1, each with
  SHA-256, SHA-384, SHA-512 and no digest.
- **Ed25519:** `EC` with `ECGenParameterSpec("ed25519")`, plus the
  `NamedParameterSpec.ED25519` variants through `EC`, `EdDSA` and
  `Ed25519` key pair generators.
- **X25519:** `EC` and `XDH` with `ECGenParameterSpec("x25519")` and
  `NamedParameterSpec.X25519`, plus the `X25519` key pair generator.
- **Attest key:** a P-256 key with `PURPOSE_ATTEST_KEY`, then a leaf key
  signed by that attest key.
- **RSA:** 2048, 3072 and 4096-bit keys, PKCS#1 and PSS signing, OAEP
  and PKCS#1 decryption, and `PURPOSE_WRAP_KEY` generation.
- **Symmetric keys:** AES-128, AES-192 and AES-256 in GCM, CBC and CTR
  modes; HMAC-SHA256, HMAC-SHA384 and HMAC-SHA512; and 3DES-168 CBC.
- **Attestation:** certificate chains for a P-256 key and an RSA-2048
  key. Subjects and issuers are emitted as classifications, and the leaf's
  key-description extension is parsed on-device.
- **Key policies:** baseline, `unlockedDeviceRequired`, maximum usage
  count, per-operation and time-based user authentication
  (`BIOMETRIC_STRONG`, `DEVICE_CREDENTIAL`, a 300-second timeout and
  invalidation on biometric enrollment), user confirmation and user
  presence.

Each test records whether key generation succeeded, what `KeyInfo`
reports, whether a real operation round-tripped, and any error code or
message. Keys are ephemeral; aliases are deleted before and after the
run. No private key material or signatures are stored.

## What it emits

`results.jsonl` has one JSON object per line, with a uniform schema (every
test row carries `genMs` and `ms`). It is designed to be shareable as
produced:

- no certificate chains or raw challenges (`chainB64`,
  `leafChainB64`, `challengeB64` are not emitted);
- certificate subjects and issuers are classified
  (`device-intermediate`, `keystore-key`, a public Google CA name, or
  `other`) with a `selfIssued` flag;
- attestation rows and the attest-key row include an on-device
  `keyDescription` parse: attestation and KeyMint versions and security
  levels, `challengeMatches`, and the software- and hardware-enforced
  authorization lists with only named tags. Unknown tag values, boot keys
  and boot hashes are never emitted;
- attestation rows include `rootSelfSigned` and `rootPubKeySha256` for
  the root certificate, so the chain can be compared without pinning
  Google's root.

The chain-consistency flag means each certificate verifies against the
next, up to a self-signed root named Key Attestation CA1; it is not a
check against a pinned Google root.

Policy rows are different: a Policy row's `"op": true` only means the
policy probe ran. The real outcome is in `signAttempts`, whose entries
report `init` and `sign` (or their `initError`/`signError`), because a key
can generate successfully while the policy rejects the operation.

For GCM rows, `tamperError` is present only when the tampered ciphertext was
rejected by an exception other than `AEADBadTagException`.

## Build

Requirements:

- A device running Android 13 or later (API 33+), because the probe uses
  API 33 classes.
- JDK 17.
- Android SDK platform 36 and build-tools 36.0.0.
- `python3` for adding the compiled `classes.dex` to the APK.

The script reads the SDK from `ANDROID_HOME` or `ANDROID_SDK_ROOT`, and
uses `ANDROID_PLATFORM` (default `36`) and `ANDROID_BUILD_TOOLS` (default
`36.0.0`). `JAVA_HOME` is optional when `javac` and `keytool` are already
on `PATH`.

Signing environment variables:

- `KEYSTORE`: keystore to sign with. When unset, the script generates a
  throwaway debug keystore inside a temporary work directory, which is
  deleted on exit.
- `KEYSTORE_PASSWORD`: keystore password (default `android`).
- `KEY_PASSWORD`: key password (default `android`).
- `KEY_ALIAS`: key alias (default `androiddebugkey`).

```sh
export ANDROID_HOME="$HOME/Android/Sdk"
./android-probe/build.sh
```

The signed APK is written to `android-probe/out/keystore-probe.apk`.
The script works from any current directory.

## Install and run

```sh
adb install -r android-probe/out/keystore-probe.apk
adb shell am start -n org.example.keystoreprobe/.MainActivity
```

The activity starts the probe on launch and writes one JSON object per
line to `results.jsonl` in the app's files directory. It also logs each
line under the logcat tag `KeystoreProbe`, truncated to 3000 characters,
so the file is the complete record. The probe runs once per process; to
run it again, stop the app first and then launch it:

```sh
adb shell am force-stop org.example.keystoreprobe
adb shell am start -n org.example.keystoreprobe/.MainActivity
```

With the debuggable build, collect it with:

```sh
adb exec-out run-as org.example.keystoreprobe cat files/results.jsonl \
    > results.jsonl
```

A `CLEANUP` row at the end reports how many probe aliases were deleted
and how many remain.

To collect the device baseline, run:

```sh
./android-probe/collect-baseline.sh
```

It writes `device-baseline.txt` using adb `getprop`, `pm list features`,
`service list`, `dumpsys keystore2` and the VINTF manifest, and filters
serial, USB location and MAC fields.

## Before sharing results

The probe output is designed to be shareable as produced; still review
`results.jsonl` and `device-baseline.txt` before posting.
