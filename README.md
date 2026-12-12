# Apple Secure Enclave and Android Keystore: which key schemes they actually support

*Measured on real hardware, Dec 9–11, 2026. Apple devices: Mac mini
(M4 Pro, macOS 27.0.1), MacBook Air (Apple M4, macOS 27.2.1), iPhone 18
Pro (iOS 27.2.1, build 24B156). Android device: Google Pixel 8a (Tensor
G3, Android 16 / SDK 36, security patch 2026-04-05).*

## Summary

- **Public, documented API:** the Secure Enclave creates **EC P-256 and P-384** keys through `SecKey`, and CryptoKit exposes **P-256, ML-KEM-768/1024 and ML-DSA-65/87**. Everything else in the public API fails: P-192, P-224, P-521, RSA and DSA. No private key can be exported.
- **Private (SPI) API:** the enclave also creates **Ed25519, X25519, Kyber-768/1024 (pre-standard), ML-KEM and ML-DSA** keys through undocumented `SecKey` key types, plus PKA P-256/P-384 keys and attestation keys. CryptoKit also contains hidden `SecureEnclave.P384` and `SecureEnclave.Curve25519` types.
- **Not supported by the Secure Enclave:** secp256k1, Ed448, X448, P-521, RSA, brainpool, SM2, SLH-DSA, X-Wing and the hybrid-signature types.
- **Mac and iPhone behave the same.** The public-API probe matched row for row between the Mac mini and the iPhone. The private-API sweep found zero capability differences between the MacBook Air and the iPhone. The only differences were macOS-only legacy key types, which don't exist on iOS.
- **For shipping code, use only the public API:** P-256 everywhere, P-384 via `SecKey`, and ML-KEM/ML-DSA via CryptoKit on OS 26+.
- **Android Keystore (Pixel 8a):** StrongBox (Titan M2, KeyMint 3) creates EC keys at P-256 only; TEE (Trusty, KeyMint 4) also creates P-384, P-521, Ed25519, X25519 and RSA-2048/3072/4096. secp256k1 is rejected by the Android framework on both tiers, as are StrongBox P-384/P-521 ("Unsupported StrongBox EC key size ... Supported: 256"), StrongBox Ed25519/X25519 ("Unsupported StrongBox EC: ed25519") and the `NamedParameterSpec` variants ("EC may only use ECGenParameterSpec") before they reach KeyMint. KeyMint itself rejects StrongBox RSA-3072/4096 and AES-192 with -6 `UNSUPPORTED_KEY_SIZE`, HMAC-SHA384 with -59 `UNSUPPORTED_MIN_MAC_LENGTH` and HMAC-SHA512 with -12 `UNSUPPORTED_DIGEST`; the TEE accepts them. StrongBox P-256 SHA-512 signing fails with -38 `INVALID_ARGUMENT`. Both return five-certificate chains for attested P-256 and RSA-2048 keys; the chains are internally consistent (each certificate verifies against the next) up to a self-signed root named Key Attestation CA1, at KeyMint v3 on StrongBox and v4 on the TEE; the probe does not pin Google's root key (`rootPubKeySha256` is recorded for comparison).

## Support matrix

"Yes" means a key was created in the Secure Enclave and a real operation round-tripped. "—" means not available through that API. "Rejected" means key creation failed with `-50`.

| Scheme | Public `SecKey` | Public CryptoKit | Private API (SPI) | Verified on Mac / iPhone |
|---|---|---|---|---|
| EC P-256 (ECDSA, ECDH, ECIES) | Yes | Yes: `SecureEnclave.P256.Signing` / `.KeyAgreement` | Also PKA variant | Mac mini, MacBook Air / iPhone |
| EC P-384 (ECDSA, ECDH, ECIES) | Yes | — (no public type) | Hidden `SecureEnclave.P384`; PKA variant | Mac mini, MacBook Air / iPhone |
| ML-KEM-768 / 1024 | — | Yes: `SecureEnclave.MLKEM768` / `MLKEM1024` (OS 26+) | `SecKey` type `MLKEM` | Mac mini, MacBook Air / iPhone |
| ML-DSA-65 / 87 | — | Yes: `SecureEnclave.MLDSA65` / `MLDSA87` (OS 26+) | `SecKey` type `MLDSA` | Mac mini, MacBook Air / iPhone |
| Ed25519 (EdDSA) | — | — | `SecKey` type `Ed25519` (hidden `SecureEnclave.Curve25519.Signing` exists but wasn't exercised) | MacBook Air / iPhone |
| X25519 (ECDH) | — | — | `SecKey` type `X25519`; hidden `SecureEnclave.Curve25519.KeyAgreement` | MacBook Air / iPhone |
| Kyber-768 / 1024 (pre-standard, round 3) | — | — | `SecKey` type `Kyber` | MacBook Air / iPhone |
| Attestation keys (always P-384) | — | — | `SecureEnclaveAttestation`, `…AnonymousAttestation` (create only) | MacBook Air / iPhone |
| P-192, P-224, P-521 | Rejected | — | Rejected | All three |
| RSA 1024–4096, DSA (macOS only) | Rejected | — | Rejected | All three (DSA on Mac only) |
| secp256k1, brainpool, SM2 | — | — | Rejected | MacBook Air / iPhone |
| Ed448, X448 | — | — | Rejected (types 107/108 exist but the enclave refuses them) | MacBook Air / iPhone |
| SLH-DSA, X-Wing, HybridSig (112–114) | — | — | Rejected | MacBook Air / iPhone |

## Android Keystore: StrongBox vs TEE (Pixel 8a)

The Android probe ran on a Google Pixel 8a (Tensor G3, Android 16 / SDK
36, security patch 2026-04-05, bootloader locked, verified boot green).
StrongBox is KeyMint v3 (300), "CitadelKeymint" on Titan M2. The TEE is
KeyMint v4 (400), "TEE KeyMint in Rust" on Trusty.

| Capability | StrongBox (Titan M2, KeyMint 3) | TEE (Trusty, KeyMint 4) |
|---|---|---|
| EC P-256 sign and ECDH | Yes; SHA-512 signing fails after key generation with -38 `INVALID_ARGUMENT` (KeyMint) | Yes |
| EC P-384, P-521 | No; framework rejects before KeyMint ("Unsupported StrongBox EC key size ... Supported: 256") | Yes |
| secp256k1 | No; framework curve-name rejection | No; framework curve-name rejection |
| Ed25519, X25519 | No; framework rejects ("Unsupported StrongBox EC: ed25519"/"x25519") | Yes: Ed25519 via `EC` + `ECGenParameterSpec("ed25519")`; X25519 via `EC` or `XDH` + `ECGenParameterSpec("x25519")`. `NamedParameterSpec` variants hit the framework restriction "EC may only use ECGenParameterSpec", and the `EdDSA`/`X25519` generator names are not available ("no such algorithm") |
| RSA-2048 | Yes (slow key generation) | Yes |
| RSA-3072/4096 | No (KeyMint -6 `UNSUPPORTED_KEY_SIZE`) | Yes |
| AES-128/256 GCM/CBC/CTR | Yes | Yes |
| AES-192 | No (KeyMint -6 `UNSUPPORTED_KEY_SIZE`) | Yes |
| HMAC-SHA256 | Yes | Yes |
| HMAC-SHA384/512 | No (KeyMint -59 `UNSUPPORTED_MIN_MAC_LENGTH` / -12 `UNSUPPORTED_DIGEST`) | Yes |
| 3DES-168 CBC | Yes | Yes |
| `PURPOSE_ATTEST_KEY` | Yes | Yes |
| Attestation chain | 5 certificates, internally consistent to a self-signed Key Attestation CA1 (root not pinned), v300 | 5 certificates, internally consistent to a self-signed Key Attestation CA1 (root not pinned), v400 + module hash |

**Rejected by:** "framework" means the Android framework rejects the
request with `InvalidAlgorithmParameterException` (or `NoSuchAlgorithmException` for generator names the provider does not offer) before it reaches
KeyMint; "KeyMint" means the keystore implementation returns the named
error.

For comparison, the iPhone Secure Enclave supports P-256 and P-384
through the public API; Ed25519 and X25519 are reachable only through
the private (SPI) API; P-521, secp256k1 and RSA are rejected. See the
Apple sections below for the full matrix.

**Limitation:** this is a single device. The phone was locked during the
run (`KeyguardManager.isDeviceLocked=true`), so the
unlocked-device-required positive case, the 300-second authentication
timeout window, the biometric-positive signing cases and the
user-presence positive case were not run to success. Key generation,
locked-state enforcement, all curves, algorithms and digests, and
attestation were verified. `userConfirmationRequired` rows fail signing
with KeyMint -71 `NO_USER_CONFIRMATION` on both tiers, and the ENV row
reports `confirmationPromptSupported=false`, so this case is unsupported
on this device regardless of lock state. `userPresenceRequired` rows fail
signing with -69 `PROOF_OF_PRESENCE_REQUIRED` on both tiers; a positive
case needs a user-presence gesture, which was not exercised.

## Repository layout

```text
.
├── README.md                 This document
├── LICENSE                   Apache License 2.0
├── NOTICE                    Copyright notice
├── CONTRIBUTING.md           How to contribute results and code
├── probe/                    Public-API probe
│   ├── probe.swift           Shared helpers and probe runner
│   ├── row.swift             Row model and report formatting
│   ├── seckey.swift          SecKey probing
│   ├── cryptokit.swift       CryptoKit probing
│   ├── main.swift            Command-line entry point
│   └── ios/                  Shared SwiftUI view, app entry and XCTest for iOS
│       ├── ProbeView.swift   Shared ContentView with the Run probe button
│       ├── SEProbeApp.swift  App entry point
│       └── SEProbeTests.swift
├── sweep/                    Shared completeness sweep core
│   ├── SweepCore.swift       Shared implementation used by both apps
│   └── const-names.txt       Constant names, bundled by both apps
├── ios-probe-sweep/          iOS app (XcodeGen) that runs the probe, then the
│                          completeness sweep, on launch
│   ├── project.yml
│   ├── build.sh
│   ├── App/                  SEProbeApp.swift
│   └── Resources/            Export lists for the sweep
├── macos-sweep/              macOS completeness sweep app (XcodeGen)
│   ├── project.yml
│   ├── build.sh
│   └── Sweep/                main.swift and entitlements
├── android-probe/            Android Keystore probe (StrongBox and TEE)
│   ├── build.sh
│   ├── collect-baseline.sh   Collects a sanitized device baseline
│   ├── README.md
│   └── src/                  Manifest and probe sources
└── results/
    ├── public-api/           Public-API probe output (Mac mini, iPhone 18 Pro)
    ├── sweep-macbookair/     Completeness sweep output from the MacBook Air
    ├── sweep-iphone18pro/    Completeness sweep output from the iPhone 18 Pro
    └── android-pixel8a-android16/
                              Android Keystore probe output (Pixel 8a)
```

## Requirements

- A Mac with Xcode 26 or later (Swift 6.2 or later) to build the apps.
- [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`) to generate the Xcode projects from `project.yml`.
- An Apple Developer team for signing. The apps must be signed; see [Signing requirements](#signing-requirements).
- A physical device with a Secure Enclave: an Apple silicon Mac, or an iPhone or iPad. The Simulator has no Secure Enclave.
- For the Android probe: JDK 17, Android SDK platform 36 and build-tools
  36.0.0, and a physical Android device with a hardware keystore. See
  [android-probe/README.md](android-probe/README.md).

## Building and running

### Public-API probe on macOS (`probe/`)

From `probe/`:

```sh
swiftc -O *.swift -o se-probe
./se-probe                  # Markdown report
./se-probe --tsv > out.tsv  # TSV output
./se-probe --all            # include unsupported algorithm-matrix rows
```

A plain command-line run is unsigned and can fail with `-34018`. If it does, build the probe in a signed macOS app target:

1. In Xcode, create a **macOS > App** project (SwiftUI) named `SEProbe`.
2. In **Signing & Capabilities**, select your development team and leave automatic signing on.
3. Add these files to the app target: `probe/probe.swift`, `probe/row.swift`, `probe/seckey.swift` and `probe/cryptokit.swift` (not `probe/main.swift`).
4. Replace the template app and content-view files with `probe/ios/ProbeView.swift` and `probe/ios/SEProbeApp.swift`.
5. Run on **My Mac**, click **Run probe**, then copy the report.

### Public-API probe on iPhone (`probe/`)

1. Create an Xcode iOS SwiftUI app named `SEProbe` with your development team and automatic signing (a development-signed build).
2. Add these files to the app: `probe/probe.swift`, `probe/row.swift`, `probe/seckey.swift`, `probe/cryptokit.swift`, `probe/ios/ProbeView.swift` and `probe/ios/SEProbeApp.swift` (not `probe/main.swift`).
3. Connect the phone by cable, unlock it, and trust the computer.
4. Turn on **Settings › Privacy & Security › Developer Mode**, and restart the phone if iOS asks.
5. Run the app on the device, then tap **Run probe** and copy the report.
6. If iOS shows **"Unable to Verify App"** when launching the development build, restart the phone and try again.

For the test variant, add a unit-test bundle hosted by the app, which must be named `SEProbe` (the tests use `@testable import SEProbe`), containing only `probe/ios/SEProbeTests.swift`. The test attaches its TSV output as `se-probe-output.tsv`.

### iOS probe + completeness sweep (`ios-probe-sweep/`)

This is the iOS app used for the iPhone completeness sweep. On launch it runs the public-API probe and then the sweep, and writes the output to the app's Documents folder:

- `report.md`, `report.tsv`, `report-all.tsv` (public-API probe)
- `sweep/` (completeness sweep output, including `symbols-summary.tsv` and `symbols-detail.tsv`)

Build:

1. In `ios-probe-sweep/project.yml`, replace `YOUR_TEAM_ID` with your team ID and, if needed, change the `com.example.seprobe` bundle identifiers.
2. Run `./build.sh`, or `xcodegen generate` followed by your own `xcodebuild` command.
3. Open `SEProbe.xcodeproj` in Xcode, select the connected iPhone and run. Alternatively build for the device and install with `xcrun devicectl device install app`.

Collect the output with `xcrun devicectl device copy from`, or from the Finder/Xcode container view for the app.

### macOS completeness sweep (`macos-sweep/`)

This is the app used for the MacBook Air completeness sweep.

1. In `macos-sweep/project.yml`, replace `YOUR_TEAM_ID` with your team ID. The bundle identifier is `com.example.sesweep` and can be changed in `project.yml`; the entitlements follow it automatically.
2. Run `./build.sh`.
3. Run the built app from a terminal so the output directory is where you expect:

   ```sh
   cd macos-sweep
   ./build/Build/Products/Debug/SESweep.app/Contents/MacOS/SESweep all ./out
   ```

   The first argument selects the part to run: `all` (default), `sweep`, `objc` or `xcheck`. The second is the output directory (default `./out`, relative to the current directory). `const-names.txt` is read from the app bundle.

### Android Keystore probe (`android-probe/`)

Set `ANDROID_HOME` or `ANDROID_SDK_ROOT`, then build and install:

```sh
./android-probe/build.sh
adb install -r android-probe/out/keystore-probe.apk
adb shell am start -n org.example.keystoreprobe/.MainActivity
```

The activity starts the probe on launch and writes `results.jsonl` to
the app's files directory, and logs each row under the `KeystoreProbe`
tag. Collect the full file with:

```sh
adb exec-out run-as org.example.keystoreprobe cat files/results.jsonl \
    > results.jsonl
```

Collect the device baseline with `./android-probe/collect-baseline.sh`,
which writes a filtered `device-baseline.txt`.

See [android-probe/README.md](android-probe/README.md) for the test
list, the output format and how to collect `results.jsonl` and
`device-baseline.txt`.

## Published results

- `results/public-api/mac-mini-m4pro-macos27.0.1-all.tsv`: public-API probe, Mac mini (M4 Pro, macOS 27.0.1), all rows.
- `results/public-api/iphone18pro-ios27.2.1.tsv` and `...-all.tsv`: public-API probe, iPhone 18 Pro (iOS 27.2.1).
- `results/sweep-macbookair/`: completeness sweep, MacBook Air (Apple M4, macOS 27.2.1).
- `results/sweep-iphone18pro/`: completeness sweep, iPhone 18 Pro (iOS 27.2.1).
- `results/android-pixel8a-android16/`: Android Keystore probe, Pixel 8a
  (Android 16 / SDK 36), with `results.jsonl`, `device-baseline.txt`,
  `attestation-parsed.json` and `SUMMARY.md`.

Sweep output files:

| File | Contents |
|---|---|
| `constants.tsv` | Exported key-type, key-size and algorithm constants and their values on the device |
| `keytype-sweep.tsv` | Every candidate key type × size × access-control variant |
| `keytype-histogram.tsv` | Outcome counts per type |
| `size-sweep.tsv` | Size sweep for the types that created keys |
| `created-attributes.tsv` | Attributes returned for created keys |
| `algorithm-matrix.tsv` | Algorithm × operation round trips for created keys |
| `cross-checks.txt` | Software CryptoKit cross-checks and hidden CryptoKit types |
| `objc-classes.txt` | Objective-C runtime classes related to the Secure Enclave |
| `symbols-summary.tsv`, `symbols-detail.tsv` | `dlsym` symbol-presence check (iPhone only) |

## 1. Public, documented API

**Probe run on:** the Mac mini and the iPhone, from a signed app.

**`SecKey` with `kSecAttrTokenIDSecureEnclave`:**

- **What gets created:**
  - `kSecAttrKeyTypeECSECPrimeRandom` creates keys at **256 and 384 bits**. The legacy alias `kSecAttrKeyTypeEC` behaves identically.
  - On macOS, the deprecated `kSecAttrKeyTypeECDSA` type also creates keys at 256 and 384 bits.
  - EC 192, 224 and 521, RSA 1024/2048/3072/4096 and DSA 1024/2048 (macOS only) all fail with **`-50`**.
  - Keys were created with and without a `privateKeyUsage` access control, and both variants behaved the same.
- **No export:** `SecKeyCopyExternalRepresentation` on the private key fails with `-4` ("export not implemented").
- **Operations:** P-256 and P-384 support exactly the same 53 algorithms, and every one of them completed a real round trip:
  - **ECDSA, 23 algorithms:** X9.62 and RFC 4754 encodings, both digest and message variants, with SHA-1 through SHA-512.
  - **ECDH, 12 algorithms:** standard and cofactor, raw and X9.63 KDF with SHA-1 through SHA-512. The shared secret matched a software key's in both directions.
  - **ECIES, 18 algorithms:** standard and cofactor, X9.63 with AES-GCM, including the variable-IV variants.
  - **No RSA algorithms**, because RSA keys can't be created.

**Public CryptoKit `SecureEnclave` types:**

- `P256.Signing`, `P256.KeyAgreement`, `MLKEM768`, `MLKEM1024`, `MLDSA65` and `MLDSA87` all generate keys and pass round trips: sign and verify, key agreement, and encapsulate and decapsulate. This held with both the default access control and `privateKeyUsage`.
- The ML-KEM and ML-DSA types need the OS 26+ SDK and runtime (Swift 6.2+).
- The public interface has **no P384, P521 or Curve25519 type**.

**Mac vs iPhone:** the full TSV outputs, including unsupported rows, were identical row for row (3,548 rows each) once the macOS-only `ECDSA(deprecated)` and DSA rows were removed.

## 2. Private, undocumented API (completeness sweep)

**Sweep run on:** the MacBook Air and the iPhone, from a signed app. The sweep calls `SecKeyCreateRandomKey` with the Secure Enclave token, using every exported `kSecAttrKeyType*` constant (public and SPI), numeric type IDs and name guesses, across a wide range of sizes.

| SPI key type (value) | Sizes accepted | Public key | Verified |
|---|---|---|---|
| `Ed25519` (105) | 256, 384 (size ignored) | 32 B | EdDSA (Curve25519/SHA-512) signature verifies in software CryptoKit |
| `X25519` (106) | 256, 384 (size ignored) | 32 B | ECDH secret matches software X25519. ECIES round-trips only when size 256 is requested. |
| `MLKEM` (110) | 768, 1024 | 1184 / 1568 B | Software ML-KEM encapsulation → enclave decapsulation matches |
| `Kyber` (109) | 768, 1024 | 1184 / 1568 B | Encapsulate/decapsulate round trip in the enclave only (no public software Kyber to cross-check against) |
| `MLDSA` (111) | 65, 87 | 1952 / 2592 B | Signatures (3309 / 4627 B) verify in software CryptoKit ML-DSA |
| `ECSECPrimeRandomPKA` (2147483678) | 256, 384 | 65 / 97 B | ECDSA verifies in software P-256/P-384, and ECDH works. ECIES decrypt fails (`-50`). |
| `SecureEnclaveAttestation` (2147483679) | 256, 384 | 97 B (always P-384) | Creates, but no sign, ECDH or ECIES operation works: attestation-only |
| `SecureEnclaveAnonymousAttestation` (2147483680) | 256, 384 | 97 B (always P-384) | Same as above |

If the size is omitted, these defaults apply:

| Key type | Default |
|---|---|
| EC | P-256 |
| `MLKEM` | ML-KEM-1024 |
| `Kyber` | Kyber-1024 |
| `MLDSA` | ML-DSA-87 |
| Attestation | P-384 |

**Hidden CryptoKit types.** The CryptoKit binary and the SDK `.tbd` stubs, for both macOS and iOS, export `SecureEnclave.P384.{Signing,KeyAgreement}` and `SecureEnclave.Curve25519.{Signing,KeyAgreement}`. These types are not in the public `.swiftinterface`. The sweep called them through their mangled symbols:

- **P384.KeyAgreement:** creates a key in the enclave, and its ECDH secret equals software P-384's.
- **P384.Signing:** creates a key, but signing was **not exercised** because there's no public protocol to call it through.
- **Curve25519:**
  - There's no generating initializer, only `init(dataRepresentation:)`.
  - Loading the token blob of an X25519 `SecKey` enclave key gives a matching public key and an ECDH secret that matches software.
  - So Curve25519 enclave keys are created via `SecKey` and wrapped by CryptoKit.

**Rejected:**

- Every other type fails with `-50` at every size tried:
  - Ed448 (107) and X448 (108)
  - HybridSig (112–114)
  - P-521, RSA and DSA
  - Numeric type IDs 0–200, 1000/1024/2048 and 2147483640–2147483710
  - Name guesses including secp256k1, brainpool, SM2, SLH-DSA and X-Wing
- Every private-key export is refused (`-4`).

**MacBook Air vs iPhone:**

- The key-type outcomes, the 18,594-attempt size sweep, the created-key attributes, the full algorithm round-trip matrix and the software cross-checks all had **zero differences**.
- The only differences were macOS-only constants (DES/3DES/AES/CAST/DSA/ECDSA/RC2/RC4). These don't exist in the iOS SDK, and their numeric values also fail on the iPhone.
- The hidden CryptoKit types are present and behave the same on the iPhone.

## 3. Practical guidance

- **Ship on the public API only:**
  - **P-256** works everywhere, through both `SecKey` and CryptoKit.
  - **P-384** works through `SecKey` with `kSecAttrKeyTypeECSECPrimeRandom` and size 384. CryptoKit has no public P-384 enclave type.
  - **ML-KEM-768/1024 and ML-DSA-65/87** work through CryptoKit `SecureEnclave` on OS 26+.
- **Don't depend on the private types.** Ed25519, X25519, Kyber, the SPI ML-KEM/ML-DSA, PKA and attestation types, and the hidden CryptoKit types are undocumented. They could change in any OS release, and using them risks App Store review rejection.
- **Notably absent:**
  - **secp256k1:** no Bitcoin-style or Ethereum-style signing in the enclave.
  - **Ed448/X448** and **P-521**.
  - **RSA** of any size.
  - **SLH-DSA** and **hybrid signatures**.
- **Header comments are outdated.** `SecItem.h` still says the enclave token supports only 256-bit EC keys, but P-384 works.
- **Don't trust `SecKeyIsAlgorithmSupported` for enclave keys.** It over-reports, so test with a real operation.

## 4. Method and limitations

**How the probe works (public API):**

- The probe is `probe.swift` (with a SwiftUI wrapper for iOS). For each candidate key type and size, it creates two ephemeral `SecKey` keys with the Secure Enclave token: one with no access control and one with `privateKeyUsage`.
- For each key it records:
  - whether the token ID is set;
  - whether the private key can be exported;
  - which of 87 `SecKeyAlgorithm`s are supported for sign, verify, encrypt, decrypt and key exchange;
  - whether real round trips succeed.
- It then generates and round-trips every public CryptoKit `SecureEnclave` type.

**How the sweep works (private API):**

1. **Key types:** 333 type strings × 26 sizes, about 8,658 attempts.
2. **Sizes:** for every type that created a key, sizes 1–1024 plus 1056, 1088, 1152, 1280, 1536, 2048, 3072, 4096 and 8192, with and without an access control (18,594 attempts).
3. **Algorithms:** for every key created, all 99 exported `kSecKeyAlgorithm*` constants × sign, verify, encrypt, decrypt, key exchange, encapsulate and decapsulate, with real round trips.
4. **Cross-checks** against software CryptoKit.
5. **Symbol and runtime scan** of CryptoKit, CryptoTokenKit, Security and AppleKeyStore to find hidden types.

**Safety:**

- Keys are ephemeral: no `kSecAttrIsPermanent` and no keychain writes.
- No biometry flags are set.
- No key material, signatures, ciphertexts or shared secrets are printed or stored. The output contains only booleans, lengths and error strings.

**Signing requirements:**

- Everything must run from a **signed app with entitlements** (application identifier plus keychain access groups).
- Error **`-34018`** (`errSecMissingEntitlement`) means the process lacks the entitlement. An unsigned command-line run can hit this.
- The **Simulator has no Secure Enclave**, so use a physical device.

**What can't be ruled out:**

- **Other tokens:** the AppleKeyStore token, the Secure Element, and system-session keys weren't attempted.
- **Apple-internal entitlements:** some capability may need entitlements that a developer-signed app can't get.
- **Parameters other than key size:** curve or parameter-set dictionaries, attestation-nonce modes, and wrap keys could unlock other modes.
- **Type values outside the swept ranges:** the 32-bit space wasn't exhausted, although every exported constant was tried.
- **iPhone-only symbols:** the iPhone was checked against the Mac's export lists, so a symbol that exists only on the iPhone wouldn't have been noticed.
- **Managed devices:** behaviour on supervised or MDM-managed devices wasn't checked.
- **Scope:** the results cover these three Apple devices and OS versions only.

**Android scope:**

- Tested on a single device: Pixel 8a (Tensor G3, Android 16/SDK 36,
  patch 2026-04-05, bootloader locked, verified boot green).
- The run was on a locked device, so the user-presence and
  user-confirmation cases were not completed; see the
  [Android Keystore section](#android-keystore-strongbox-vs-tee-pixel-8a)
  and [SUMMARY.md](results/android-pixel8a-android16/SUMMARY.md) for the
  full caveats.
- Only the Android framework's public Keystore APIs were exercised;
  vendor extensions were not.

## Contributing

Contributions are welcome: results from other Apple and Android devices
and OS versions, code fixes, and documentation. See
[CONTRIBUTING.md](CONTRIBUTING.md) for how to submit results and what to
leave out (no device identifiers or signing material).

**More devices are invited.** The Android Keystore
probe and Pixel 8a results are included. We welcome results from more
Android devices and versions (Samsung Knox Vault, other OEMs and SoCs,
StrongBox-less devices) and from other Apple devices, plus contributions
that complete the unlocked-device, timeout-window, biometric-positive and
user-presence cases (and user confirmation on devices that support
ConfirmationPrompt).

## License

Copyright 2026 Gene Hoffman

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.
