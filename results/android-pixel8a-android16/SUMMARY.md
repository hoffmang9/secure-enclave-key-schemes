# Android Keystore probe: Pixel 8a (StrongBox and TEE), Dec 11 2026

Device: Google Pixel 8a (akita), Tensor G3, Android 16 (SDK 36), build
CP1A.260405.005, security patch 2026-04-05 (vendor and boot
2026-04-05), bootloader locked, verified boot green.

TEE: KeyMint v4 (400), "TEE KeyMint in Rust" on Trusty. StrongBox:
KeyMint v3 (300), "CitadelKeymint" on Titan M2. RKP
(`IRemotelyProvisionedComponent` v3) is present on both, as are Weaver
v2 (Citadel), Gatekeeper (Trusty) and the `app_attest_key` feature.

**The phone was locked during the run.** The environment row reports
`KeyguardManager.isDeviceLocked=true`. As a result the
unlocked-device-required positive case, the 300-second authentication
timeout window, the biometric-positive signing cases and the
user-presence positive case were **not run to success**. What was
verified: key generation, locked-device enforcement (the rejection when
locked), all curves, algorithms and digests, and attestation. Concretely,
the `unlockedDeviceRequired` rows reject signing with `DEVICE_LOCKED`,
the per-operation user-auth rows reject with
`KEY_USER_NOT_AUTHENTICATED`, and the 300-second timeout row fails at
init with `UserNotAuthenticatedException`. The `maxUsageCount(1)` policy
row completed a real signature and then rejected the second use (key
permanently invalidated), and the baseline (no policy) row signed
successfully, on both tiers. The `keyInfoAfter` on the max-usage row is
read from a stale handle after invalidation, so its `remainingUsageCount`
does not mean a use is left.

`userConfirmationRequired` rows fail signing with KeyMint -71
`NO_USER_CONFIRMATION` on both tiers, and the environment row reports
`confirmationPromptSupported=false`, so this case is unsupported on this
device regardless of lock state. `userPresenceRequired` rows fail signing
with -69 `PROOF_OF_PRESENCE_REQUIRED` on both tiers; a positive case needs
a user-presence gesture, which was not exercised.

| Test | StrongBox (Titan M2, KeyMint 3) | TEE (Trusty, KeyMint 4) |
|---|---|---|
| P-256 sign SHA-256 / SHA-384 / NONE | pass | pass |
| P-256 sign SHA-512 | gen ok, sign INVALID_ARGUMENT (KeyMint -38) | pass |
| P-384, P-521 sign (all digests) + ECDH | rejected by framework before KeyMint ("Unsupported StrongBox EC key size ... Supported: 256") | pass |
| secp256k1 | rejected by framework (unsupported curve name) on both tiers | rejected by framework (unsupported curve name) on both tiers |
| Ed25519 (EC + ECGenParameterSpec("ed25519")) | rejected by framework ("Unsupported StrongBox EC: ed25519") | pass (64-byte sig, verified by AndroidOpenSSL); `NamedParameterSpec` variants hit the framework restriction "EC may only use ECGenParameterSpec", and the `EdDSA` generator name is not available ("no such algorithm") |
| X25519 (EC/XDH + ECGenParameterSpec("x25519")) | rejected by framework ("Unsupported StrongBox EC: x25519") | pass (secret matches software XDH); `XDH` + `NamedParameterSpec` hits the framework restriction "EC may only use ECGenParameterSpec", and the `X25519` generator name is not available ("no such algorithm") |
| P-256 ECDH | pass | pass |
| PURPOSE_ATTEST_KEY (app attest key) | pass | pass |
| RSA-2048 PKCS1/PSS sign, OAEP/PKCS1 decrypt, WRAP_KEY gen | pass (slow: 2.4–17 s key generation) | pass |
| RSA-3072/4096 | KeyMint -6 UNSUPPORTED_KEY_SIZE | pass |
| AES-128/256 GCM/CBC/CTR | pass | pass |
| AES-192 | KeyMint -6 UNSUPPORTED_KEY_SIZE | pass |
| HMAC-SHA256 | pass | pass |
| HMAC-SHA384 / SHA512 | KeyMint -59 UNSUPPORTED_MIN_MAC_LENGTH / -12 UNSUPPORTED_DIGEST | pass |
| 3DES-168 CBC | pass | pass |
| Attestation P-256 & RSA-2048 | chain 5, internally consistent to self-signed Key Attestation CA1 (root not pinned), attestation v300 StrongBox | chain 5, internally consistent to self-signed Key Attestation CA1 (root not pinned), attestation v400 TEE (+ moduleHash) |

**Rejected by:** "framework" means the Android framework rejects the
request with `InvalidAlgorithmParameterException` (or `NoSuchAlgorithmException` for generator names the provider does not offer) before it reaches
KeyMint; "KeyMint" means the keystore implementation returns the named
error.

The first attestation row for each tier is the `PURPOSE_ATTEST_KEY`
test: the attest key itself carries a five-certificate chain, while the
leaf key it attested has a one-certificate chain. The probe's own check
recorded `leafSignedByAttestKey=true`; the parsed summary's standalone
check of that single leaf certificate shows `FAIL:InvalidSignature`
because its issuer is not included, so that entry should not be read as
a verification failure of the hardware. The P-256 and RSA-2048
attestation rows have `chainLen` 5; the chains are internally consistent
(each certificate verifies against the next) up to a self-signed root
named Key Attestation CA1. The probe does not pin Google's root key;
`rootPubKeySha256` is recorded for comparison in current runs.

## Probe version

These files came from the initial probe version, which emitted raw
certificate chains and challenges. Those fields (`chainB64`,
`leafChainB64`, `challengeB64`) were removed and per-device certificate
CNs replaced before publishing, and `attestation-parsed.json` was produced
off-device from that run's chains. The current probe emits no chains and
parses the attestation extension on-device (`keyDescription`), and its
rows have a uniform schema (`genMs` and `ms` on every test row), so new
runs differ slightly in field layout from this file.

`device-baseline.txt` was collected by hand-run adb commands before
`collect-baseline.sh` existed, so its `---VINTF` section contains
grep-context fragments rather than whole files and its layout differs
from the script's output. Certificate dates in `attestation-parsed.json`
also differ in format.

See `results.jsonl` for every row and `attestation-parsed.json` for the
off-device parse of this run's attestation data.
