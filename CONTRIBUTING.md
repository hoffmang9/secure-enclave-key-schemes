# Contributing

Contributions are welcome: results from more devices and OS versions, fixes
and improvements to the probe and sweep code, and documentation.

## Expanding to more devices is invited

This project now covers Apple's Secure Enclave and Android Keystore,
including StrongBox and TEE on a Pixel 8a. **We explicitly invite results
from more devices and versions**: Samsung Knox Vault, other Android OEMs,
SoCs and OS versions, StrongBox-less devices, older and newer Apple
devices, and contributions that complete the unlocked-device,
timeout-window, biometric-positive and user-presence cases (and user
confirmation on devices that support ConfirmationPrompt). Pull requests
and issues are welcome; open an issue first if you want to discuss the
design.

## Contributing results from other devices or OS versions

Results from other Apple devices (other Macs, iPads, older or newer
iPhones), other Android devices (including StrongBox and TEE) and other
OS versions help show whether the findings hold beyond the devices
measured so far.

1. Run the public-API probe (`probe/`) and, if you can, the completeness
   sweep (`ios-probe-sweep/` on iOS/iPadOS, `macos-sweep/` on macOS). On
   Android, run `android-probe/`. See the README's "Building and running"
   section.
2. Open an issue with the **Results submission** form, or open a
   pull request that adds your files under `results/`, named for the
   device and OS. Apple output is flat files, for example
   `results/public-api/<model>-<os-version>.tsv` (and `-all.tsv`); Android
   output can use a directory such as
   `results/android-<model>-<android-version>/`.
3. Attach the output:
   - Apple probe: the `--tsv --all` output (every row, including
     unsupported ones), and optionally the default TSV;
   - Apple sweep: the files in its output directory (`keytype-sweep.tsv`,
     `size-sweep.tsv`, `algorithm-matrix.tsv`, `cross-checks.txt`, and so
     on);
   - Android probe: `results.jsonl` and `device-baseline.txt` (no
     separate `attestation-parsed.json` is needed).
4. Include the **model identifier** (for example `iPhone19,2` or
   `Mac16,11`, as printed in the probe's `# Machine:` / `# Model:`
   header) and the **OS version and build** (for example
   `iOS 27.2.1 (24B156)`). For Android, include the model name, Android
   version and SDK, security patch and the StrongBox/TEE implementation
   names. Also mention the Xcode, JDK or Android SDK version used to
   build.

### Never include device identifiers or signing material

Before posting, check your files and screenshots for:

- device UDIDs, serial numbers, EIDs, IMEIs or MEIDs;
- Wi-Fi or Bluetooth MAC addresses and Android `ANDROID_ID`;
- Apple team IDs, signing identities, certificate or key IDs, certificate
  chains and per-device certificate IDs;
- provisioning profiles, `.p8`/`.p12` keys, certificates;
- user names, host or computer names, home directory paths, IP addresses,
  email addresses.

The Apple probe and sweep are designed to print only booleans, lengths
and error strings, but check the output anyway, especially anything
copied from Xcode, `devicectl` or system logs. The Android probe is
designed to be shareable as produced, but still review `results.jsonl`
and `device-baseline.txt` before posting.

## Code contributions

- Keep the safety properties: keys must stay ephemeral (no
  `kSecAttrIsPermanent`, no keychain writes), no biometry prompts, and no
  key material, signatures, ciphertexts or shared secrets printed or
  stored.
- Keep the private (SPI) parts clearly marked as undocumented.
- The build check compiles the Apple probes and apps and the Android
  probe, but it runs on hosted runners with no Secure Enclave and no
  Android hardware keystore, so it only checks compilation and packaging.
  Test on a real device before submitting changes to probe logic.

## Signed commits

Commits on `main` must be signed (GPG, SSH or S/MIME) and show as verified.
Please sign the commits in your pull requests too.

## License of contributions

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this project by you, as defined in the Apache
License, Version 2.0, shall be licensed under the Apache License,
Version 2.0, without any additional terms or conditions (inbound =
outbound). See [LICENSE](LICENSE).
