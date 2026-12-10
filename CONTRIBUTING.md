# Contributing

Contributions are welcome: results from more devices and OS versions, fixes
and improvements to the probe and sweep code, and documentation.

## Expanding to Android is invited

This project currently covers Apple's Secure Enclave only. **We explicitly
invite expanding it to Android**: for example, an equivalent probe of
Android Keystore, StrongBox and TEE (trusted execution environment) key
scheme support, with a results format comparable to the one used here
(key type, size, created, error, algorithm, operation, round trip).
Pull requests and issues proposing or building Android support are very
welcome. Open an issue first if you want to discuss the design.

## Contributing results from other devices or OS versions

Results from other Apple devices (other Macs, iPads, older or newer
iPhones) and other OS versions help show whether the findings hold beyond
the three devices measured so far.

1. Run the public-API probe (`probe/`) and, if you can, the completeness
   sweep (`ios-probe-sweep/` on iOS/iPadOS, `macos-sweep/` on macOS). See
   the README's "Building and running" section.
2. Open an issue with the **Results submission** form, or open a
   pull request that adds your files under `results/`, as flat files
   named for the device and OS, for example
   `results/public-api/<model>-<os-version>.tsv` (and `-all.tsv`).
3. Attach the TSV output:
   - probe: the `--tsv --all` output (every row, including unsupported
     ones), and optionally the default TSV;
   - sweep: the files in its output directory (`keytype-sweep.tsv`,
     `size-sweep.tsv`, `algorithm-matrix.tsv`, `cross-checks.txt`, and so
     on).
4. Include the **model identifier** (for example `iPhone19,2` or
   `Mac16,11`, as printed in the probe's `# Machine:` / `# Model:` header)
   and the **OS version and build** (for example `iOS 27.2.1 (24B156)`).
   Also mention the Xcode version used to build.

### Never include device identifiers or signing material

Before posting, check your files and screenshots for:

- device UDIDs, serial numbers, EIDs, IMEIs or MAC addresses;
- Apple team IDs, signing identities, certificate or key IDs;
- provisioning profiles, `.p8`/`.p12` keys, certificates;
- user names, host or computer names, home directory paths, IP addresses,
  email addresses.

The probe and sweep are designed to print only booleans, lengths and error
strings, but check the output anyway, especially anything copied from
Xcode, `devicectl` or system logs.

## Code contributions

- Keep the safety properties: keys must stay ephemeral (no
  `kSecAttrIsPermanent`, no keychain writes), no biometry prompts, and no
  key material, signatures, ciphertexts or shared secrets printed or
  stored.
- Keep the private (SPI) parts clearly marked as undocumented.
- The build check compiles the probe and both apps, but it runs on hosted
  runners with no Secure Enclave, so it only checks compilation. Test on a
  real device before submitting changes to probe logic.

## Signed commits

Commits on `main` must be signed (GPG, SSH or S/MIME) and show as verified.
Please sign the commits in your pull requests too.

## License of contributions

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this project by you, as defined in the Apache
License, Version 2.0, shall be licensed under the Apache License,
Version 2.0, without any additional terms or conditions (inbound =
outbound). See [LICENSE](LICENSE).
