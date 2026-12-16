# CGGMP24 releases

## v0.7.1
* Add `cggmp24_keygen::suite::Secp521r1` ciphersuite to generate keys on `P521` curve [#254]

[#254]: https://github.com/LFDT-Lockness/cggmp21/pull/254

## v0.7.0

First stable release of `cggmp24-keygen`. It supersedes `cggmp21-keygen v0.5` and the
`v0.7.0-alpha.*` pre-releases. Changes below are relative to `cggmp21-keygen v0.5`.

* Update key generation protocol to follow the latest CGGMP24 paper revision.
* Add support of `secp384r1` curve [#173]
* Validate protocol inputs: $n \ge 2$, $i < n$, $2 \le t \le n$. Invalid inputs return `KeygenError`
  instead of causing a panic.
* BREAKING: introduce ciphersuites (`cggmp24_keygen::suite`) that bind together curve, hash
  function, security level and HD derivation algorithm. `security_level` module is replaced by
  `suite`. `keygen::<S: Suite>(eid, i, n)` takes a ciphersuite instead of a curve;
  `KeygenBuilder<'a, S>`, `ThresholdKeygenBuilder<'a, S>`, `GenericKeygenBuilder<'a, S, M>`,
  `msg::{threshold, non_threshold}::Msg<S>` are generic over a ciphersuite.
  `set_digest` and `set_security_level` builder methods are removed.
* BREAKING: ciphersuites `Secp256k1`, `Secp256r1`, `Secp384r1`, `Stark` are enabled via
  `suite-secp256k1`, `suite-secp256r1`, `suite-secp384r1`, `suite-stark` (or `all-suites`)
  features. `sha2` dependency is optional and is enabled by these features.
* `KeygenError` is boxed internally to reduce its size on stack
* Update `generic-ec` dep to `v0.5` [#173]
* Update `key-share` dep to `v0.7.1`

[#173]: https://github.com/LFDT-Lockness/cggmp21/pull/173

# CGGMP21 releases

## v0.5.0
* Update `hd-wallet` dep to v0.6 [#120]

[#120]: https://github.com/LFDT-Lockness/cggmp21/pull/120

## v0.4.0
* BREAKING: use `hd-wallet` crate for HD support instead of `slip-10` [#115]
* BREAKING: rename `hd-wallets` feature into `hd-wallet` [#115]
* Update `key-share` to v0.5

[#115]: https://github.com/LFDT-Lockness/cggmp21/pull/115

## v0.3.2
* Update links in the documentation and crate settings after moving the repo [#113]

[#113]: https://github.com/LFDT-Lockness/cggmp21/pull/113

## v0.3.1
* Take advantage of `#[udigest(as = ...)]` attribute [#106]

[#106]: https://github.com/LFDT-Lockness/cggmp21/pull/106

## v0.3.0
* security fix: derive challenges for zero-knowledge proof unambiguously
* Update `udigest` to v0.2
* Update `generic-ec` to v0.4
* Update `slip-10` to v0.4

## v0.2.0
* Make library `#![no_std]`-compatible and WASM-friendly [#100]
* Provide sync API to carry out DKG protocol [#100]
* Update `round-based` dep to `v0.3`
* Update `generic-ec` and `slip-10` deps to latest version [#101]

[#100]: https://github.com/LFDT-Lockness/cggmp21/pull/100
[#101]: https://github.com/LFDT-Lockness/cggmp21/pull/101

## v0.1.0

Initial release
