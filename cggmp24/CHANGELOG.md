# CGGMP24 releases

## v0.7.1
* Add `cggmp24::suite::Secp521r1` ciphersuite that produces `ECDSA-P521` signatures [#254]

[#254]: https://github.com/LFDT-Lockness/cggmp21/pull/254

## v0.7.0

First stable release of `cggmp24`. It supersedes `cggmp21 v0.6` and the `v0.7.0-alpha.*`
pre-releases. Changes below are relative to `cggmp21 v0.6`.

### Security fixes

* $\Pi_\text{prm}$ (Ring-Pedersen parameters) proof: the Fiat-Shamir challenge contained only 32
  random bits instead of `m` (128). All `m` bits of the challenge are now derived from the PRNG.
  The bug affected `cggmp21` up to `v0.6.3` (fixed in `cggmp21 v0.6.4`) and all `v0.7.0-alpha.*`
  pre-releases. $\Pi_\text{prm}$ proofs are not persisted, so forged proofs that may have been
  accepted in the past cannot be detected. We recommend to regenerate auxiliary data, see the
  [migration manual][migration]. See the [security advisory][advisory-prm] for the details.
* Presigning: a party was blamed for an invalid $\Pi_\text{enc-elg}$ proof only if **both** proofs
  $\psi^0$ and $\psi^1$ were invalid; an invalid $\psi^0$ accompanied by a valid $\psi^1$ was
  accepted. Both proofs are now required to be valid. Only `v0.7.0-alpha.*` pre-releases were
  affected. See the [security advisory][advisory-enc-elg] for the details. Verification of messages
  received from other parties was reworked across all protocols so that every check returns an
  explicit error.
* Signing: the signers map (`parties_indexes_at_keygen`) is validated to be injective, and
  the entry for the local party is validated to match the index of the key share.
* Auxiliary data: Paillier public keys $N_j$ and Ring-Pedersen moduli $\hat N_j$ received from other
  parties must be positive odd integers with bit length of exactly `RSA_PUBKEY_BITLEN` or
  `RSA_PUBKEY_BITLEN + 1`. Previously only a lower bound on $|N|$ was enforced, so a malicious
  party could cause a panic or an infinite loop (negative modulus), or CPU exhaustion (oversized
  modulus). The same check is applied by key share validation.
* Auxiliary data: $s_j, t_j$ must be in the multiplicative group modulo $\hat N_j$ and $s_j, t_j \ne
  \pm 1 \bmod \hat N_j$. Checked in the aux info generation protocol (with blame) and in key share
  validation.
* Hash encoding of big integers was ambiguous: the sign was not encoded (`+N` and `-N` had the
  same encoding), and zero was encoded differently by the `rug` and `num-bigint` backends.
* `paillier-zk`: upper bounds are enforced on every untrusted integer received as part of a proof
  before any exponentiation is performed, preventing CPU-exhaustion DoS. Derivation of the bounds
  is documented in the spec.
* `cggmp24-keygen`: protocol inputs are validated ($n \ge 2$, $i < n$, $2 \le t \le n$); invalid
  inputs return `KeygenError` instead of panicking.
* `key-share`: `reconstruct_secret_key` verifies that the reconstructed secret key matches the
  public key; constructing a core key share from `(i, key_info, x)` validates `key_info`.
* `Signature::verify` requires the public key to be `NonZero<Point<E>>`.
* Signing: $\Gamma$ received from other parties is validated to be non-zero when it is first
  received.
* Aux info generation: `sqrt` of a negative modulus used to return 1 instead of failing [#175]
* Key share validation: added missing check that `public_shares.len() == N.len()` [#202]
* `fast-paillier` updated to v0.4: `Integer` API returns errors where it used to panic or hang on
  adversarial inputs, deserialization no longer panics on invalid radix, and the `num-bigint`
  backend uses `crypto-primes` for primality testing. See [its changelog][fast-paillier-changelog].
* Introduce ciphersuites (`cggmp24::suite`): a ciphersuite binds together the curve, the hash
  function, the security level, and the HD derivation algorithm. Previously, these were
  independent type parameters with defaults (`SecurityLevel128` and SHA-256), which made it easy
  to run a curve with inconsistent security parameters: for instance, `secp384r1` would silently
  run with the 128-bit security level and SHA-256 unless they were explicitly overridden, and
  these parameters do not work with `secp384r1` at all. Protocols are now generic over
  `S: Suite`, so a curve cannot be combined with the wrong parameters: the program will not
  compile. Ciphersuites `Secp256k1`, `Secp256r1`, `Secp384r1`, `Stark` are provided; custom
  ciphersuites can be defined via `define_ciphersuite!` macro.
* Security level supports arbitrary `m` (previously `m = 128` was hardcoded). `SecurityLevel192`
  now uses `m = 192` and SHA-384.
* `Presignature` is no longer `Clone`, `Serialize` or `Deserialize`, and its fields are private.
  Reusing the same presignature to sign two different messages leaks the private key. Signing
  now consumes the presignature, so it cannot be reused on API level. If you need to store
  presignatures externally, enable `insecure-possible-presignature-reuse` feature and convert the
  presignature into a serializable `PresignatureOnWire`; you are then responsible for ensuring
  that a presignature is never used twice.
* Presignatures are re-randomized when consumed: the nonce of the resulting signature depends on
  both the presignature and the message being signed. Without it, an adversary who sees the
  public part of a presignature before the message is chosen can exploit ECDSA with
  presignatures, as analyzed in [ia.cr:2026/2545][presig-paper]. Re-randomization closes
  this gap.
* Docs: the network layer **must** limit sizes of incoming messages. The protocol rejects
  oversized untrusted inputs early, but it cannot protect against a malicious party sending
  arbitrarily large messages that exhaust memory of the honest party. See the crate-level docs.

### Changes

* All protocols have been updated to follow the latest CGGMP24 paper revision.
* Change big integer backend to be abstract, selectable between rug and num-bigint
* Add support of `secp384r1` curve [#173]
* `PregeneratedPrimes`: `Clone`/`Serialize`/`Deserialize` no longer require bounds on `L`
  (previously serialization did not compile), `Debug` does not print the primes, deserialization
  validates that primes match the security level.
* `KeygenError`, `KeyRefreshError`, `SigningError` are boxed internally to reduce their size on
  stack.
* `PresignaturePublicData` and `PresignatureCommitment` implement serde traits [#240]
* Aux info generation uses CRT and multiexp tables; $\Pi_\text{mod}$ verification is faster [#234]
* Spec: documented upper bounds on proof values, hash-to-scalar, non-threshold key refresh;
  removed HD shift from `issue_partial_signature` (the implementation applies the HD shift at
  presigning time)

### Breaking changes

* Ciphersuites:
  * `cggmp24::security_level` and `cggmp24::supported_curves` modules are replaced by
    `cggmp24::suite`
  * `keygen::<S: Suite>(..)`, `KeyShare<S>`, `DirtyKeyShare<S>`, `signing::msg::Msg<S>`,
    `keygen::msg::{threshold, non_threshold}::Msg<S>`, `Presignature<S>`, `PartialSignature<S>`,
    `Signature<S>`, `DataToSign<S>`, `PrehashedDataToSign<S>`, `trusted_dealer::builder::<S>` are
    generic over a ciphersuite instead of `(E, L, D)`
  * `aux_info_gen::<L>`, `AuxInfo<L>`, `PregeneratedPrimes<L>`, `key_refresh::msg::Msg<L>` are
    generic over a security level only; default type parameters are removed
  * `SigningBuilder::set_digest`, `KeygenBuilder::{set_digest, set_security_level}`,
    `AuxInfoBuilder::set_digest`, `SigningBuilder::set_derivation_path_with_algo` are removed; the
    HD derivation algorithm is defined by the ciphersuite
  * `DataToSign::{digest, from_digest}` no longer take a digest type parameter
  * Features `curve-*` are renamed into `suite-*`, `all-curves` into `all-suites`; features
    `hd-slip10` and `hd-stark` are removed
* `SecurityLevel` trait has new `M` const (the hardcoded `cggmp24::security_level::M` constant is
  removed) and `Digest` associated type; `define_security_level!` takes a new `digest:` parameter
* `Presignature` no longer implements `Clone`, `Serialize`, `Deserialize`; its fields are private
* `PregeneratedPrimes` serde format is changed: it is serialized as an array of 4 integers
* `Signature::verify` takes `&NonZero<Point<E>>` instead of `&Point<E>`
* Partial signatures issued by `v0.7.0` are not compatible with `v0.7.0-alpha.*` due to
  presignature re-randomization: all parties holding a presignature must issue their partial
  signatures with the same version
* The structure `cggmp24::key_share::AuxInfo` has been updated and consequently `cggmp24::KeyShare`
  have been affected.
  * Key shares and auxiliary data generated with `cggmp21` are not compatible and cannot be
    deserialized by this new version. Key shares and auxiliary data generated with
    `v0.7.0-alpha.*` remain deserializable.
  * The core data within `cggmp24::IncompleteKeyShare` remains backward compatible and can be
    deserialized from older versions.
* Protocol messages are not compatible with `v0.7.0-alpha.*`: hash encoding of integers,
  $\Pi_\text{prm}$ challenge derivation and $\Pi_\text{mod}$ proof encoding have changed. All
  parties must upgrade at once.
* "Raw signing" (when we sign a hash, and original message to be signed in unknown) using a presignature
  is now prohibited on API level, as it is insecure. Read our [blog post][vuln-disclosure] to learn more.
* Using HD derivation when signing with presignature is prohibited, as it significantly decreases security.
  Read our [blog post][vuln-disclosure] to learn more.
* Big Integer API has been changed
* Update `fast-paillier` dep to `v0.4`
* Update `generic-ec` dep to `v0.5` [#173]
* Update `key-share` dep to `v0.7.1`

Please refer to the [migration manual][migration] for detailed instructions on how
to upgrade your existing key share data.

[#173]: https://github.com/LFDT-Lockness/cggmp21/pull/173
[#175]: https://github.com/LFDT-Lockness/cggmp21/pull/175
[#202]: https://github.com/LFDT-Lockness/cggmp21/pull/202
[#231]: https://github.com/LFDT-Lockness/cggmp21/pull/231
[#234]: https://github.com/LFDT-Lockness/cggmp21/pull/234
[#240]: https://github.com/LFDT-Lockness/cggmp21/pull/240
[vuln-disclosure]: https://www.dfns.co/article/cggmp21-vulnerabilities-patched-and-explained
[advisory-prm]: https://github.com/LFDT-Lockness/cggmp21/security/advisories/GHSA-8rvc-c42h-gjmq
[advisory-enc-elg]: https://github.com/LFDT-Lockness/cggmp21/security/advisories/GHSA-4rfx-jcfc-7v4p
[presig-paper]: https://eprint.iacr.org/2026/2545
[fast-paillier-changelog]: https://github.com/LFDT-Lockness/fast-paillier/blob/m/CHANGELOG.md
[migration]: ./../CGGMP21_MIGRATION.md

# CGGMP21 releases

## v0.6.0
* Update `hd-wallet` dep to v0.6 [#120]

[#120]: https://github.com/LFDT-Lockness/cggmp21/pull/120

## v0.5.2
* Fix missing macros in `katex-header.html` (only affects rendered docs) [#122]

[#122]: https://github.com/LFDT-Lockness/cggmp21/pull/122

## v0.5.1
* Update `katex-header.html` injected into docs [#121]

[#121]: https://github.com/LFDT-Lockness/cggmp21/pull/121

## v0.5.0
* BREAKING: use `hd-wallet` crate for HD support instead of `slip-10` [#115]
* BREAKING: rename `hd-wallets` feature into `hd-wallet` [#115]
* Update `key-share` to v0.5
* Update `cggmp21-keygen` to v0.4

[#115]: https://github.com/LFDT-Lockness/cggmp21/pull/115

## v0.4.2
* Update links in the documentation and crate settings after moving the repo [#113]

[#113]: https://github.com/LFDT-Lockness/cggmp21/pull/113

## v0.4.1
* Take advantage of `#[udigest(as = ...)]` attribute [#106]

[#106]: https://github.com/LFDT-Lockness/cggmp21/pull/106

## v0.4.0
* security fix: derive challenges for zero-knowledge proof unambiguously
* Update `udigest` to v0.2
* Update `generic-ec` to v0.4
* Update `slip-10` to v0.4

## v0.3.0
* Provide sync API to carry out provided protocols [#100]
* Update `round-based` dep to `v0.3` [#100]
* Update `generic-ec`, `slip-10`, `paillier-zk` deps to latest version [#101]
* Optimize key share verification and signing using new features of `generic-ec` [#101]

[#100]: https://github.com/LFDT-Lockness/cggmp21/pull/100
[#101]: https://github.com/LFDT-Lockness/cggmp21/pull/101

## v0.2.1
* Bump key-share to `^0.2.3` [#99]

[#99]: https://github.com/LFDT-Lockness/cggmp21/pull/99

## v0.2.0
* Add support of HD wallets compatible with BIP-32 and SLIP-10 [#68],
  [#74], [#75]
* Restructure the library: move reusable structs and functionalities into separate
  sub-crates [#72], [#76], [#77], [#79]
* Move public info of the key share into separate struct `KeyInfo` [#80]
* Prohibit key shares with zero secret share or secret key [#82]
* Add specs and audit report [#70], [#85]

[#68]: https://github.com/LFDT-Lockness/cggmp21/pull/68
[#70]: https://github.com/LFDT-Lockness/cggmp01/pull/70
[#72]: https://github.com/LFDT-Lockness/cggmp21/pull/72
[#74]: https://github.com/LFDT-Lockness/cggmp21/pull/74
[#75]: https://github.com/LFDT-Lockness/cggmp21/pull/75
[#76]: https://github.com/LFDT-Lockness/cggmp21/pull/76
[#77]: https://github.com/LFDT-Lockness/cggmp21/pull/77
[#79]: https://github.com/LFDT-Lockness/cggmp21/pull/79
[#80]: https://github.com/LFDT-Lockness/cggmp21/pull/80
[#82]: https://github.com/LFDT-Lockness/cggmp21/pull/82
[#85]: https://github.com/LFDT-Lockness/cggmp51/pull/85

## v0.1.1
Minor release fixing docs compilation issues in [#69].

[#69]: https://github.com/LFDT-Lockness/cggmp21/pull/69

## v0.1.0

Initial release
