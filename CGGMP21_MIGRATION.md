# Migration Guide: Upgrading from `cggmp21 v0.6` to `cggmp24 v0.7`

This guide provides the necessary steps to migrate your project from the older `cggmp21` protocol
implementation to the latest `cggmp24` version. This upgrade is essential to align with the most
recent CGGMP24 paper revision.

There's many breaking changes in this release, so for convinience, we split them into several `alpha`
releases. This instruction guides you through updating `cggmp21 v0.6` → `cggmp24 v0.7.0-alpha.1` →
`v0.7.0-alpha.2` → `v0.7.0-alpha.3` → `v0.7.0`.

## Step 1: Update `Cargo.toml` to use `cggmp24 v0.7.0-alpha.1`
The first step is to update your project's dependencies. Modify your `Cargo.toml` file to point to the
new version of the library.

Replace the existing line for `cggmp21` with the following:

```toml
[dependencies]
cggmp24 = "0.7.0-alpha.1"
```

If your `Cargo.toml` references `cggmp21-keygen` or `paillier-zk` crates, do the same with them:
* `cggmp21-keygen` becomes `cggmp24-keygen`
* New version for both crates is `0.7.0-alpha.1`

## Step 2: Update Code References
Next, you need to update all references to cggmp21 within your Rust source code. E.g. `cggmp21::keygen(eid, i, n)`
should become `cggmp24::keygen(eid, i, n)`.

You can perform this replacement automatically across your entire project by running the following
shell command from your project's root directory:

```bash
find . -type f -name "*.rs" -exec sed -i -E 's/\bcggmp21\b/cggmp24/g; s/\bcggmp21_keygen\b/cggmp24_keygen/g; s/\bCGGMP21\b/CGGMP24/g' {} +
```

This command will find all .rs files and replace:
* `cggmp21` with `cggmp24`
* `cggmp21_keygen` with `cggmp24_keygen`
* `CGGMP21` with `CGGMP24`

See git diff to verify that command did not introduce any unwanted changes.

## Step 3: Auxiliary Data Re-generation
Due to breaking changes in the protocol, auxiliary data (`cggmp24::key_share::AuxInfo`) generated in
`cggmp21` is no longer supported. You must re-generate this data.

### New Auxiliary Data Generation

Run the `cggmp24::aux_info_gen()` protocol to generate new auxiliary data.

Important: This protocol is computationally intensive and may take several minutes to complete,
depending on your hardware. However, as recommended, you should use the same auxiliary data for all
keys. This makes it a one-time setup cost.

### Recovering Existing Key Shares

If you have stored a complete `cggmp24::KeyShare` from a previous version, you will not be
able to deserialize it directly. To recover the essential data from serialized key shares,
you need to extract the "incomplete" key share from them. To do that, you can use the
`cggmp24::key_share::cggmp21_compat::ExtractCoreShare` utility structure: it provides a
`serde::Deserialize` implementation that is compatible with the `cggmp21::KeyShare` format. This
allows you, while still using the new version of the library, to read an old version of a key share,
and extract the "core".

Once you have the core key share, you can combine it with your newly generated auxiliary data to
reconstruct a complete, compatible key share.

## Step 4: Compile and Test

At this point, your project should compile and work perfectly fine with `cggmp24 v0.7.0-alpha.1`.
Make sure it is the case:

```bash
cargo clean
cargo test
```

If there are issues, please fix them before proceeding to the next step.

## Step 5: Update `Cargo.toml` to use `cggmp24 v0.7.0-alpha.2`
Update version of `cggmp24`:

```toml
[dependencies]
cggmp24 = "0.7.0-alpha.2"
```

## Step 6: Presignatures API changes

From this version, our API explicitly prohibits using presignatures:
* With "raw signing" (when we sign a hash of message, and original message is not known to the signer)
* With HD wallet derivation

In both cases, attacks have been found that break or significantly decrease security of the signing.
Read the [vulnerability disclosure][vuln-disclosure] to learn more about these attacks.

We changed API to prohibit "raw signing" with presignatures: now we provide `ccgmp24::{DataToSign,
PrehashedDataToSign}`. `DataToSign` can only be constructed when original message is provided, by
using `DataToSign::{digest, from_digest}` constructors that take an original message and a hash
function, and they perform hashing internally.

Now signing using presignature, i.e. `cggmp24::signing::Presignature::issue_partial_signature` **only**
accepts `DataToSign`, which serves as a type-guard that original message has been observed.

Otherwise, for regular signing via `cggmp24::signing().sign(...)` you can provide both `DataToSign` and
`PrehashedDataToSign` (the latter can be constructed from any scalar/hash), as `.sign(..)` accepts
`&dyn AnyDataToSign`.

Note: although highly discouraged, you may bypass API type-guards and convert `PrehashedDataToSign`
into `DataToSign`. To do that, you need to enable a feature `insecure-assume-preimage-known` in
`cggmp24` crate and call method `PrehashedDataToSign::insecure_assume_preimage_known`. Use it
only if you can completely trust the source of the prehashed data, and beware of possible attack
described in the [blog][vuln-disclosure].

Lastly, `Presignature::{set_derivation_path, set_derivation_path_with_algo}` methods have been removed to
address second attack.

[vuln-disclosure]: https://www.dfns.co/article/cggmp21-vulnerabilities-patched-and-explained

Update your code to comply with the new API.

## Step 7: Compile and Test

At this point, your project should compile and work perfectly fine with `cggmp24 v0.7.0-alpha.2`.
Make sure it is the case:

```bash
cargo clean
cargo test
```

If there are issues, please fix them before proceeding to the next step.

## Step 8: Update `Cargo.toml` to use `cggmp24 v0.7.0-alpha.3`
Update version of `cggmp24`:

```toml
[dependencies]
cggmp24 = "0.7.0-alpha.3"
```

## Step 9: Use the New Big Integer API
Previously, cggmp lib has been relying on `rug` crate
for big integer. Starting from this version, we use
[`fast_paillier::backend::Integer`](https://docs.rs/fast-paillier/0.3/fast_paillier/backend/index.html)
that internally uses either [`rug`](https://docs.rs/rug/latest/rug/) or
[`num-bigint`](https://docs.rs/num-bigint/latest/num_bigint/) depending on
enabled feature: by default, `num-bigint` is used, but you can change it back
to `rug` by enabling `backend-rug` feature.

Note: we re-export `fast-paillier` dependency as `cggmp24::fast_paillier`, and
the backend it uses as `cggmp24::backend`, so you can reference integer using
it.

Integer type is exposed in library API, so you could have used it even if you
don't have `rug` specified in your `Cargo.toml`. For instance,
`cggmp24::key_share::DirtyAuxInfo` has fields `p` and `q` that are of type
`Integer`.

New `Integer` has different API from what `rug::Integer` has. For instance,
serializing integer to bytes in MSF order looks like this:

```rust
let bytes: Vec<u8> = integer.to_digits::<u8>(rug::integer::Order::Msf);
```

With new API, it is done by calling `to_bytes_msf` method:
```rust
let bytes: Vec<u8> = integer.to_bytes_msf();
```

Also, note that we provide **limited stability guarantees** on Integer API that
only applies to these methods:
* `Integer::to_bytes_lsf`
* `Integer::to_bytes_msf`
* `Integer::from_bytes_msf`
* `Integer::to_str_radix`
* `Integer::from_str_radix`
* `Integer::{to_num_bigint, from_num_bigint}`
* `Integer::{to_rug, from_rug}`

All other methods are unstable. We may introduce breaking changes on minor
release as long as it doesn't break
compilation of `cggmp24`.

If you performed non-trivial operations on the rug integers previously, you may
select the `backend-rug` feature and continue doing so, but you will need to
use `Integer::to_rug` and `Integer::from_rug` methods to convert the numbers
first.

## Step 10: Compile and Test

At this point, your project should compile and work perfectly fine with `cggmp24 v0.7.0-alpha.3`.
Make sure it is the case:

```bash
cargo clean
cargo test
```

## Step 11: Update `Cargo.toml` to use `cggmp24 v0.7.0`
Update version of `cggmp24` and, if you use them directly, `cggmp24-keygen`, `paillier-zk` and
`key-share`:

```toml
[dependencies]
cggmp24 = "0.7.0"
cggmp24-keygen = "0.7.0" # only if you're using
paillier-zk = "0.7.0"    # them directly
key-share = "0.7.1"      #
```

This release also updates a few dependencies:
* `generic-ec` to `v0.5`
* `hd-wallet` to `v0.7`
* `fast-paillier` to `v0.4`

If you use any of them directly, update your `Cargo.toml` as well:

```toml
[dependencies]
generic-ec = "0.5"    # only if you're using
hd-wallet = "0.7"     # them directly
fast-paillier = "0.4" #
```

Although `generic-ec v0.5` contains breaking changes, they are minimal, you're not likely to
encounter any problems unless you implemented your own `generic_ec::Curve` (in this case, you need
to change implementation of a few traits but that's it). `fast-paillier v0.4` `Integer` API now
returns errors in a few places where it used to panic or hang (e.g. sampling with a modulus `<= 1`),
and `from_str_radix` is stricter about the accepted characters. Refer to the
[`fast-paillier` changelog][fast-paillier-changelog] for the full list. Resolve any errors before
proceeding.

## Step 12: Ciphersuites

Previously, protocols were generic over three independent parameters: curve `E`, security level `L`
and digest `D`, and `L` and `D` had defaults (`SecurityLevel128` and `Sha256`). This made it easy
to run a curve with inconsistent parameters: for instance, `secp384r1` would silently run with the
128-bit security level unless `.set_security_level::<SecurityLevel192>()` was called.

Starting from `v0.7.0`, these parameters are bound together into a *ciphersuite*: a type implementing
`cggmp24::suite::Suite` that defines the curve, the digest, the security level and the HD derivation
algorithm (if any). Modules `cggmp24::security_level` and `cggmp24::supported_curves` are removed,
everything lives in `cggmp24::suite` now.

We provide a ciphersuite per supported curve:

| Ciphersuite | Feature | Security level | Digest | HD derivation |
|-------------|---------|----------------|--------|---------------|
| `cggmp24::suite::Secp256k1` | `suite-secp256k1` | `SecurityLevel128` | SHA-256 | BIP32 (`hd_wallet::Slip10`) |
| `cggmp24::suite::Secp256r1` | `suite-secp256r1` | `SecurityLevel128` | SHA-256 | SLIP10 |
| `cggmp24::suite::Secp384r1` | `suite-secp384r1` | `SecurityLevel192` | SHA-384 | not supported |
| `cggmp24::suite::Stark`     | `suite-stark`     | `SecurityLevel128` | SHA-256 | `hd_wallet::Stark` |

If none of these match your setup (e.g. you use a different HD derivation algorithm or a custom
security level), define your own ciphersuite with `cggmp24::suite::define_ciphersuite!` macro.
Care must be taken: inconsistent choice of parameters may silently break security of the protocol.

### Update `Cargo.toml` features
* `curve-secp256k1`, `curve-secp256r1`, `curve-secp384r1`, `curve-stark` are renamed into
  `suite-secp256k1`, `suite-secp256r1`, `suite-secp384r1`, `suite-stark`
* `all-curves` is renamed into `all-suites`
* `hd-slip10` and `hd-stark` are removed. The HD derivation algorithm is now part of the
  ciphersuite, only `hd-wallet` feature needs to be enabled.

### Update type parameters
Replace the curve type with the ciphersuite type everywhere, and drop the security level and digest
type parameters:

| Before | After |
|--------|-------|
| `cggmp24::keygen::<Secp256k1>(eid, i, n)` (curve) | `cggmp24::keygen::<Secp256k1>(eid, i, n)` (ciphersuite) |
| `KeyShare<E>`, `KeyShare<E, L>` | `KeyShare<S>` |
| `DirtyKeyShare<E, L>` | `DirtyKeyShare<S>` |
| `IncompleteKeyShare<E>` | `IncompleteKeyShare<S::Curve>` (unchanged, but note `S::Curve`) |
| `AuxInfo`, `AuxInfo<L>` | `AuxInfo<L>` (no default, must be spelled out) |
| `PregeneratedPrimes`, `PregeneratedPrimes<L>` | `PregeneratedPrimes<L>` (no default) |
| `cggmp24::aux_info_gen(eid, i, n, primes)` | `cggmp24::aux_info_gen::<L>(eid, i, n, primes)` |
| `keygen::msg::threshold::Msg<E, L, D>` | `keygen::msg::threshold::Msg<S>` |
| `keygen::msg::non_threshold::Msg<E, L, D>` | `keygen::msg::non_threshold::Msg<S>` |
| `key_refresh::msg::Msg<D, L>` | `key_refresh::msg::Msg<L>` |
| `signing::msg::Msg<E, D>` | `signing::msg::Msg<S>` |
| `Presignature<E>`, `PartialSignature<E>`, `Signature<E>` | `Presignature<S>`, `PartialSignature<S>`, `Signature<S>` |
| `DataToSign<E>`, `PrehashedDataToSign<E>` | `DataToSign<S>`, `PrehashedDataToSign<S>` |
| `trusted_dealer::builder::<E, L>(n)` | `trusted_dealer::builder::<S>(n)` |

Note that the curve types from `generic_ec::curves` and the ciphersuite types share names
(`Secp256k1`, `Stark`, ...). Make sure you import the ciphersuite from `cggmp24::suite`.

### Removed builder methods
* `KeygenBuilder::set_digest`, `KeygenBuilder::set_security_level`, `AuxInfoBuilder::set_digest`,
  `SigningBuilder::set_digest`: digest and security level are defined by the ciphersuite. If you
  used a custom digest or security level, define a custom ciphersuite instead.
* `SigningBuilder::set_derivation_path_with_algo`: HD derivation algorithm is defined by the
  ciphersuite, use `set_derivation_path` instead. `set_derivation_path` is only available when the
  ciphersuite implements `cggmp24::suite::SupportsHd`.
* `DataToSign::digest::<D>(msg)` and `DataToSign::from_digest::<D>(hash)` no longer take the
  digest type: use `DataToSign::<S>::digest(msg)` and `DataToSign::<S>::from_digest(hash)`, the
  digest is taken from the ciphersuite.

### Custom security levels
`cggmp24::suite::SecurityLevel` trait has two new items: `M` constant (`m` parameter; previously,
`define_security_level!` only accepted `m: 128`, now any value is allowed) and `Digest` associated
type. `define_security_level!` macro takes a new `digest:` parameter:

```rust
cggmp24::suite::define_security_level!(MyLevel {
    kappa_bits: 256,
    rsa_prime_bitlen: 1536,
    rsa_pubkey_bitlen: 3071,
    epsilon: 512,
    ell: 256,
    ell_prime: 1280,
    m: 128,
    digest: sha2::Sha256,
});
```

Note that `SecurityLevel192` now uses `m = 192` and SHA-384 (previously, `m = 128` and SHA-256
were used regardless of the security level).

## Step 13: Presignatures are single-use on API level

Reusing a presignature to sign two different messages leaks the private key. To prevent that,
`cggmp24::signing::Presignature` no longer implements `Clone`, `Serialize` and `Deserialize`, and
its fields are private. `Presignature::issue_partial_signature` consumes the presignature, so it
cannot be used twice.

If you need to store presignatures externally (e.g. in a database), enable
`insecure-possible-presignature-reuse` feature and convert the presignature into
`PresignatureOnWire` via `Presignature::dangerous_to_wire`, and back via
`Presignature::dangerous_from_wire`. `PresignatureOnWire` implements `Clone`, `Serialize` and
`Deserialize`. Its serde format is the same as `Presignature` had in `v0.7.0-alpha.3`, so previously
stored presignatures can be deserialized. It is your responsibility to ensure that a presignature
is never used twice.

Additionally, presignatures are now re-randomized when consumed, so that the nonce of the resulting
signature depends on the message being signed. This closes the gap analyzed in
[Couteau and Makriyannis][presig-paper] for ECDSA with presignatures. This does not change the API,
but partial signatures issued by `v0.7.0` cannot be combined with partial signatures issued by
`v0.7.0-alpha.*` for the same presignature.

## Step 14: Other API changes

* `Signature::verify` takes `&NonZero<Point<E>>` as the public key. If you store the public key
  as `Point<E>`, convert it via `NonZero::from_point(pk).ok_or(..)`. The public key stored in the
  key share is already `NonZero`.
* `PregeneratedPrimes` serde format has changed: it is now serialized as a plain array of 4
  integers, and deserialization validates that the primes match the security level `L`. Primes
  serialized with `v0.7.0-alpha.*` need to be re-serialized (or re-generated).
* `cggmp24_keygen::keygen` validates its inputs: $n \ge 2$, $i < n$, and $2 \le t \le n$ for the
  threshold DKG. Invalid inputs are reported as `KeygenError` instead of panics.
* `key_share::reconstruct_secret_key` returns an error if the reconstructed secret key doesn't
  match the public key.
* If you use `paillier-zk` directly, $\Pi_\text{mod}$ (`paillier_blum_modulus`) `Challenge`,
  `Proof` and `NiProof` are no longer generic over `const M`. Pass `m` via `SecurityParams { m }`
  to `prove`, `verify` and `challenge`. `commit` and `challenge` now return `Result`.

## Step 15: Upgrade all parties at once and regenerate auxiliary data

Protocol messages of `v0.7.0` are not compatible with `v0.7.0-alpha.*`: hash encoding of
integers, $\Pi_\text{prm}$ challenge derivation and $\Pi_\text{mod}$ proof encoding have changed.
A party running `v0.7.0` cannot complete a protocol with a party running an earlier version, so
all signers must be upgraded together.

Key shares and auxiliary data generated with `v0.7.0-alpha.*` remain deserializable by `v0.7.0`.
Note that key share validation is stricter now ($s, t \ne \pm 1$, Paillier moduli must be positive
odd integers of the exact size). Honestly generated data passes these checks.

However, we **recommend regenerating auxiliary data** after the upgrade. This release fixes a bug
in the $\Pi_\text{prm}$ proof (the Fiat-Shamir challenge contained only 32 random bits instead of
128), which allowed a malicious signer to register maliciously crafted Ring-Pedersen parameters
that honest parties would accept. $\Pi_\text{prm}$ proofs are not persisted, so it is not possible
to tell after the fact whether previously accepted parameters were forged. Regenerating auxiliary
data with `v0.7.0` via `cggmp24::aux_info_gen()` rules this out. Read our
[blog post][vuln-disclosure-2] for the details. The incomplete key share
(`cggmp24::IncompleteKeyShare`) does not need to be regenerated: combine it with the new auxiliary
data via `cggmp24::KeyShare::from_parts` as described in Step 3.

## Step 16: Compile and Test

At this point, your project should compile and work perfectly fine with `cggmp24 v0.7.0`.
Make sure it is the case:

```bash
cargo clean
cargo test
```

If it compiles and all tests pass successfully, then you've completed migration!

[fast-paillier-changelog]: https://github.com/LFDT-Lockness/fast-paillier/blob/m/CHANGELOG.md
<!-- TODO: link to the blog post describing the Π^prm and Π^enc-elg verification issues -->
[vuln-disclosure-2]: TODO
[presig-paper]: https://eprint.iacr.org/2026/2545
