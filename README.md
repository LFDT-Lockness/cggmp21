<!-- cargo-rdme start -->

![License](https://img.shields.io/crates/l/cggmp24.svg)
[![Docs](https://docs.rs/cggmp24/badge.svg)](https://docs.rs/cggmp24)
[![Crates io](https://img.shields.io/crates/v/cggmp24.svg)](https://crates.io/crates/cggmp24)
[![Discord](https://img.shields.io/discord/905194001349627914?logo=discord&logoColor=ffffff&label=Discord)][in Discord]
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/LFDT-Lockness/cggmp21/badge)](https://scorecard.dev/viewer/?uri=github.com/LFDT-Lockness/cggmp21)

# Threshold ECDSA based on [CGGMP24] paper

<!-- TOC STARTS -->

- [Running the protocol](#running-the-protocol)
  * [Supported ECDSA schemes](#supported-ecdsa-schemes)
  * [Networking](#networking)
    + [Signer indices](#signer-indices)
  * [Execution ID](#execution-id)
  * [Auxiliary info generation](#auxiliary-info-generation)
    + [On reusability of the auxiliary data](#on-reusability-of-the-auxiliary-data)
  * [Distributed Key Generation (DKG)](#distributed-key-generation-dkg)
  * [Signing](#signing)
- [Sync API](#sync-api)
- [HD wallets support](#hd-wallets-support)
- [SPOF code: Key Import and Export](#spof-code-key-import-and-export)
- [Big integer implementation](#big-integer-implementation)
- [no\_std compatability](#no_std-compatability)
- [Differences between the implementation and CGGMP24](#differences-between-the-implementation-and-cggmp24)
- [Timing attacks](#timing-attacks)
- [Join us in Discord!](#join-us-in-discord)

<!-- TOC ENDS -->

[CGGMP24] is a state-of-art ECDSA TSS protocol that supports 1-round signing (requires 3 preprocessing rounds),
identifiable abort, and a key refresh protocol.

This crate implements:
* Threshold (i.e., t-out-of-n) and non-threshold (i.e., n-out-of-n) key generation
* (3+1)-round general threshold and non-threshold signing
* Auxiliary info generation protocol
* HD-wallets support \
  Requires `hd-wallet` feature

A self-contained description of the protocols we implemented is available [here][the spec].

We also provide auxiliary tools like:
* Secret key reconstruction (exporting key from TSS)
* Trusted dealer (importing key into TSS)

This crate **does not** (currently) support:
* Key refresh for both threshold (i.e., t-out-of-n) and non-threshold (i.e., n-out-of-n) keys
* Identifiable abort

Our implementation has been audited by Kudelski. Report can be found [here][report].

> About notion of threshold and non-threshold keys: originally, the CGGMP24 paper does not specify
protocols for threshold t-out-of-n keys with arbitrary `t`, and only works with non-threshold
n-out-of-n keys. We have added support for arbitrary threshold $2 \le t \le n$, however, we made
it possible to opt out thresholdness so original CGGMP24 protocol can be carried out if needed.

## Running the protocol

### Supported ECDSA schemes
Many variations of ECDSA schemes exist. Our implementation is generic enough to support most of them.
We provide several ciphersuites out-of-box that can be used to craft different flavors of signatures.

| Ciphersuite | Feature | ECDSA Scheme |
|-------------|---------|--------------|
| `Secp256k1` | `suite-secp256k1` | The one used by Bitcoin, Ethereum and many other blockchains. Supports [bip32] non-hardened HD derivation. |
| `Secp256r1` | `suite-secp256r1` | ECDSA-P256-SHA2-256. Supports [slip10] non-hardened HD derivation. |
| `Secp384r1` | `suite-secp384r1` | ECDSA-P384-SHA2-384 |
| `Stark`         | `suite-stark`     | The one used in Starknet. Supports custom non-hardened HD derivation method. |

Library is not limited to the schemes above. You can define your own ciphersuite by using
`define_ciphersuite` macro that will produce ECDSA signatures compatible with the scheme of
your choice. See `suite` module for more details.

### Networking
The most essential part of running an interactive protocol is to define how parties can communicate with
each other. Our `cggmp24` library is agnostic to the network layer and only requires you to provide two
things: a stream of incoming messages and a sink for outgoing messages, i.e.:

```rust
let incoming: impl Stream<Item = Result<Incoming<Msg>>>;
let outgoing: impl Sink<Outgoing<Msg>>;
```

where:
* `Msg` is a protocol message (e.g., `signing::msg::Msg`)
* `round_based::Incoming` and `round_based::Outgoing` wrap `Msg` and provide additional data (e.g., sender/recipient)
* `futures::Stream` and `futures::Sink` are well-known async primitives.

Once you have that, you can construct an `MpcParty`:


```rust
let delivery = (incoming, outgoing);
let party = round_based::MpcParty::connected(delivery);
```

The concrete networking implementation to use will depend heavily on the specific application.
Some applications may use libp2p; others may prefer having a central delivery server or a database
(like Redis or Postgres); some specific applications may want to communicate over a public
blockchain, and so on.

Whatever networking implementation you use, keep in mind that:

* All messages must be authenticated \
  Whenever one party receives a message from another, the receiver should cryptographically
  verify that the message comes from the claimed sender.
* All p2p messages must be encrypted \
  Only the designated recipient should be able to read the message

To avoid Denial-of-Service attacks, the network layer **must** limit incoming messages sizes
to reasonable bounds. "Reasonable bounds" depend on your application, network stack, messages
serialization format, etc. We suggest to run protocol multiple times in your environment, observe
sizes of messages, and choose reasonable limits. Protocol produces messages of more or less the
same size for the same ciphersuite and number of participants in the protocol.

Note that protocol implementation does already enforce limits on sizes of untrusted inputs that
come from untrusted parties: for instance, if we detect that an integer of Zero-Knowledge proof
is bigger than what honest party could have produced, the message will be rejected early before
engaging in any possibly computationally-exhaustive proof verification. However, this is not
sufficient to rule out DoS attacks from large messages: if malicious party can send TBs of data
without hitting any limit, that would easily overflow available RAM of the honest participant and
cause DoS.

#### Signer indices
Our library uses indices to uniquely refer to particular signers sharing a key. Each index `i`
is an unsigned integer `u16` with $0 \le i < n$ where `n` is the total number of parties.

All signers should have the same view about each others' indices. For instance, if Signer A
holds index 2, then all other signers must agree that i=2 corresponds to Signer A.

Assuming some sort of PKI (which would anyway likely be used to ensure secure communication,
as described above), each signer has a public key that uniquely identifies that signer.
It is then possible to assign unique indices to the signers by lexicographically sorting the
signers' public keys, and letting the index of a signer be the position of that signer's public
key in the sorted list.

### Execution ID
Execution of our protocols requires all participants to agree on unique execution ID (aka
session identifier) that is assumed never to repeat. This string provides context separation
between different executions of the protocol to ensure that an adversary cannot replay messages
from one execution to another.

Once signers can talk to each other and share an execution ID, they're ready to do MPC!

### Auxiliary info generation
In the usual flow, signers run a protocol for auxiliary-data generation before running distributed
key generation. This protocol sets up certain parameters (in particular, Paillier moduli
for each of the signers) that will be used during the signing protocols. This protocol can be
run as follows:

```rust
use cggmp24::suite::SecurityLevel128;

// Prime generation can take a while
let pregenerated_primes = cggmp24::PregeneratedPrimes::<SecurityLevel128>::generate(&mut OsRng);

let eid = cggmp24::ExecutionId::new(b"execution id, unique per protocol execution");
let i = /* signer index, same as at keygen */;
let n = /* number of signers */;

let aux_info = cggmp24::aux_info_gen::<SecurityLevel128>(eid, i, n, pregenerated_primes)
    .start(&mut OsRng, party)
    .await?;
```

The auxiliary-data generation protocol is computationally heavy as it requires the generation
of safe primes and involves several zero-knowledge (ZK) proofs.

The protocol takes target security level as generic parameter (in this
example, `SecurityLevel128`. It needs to match
`Suite::SecurityLevel` of the ciphersuite that will
be used afterwards. For instance, 128-bits security level will work with `suite::Secp256k1`
and `suite::Stark`. However, `suite::Secp384r1` requires
`SecurityLevel192`. Note that inappropriate security level cannot be
provided to the wrong ciphersuite: the program will not compile.

#### On reusability of the auxiliary data
The CGGMP24 paper assumes that new auxiliary data is generated for each secret key that is shared.
However, examination of the proof shows that this is not necessary, and a fixed group of signers
can use the same auxiliary data for the secure sharing/usage of multiple keys.

### Distributed Key Generation (DKG)
The DKG protocol involves all signers who will co-share a key. All signers need to agree on
some basic parameters including the participants' indices, the execution ID, and the
threshold value `t`. The protocol can be executed as:

```rust
use cggmp24::suite::Secp256k1;

let eid = cggmp24::ExecutionId::new(b"execution id, unique per protocol execution");
let i = /* signer index (0 <= i < n) */;
let n = /* number of signers taking part in key generation */;
let t = /* threshold */;

let incomplete_key_share = cggmp24::keygen::<Secp256k1>(eid, i, n)
    .set_threshold(t)
    .start(&mut OsRng, party)
    .await?;
```

The above produces an `IncompleteKeyShare`. An incomplete key share can be saved on disk by serializing using
[`serde` crate][serde], or manually, as all its fields are public. Treat this material appropriately as it
contains sensitive information.

Assuming auxiliary-data generation has already been done (see above), you can "complete" the
key share using:

```rust
use cggmp24::suite::Secp256k1;
let key_share = cggmp24::KeyShare::<Secp256k1>::from_parts((incomplete_key_share, aux_info))?;
```

### Signing
Once signers have a set of "completed" key shares, they can sign or generate presignatures.
In either case, exactly the threshold number (i.e., t) of signers must take part in the protocol.
As in the DKG protocol, each signer needs to be assigned a unique index, now in the range from 0
to t-1. But the signers also need to know which index each signer occupied at the time of keygen.

In the example below, we do a full signing:
```rust
let eid = cggmp24::ExecutionId::new(b"execution id, unique per protocol execution");

let i = /* signer index (0 <= i < min_signers) */;
let parties_indexes_at_keygen: [u16; MIN_SIGNERS] =
    /* parties_indexes_at_keygen[i] is the index the i-th party had at keygen */;
let key_share = /* completed key share */;

let data_to_sign = cggmp24::DataToSign::digest(b"data to be signed");

let signature = cggmp24::signing(eid, i, &parties_indexes_at_keygen, &key_share)
    .sign(&mut OsRng, party, &data_to_sign)
    .await?;
```

Alternatively, you can generate a presignature and later use it to sign:
1. Use `SigningBuilder::generate_presignature` to run the presignature generation protocol
2. Later, when a signing request is received, each signer issues a partial signature using
   `Presignature::issue_partial_signature`
3. A threshold number of partial signatures can be combined using `PartialSignature::combine` to
   obtain a full signature

**Never reuse presignatures!** If you use the same presignature to sign two different messages,
the private key may be leaked.

## Sync API
Every protocol is defined as async function. If you need to run a protocol in non-async environment,
library provides a wrapper that allows you to execute protocol using sync API only.

To use it, you need to enable `state-machine` feature. Then, for every protocol definition, you can
find a companion function that returns `StateMachine`
which can be used to carry out the protocol. For instance, if you do presignature generation, use
`signing::SigningBuilder::generate_presignature_sync`.

## HD wallets support
Library supports non-hardened deterministic key derivation depending on the ciphersuite:
[bip32] for [suite::Secp256k1], [slip10] for [suite::Secp256r1], etc. It allows signers to
generate a master key once, and then use it to instantaneously derive as many child keys as
needed. Child key derivation takes place within signing protocol practically at no cost.

In order to use HD wallets, `hd-wallet` feature must be enabled. Then, a master key needs to be
generated by running a regular key generation protocol with `hd_wallet`
set to `true`.

When master key is generated, you can issue a signature for child key by setting
derivation path in the signing.

## SPOF code: Key Import and Export
CGGMP24 protocol is designed to avoid Single Point of Failure by guaranteeing that attacker would
need to compromise threshold amount of nodes to obtain a secret key. However, some use-cases may
require you to create a SPOF, for instance, importing an existing key into TSS and exporting key
from TSS.

Such use-cases contradict to nature of MPC so we don't include those primitives by default.
However, you may opt for them by enabling `spof` feature, then you can use `trusted_dealer`
for key import and `key_share::reconstruct_secret_key` for key export.

## Big integer implementation

This protocol relies heavily on big integer arithmetic, and provides a
choice between two backends: rug and num-bigint.

- To use rug, select the feature `backend-rug`. This backend is faster, in
some applications by several times, but requires an LGPL dependency
- To use num-bigint, select the feature `backend-num-bigint` (selected as
**default** feature)

## no\_std compatability

Every crate in this project is compatible with no\_std, provided that
`num-bigint` backend is chosen. The presence of `alloc` is still required. This
means that `cggmp24` and `cggmp24-keygen` can be run on a
`wasm32-unknown-unknown` platform.

To compile the crates for `no_std`, you need to disable the default feature
"std" and instead enable `no_std` for some crates. The dependencies in your
cargo file should look like this:

```toml
cggmp24 = { version = "0.7", default-features = false, features = ["no_std", "backend-num-bigint"] }
cggmp24-keygen = { version = "0.7", default-features = false }
key-share = { version = "0.7", default-features = false }
```

## Differences between the implementation and CGGMP24
[CGGMP24] only defines a non-threshold protocol. To support general thresholds,
we defined our own CGGMP24-like key generation and threshold signing
protocols. However, we keep both
threshold and non-threshold versions of the protocols in the crate, so if you opt for the non-threshold
protocol, you will be running the original protocol defined in the paper.

There are other (small) differences in the implementation compared to the original paper (mostly typo fixes);
they are all documented in [the spec].

[CGGMP24]: https://ia.cr/2021/060
[the spec]: https://lfdt-lockness.github.io/cggmp21/cggmp24-spec.pdf
[security guidelines]: #security-guidelines
[slip10]: https://github.com/satoshilabs/slips/blob/master/slip-0010.md
[bip32]: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki
[report]: https://github.com/LFDT-Lockness/cggmp21/blob/m/docs/audit_report.pdf
[serde]: https://serde.rs/

## Timing attacks
Timing attacks are type of side-channel attacks that leak sensitive information through duration of
execution. We consider timing attacks out of scope as they are nearly impossible to perform for such
complicated protocol as CGGMP24 and impossible to do in our specific deployment. Thus, we intentionally
don't do constant-time operations which gives us a significant performance boost.

## Join us in Discord!
Feel free to reach out to us [in Discord]!

[in Discord]: https://discord.com/invite/hyperledger

<!-- cargo-rdme end -->
