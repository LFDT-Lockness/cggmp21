//! Threshold and non-threshold CGGMP24 DKG
//!
//! This crate provides an implementation of UC-secure DKG protocol taken from [CGGMP24] paper. Implementation is
//! fully `#![no_std]` compatible and WASM-friendly.
//!
//! [CGGMP24]: https://ia.cr/2021/060

#![allow(non_snake_case, clippy::too_many_arguments)]
#![forbid(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod progress;
pub mod suite;

/// Non-threshold DKG specific types
mod non_threshold;
/// Threshold DKG specific types
mod threshold;

mod errors;
mod execution_id;
mod utils;

use alloc::vec::Vec;

use rand_core::{CryptoRng, RngCore};
use round_based::{Mpc, MsgId, PartyIndex};

#[doc(inline)]
pub use key_share;

use crate::{
    errors::IoError,
    key_share::{CoreKeyShare, InvalidCoreShare},
    progress::Tracer,
};

pub use self::execution_id::ExecutionId;
#[doc(no_inline)]
pub use self::msg::{non_threshold::Msg as NonThresholdMsg, threshold::Msg as ThresholdMsg};
pub use self::suite::Suite;

#[doc = include_str!("../docs/mpc_message.md")]
pub mod msg {
    /// Messages types related to non threshold DKG protocol
    pub mod non_threshold {
        pub use crate::non_threshold::{Msg, MsgReliabilityCheck, MsgRound1, MsgRound2, MsgRound3};
    }
    /// Messages types related to threshold DKG protocol
    pub mod threshold {
        pub use crate::threshold::{
            Msg, MsgReliabilityCheck, MsgRound1, MsgRound2Broad, MsgRound2Uni, MsgRound3,
        };
    }
}

/// Key generation entry point. You can call [`set_threshold`] to make it into a
/// threshold DKG
///
/// [`set_threshold`]: GenericKeygenBuilder::set_threshold
pub type KeygenBuilder<'a, S> = GenericKeygenBuilder<'a, S, NonThreshold>;

/// Threshold keygen builder
pub type ThresholdKeygenBuilder<'a, S> = GenericKeygenBuilder<'a, S, WithThreshold>;

/// Key generation entry point with choice for threshold or non-threshold
/// variant
pub struct GenericKeygenBuilder<'a, S: Suite, M> {
    i: u16,
    n: u16,
    reliable_broadcast_enforced: bool,
    optional_t: M,
    execution_id: ExecutionId<'a>,
    tracer: Option<&'a mut dyn Tracer>,
    #[cfg(feature = "hd-wallet")]
    hd_enabled: bool,
    _params: core::marker::PhantomData<S>,
}

/// Indicates non-threshold DKG
pub struct NonThreshold;
/// Indicates threshold DKG
pub struct WithThreshold(u16);

impl<'a, S> GenericKeygenBuilder<'a, S, NonThreshold>
where
    S: Suite,
{
    /// Constructs [KeygenBuilder]
    ///
    /// Takes local party index $i$ and number of parties $n$
    pub fn new(eid: ExecutionId<'a>, i: u16, n: u16) -> Self {
        Self {
            i,
            n,
            optional_t: NonThreshold,
            reliable_broadcast_enforced: true,
            execution_id: eid,
            tracer: None,
            #[cfg(feature = "hd-wallet")]
            hd_enabled: true,
            _params: core::marker::PhantomData,
        }
    }
}

impl<'a, S, M> GenericKeygenBuilder<'a, S, M>
where
    S: Suite,
{
    /// Specifies to generate key shares for a threshold scheme
    pub fn set_threshold(self, t: u16) -> GenericKeygenBuilder<'a, S, WithThreshold> {
        GenericKeygenBuilder {
            i: self.i,
            n: self.n,
            optional_t: WithThreshold(t),
            reliable_broadcast_enforced: self.reliable_broadcast_enforced,
            execution_id: self.execution_id,
            tracer: self.tracer,
            #[cfg(feature = "hd-wallet")]
            hd_enabled: self.hd_enabled,
            _params: core::marker::PhantomData,
        }
    }

    /// Sets a tracer that tracks progress of protocol execution
    pub fn set_progress_tracer(mut self, tracer: &'a mut dyn Tracer) -> Self {
        self.tracer = Some(tracer);
        self
    }

    #[doc = include_str!("../docs/enforce_reliable_broadcast.md")]
    pub fn enforce_reliable_broadcast(self, enforce: bool) -> Self {
        Self {
            reliable_broadcast_enforced: enforce,
            ..self
        }
    }

    /// Specifies whether HD derivation is enabled for a key
    ///
    /// Defaults to `true` even if `S` does not support HD derivation: for such ciphersuites, the
    /// chain code will be generated, but it will be impossible to specify derivation path in the
    /// signing. This behavior is intentional: HD derivation could be added to the ciphersuite in
    /// the future, but generating chain code and updating existing key shares is challenging in
    /// practice.
    #[cfg(feature = "hd-wallet")]
    pub fn hd_wallet(mut self, v: bool) -> Self {
        self.hd_enabled = v;
        self
    }
}

impl<'a, S> GenericKeygenBuilder<'a, S, NonThreshold>
where
    S: Suite,
{
    /// Starts key generation
    pub async fn start<R, M>(
        self,
        rng: &mut R,
        party: M,
    ) -> Result<CoreKeyShare<S::Curve>, KeygenError>
    where
        R: RngCore + CryptoRng,
        M: Mpc<ProtocolMessage = non_threshold::Msg<S>>,
    {
        non_threshold::run_keygen(
            self.tracer,
            self.i,
            self.n,
            self.reliable_broadcast_enforced,
            self.execution_id,
            rng,
            party,
            #[cfg(feature = "hd-wallet")]
            self.hd_enabled,
        )
        .await
    }

    /// Returns a state machine that can be used to carry out the key generation protocol
    ///
    /// See [`round_based::state_machine`] for details on how that can be done.
    #[cfg(feature = "state-machine")]
    pub fn into_state_machine<R>(
        self,
        rng: &'a mut R,
    ) -> impl round_based::state_machine::StateMachine<
        Output = Result<CoreKeyShare<S::Curve>, KeygenError>,
        Msg = non_threshold::Msg<S>,
    > + 'a
    where
        R: RngCore + CryptoRng,
    {
        round_based::state_machine::wrap_protocol(|party| self.start(rng, party))
    }
}

impl<'a, S> GenericKeygenBuilder<'a, S, WithThreshold>
where
    S: Suite,
{
    /// Starts threshold key generation
    pub async fn start<R, M>(
        self,
        rng: &mut R,
        party: M,
    ) -> Result<CoreKeyShare<S::Curve>, KeygenError>
    where
        R: RngCore + CryptoRng,
        M: Mpc<ProtocolMessage = threshold::Msg<S>>,
    {
        threshold::run_threshold_keygen(
            self.tracer,
            self.i,
            self.optional_t.0,
            self.n,
            self.reliable_broadcast_enforced,
            self.execution_id,
            rng,
            party,
            #[cfg(feature = "hd-wallet")]
            self.hd_enabled,
        )
        .await
    }

    /// Returns a state machine that can be used to carry out the key generation protocol
    ///
    /// See [`round_based::state_machine`] for details on how that can be done.
    #[cfg(feature = "state-machine")]
    pub fn into_state_machine<R>(
        self,
        rng: &'a mut R,
    ) -> impl round_based::state_machine::StateMachine<
        Output = Result<CoreKeyShare<S::Curve>, KeygenError>,
        Msg = threshold::Msg<S>,
    > + 'a
    where
        R: RngCore + CryptoRng,
    {
        round_based::state_machine::wrap_protocol(|party| self.start(rng, party))
    }
}

/// Keygen protocol error
#[derive(Debug, displaydoc::Display)]
#[cfg_attr(feature = "std", derive(thiserror::Error))]
#[displaydoc("keygen protocol is failed to complete")]
pub struct KeygenError(#[cfg_attr(feature = "std", source)] alloc::boxed::Box<Reason>);

crate::errors::impl_from! {
    impl From for KeygenError {
        err: KeygenAborted => KeygenError(alloc::boxed::Box::new(Reason::Aborted(err))),
        err: IoError => KeygenError(alloc::boxed::Box::new(Reason::IoError(err))),
        err: Bug => KeygenError(alloc::boxed::Box::new(Reason::Bug(err))),
        err: InvalidInput => KeygenError(alloc::boxed::Box::new(Reason::InvalidInput(err))),
    }
}

#[derive(Debug, displaydoc::Display)]
#[cfg_attr(feature = "std", derive(thiserror::Error))]
enum Reason {
    /// Protocol was maliciously aborted by another party
    #[displaydoc("protocol was aborted by malicious party")]
    Aborted(#[cfg_attr(feature = "std", source)] KeygenAborted),
    #[displaydoc("i/o error")]
    IoError(#[cfg_attr(feature = "std", source)] IoError),
    /// Bug occurred
    #[displaydoc("bug occurred: {0}")]
    Bug(Bug),
    #[displaydoc("invalid input")]
    InvalidInput(#[cfg_attr(feature = "std", source)] InvalidInput),
}

impl From<KeygenAborted> for Reason {
    fn from(err: KeygenAborted) -> Self {
        Reason::Aborted(err)
    }
}

/// Error indicating that protocol was aborted by malicious party
///
/// It _can be_ cryptographically proven, but we do not support it yet.
#[derive(Debug, displaydoc::Display)]
#[cfg_attr(feature = "std", derive(thiserror::Error))]
enum KeygenAborted {
    #[displaydoc("party decommitment doesn't match commitment: {0:?}")]
    InvalidDecommitment(Vec<utils::AbortBlame>),
    #[displaydoc("party provided invalid schnorr proof: {0:?}")]
    InvalidSchnorrProof(Vec<utils::AbortBlame>),
    #[displaydoc("party secret share is not consistent: {parties:?}")]
    FeldmanVerificationFailed { parties: Vec<u16> },
    #[displaydoc("party data size is not suitable for threshold parameters: {parties:?}")]
    InvalidDataSize { parties: Vec<u16> },
    #[displaydoc("round1 wasn't reliable")]
    Round1NotReliable(Vec<(PartyIndex, MsgId)>),
    #[cfg(feature = "hd-wallet")]
    #[displaydoc("party did not generate chain code: {0:?}")]
    MissingChainCode(Vec<utils::AbortBlame>),
}

#[derive(Debug, displaydoc::Display)]
#[cfg_attr(feature = "std", derive(thiserror::Error))]
enum Bug {
    #[displaydoc("resulting key share is not valid")]
    InvalidKeyShare(#[cfg_attr(feature = "std", source)] InvalidCoreShare),
    #[displaydoc("unexpected zero value")]
    NonZeroScalar,
    #[cfg(feature = "hd-wallet")]
    #[displaydoc("chain code is missing although we checked that it should be present")]
    NoChainCode,
    #[displaydoc("key share of one of the signers is zero - probability of that is negligible")]
    ZeroShare,
    #[displaydoc("shared public key is zero - probability of that is negligible")]
    ZeroPk,
}

#[derive(Debug, displaydoc::Display)]
#[cfg_attr(feature = "std", derive(thiserror::Error))]
enum InvalidInput {
    #[displaydoc("too few parties n={n}, at least 2 parties are required")]
    TooFewParties { n: u16 },
    #[displaydoc("own index is out of bounds: i={i}, n={n}; it must be that i < n")]
    OwnIndex { i: u16, n: u16 },
    #[displaydoc(
        "invalid threshold t={t} for number of parties n={n}; it must be that 2 <= t <= n"
    )]
    InvalidThreshold { t: u16, n: u16 },
}

/// Distributed key generation protocol
///
/// Takes globally unique execution id `eid` (all parties must have the same `eid` for this protocol
/// execution), index of the party `i` and number of parties `n`.
///
/// Accepts a generic `S`, a Cipher[`Suite`] that determines which type of key will be generated
/// (e.g. of which curve), and what cryptographic parameters to use in the protocol.
///
/// We provide a bunch of suites out-of-box: [Secp256k1](suite::Secp256k1) (produces
/// Bitcoin-compatible signatures), [Stark](suite::Stark) (produces Starknet-compatible signatures),
/// and others. See [suite] module for more.
pub fn keygen<S: Suite>(eid: ExecutionId, i: u16, n: u16) -> KeygenBuilder<S> {
    KeygenBuilder::new(eid, i, n)
}
