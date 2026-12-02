#![doc = include_str!("../README.md")]
//! CGGMP24 key share refresh
//!
//! This crate implements share refresh from [CGGMP24] Figure 7 without Paillier/Pedersen
//! regeneration. Both non-threshold (`n`-out-of-`n`) and threshold (`t`-out-of-`n`) refresh
//! are supported
//!
//! # Liveness
//!
//! The new share is returned only after every party has acknowledged it. A missing
//! acknowledgement makes the call wait forever, including when a party crashes after round 3.
//! While the call waits, this party keeps its old share, and so does every other party that
//! is still waiting.
//!
//! A timeout is not a joint abort. A party that already has every acknowledgement returns the
//! new share. A party that stops at the deadline returns an error and keeps the old share.
//! Once it has stopped, the others can no longer finish its round, so the split stays.
//!
//! An error after this party has sent its own acknowledgement, including end of stream, does
//! not mean the others kept the old share. Agreeing that every honest party stopped needs
//! another protocol. This crate does not provide one.
//!
//! [CGGMP24]: https://ia.cr/2021/060

#![allow(non_snake_case, clippy::too_many_arguments)]
#![forbid(missing_docs)]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod ack;
mod errors;
/// Non-threshold (`n`-out-of-`n`) key share refresh
pub mod non_threshold;
/// Threshold (`t`-out-of-`n`) key share refresh
pub mod threshold;
mod utils;

/// Protocol progress tracing
pub mod progress {
    #[doc(inline)]
    pub use cggmp24_keygen::progress::{Event, Tracer};
    #[cfg(feature = "std")]
    pub use cggmp24_keygen::progress::{PerfProfiler, PerfReport, Stderr};
}

/// Security level parameters
pub mod security_level {
    #[doc(inline)]
    pub use cggmp24_keygen::security_level::{
        define_security_level, SecurityLevel, SecurityLevel128, SecurityLevel192,
    };
}

use alloc::vec::Vec;

#[doc(inline)]
pub use key_share::{
    CoreKeyShare as IncompleteKeyShare, DirtyCoreKeyShare as DirtyIncompleteKeyShare, DirtyKeyInfo,
    InvalidCoreShare, Validate, VssSetup,
};

use crate::errors::IoError;
use crate::security_level::SecurityLevel;

#[doc(no_inline)]
pub use self::non_threshold::Msg as NonThresholdMsg;
#[doc(no_inline)]
pub use self::threshold::Msg as ThresholdMsg;
pub use cggmp24_keygen::ExecutionId;

/// Message types for the key refresh protocols
pub mod msg {
    /// Messages for non-threshold (`n`-out-of-`n`) key refresh
    pub mod non_threshold {
        pub use crate::non_threshold::{
            Msg, MsgAck, MsgReliabilityCheck, MsgRound1, MsgRound2, MsgRound3Broadcast,
            MsgRound3ReliabilityCheck, MsgRound3Unicast,
        };
    }

    /// Messages for threshold (`t`-out-of-`n`) key refresh
    pub mod threshold {
        pub use crate::threshold::{
            Msg, MsgAck, MsgReliabilityCheck, MsgRound1, MsgRound2, MsgRound3Broadcast,
            MsgRound3ReliabilityCheck, MsgRound3Unicast,
        };
    }
}

/// Output of a key refresh protocol
pub struct KeyRefreshOutput<E: generic_ec::Curve, L: SecurityLevel> {
    /// Refreshed key share
    pub share: IncompleteKeyShare<E>,
    /// Ephemeral session identifier XOR'd from all parties' contributions
    pub rid: L::KappaBytes,
}

/// Key refresh protocol error
#[derive(Debug, displaydoc::Display)]
#[cfg_attr(feature = "std", derive(thiserror::Error))]
#[displaydoc("key refresh protocol failed to complete")]
pub struct KeyRefreshError(#[cfg_attr(feature = "std", source)] Reason);

crate::errors::impl_from! {
    impl From for KeyRefreshError {
        err: ProtocolAborted => KeyRefreshError(Reason::Aborted(err)),
        err: IoError => KeyRefreshError(Reason::IoError(err)),
        err: Bug => KeyRefreshError(Reason::Bug(err)),
        err: InvalidArgs => KeyRefreshError(Reason::InvalidArgs(err)),
        err: Reason => KeyRefreshError(err),
    }
}

#[derive(Debug, displaydoc::Display)]
#[cfg_attr(feature = "std", derive(thiserror::Error))]
enum Reason {
    /// Protocol was maliciously aborted by another party
    #[displaydoc("protocol was aborted by malicious party")]
    Aborted(#[cfg_attr(feature = "std", source)] ProtocolAborted),
    #[displaydoc("i/o error")]
    IoError(#[cfg_attr(feature = "std", source)] IoError),
    /// Bug occurred
    #[displaydoc("bug occurred")]
    Bug(#[cfg_attr(feature = "std", source)] Bug),
    /// Invalid arguments were provided
    #[displaydoc("invalid arguments")]
    InvalidArgs(#[cfg_attr(feature = "std", source)] InvalidArgs),
    /// Threshold key share passed to non-threshold refresh
    #[displaydoc("threshold key share is not supported by non-threshold key refresh")]
    NotThreshold,
    /// Additive key share passed to threshold refresh
    #[displaydoc("additive key share is not supported by threshold key refresh")]
    ExpectedThresholdShare,
}

/// Error indicating that caller supplied invalid arguments
#[derive(Debug, displaydoc::Display)]
#[cfg_attr(feature = "std", derive(thiserror::Error))]
enum InvalidArgs {
    #[displaydoc("party index `i` is out of bounds (must be < n)")]
    PartyIndexOutOfBounds,
}

impl From<ProtocolAborted> for Reason {
    fn from(err: ProtocolAborted) -> Self {
        Reason::Aborted(err)
    }
}

/// Error indicating that protocol was aborted by malicious party
#[derive(Debug, displaydoc::Display)]
#[cfg_attr(feature = "std", derive(thiserror::Error))]
enum ProtocolAborted {
    #[displaydoc("party decommitment doesn't match commitment: {0:?}")]
    InvalidDecommitment(Vec<utils::AbortBlame>),
    #[displaydoc("party provided invalid masked share: {0:?}")]
    InvalidMaskedShare(Vec<utils::AbortBlame>),
    #[displaydoc("party provided invalid schnorr proof: {0:?}")]
    InvalidSchnorrProof(Vec<utils::AbortBlame>),
    #[displaydoc("round1 wasn't reliable")]
    Round1NotReliable(Vec<utils::AbortBlame>),
    #[displaydoc("round3 wasn't reliable")]
    Round3NotReliable(Vec<utils::AbortBlame>),
}

#[derive(Debug, displaydoc::Display)]
#[cfg_attr(feature = "std", derive(thiserror::Error))]
enum Bug {
    #[displaydoc("resulting key share is not valid")]
    Invalid(#[cfg_attr(feature = "std", source)] InvalidCoreShare),
    #[displaydoc("unexpected zero value")]
    ZeroSecret,
    #[displaydoc("unexpected zero public share")]
    ZeroPublic,
    #[displaydoc("min_signers underflowed")]
    MinSignersUnderflow,
}

macro_rules! make_factory {
    ($function:ident, $variant:ident) => {
        fn $function(parties: Vec<utils::AbortBlame>) -> Self {
            Self::$variant(parties)
        }
    };
}

impl ProtocolAborted {
    make_factory!(invalid_decommitment, InvalidDecommitment);
    make_factory!(invalid_masked_share, InvalidMaskedShare);
    make_factory!(invalid_schnorr_proof, InvalidSchnorrProof);
    make_factory!(round1_not_reliable, Round1NotReliable);
    make_factory!(round3_not_reliable, Round3NotReliable);
}
