//! Ciphersuites for CGGMP DKG protocol
//!
//! Ciphersuites are suites of cryptographic primitives (such as hashing, security parameters, etc.)
//! that are known to be secure and work well together.
//!
//! We provide a ciphersuite per each supported curve: [Secp256k1], [Secp256r1], [Stark],
//! [Secp384r1].
//!
//! You can create a custom ciphersuite via [define_ciphersuite] macro, but care must be taken:
//! inconsistent ciphersuite might silently break security of the protocol. Be sure that you
//! properly analyzed the CGGMP paper and you understand implications of your choices.

use core::{fmt::Debug, hash::Hash};

/// Ciphersuites for CGGMP DKG protocol
///
/// You should not implement this trait manually. Use [define_ciphersuite] macro instead.
pub trait Suite: Clone + Copy + Sync + Send + Debug + Eq + Ord + Hash + Default + 'static {
    /// Curve
    type Curve: generic_ec::Curve;
    /// Hash algorithm
    type Digest: digest::Digest + DigestUnpin + Clone + 'static;
    /// Security level
    type SecurityLevel: SecurityLevel;
}

/// [`digest::Digest`] whose output is Unpin
pub trait DigestUnpin:
    digest::Digest
    + digest::OutputSizeUser<OutputSize: digest::generic_array::ArrayLength<u8, ArrayType: Unpin>>
{
}
impl<D> DigestUnpin for D
where
    D: digest::Digest,
    <<D as digest::OutputSizeUser>::OutputSize as digest::generic_array::ArrayLength<u8>>::ArrayType: Unpin,
{
}

/// Ciphersuite that supports HD derivation
#[cfg(feature = "hd-wallet")]
pub trait SupportsHd: Suite {
    /// HD derivation algorithm to be used
    type Hd: hd_wallet::HdWallet<<Self as Suite>::Curve>;
}

/// Defines ciphersuite for CGGMP24 DKG protocol
///
/// Care must be taken with custom ciphersuite: inconsistent choices might silently break security
/// of the protocol. Be sure that you properly analyzed the CGGMP paper and you understand
/// implications of your choices.
///
/// ## Example
/// ```rust,no_run
/// #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
/// struct Secp256k1;
/// cggmp24_keygen::suite::define_ciphersuite!(Secp256k1 {
///     curve: generic_ec::curves::Secp256k1,
///     digest: sha2::Sha256,
///     security_level: cggmp24_keygen::suite::SecurityLevel128,
///     hd: hd_wallet::Slip10,
/// });
/// ```
#[macro_export]
macro_rules! define_ciphersuite {
    ($struct_name:ident {
        curve: $curve:path,
        digest: $digest:path,
        security_level: $security_level:path,
        $(hd: $hd:path,)?
    }) => {
        impl $crate::suite::Suite for $struct_name {
            type Curve = $curve;
            type Digest = $digest;
            type SecurityLevel = $security_level;
        }

        $(
            $crate::suite::_internal::__ciphersuite_hd!($struct_name{
                hd: $hd
            });
        )?
    };
}
#[doc(inline)]
pub use define_ciphersuite;

/// Ciphersuite for [`generic_ec::curves::Secp256k1`] curve that produces Bitcoin-compatible signatures
///
/// HD derivation follows [BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
#[cfg(feature = "suite-secp256k1")]
pub struct Secp256k1;
#[cfg(feature = "suite-secp256k1")]
define_ciphersuite!(Secp256k1 {
    curve: generic_ec::curves::Secp256k1,
    digest: sha2::Sha256,
    security_level: SecurityLevel128,
    hd: hd_wallet::Slip10,
});
/// Ciphersuite for [`generic_ec::curves::Secp256r1`] curve
///
/// HD derivation follows [SLIP10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
#[cfg(feature = "suite-secp256r1")]
pub struct Secp256r1;
#[cfg(feature = "suite-secp256r1")]
define_ciphersuite!(Secp256r1 {
    curve: generic_ec::curves::Secp256r1,
    digest: sha2::Sha256,
    security_level: SecurityLevel128,
    hd: hd_wallet::Slip10,
});
/// Ciphersuite for [`generic_ec::curves::Secp384r1`] curve
///
/// HD derivation is not supported.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
#[cfg(feature = "suite-secp384r1")]
pub struct Secp384r1;
#[cfg(feature = "suite-secp384r1")]
define_ciphersuite!(Secp384r1 {
    curve: generic_ec::curves::Secp384r1,
    digest: sha2::Sha384,
    security_level: SecurityLevel192,
});
/// Ciphersuite for [`generic_ec::curves::Secp521r1`] curve
///
/// HD derivation is not supported.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
#[cfg(feature = "suite-secp521r1")]
pub struct Secp521r1;
#[cfg(feature = "suite-secp521r1")]
define_ciphersuite!(Secp521r1 {
    curve: generic_ec::curves::Secp521r1,
    digest: sha2::Sha512,
    security_level: SecurityLevel256,
});
/// Ciphersuite for [`generic_ec::curves::Stark`] curve that produces Starknet-compatible signatures
///
/// Custom HD derivation algorithm is provided, but it does not follow any existing standard.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
#[cfg(feature = "suite-stark")]
pub struct Stark;
#[cfg(feature = "suite-stark")]
define_ciphersuite!(Stark {
    curve: generic_ec::curves::Stark,
    digest: sha2::Sha256,
    security_level: SecurityLevel128,
    hd: hd_wallet::Stark,
});

/// Ciphersuite for [`generic_ec::curves::Ed25519`] curve
///
/// This ciphersuite can only be used to distributedly generate keys on edwards curve, but
/// it cannot be used to run CGGMP24 signing protocol to produce ECDSA signatures.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
#[cfg(feature = "suite-ed25519")]
pub struct Ed25519;
#[cfg(feature = "suite-ed25519")]
define_ciphersuite!(Ed25519 {
    curve: generic_ec::curves::Ed25519,
    digest: sha2::Sha256,
    security_level: SecurityLevel128,
    hd: hd_wallet::Edwards,
});

/// Security level of the DKG protocol
///
/// You should not implement this trait manually. Use [define_security_level] macro instead.
pub trait SecurityLevel: Clone + Sync + Send + 'static {
    /// $\kappa$ bits
    const KAPPA_BITS: u32;
    /// $\kappa/8$ bytes
    const KAPPA_BYTES: usize;

    /// Byte array of [KAPPA_BYTES](Self::KAPPA_BYTES) bytes
    type KappaBytes: AsRef<[u8]>
        + AsMut<[u8]>
        + Default
        + Clone
        + hex::FromHex<Error = hex::FromHexError>
        + Send
        + Sync
        + Unpin
        + 'static;
}

/// Internal module that powers `define_security_level` macro
#[doc(hidden)]
pub mod _internal {
    pub use digest;

    use hex::FromHex;

    #[derive(Clone)]
    pub struct KappaBytes<const N: usize>([u8; N]);

    impl<const N: usize> AsRef<[u8]> for KappaBytes<N> {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }

    impl<const N: usize> AsMut<[u8]> for KappaBytes<N> {
        fn as_mut(&mut self) -> &mut [u8] {
            &mut self.0
        }
    }

    impl<const N: usize> Default for KappaBytes<N> {
        fn default() -> Self {
            Self([0u8; N])
        }
    }

    impl<const N: usize> FromHex for KappaBytes<N>
    where
        [u8; N]: FromHex,
    {
        type Error = <[u8; N] as FromHex>::Error;
        fn from_hex<T: AsRef<[u8]>>(hex: T) -> Result<Self, Self::Error> {
            FromHex::from_hex(hex).map(Self)
        }
    }

    #[cfg(feature = "hd-wallet")]
    #[doc(hidden)]
    #[macro_export]
    macro_rules! __ciphersuite_hd {
        ($struct_name:ident { hd: $hd: path }) => {
            impl $crate::suite::SupportsHd for $struct_name {
                type Hd = $hd;
            }
        };
    }
    #[cfg(not(feature = "hd-wallet"))]
    #[doc(hidden)]
    #[macro_export]
    macro_rules! __ciphersuite_hd {
        ($struct_name:ident { hd: $hd: path }) => {
            // Produce nothing when HD is disabled
        };
    }

    pub use __ciphersuite_hd;
}

/// Defines security level of CGGMP24 DKG protocol
///
/// ## Example
///
/// This code defines security level corresponding to $\kappa=1024$ (note: choice of parameters is random,
/// it does not correspond to meaningful security level):
/// ```rust
/// use cggmp24_keygen::suite::define_security_level;
///
/// #[derive(Clone)]
/// pub struct MyLevel;
/// define_security_level!(MyLevel{
///     kappa_bits: 1024,
/// });
/// ```
#[macro_export]
macro_rules! define_security_level {
    ($struct_name:ident {
        kappa_bits: $k:expr$(,)?
    }) => {
        impl $crate::suite::SecurityLevel for $struct_name {
            const KAPPA_BITS: u32 = $k;
            const KAPPA_BYTES: usize = $k / 8;
            type KappaBytes = $crate::suite::_internal::KappaBytes<{ $k / 8 }>;
        }
    };
}

#[doc(inline)]
pub use define_security_level;

/// 128-bits security level
#[derive(Clone)]
pub struct SecurityLevel128;
define_security_level!(SecurityLevel128 { kappa_bits: 256 });

/// 192-bits security level
#[derive(Clone)]
pub struct SecurityLevel192;
define_security_level!(SecurityLevel192 { kappa_bits: 48 * 8 });

/// 256-bits security level
#[derive(Clone)]
pub struct SecurityLevel256;
define_security_level!(SecurityLevel256 { kappa_bits: 512 });

/// Alias to [kappa bytes](SecurityLevel::KappaBytes) associated type stored within security level
/// of the [`Suite`]
pub type KappaBytes<S> = <<S as Suite>::SecurityLevel as SecurityLevel>::KappaBytes;
