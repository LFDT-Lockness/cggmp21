//! Ciphersuites for CGGMP protocol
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

use crate::backend::Integer;

/// Security level of CGGMP24 DKG protocol
pub use cggmp24_keygen::suite::SecurityLevel as KeygenSecurityLevel;

/// Ciphersuite for CGGMP24 DKG protocol
pub use cggmp24_keygen::suite::Suite as KeygenSuite;

#[cfg(feature = "hd-wallet")]
pub use cggmp24_keygen::suite::SupportsHd;

/// Ciphersuite for CGGMP protocol
///
/// Note that this is a different trait from [`cggmp24_keygen::Suite`]. This trait adds new bounds:
///
/// * Security level must implement both [`SecurityLevel`] and
///   [`cggmp24_keygen::suite::SecurityLevel`]. We also require that digest defined in
///   [`SecurityLevel`] and in [`cggmp24_keygen::Suite`] is the same.
/// * Points on curve expose affine x coordinate (otherwise, ECDSA signature cannot be computed).
pub trait Suite: KeygenSuite<Curve = Self::_Curve, SecurityLevel = Self::_SecurityLevel> {
    /// Dummy type to express bound that `SecurityLevel` must implement [`SecurityLevel`] trait defined in
    /// this module (on top of [`KeygenSecurityLevel`]).
    type _SecurityLevel: SecurityLevel<Digest = Self::Digest>;
    /// Dummy type to express bound that points on `Curve` must expose affine x coordinate.
    type _Curve: generic_ec::Curve + generic_ec::core::coords::HasAffineX;
}

/// Hardcoded value for parameter $m$ of security level
///
/// Currently, security parameter $m$ is hardcoded to this constant. We're going to fix that
/// once `feature(generic_const_exprs)` is stable.
pub const M: usize = 128;

/// Security level of the CGGMP24 protocol
///
/// You should not implement this trait manually. Use [define_security_level] macro instead.
pub trait SecurityLevel: KeygenSecurityLevel {
    /// Length of RSA prime that matches the security level
    const RSA_PRIME_BITLEN: u32;
    /// Minimal length of RSA public key (bi-prime $N = pq$) that matches the
    /// security level
    const RSA_PUBKEY_BITLEN: u32;

    /// $\varepsilon$ bits
    const EPSILON: usize;

    /// $\ell$ parameter
    const ELL: usize;
    /// $\ell'$ parameter
    const ELL_PRIME: usize;

    /// Hash algorithm suitable for that security level
    type Digest: digest::Digest<OutputSize = Self::DigestOutSize> + Clone + 'static;

    /// Dummy associated type to express that digest output must be `Unpin`
    ///
    /// Implementation should always write:
    /// ```rust,ignore
    /// type DigestOutSize = <Self::Digest as digest::OutputSizeUser>::OutputSize;
    /// ```
    type DigestOutSize: digest::generic_array::ArrayLength<u8, ArrayType = Self::DigestOutArray>;
    /// Dummy associated type to express that digest output must be `Unpin`
    ///
    /// Implementation should always write:
    /// ```rust,ignore
    /// type DigestOutArray =
    ///     <Self::DigestOutSize as digest::generic_array::ArrayLength<u8>>::ArrayType;
    /// ```
    type DigestOutArray: Unpin;
}

/// Determines max size of exponents
///
/// During the CGGMP24 protocol, we often calculate $s^x t^y \mod N$. Given the security level
/// we can determine max size of $x$ and $y$ in bits.
///
/// Size of exponents can be used to build a [multiexp table](paillier_zk::multiexp).
///
/// Returns `(x_bits, y_bits)`
pub fn max_exponents_size<L: SecurityLevel>() -> (u32, u32) {
    use std::cmp;

    let x_bits = cmp::max(
        L::ELL as u32 + L::EPSILON as u32 + L::RSA_PRIME_BITLEN,
        (L::ELL_PRIME + L::EPSILON) as _,
    );
    let y_bits = (L::ELL + L::EPSILON) as u32 + (L::RSA_PUBKEY_BITLEN + 4);

    (x_bits, y_bits)
}

/// Internal module that powers `define_security_level` and `define_ciphersuite` macros
#[doc(hidden)]
pub mod _internal {
    pub use crate::backend::Integer;
    pub use cggmp24_keygen::suite::{
        define_ciphersuite as define_keygen_ciphersuite,
        define_security_level as define_keygen_security_level,
        SecurityLevel as KeygenSecurityLevel,
    };
    pub use digest;
}

/// Defines ciphersuite for CGGMP24 protocol
///
/// Care must be taken with custom ciphersuite: inconsistent choices might silently break security
/// of the protocol. Be sure that you properly analyzed the CGGMP paper and you understand
/// implications of your choices.
///
/// ## Example
/// ```rust,no_run
/// #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
/// struct Secp256k1;
/// cggmp24::suite::define_ciphersuite!(Secp256k1 {
///     curve: generic_ec::curves::Secp256k1,
///     digest: sha2::Sha256,
///     security_level: cggmp24::suite::SecurityLevel128,
///     hd: hd_wallet::Slip10,
/// });
/// ```
#[macro_export]
macro_rules! define_ciphersuite {
    ($struct_name:ident {
        $(
            curve: $curve:path,
            digest: $digest:path,
            security_level: $security_level:path,
            $(hd: $hd:path,)?
        )?
    }) => {
        $(
            $crate::suite::_internal::define_keygen_ciphersuite!($struct_name {
                curve: $curve,
                digest: $digest,
                security_level: $security_level,
                $(hd: $hd,)?
            });
        )?
        impl $crate::suite::Suite for $struct_name {
            type _SecurityLevel = <$struct_name as $crate::suite::KeygenSuite>::SecurityLevel;
            type _Curve = <$struct_name as $crate::suite::KeygenSuite>::Curve;
        }
    };
}

#[doc(inline)]
pub use define_ciphersuite;

/// Defines security level
///
/// ## Example
///
/// This code defines security level corresponding to $\kappa=1024$, RSA prime bitlen = 256,
/// RSA public key bitlen = 511, $\varepsilon=128$, $\ell = \ell' = 1024$, and $m = 128$ (note:
/// choice of parameters is random, it does not correspond to meaningful security level):
/// ```rust
/// use cggmp24::suite::define_security_level;
///
/// #[derive(Clone)]
/// pub struct MyLevel;
/// define_security_level!(MyLevel {
///     kappa_bits: 1024,
///     rsa_prime_bitlen: 256,
///     rsa_pubkey_bitlen: 511,
///     epsilon: 128,
///     ell: 1024,
///     ell_prime: 1024,
///     m: 128,
///     digest: sha2::Sha256,
/// });
/// ```
///
/// **Note:** currently, security parameter $m$ is hardcoded to the [`M = 128`](M) due to compiler limitations.
/// Setting any other value of $m$ results into compilation error. We're going to fix that once `generic_const_exprs`
/// feature is stable.
#[macro_export]
macro_rules! define_security_level {
    ($struct_name:ident {
        $(kappa_bits: $k:expr,)?
        rsa_prime_bitlen: $rsa_prime_bitlen:expr,
        rsa_pubkey_bitlen: $rsa_pubkey_bitlen:expr,
        epsilon: $e:expr,
        ell: $ell:expr,
        ell_prime: $ell_prime:expr,
        m: 128,
        digest: $digest:path,
    }) => {
        $($crate::suite::_internal::define_keygen_security_level! {
            $struct_name {
                kappa_bits: $k,
            }
        })?
        impl $crate::suite::SecurityLevel for $struct_name {
            const RSA_PRIME_BITLEN: u32 = $rsa_prime_bitlen;
            const RSA_PUBKEY_BITLEN: u32 = $rsa_pubkey_bitlen;
            const EPSILON: usize = $e;
            const ELL: usize = $ell;
            const ELL_PRIME: usize = $ell_prime;

            type Digest = $digest;
            type DigestOutSize =
                <Self::Digest as $crate::suite::_internal::digest::OutputSizeUser>::OutputSize;
            type DigestOutArray =
                <Self::DigestOutSize as $crate::suite::_internal::digest::generic_array::ArrayLength<u8>>::ArrayType;
        }
    };
    ($struct_name:ident {
        $(kappa_bits: $k:expr,)?
        rsa_prime_bitlen: $rsa_prime_bitlen:expr,
        rsa_pubkey_bitlen: $rsa_pubkey_bitlen:expr,
        epsilon: $e:expr,
        ell: $ell:expr,
        ell_prime: $ell_prime:expr,
        m: $m:tt,
        digest: $digest:path,
    }) => {
        compile_error!(concat!("Currently, we can not set security parameter M to anything but 128 (you set m=", stringify!($m), ")"));
    };
}

#[doc(inline)]
pub use define_security_level;

#[doc(inline)]
pub use cggmp24_keygen::suite::SecurityLevel128;
define_security_level!(SecurityLevel128 {
    rsa_prime_bitlen: 1536,
    rsa_pubkey_bitlen: 3071,
    epsilon: 256 * 2,
    ell: 256,
    ell_prime: 256 * 5,
    m: 128,
    digest: sha2::Sha256,
});

#[doc(inline)]
pub use cggmp24_keygen::suite::SecurityLevel192;
define_security_level!(SecurityLevel192 {
    rsa_prime_bitlen: 7680 / 2,
    rsa_pubkey_bitlen: 7679,
    epsilon: Self::KAPPA_BITS as usize * 2,
    ell: Self::KAPPA_BITS as usize,
    ell_prime: Self::KAPPA_BITS as usize * 5,
    m: 128,
    digest: sha2::Sha384,
});

#[cfg(feature = "suite-secp256k1")]
#[doc(inline)]
pub use cggmp24_keygen::suite::Secp256k1;
#[cfg(feature = "suite-secp256k1")]
define_ciphersuite!(Secp256k1 {});

#[cfg(feature = "suite-secp256r1")]
#[doc(inline)]
pub use cggmp24_keygen::suite::Secp256r1;
#[cfg(feature = "suite-secp256r1")]
define_ciphersuite!(Secp256r1 {});

#[cfg(feature = "suite-stark")]
#[doc(inline)]
pub use cggmp24_keygen::suite::Stark;
#[cfg(feature = "suite-stark")]
define_ciphersuite!(Stark {});

#[cfg(feature = "suite-secp384r1")]
#[doc(inline)]
pub use cggmp24_keygen::suite::Secp384r1;
#[cfg(feature = "suite-secp384r1")]
define_ciphersuite!(Secp384r1 {});

/// Validates that the input is an odd positive integer in the range as required by the security
/// level
///
/// **Does not** check whether it's a composite number of two large primes
pub(crate) fn validate_public_paillier_in_range<L: SecurityLevel>(N: &Integer) -> bool {
    !N.is_even()
        && N.cmp0().is_gt()
        && u64::from(L::RSA_PUBKEY_BITLEN) <= N.significant_bits()
        && N.significant_bits() <= u64::from(L::RSA_PUBKEY_BITLEN) + 1
}

/// Validates that the input is an odd positive integer in the range as required by the security
/// level
///
/// **Does not** check if integer is actually a prime.
pub(crate) fn validate_secret_paillier_prime_size<L: SecurityLevel>(prime: &Integer) -> bool {
    !prime.is_even()
        && prime.cmp0().is_gt()
        && prime.significant_bits() == u64::from(L::RSA_PRIME_BITLEN)
}
