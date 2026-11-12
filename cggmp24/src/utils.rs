use generic_ec::{Curve, Scalar};
use paillier_zk::backend::Integer;
use paillier_zk::IntegerExt;
use paillier_zk::{
    no_small_factor as pi_fac, paillier_affine_operation_in_range as pi_aff,
    paillier_blum_modulus as pi_mod, paillier_encryption_in_range_with_el_gamal as pi_enc_elg,
};
use round_based::rounds_router::simple_store::RoundMsgs;
use round_based::{MsgId, PartyIndex};

use crate::suite::SecurityLevel;
use crate::zk::ring_pedersen_parameters as pi_prm;

/// Converts `&Scalar<E>` into Integer
pub fn scalar_to_pm_bignumber<E: Curve>(scalar: impl AsRef<Scalar<E>>) -> Integer {
    let q = Integer::curve_order::<E>();
    let x = Integer::from_bytes_msf(&scalar.as_ref().to_be_bytes());
    let half_q = (q.clone() - 1) / 2;
    if x <= half_q {
        x
    } else {
        x - q
    }
}

pub struct SecurityParams {
    pub pi_aff: pi_aff::SecurityParams,
    pub pi_enc_elg: pi_enc_elg::SecurityParams,
    pub pi_fac: pi_fac::SecurityParams,
    pub pi_prm: pi_prm::SecurityParams,
    pub pi_mod: pi_mod::SecurityParams,
}

impl SecurityParams {
    pub fn new<L: SecurityLevel>() -> Self {
        Self {
            pi_aff: pi_aff::SecurityParams {
                l_x: L::ELL,
                l_y: L::ELL_PRIME,
                epsilon: L::EPSILON,
            },
            pi_enc_elg: pi_enc_elg::SecurityParams {
                l: L::ELL,
                epsilon: L::EPSILON,
            },
            pi_fac: pi_fac::SecurityParams {
                l: L::ELL,
                epsilon: L::EPSILON,
            },
            pi_prm: pi_prm::SecurityParams { m: L::M },
            pi_mod: pi_mod::SecurityParams { m: L::M },
        }
    }
}

pub fn xor_array<A, B>(mut a: A, b: B) -> A
where
    A: AsMut<[u8]>,
    B: AsRef<[u8]>,
{
    a.as_mut()
        .iter_mut()
        .zip(b.as_ref())
        .for_each(|(a_i, b_i)| *a_i ^= *b_i);
    a
}

/// For some messages it is possible to precisely identify where the fault
/// happened and which party is to blame. Use this struct to collect present the
/// blame.
///
/// In the future we might want to replace the data_message and proof_message
/// with a generic vec of messages.
#[derive(Debug)]
#[allow(dead_code)] // removes false-positive warnings
pub struct AbortBlame {
    /// Party which can be blamed for breaking the protocol
    pub faulty_party: PartyIndex,
    /// Message with initial data
    pub data_message: MsgId,
    /// Message with some kind of proof related to the data
    pub proof_message: MsgId,
}

impl AbortBlame {
    pub fn new(faulty_party: PartyIndex, data_message: MsgId, proof_message: MsgId) -> Self {
        Self {
            faulty_party,
            data_message,
            proof_message,
        }
    }
}

/// Checks every pair of messages of each participant with `verify_fn`. Returns `Err(list)` if at
/// least one party didn't pass the verification. List contains all failures.
pub fn collect_blame<D, P, E, F>(
    data_messages: &RoundMsgs<D>,
    proof_messages: &RoundMsgs<P>,
    mut verify_fn: F,
) -> Result<(), Vec<(AbortBlame, E)>>
where
    F: FnMut(PartyIndex, &D, &P) -> Result<(), E>,
{
    let faulty_parties = data_messages
        .iter_indexed()
        .zip(proof_messages.iter_indexed())
        .filter_map(|((j, data_msg_id, data), (_, proof_msg_id, proof))| {
            verify_fn(j, data, proof)
                .err()
                .map(|err| (AbortBlame::new(j, data_msg_id, proof_msg_id), err))
        })
        .collect::<Vec<_>>();
    if !faulty_parties.is_empty() {
        Err(faulty_parties)
    } else {
        Ok(())
    }
}

/// Checks every message of each participant with `verify_fn`. Returns `Err(list)` if at least one
/// party didn't pass the verification. List contains all failures.
pub fn collect_simple_blame<D, E, F>(
    messages: &RoundMsgs<D>,
    mut verify_fn: F,
) -> Result<(), Vec<(AbortBlame, E)>>
where
    F: FnMut(u16, &D) -> Result<(), E>,
{
    let faulty_parties = messages
        .iter_indexed()
        .filter_map(|(j, msg_id, data)| {
            verify_fn(j, data)
                .err()
                .map(|err| (AbortBlame::new(j, msg_id, msg_id), err))
        })
        .collect::<Vec<_>>();
    if !faulty_parties.is_empty() {
        Err(faulty_parties)
    } else {
        Ok(())
    }
}

/// Iterate peers of i-th party
pub fn iter_peers(i: u16, n: u16) -> impl Iterator<Item = u16> {
    (0..n).filter(move |x| *x != i)
}

/// Returns `[list[indexes[0]], list[indexes[1]], ..., list[indexes[n-1]]]`
///
/// Result is `None` if any of `indexes[i]` is out of range of `list`
pub fn subset<T: Clone, I: Into<usize> + Copy>(indexes: &[I], list: &[T]) -> Option<Vec<T>> {
    indexes
        .iter()
        .map(|&i| list.get(i.into()).cloned())
        .collect()
}

/// Generates **unsafe** blum primes
///
/// Blum primes are faster to generate than safe primes, and they don't break correctness of CGGMP protocol.
/// However, they do break security of the protocol.
///
/// Only supposed to be used in the tests.
#[cfg(test)]
pub fn generate_blum_prime(
    rng: &mut impl rand_core::RngCore,
    bits_size: u32,
) -> Result<Integer, crate::fast_paillier::backend::InvalidInput> {
    loop {
        let n = Integer::generate_prime(rng, bits_size)?;

        if n.mod_u(4) == 3 {
            break Ok(n);
        }
    }
}

/// Takes safe primes p, q, generates and outputs [`PedersenParams`], `phi`, `lambda`
pub fn generate_pedersen_params(
    rng: &mut impl rand_core::CryptoRngCore,
    p: Integer,
    q: Integer,
) -> Result<(crate::key_share::PedersenParams, Integer, Integer), GenPedersenError> {
    let crt = paillier_zk::fast_paillier::utils::CrtExp::build_n(&p, &q)
        .ok_or(GenPedersenErrorReason::BuildCrt)?;
    let N = &p * &q;
    let phi_N = (&p - 1u8) * (&q - 1u8);

    let r =
        Integer::sample_in_mult_group_of(rng, &N).map_err(|_| GenPedersenErrorReason::InvalidPQ)?;
    let lambda = Integer::random_below(phi_N.clone() >> 2, rng)
        .map_err(|_| GenPedersenErrorReason::InvalidPQ)?;

    let t = r.square().modulo(&N);
    let s = crt
        .exp(&t, &crt.prepare_exponent(&lambda))
        .ok_or(GenPedersenErrorReason::PowMod)?;

    let params = crate::key_share::PedersenParams {
        hat_N: N,
        s,
        t,
        multiexp: None,
        crt: Some(crt),
    };

    Ok((params, phi_N, lambda))
}

#[derive(thiserror::Error, Debug)]
#[error(transparent)]
pub struct GenPedersenError(#[from] GenPedersenErrorReason);

#[derive(thiserror::Error, Debug)]
enum GenPedersenErrorReason {
    #[error("invalid p, q")]
    InvalidPQ,
    #[error("build crt")]
    BuildCrt,
    #[error("pow mod")]
    PowMod,
}

/// Unambiguous encoding for different types for which it was not defined
pub mod encoding {
    use paillier_zk::backend;

    pub struct Integer;
    impl udigest::DigestAs<backend::Integer> for Integer {
        fn digest_as<B: udigest::Buffer>(
            x: &backend::Integer,
            encoder: udigest::encoding::EncodeValue<B>,
        ) {
            encoder
                .encode_leaf()
                .chain(match x.sign() {
                    backend::Sign::NonNegative => &[1_u8],
                    backend::Sign::Negative => &[0_u8],
                })
                .chain(x.to_bytes_msf())
                .finish()
        }
    }
}
