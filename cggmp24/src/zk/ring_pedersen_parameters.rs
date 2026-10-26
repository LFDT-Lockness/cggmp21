//! Пprm or Rprm in the paper. Proof that s ⋮ t modulo N. Non-interactive
//! version only.
use digest::Digest;
use paillier_zk::{backend::Integer, fast_paillier};
use serde::{Deserialize, Serialize};
use serde_with::serde_as;
use thiserror::Error;

struct Challenge<const M: usize> {
    es: [bool; M],
}

/// The ZK proof. Computed by [`prove`].
///
/// Parameter `M` is security level. The probability of an adversary generating
/// a correct proof for incorrect data is $2^{-M}$. You can use M defined here
/// as [`SECURITY`]
#[serde_as]
#[derive(Clone, Serialize, Deserialize, udigest::Digestable)]
pub struct Proof<const M: usize> {
    #[serde_as(as = "[_; M]")]
    #[udigest(as = [crate::utils::encoding::Integer; M])]
    pub commitment: [Integer; M],
    #[serde_as(as = "[_; M]")]
    #[udigest(as = [crate::utils::encoding::Integer; M])]
    pub zs: [Integer; M],
}

fn derive_challenge<const M: usize, D: Digest>(
    shared_state: &impl udigest::Digestable,
    data: &crate::key_share::PedersenParams,
    commitment: &[Integer; M],
) -> Challenge<M> {
    #[derive(udigest::Digestable)]
    #[udigest(tag = "dfns.ring_pedersen_parameters.seed")]
    struct Seed<'a, S: udigest::Digestable, const M: usize> {
        shared_state: &'a S,
        #[udigest(as = &crate::utils::encoding::Integer)]
        hat_N: &'a Integer,
        #[udigest(as = &crate::utils::encoding::Integer)]
        s: &'a Integer,
        #[udigest(as = &crate::utils::encoding::Integer)]
        t: &'a Integer,
        #[udigest(as = &[crate::utils::encoding::Integer; M])]
        commitment: &'a [Integer; M],
    }

    let mut rng = rand_hash::HashRng::<D, _>::from_seed(Seed::<_, M> {
        shared_state,
        hat_N: &data.hat_N,
        s: &data.s,
        t: &data.t,
        commitment,
    });

    let mut es = [false; M];
    es.iter_mut()
        .zip(generate_bits(&mut rng))
        .for_each(|(es_i, x)| *es_i = x);
    Challenge { es }
}

/// Generates bits using provided PRNG
fn generate_bits(rng: &mut impl rand_core::RngCore) -> impl Iterator<Item = bool> + '_ {
    /// Converts `u32` into iter of bits, from most to least significant
    fn u32_to_bits(x: u32) -> impl Iterator<Item = bool> {
        // Iterator over masks for every bit in u32: `1 << 31`, `1 << 30`, ..., `1`
        let masks = std::iter::successors(Some(1 << 31), |mask| {
            Some(mask >> 1).filter(|mask| *mask != 0)
        });

        masks.map(move |mask| (x & mask) != 0)
    }

    std::iter::repeat_with(|| rng.next_u32()).flat_map(u32_to_bits)
}

/// Compute the proof for the given data, producing random commitment and
/// deriving deterministic challenge based on `shared_state` and `data`
///
/// Private data:
/// - `phi` - $φ(N) = (p-1)(q-1)$
/// - `lambda` - λ such that $s = t^λ$
/// - `N_crt` is CRT built for fast exponentiation on `data.N`
pub fn prove<const M: usize, D: Digest>(
    shared_state: &impl udigest::Digestable,
    rng: &mut impl rand_core::RngCore,
    data: &crate::key_share::PedersenParams,
    phi: &Integer,
    lambda: &Integer,
) -> Result<Proof<M>, ZkError> {
    // array::try_map is not stable yet, so we have to do this dirty
    let mut error = None;
    let private_commitment = [(); M].map(|()| match phi.random_below_ref(rng) {
        Ok(x) => Some(x),
        Err(err) => {
            error = Some(err);
            None
        }
    });
    if let Some(error) = error {
        return Err(Reason::RandomBelow(error).into());
    }
    // unwrap usage: `None` means that `phi.random_below_ref` returned an error,
    // but we have checked that no error was returned.
    let private_commitment = private_commitment.map(Option::unwrap);
    let commitment = private_commitment.clone().map(|a| {
        if let Some(crt) = &data.crt {
            crt.exp(&data.t, &crt.prepare_exponent(&a))
        } else {
            data.t.pow_mod_ref(&a, &data.hat_N)
        }
    });
    // TODO: since array::try_map is not stable yet, we have to be hacky here
    let commitment = if commitment.iter().any(Option::is_none) {
        return Err(Reason::PowMod.into());
    } else {
        // We made sure that every item in the array is `Some(_)`
        #[allow(clippy::unwrap_used)]
        commitment.map(Option::unwrap)
    };

    let challenge: Challenge<M> = derive_challenge::<M, D>(shared_state, data, &commitment);

    let mut zs = private_commitment;
    for (z_ref, e) in zs.iter_mut().zip(&challenge.es) {
        if *e {
            *z_ref += lambda;
            z_ref.modulo_mut(phi);
        }
    }
    Ok(Proof { commitment, zs })
}

/// Verify the proof. Derives determenistic challenge based on `shared_state`
/// and `data`.
pub fn verify<const M: usize, D: Digest>(
    shared_state: &impl udigest::Digestable,
    data: &crate::key_share::PedersenParams,
    proof: &Proof<M>,
) -> Result<(), InvalidProof> {
    // Verify that inputs are in expected domains
    if !data.s.in_mult_group_of(&data.hat_N) {
        return Err(InvalidProof);
    }
    if !data.t.in_mult_group_of(&data.hat_N) {
        return Err(InvalidProof);
    }
    for (A_i, z_i) in proof.commitment.iter().zip(&proof.zs) {
        if !A_i.in_mult_group_of(&data.hat_N) || z_i.cmp0().is_lt() || *z_i >= data.hat_N {
            return Err(InvalidProof);
        }
    }

    // Verify statement
    let challenge: Challenge<M> = derive_challenge::<M, D>(shared_state, data, &proof.commitment);
    for ((z, a), e) in proof.zs.iter().zip(&proof.commitment).zip(&challenge.es) {
        let lhs: Integer = data.t.pow_mod_ref(z, &data.hat_N).ok_or(InvalidProof)?;
        if *e {
            let rhs = (&data.s * a).modulo(&data.hat_N);
            if lhs != rhs {
                return Err(InvalidProof);
            }
        } else if lhs != *a {
            return Err(InvalidProof);
        }
    }
    Ok(())
}

#[derive(Debug, Error)]
#[error(transparent)]
pub struct ZkError(#[from] Reason);

#[derive(Debug, Error)]
enum Reason {
    #[error("pow mod undefined")]
    PowMod,
    #[error("private_commitment: random_below: {0}")]
    RandomBelow(fast_paillier::backend::InvalidInput),
}

/// Witness that proof is invalid
#[derive(Debug)]
pub struct InvalidProof;

// running with M=64 completed in 1.22 on my machine in debug build
#[cfg(test)]
mod test {
    use paillier_zk::backend::Integer;

    use crate::utils;

    type D = sha2::Sha256;

    #[test]
    fn passing() {
        let mut rng = rand_dev::DevRng::new();
        let shared_state = "shared state";

        let p = utils::generate_blum_prime(&mut rng, 256).unwrap();
        let q = utils::generate_blum_prime(&mut rng, 256).unwrap();
        let n_crt = paillier_zk::fast_paillier::utils::CrtExp::build_n(&p, &q).unwrap();
        let n = &p * &q;
        let phi = (&p - 1u8) * (&q - 1u8);

        let r = Integer::sample_in_mult_group_of(&mut rng, &n).unwrap();
        let lambda = phi.random_below_ref(&mut rng).unwrap();
        let t = r.square().modulo(&n);
        let s = t.pow_mod_ref(&lambda, &n).unwrap();

        let data = crate::key_share::PedersenParams {
            hat_N: n,
            s,
            t,
            multiexp: None,
            crt: Some(n_crt),
        };

        let proof: super::Proof<16> =
            super::prove::<16, D>(&shared_state, &mut rng, &data, &phi, &lambda).unwrap();
        super::verify::<16, D>(&shared_state, &data, &proof).expect("proof should pass");
    }

    #[test]
    fn failing() {
        let mut rng = rand_dev::DevRng::new();
        let shared_state = "shared state";

        let p = utils::generate_blum_prime(&mut rng, 256).unwrap();
        let q = utils::generate_blum_prime(&mut rng, 256).unwrap();
        let n_crt = paillier_zk::fast_paillier::utils::CrtExp::build_n(&p, &q).unwrap();
        let n = &p * &q;
        let phi = (&p - 1u8) * (&q - 1u8);

        let r = Integer::sample_in_mult_group_of(&mut rng, &n).unwrap();
        let lambda = phi.random_below_ref(&mut rng).unwrap();
        let t = r.square().modulo(&n);
        let correct_s = t.pow_mod_ref(&lambda, &n).unwrap();
        let s = (correct_s + 1u8).modulo(&n);

        let data = crate::key_share::PedersenParams {
            hat_N: n,
            s,
            t,
            multiexp: None,
            crt: Some(n_crt),
        };

        let proof: super::Proof<16> =
            super::prove::<16, D>(&shared_state, &mut rng, &data, &phi, &lambda).unwrap();
        if super::verify::<16, D>(&shared_state, &data, &proof).is_ok() {
            panic!("proof should fail");
        }
    }

    /// If we read N bits from bits generator, ceil(N/32) `next_u32()` calls must have been made
    /// to the underlying rng
    #[test]
    fn bits_generator_consumes_bits_from_rng() {
        struct CountCalls<R> {
            next_u32_calls: usize,
            inner: R,
        }
        impl<R: rand_core::RngCore> rand_core::RngCore for CountCalls<R> {
            fn next_u32(&mut self) -> u32 {
                self.next_u32_calls += 1;
                self.inner.next_u32()
            }

            fn next_u64(&mut self) -> u64 {
                unreachable!("`generate_bits` doesn't use this method")
            }
            fn fill_bytes(&mut self, _dest: &mut [u8]) {
                unreachable!("`generate_bits` doesn't use this method")
            }
            fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), rand::Error> {
                unreachable!("`generate_bits` doesn't use this method")
            }
        }

        let mut rng = rand_dev::DevRng::new();
        for bits in 0..1024 {
            let mut rng = CountCalls {
                next_u32_calls: 0,
                inner: &mut rng,
            };
            let _generated_bits: Vec<bool> = super::generate_bits(&mut rng)
                .take(bits)
                .collect::<Vec<_>>();
            assert_eq!(rng.next_u32_calls, bits.div_ceil(32));
        }
    }

    /// Provide predefined list of `u32`s to the `generate_bits` which outputs bits.
    /// Reconstruct back the original lits of `u32` from the generator output.
    #[test]
    fn bits_generator_output_reconstructs_back_to_u32() {
        struct PredefinedRng<'a> {
            next_u32: std::slice::Iter<'a, u32>,
        }
        impl<'a> rand_core::RngCore for PredefinedRng<'a> {
            fn next_u32(&mut self) -> u32 {
                *self.next_u32.next().unwrap()
            }

            fn next_u64(&mut self) -> u64 {
                unreachable!("`generate_bits` doesn't use this method")
            }
            fn fill_bytes(&mut self, _dest: &mut [u8]) {
                unreachable!("`generate_bits` doesn't use this method")
            }
            fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), rand::Error> {
                unreachable!("`generate_bits` doesn't use this method")
            }
        }

        let mut rng = rand_dev::DevRng::new();
        for n in 1..128 {
            eprintln!("n = {n}");
            let expected: Vec<u32> =
                std::iter::repeat_with(|| rand_core::RngCore::next_u32(&mut rng))
                    .take(n)
                    .collect();
            let mut rng = PredefinedRng {
                next_u32: expected.iter(),
            };

            let bits: Vec<bool> = super::generate_bits(&mut rng).take(n * 32).collect();

            let actual: Vec<u32> = bits
                .chunks(32)
                .map(|actual_u32_bits: &[bool]| {
                    let mut actual_u32 = 0_u32;
                    for bit in actual_u32_bits {
                        actual_u32 <<= 1;
                        actual_u32 |= u32::from(*bit);
                    }
                    actual_u32
                })
                .collect();
            assert_eq!(expected, actual);
        }
    }
}
