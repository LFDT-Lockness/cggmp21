use rand::{seq::SliceRandom, Rng, RngCore};
use rand_dev::DevRng;

use cggmp24::{
    key_share::{AnyKeyShare, IncompleteKeyShare, KeyShare},
    ExecutionId, Suite,
};
use cggmp24_tests::OptionalHd;

cggmp24_tests::test_suite! {
    test: full_pipeline_works,
    generics: all_curves_and_hd,
    suites: {
        t2n3: (2, 3),
        t3n5: (3, 5),
    }
}
fn full_pipeline_works<S, Hd>(t: u16, n: u16)
where
    S: Suite,
    Hd: OptionalHd<S>,
{
    let mut rng = DevRng::new();
    let incomplete_shares = run_keygen::<S, Hd>(t, n, &mut rng);
    let shares = run_aux_gen(incomplete_shares, &mut rng);
    run_signing::<S, Hd>(&shares, &mut rng);
}

fn run_keygen<S, Hd>(t: u16, n: u16, rng: &mut DevRng) -> Vec<IncompleteKeyShare<S::Curve>>
where
    S: Suite,
    Hd: OptionalHd<S>,
{
    let eid: [u8; 32] = rng.gen();
    let eid = ExecutionId::new(&eid);

    round_based::sim::run(n, |i, party| {
        let party = cggmp24_tests::buffer_outgoing(party);
        let mut party_rng = rng.fork();

        async move {
            let keygen = cggmp24::keygen::<S>(eid, i, n).set_threshold(t);

            #[cfg(feature = "hd-wallet")]
            let keygen = keygen.hd_wallet(Hd::ENABLED);

            keygen.start(&mut party_rng, party).await
        }
    })
    .unwrap()
    .expect_ok()
    .into_vec()
}

fn run_aux_gen<S: Suite>(
    shares: Vec<IncompleteKeyShare<S::Curve>>,
    rng: &mut DevRng,
) -> Vec<KeyShare<S>> {
    let mut primes = cggmp24_tests::cached::PRIMES.iter();
    let n = shares.len().try_into().unwrap();

    let eid: [u8; 32] = rng.gen();
    let eid = ExecutionId::new(&eid);

    let aux_infos = round_based::sim::run(n, |i, party| {
        let party = cggmp24_tests::buffer_outgoing(party);
        let mut party_rng = rng.fork();
        let pregenerated_data = primes.next().expect("Can't fetch primes");
        async move {
            cggmp24::aux_info_gen::<S::SecurityLevel>(eid, i, n, pregenerated_data)
                .start(&mut party_rng, party)
                .await
        }
    })
    .unwrap()
    .expect_ok()
    .into_vec();

    shares
        .into_iter()
        .zip(aux_infos)
        .map(|(core, aux)| {
            KeyShare::from_parts((core, aux)).expect("Couldn't make share from parts")
        })
        .collect()
}

fn run_signing<S, Hd>(shares: &[KeyShare<S>], rng: &mut DevRng)
where
    S: Suite,
    Hd: OptionalHd<S>,
{
    let t = shares[0].min_signers();
    let n = shares.len().try_into().unwrap();

    let optional_hd = Hd::generate_derivation_path(rng);

    let eid: [u8; 32] = rng.gen();
    let eid = ExecutionId::new(&eid);

    let mut original_message_to_sign = [0u8; 100];
    rng.fill_bytes(&mut original_message_to_sign);
    let message_to_sign = cggmp24::signing::DataToSign::<S>::digest(&original_message_to_sign);

    // Choose `t` signers to perform signing
    let mut participants = (0..n).collect::<Vec<_>>();
    participants.shuffle(rng);
    let participants = &participants[..usize::from(t)];
    println!("Signers: {participants:?}");
    let participants_shares = participants.iter().map(|i| &shares[usize::from(*i)]);

    let sig = round_based::sim::run_with_setup(participants_shares, |i, party, share| {
        let party = cggmp24_tests::buffer_outgoing(party);
        let mut party_rng = rng.fork();

        let optional_hd = optional_hd.clone();

        async move {
            let signing = cggmp24::signing(eid, i, participants, share);
            let signing = optional_hd.apply(signing);

            signing.sign(&mut party_rng, party, &message_to_sign).await
        }
    })
    .unwrap()
    .expect_ok()
    .expect_eq();

    let public_key = optional_hd.derive_child_pk(&shares[0].core);

    sig.verify(&public_key, &message_to_sign)
        .expect("signature is not valid");
}

/// secp521r1 is by far the slowest curve, so we only run a single 3-out-of-5 pipeline on it
#[test]
// on num-bigint backend, the protocol takes hours and gets killed by CI on timeout. We exclude it
// by default, use `--include-ignored` flag to override.
#[cfg_attr(feature = "backend-num-bigint", ignore)]
fn full_pipeline_works_secp521r1_t3n5() {
    full_pipeline_works::<cggmp24::suite::Secp521r1, cggmp24_tests::HdDisabled>(3, 5)
}
