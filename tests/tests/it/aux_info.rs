use rand::seq::SliceRandom;
use rand::Rng;

use cggmp24::{
    key_share::{DirtyKeyShare, Validate},
    ExecutionId, Suite,
};

cggmp24_tests::test_suite! {
    test: aux_gen_works,
    generics: all_curves,
    suites: {
        t2n3: (2, 3, false),
        t3n5: (3, 5, false),
        t3n5_reliable: (3, 5, true),
    }
}
fn aux_gen_works<S>(t: u16, n: u16, reliable_broadcast: bool)
where
    S: Suite,
    cggmp24_tests::PrecomputedKeyShares: cggmp24_tests::HasAuxOfLevel<S::SecurityLevel>,
{
    let mut rng = rand_dev::DevRng::new();

    let shares = cggmp24_tests::cached::SHARES.get_shares::<S>(Some(t), n, false);
    let mut primes = cggmp24_tests::cached::PRIMES.iter::<S::SecurityLevel>();

    // Perform refresh

    let eid: [u8; 32] = rng.gen();
    let eid = ExecutionId::new(&eid);

    let aux_infos = round_based::sim::run(n, |i, party| {
        let party = cggmp24_tests::buffer_outgoing(party);
        let mut party_rng = rng.fork();
        let pregenerated_data = primes.next().expect("Can't fetch primes");
        async move {
            cggmp24::aux_info_gen(eid, i, n, pregenerated_data)
                .enforce_reliable_broadcast(reliable_broadcast)
                .start(&mut party_rng, party)
                .await
        }
    })
    .unwrap()
    .expect_ok()
    .into_vec();

    // validate key shares

    let key_shares = shares
        .into_iter()
        .zip(aux_infos)
        .map(|(share, aux)| {
            DirtyKeyShare::<S> {
                core: share.into_inner().core,
                aux: aux.into_inner(),
            }
            .validate()
            .unwrap()
        })
        .collect::<Vec<_>>();

    // attempt to sign with new shares and verify the signature

    let eid: [u8; 32] = rng.gen();
    let eid = ExecutionId::new(&eid);

    let message_to_sign = cggmp24::signing::DataToSign::digest(&[42; 100]);

    // choose t participants
    let mut participants = (0..n).collect::<Vec<_>>();
    participants.shuffle(&mut rng);
    let participants = &participants[..usize::from(t)];
    println!("Signers: {participants:?}");
    let participants_shares = participants.iter().map(|i| &key_shares[usize::from(*i)]);

    let mut tracers = (0..t)
        .map(|i| cggmp24::progress::Stderr::new().with_prefix(i))
        .collect::<Vec<_>>();
    let sig = round_based::sim::run_with_setup(
        participants_shares.zip(&mut tracers),
        |i, party, (share, tracer)| {
            let party = cggmp24_tests::buffer_outgoing(party);
            let mut party_rng = rng.fork();
            async move {
                cggmp24::signing(eid, i, participants, share)
                    .set_progress_tracer(tracer)
                    .enforce_reliable_broadcast(reliable_broadcast)
                    .sign(&mut party_rng, party, &message_to_sign)
                    .await
            }
        },
    )
    .unwrap()
    .expect_ok()
    .expect_eq();

    sig.verify(&key_shares[0].core.shared_public_key, &message_to_sign)
        .expect("signature is not valid");
}

/// secp521r1 is by far the slowest curve, so we only run a single 3-out-of-5 aux gen on it
#[test]
// on num-bigint backend, the protocol takes hours and gets killed by CI on timeout. We exclude it
// by default, use `--include-ignored` flag to override.
#[cfg_attr(feature = "backend-num-bigint", ignore)]
fn aux_gen_works_secp521r1_t3n5() {
    aux_gen_works::<cggmp24::suite::Secp521r1>(3, 5, false)
}
