use std::iter;

use generic_ec::Point;
use rand::{seq::SliceRandom, Rng};
use rand_dev::DevRng;

use cggmp24::{key_share::reconstruct_secret_key, ExecutionId};

cggmp24_tests::test_suite! {
    test: keygen_works,
    generics: {
        secp256k1: <cggmp24::suite::Secp256k1>,
        secp256r1: <cggmp24::suite::Secp256r1>,
        secp384r1: <cggmp24::suite::Secp384r1>,
        secp521r1: <cggmp24::suite::Secp521r1>,
        stark: <cggmp24::suite::Stark>,
        ed25519: <cggmp24_keygen::suite::Ed25519>,
    },
    suites: {
        n3: (3, false, false),
        n5: (5, false, false),
        n7: (7, false, false),
        n10: (10, false, false),
        n10_reliable: (10, true, false),

        #[cfg(feature = "hd-wallet")]
        n3_hd: (3, false, true),
        #[cfg(feature = "hd-wallet")]
        n5_hd: (5, false, true),
        #[cfg(feature = "hd-wallet")]
        n7_hd: (7, false, true),
        #[cfg(feature = "hd-wallet")]
        n10_hd: (10, false, true),
        #[cfg(feature = "hd-wallet")]
        n10_reliable_hd: (10, true, true),
    }
}
fn keygen_works<S>(n: u16, reliable_broadcast: bool, hd: bool)
where
    S: cggmp24_keygen::Suite,
{
    // suppress the unused variable warning
    #[cfg(not(feature = "hd-wallet"))]
    let _ = hd;

    let mut rng = DevRng::new();

    let eid: [u8; 32] = rng.gen();
    let eid = ExecutionId::new(&eid);

    let key_shares = round_based::sim::run(n, |i, party| {
        let party = cggmp24_tests::buffer_outgoing(party);
        let mut party_rng = rng.fork();

        async move {
            let keygen =
                cggmp24::keygen::<S>(eid, i, n).enforce_reliable_broadcast(reliable_broadcast);

            #[cfg(feature = "hd-wallet")]
            let keygen = keygen.hd_wallet(hd);

            keygen.start(&mut party_rng, party).await
        }
    })
    .unwrap()
    .expect_ok()
    .into_vec();

    validate_keygen_output(&mut rng, &key_shares, hd);
}

cggmp24_tests::test_suite! {
    test: threshold_keygen_works,
    generics: {
        secp256k1: <cggmp24::suite::Secp256k1>,
        secp256r1: <cggmp24::suite::Secp256r1>,
        secp384r1: <cggmp24::suite::Secp384r1>,
        secp521r1: <cggmp24::suite::Secp521r1>,
        stark: <cggmp24::suite::Stark>,
        ed25519: <cggmp24_keygen::suite::Ed25519>,
    },
    suites: {
        t2n3: (2, 3, false, false),
        t3n5: (3, 5, false, false),
        t3n5_reliable: (3, 5, true, false),
        #[cfg(feature = "hd-wallet")]
        t2n3_hd: (2, 3, false, true),
        #[cfg(feature = "hd-wallet")]
        t3n5_hd: (3, 5, false, true),
        #[cfg(feature = "hd-wallet")]
        t3n5_reliable_hd: (3, 5, true, true),
    }
}
fn threshold_keygen_works<S>(t: u16, n: u16, reliable_broadcast: bool, hd: bool)
where
    S: cggmp24_keygen::Suite,
{
    // suppress the unused variable warning
    #[cfg(not(feature = "hd-wallet"))]
    let _ = hd;

    let mut rng = DevRng::new();

    let eid: [u8; 32] = rng.gen();
    let eid = ExecutionId::new(&eid);

    let key_shares = round_based::sim::run(n, |i, party| {
        let party = cggmp24_tests::buffer_outgoing(party);
        let mut party_rng = rng.fork();

        async move {
            let keygen = cggmp24::keygen::<S>(eid, i, n)
                .enforce_reliable_broadcast(reliable_broadcast)
                .set_threshold(t);

            #[cfg(feature = "hd-wallet")]
            let keygen = keygen.hd_wallet(hd);

            keygen.start(&mut party_rng, party).await
        }
    })
    .unwrap()
    .expect_ok()
    .into_vec();

    validate_keygen_output::<S::Curve>(&mut rng, &key_shares, hd);
}

cggmp24_tests::test_suite! {
    test: threshold_keygen_sync_works,
    generics: {
        secp256k1: <cggmp24::suite::Secp256k1>,
        secp256r1: <cggmp24::suite::Secp256r1>,
        secp384r1: <cggmp24::suite::Secp384r1>,
        secp521r1: <cggmp24::suite::Secp521r1>,
        stark: <cggmp24::suite::Stark>,
        ed25519: <cggmp24_keygen::suite::Ed25519>,
    },
    suites: {
        t3n5: (3, 5, false),
        #[cfg(feature = "hd-wallet")]
        t3n5_hd: (3, 5, true),
    }
}
fn threshold_keygen_sync_works<S>(t: u16, n: u16, hd: bool)
where
    S: cggmp24_keygen::Suite,
{
    // suppress the unused variable warning
    #[cfg(not(feature = "hd-wallet"))]
    let _ = hd;

    let mut rng = DevRng::new();

    let eid: [u8; 32] = rng.gen();
    let eid = ExecutionId::new(&eid);

    let mut party_rng = iter::repeat_with(|| rng.fork())
        .take(n.into())
        .collect::<Vec<_>>();

    let mut simulation = round_based::sim::Simulation::with_capacity(n);
    for (i, party_rng) in (0..).zip(&mut party_rng) {
        simulation.add_party({
            let keygen = cggmp24::keygen::<S>(eid, i, n).set_threshold(t);

            #[cfg(feature = "hd-wallet")]
            let keygen = keygen.hd_wallet(hd);

            keygen.into_state_machine(party_rng)
        })
    }
    let key_shares = simulation
        .run()
        .unwrap()
        .into_vec()
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    validate_keygen_output(&mut rng, &key_shares, hd);
}

pub(crate) fn validate_keygen_output<E: generic_ec::Curve>(
    rng: &mut impl rand::RngCore,
    key_shares: &[cggmp24::IncompleteKeyShare<E>],
    hd_enabled: bool,
) {
    for (i, key_share) in (0u16..).zip(key_shares) {
        assert_eq!(key_share.i, i);
        assert_eq!(key_share.shared_public_key, key_shares[0].shared_public_key);
        assert_eq!(key_share.public_shares, key_shares[0].public_shares);
        assert_eq!(
            Point::<E>::generator() * &key_share.x,
            key_share.public_shares[usize::from(i)]
        );
    }

    #[cfg(feature = "hd-wallet")]
    if hd_enabled {
        assert!(key_shares[0].chain_code.is_some());
        for key_share in &key_shares[1..] {
            assert_eq!(key_share.chain_code, key_shares[0].chain_code);
        }
    } else {
        for key_share in key_shares {
            assert_eq!(key_share.chain_code, None);
        }
    }
    #[cfg(not(feature = "hd-wallet"))]
    assert!(!hd_enabled);

    // Choose `t` random key shares and reconstruct a secret key
    let t = key_shares[0].min_signers();
    let t_shares = key_shares
        .choose_multiple(rng, t.into())
        .cloned()
        .collect::<Vec<_>>();

    let sk = reconstruct_secret_key(&t_shares).unwrap();
    assert_eq!(Point::generator() * sk, key_shares[0].shared_public_key);
}

#[test]
fn threshold_keygen_validates_inputs() {
    use cggmp24::suite::Secp256k1 as S;

    let mut rng = DevRng::new();
    let eid: [u8; 32] = rng.gen();
    let eid = ExecutionId::new(&eid);

    #[rustfmt::skip]
    let test_suites = [
        (0, 1, 3, "KeygenError(InvalidInput(InvalidThreshold { t: 1, n: 3 }))"),
        (0, 2, 1, "KeygenError(InvalidInput(TooFewParties { n: 1 }))"),
        (3, 2, 3, "KeygenError(InvalidInput(OwnIndex { i: 3, n: 3 }))"),
    ];
    for (i, t, n, expected_error) in test_suites {
        let err = round_based::sim::run(1, |_i, party| {
            let mut rng = rng.fork();
            async move {
                cggmp24::keygen::<S>(eid, i, n)
                    .set_threshold(t)
                    .start(&mut rng, party)
                    .await
            }
        })
        .unwrap()
        .into_vec()
        .pop()
        .expect("there must be exactly one item in the simulation output")
        .map(|_| {
            // Ignore the protocol output if it succeeded
        })
        .expect_err("protocol must have aborted");

        assert_eq!(format!("{err:?}"), expected_error);
    }
}

#[test]
fn nonthreshold_keygen_validates_inputs() {
    use cggmp24::suite::Secp256k1 as S;

    let mut rng = DevRng::new();
    let eid: [u8; 32] = rng.gen();
    let eid = ExecutionId::new(&eid);

    #[rustfmt::skip]
    let test_suites = [
        (0, 1, "KeygenError(InvalidInput(TooFewParties { n: 1 }))"),
        (3, 3, "KeygenError(InvalidInput(OwnIndex { i: 3, n: 3 }))"),
    ];
    for (i, n, expected_error) in test_suites {
        let err = round_based::sim::run(1, |_i, party| {
            let mut rng = rng.fork();
            async move { cggmp24::keygen::<S>(eid, i, n).start(&mut rng, party).await }
        })
        .unwrap()
        .into_vec()
        .pop()
        .expect("there must be exactly one item in the simulation output")
        .map(|_| {
            // Ignore the protocol output if it succeeded
        })
        .expect_err("protocol must have aborted");

        assert_eq!(format!("{err:?}"), expected_error);
    }
}
