use cggmp24::{key_share::reconstruct_secret_key, Suite};
use generic_ec::{NonZero, Point, Scalar, SecretScalar};
use rand::{seq::SliceRandom, Rng};
use rand_dev::DevRng;

use cggmp24::trusted_dealer;

cggmp24_tests::test_suite! {
    test: trusted_dealer_generates_correct_shares,
    generics: all_curves,
    suites: {
        test: (),
    }
}
fn trusted_dealer_generates_correct_shares<S: Suite>() {
    let mut rng = DevRng::new();
    let thresholds = [None, Some(2), Some(3), Some(5), Some(7), Some(10)];

    for n in [2, 3, 7, 10] {
        for &t in thresholds
            .iter()
            .filter(|t| t.map(|t| t <= n).unwrap_or(true))
        {
            println!("t={t:?} n={n}");
            let sk = NonZero::<SecretScalar<_>>::random(&mut rng);
            let shares = trusted_dealer::builder::<S>(n)
                .set_threshold(t)
                .set_shared_secret_key(sk.clone())
                .generate_core_shares(&mut rng)
                .unwrap();

            // Choose `t` random key shares and reconstruct a secret key
            let t = t.unwrap_or(n);
            let t_shares = shares
                .choose_multiple(&mut rng, t.into())
                .cloned()
                .collect::<Vec<_>>();

            let sk_reconstructed = reconstruct_secret_key(&t_shares).unwrap();
            assert_eq!(
                {
                    let sk: &Scalar<S::Curve> = sk.as_ref();
                    sk
                },
                sk_reconstructed.as_ref()
            );
            assert_eq!(
                Point::generator() * &sk_reconstructed,
                shares[0].shared_public_key
            );

            // Check that `reconstruct_secret_key` works well with more than `t` shares
            let k = rng.gen_range((n.min(t + 1))..=n);
            let k_shares = shares
                .choose_multiple(&mut rng, k.into())
                .cloned()
                .collect::<Vec<_>>();
            let sk_reconstructed2 = reconstruct_secret_key(&k_shares).unwrap();
            assert_eq!(sk_reconstructed.as_ref(), sk_reconstructed2.as_ref());
        }
    }
}
