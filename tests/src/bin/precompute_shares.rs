use anyhow::{bail, Context, Result};
use cggmp24::{
    suite::{
        Secp256k1, Secp256r1, Secp384r1, Secp521r1, SecurityLevel, SecurityLevel128,
        SecurityLevel192, SecurityLevel256, Stark, Suite,
    },
    trusted_dealer,
};
use cggmp24_tests::PregeneratedPrimes;
use generic_ec::Curve;
use rand::{rngs::OsRng, CryptoRng, RngCore};

fn main() -> Result<()> {
    match args() {
        Operation::GenShares { extend } => precompute_shares(extend.as_deref()),
        Operation::GenOldShares { out_dir } => generate_old_share(&out_dir),
        Operation::GenPrimes { extend } => precompute_primes(extend.as_deref()),
    }
}

#[derive(Clone, Debug)]
#[allow(clippy::enum_variant_names)]
enum Operation {
    GenShares { extend: Option<std::path::PathBuf> },
    GenOldShares { out_dir: std::path::PathBuf },
    GenPrimes { extend: Option<std::path::PathBuf> },
}

fn args() -> Operation {
    use bpaf::Parser;
    fn extend() -> impl bpaf::Parser<Option<std::path::PathBuf>> {
        bpaf::long("extend")
            .help(
                "path to existing test data; only data missing in that file is generated, \
                 everything else is kept as is",
            )
            .argument::<std::path::PathBuf>("PATH")
            .optional()
    }
    let shares = bpaf::construct!(Operation::GenShares { extend() })
        .to_options()
        .command("shares")
        .help("Pregenerate key shares");
    let primes = bpaf::construct!(Operation::GenPrimes { extend() })
        .to_options()
        .command("primes")
        .help("Pregenerate primes for key refresh");

    let out_dir = bpaf::long("out-dir")
        .help("path to an existing directory where to save generated shares")
        .argument("PATH");
    let old_shares = bpaf::construct!(Operation::GenOldShares { out_dir })
        .to_options()
        .command("old-shares")
        .help("Generates old shares; see ./test-data/old-shares");

    bpaf::construct!([shares, primes, old_shares])
        .to_options()
        .descr("Pregenerate test data and print it to stdout")
        .run()
}

fn precompute_shares(extend: Option<&std::path::Path>) -> Result<()> {
    let mut rng = OsRng;
    let mut cache = match extend {
        Some(path) => {
            let file = std::fs::File::open(path).context("open existing precomputed shares")?;
            serde_json::from_reader(std::io::BufReader::new(file))
                .context("parse existing precomputed shares")?
        }
        None => {
            let chain_code = rand::Rng::r#gen(&mut rng);
            cggmp24_tests::PrecomputedKeyShares::empty(chain_code)
        }
    };

    eprintln!("precompute aux data");
    let max_n = 10;
    precompute_aux_for_level::<SecurityLevel128>(&mut rng, &mut cache, max_n);
    precompute_aux_for_level::<SecurityLevel192>(&mut rng, &mut cache, max_n);
    // secp521r1 is only used in a few 3-out-of-5 tests, so we need aux data for 5
    // parties only. Generating 7680-bit primes is very slow, so we do not generate more than
    // needed.
    precompute_aux_for_level::<SecurityLevel256>(&mut rng, &mut cache, 5);

    eprintln!("precompute shares");
    let all_n = [2, 3, 5, 7, 10];
    let all_t = [None, Some(2), Some(3), Some(5), Some(7)];
    precompute_shares_for_suite::<Secp256r1, _>(&mut rng, &mut cache, &all_n, &all_t)?;
    precompute_shares_for_suite::<Secp256k1, _>(&mut rng, &mut cache, &all_n, &all_t)?;
    precompute_shares_for_suite::<Secp384r1, _>(&mut rng, &mut cache, &all_n, &all_t)?;
    precompute_shares_for_suite::<Stark, _>(&mut rng, &mut cache, &all_n, &all_t)?;
    // secp521r1 only needs 3-out-of-5 shares, see above
    precompute_shares_for_suite::<Secp521r1, _>(&mut rng, &mut cache, &[5], &[Some(3)])?;

    let cache_json = serde_json::to_string_pretty(&cache).context("serialize cache")?;
    println!("{cache_json}");
    Ok(())
}

fn precompute_primes(extend: Option<&std::path::Path>) -> Result<()> {
    let mut rng = OsRng;
    let mut primes = match extend {
        Some(path) => {
            let file = std::fs::File::open(path).context("open existing primes")?;
            serde_json::from_reader(std::io::BufReader::new(file))
                .context("parse existing primes")?
        }
        None => PregeneratedPrimes::empty(),
    };
    primes.ensure_generated(1536, 10, &mut rng);
    primes.ensure_generated(3840, 10, &mut rng);
    // secp521r1 is only used in a single aux gen and a single pipeline test with 5 parties each,
    // and each test starts from the first pregenerated primes. Generating 7680-bit primes is
    // very slow, so we do not generate more than needed.
    primes.ensure_generated(7680, 5, &mut rng);
    let json = primes.to_serialized()?;
    println!("{json}");
    Ok(())
}

fn precompute_aux_for_level<L: SecurityLevel>(
    rng: &mut (impl RngCore + CryptoRng),
    cache: &mut cggmp24_tests::PrecomputedKeyShares,
    n: usize,
) {
    let security_bits = L::KAPPA_BITS / 2;
    if cache.has_aux::<L>(n) {
        eprintln!("aux data for security_level = {security_bits} bits is already precomputed");
        return;
    }
    eprintln!("precompute aux data, security_level = {security_bits} bits, n = {n}");
    cache.precompute_aux::<L>(rng, n);
}

fn precompute_shares_for_suite<S, R>(
    rng: &mut R,
    cache: &mut cggmp24_tests::PrecomputedKeyShares,
    all_n: &[u16],
    all_t: &[Option<u16>],
) -> Result<()>
where
    S: Suite,
    R: RngCore + CryptoRng,
{
    for &n in all_n {
        for &t in all_t.iter().filter(|t| t.map(|t| t <= n).unwrap_or(true)) {
            let name = format!("t={t:?},n={n},curve={}", S::Curve::CURVE_NAME);
            if cache.has_shares::<S::Curve>(t, n) {
                eprintln!("{name} is already precomputed");
                continue;
            }
            eprintln!("{name}");
            let shares = trusted_dealer::builder::<S>(n)
                .set_threshold(t)
                .generate_core_shares(rng)
                .context("generate shares")?;
            cache.add_shares(t, n, &shares);
        }
    }
    Ok(())
}

fn generate_old_share(out_dir: &std::path::Path) -> Result<()> {
    let stats = out_dir.metadata().context("stat out-dir")?;
    if !stats.is_dir() {
        bail!("`out-dir` is not a dir")
    }

    generate_old_shares_for_curve::<Secp256k1>(out_dir, "secp256k1")?;
    generate_old_shares_for_curve::<Secp256r1>(out_dir, "secp256r1")?;
    generate_old_shares_for_curve::<Stark>(out_dir, "stark")
}

fn generate_old_shares_for_curve<S: Suite>(out_dir: &std::path::Path, prefix: &str) -> Result<()> {
    for enable_threshold in [true, false] {
        for enable_hd in [true, false] {
            let key_shares = cggmp24::trusted_dealer::builder::<S>(5)
                .set_threshold(if enable_threshold { Some(3) } else { None })
                .hd_wallet(enable_hd)
                .generate_core_shares(&mut OsRng)
                .context("generate core shares")?;
            let out_path = out_dir.join(format!(
                "{prefix}-threshold-{enable_threshold}-hd-{enable_hd}"
            ));

            // serialize via json
            {
                let mut out_path = out_path.clone();
                out_path.set_extension("json");

                let json =
                    serde_json::to_string_pretty(&key_shares[0]).context("serialize into json")?;
                std::fs::write(out_path, json).context("save json to file")?
            }
            // serialize via cbor
            {
                let mut out_path = out_path.clone();
                out_path.set_extension("cbor");

                let mut cbor = vec![];
                ciborium::into_writer(&key_shares[0], &mut cbor).context("serialize into cbor")?;
                std::fs::write(out_path, cbor).context("save cbor to file")?
            }
        }
    }

    Ok(())
}
