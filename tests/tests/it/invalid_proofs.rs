//! In this module, we run each protocol in which one participant is malicious
//! and sends one invalid ZK proof in the protocol execution. We assert that
//! other participants detect the abort.

use cggmp24::security_level::SecurityLevel128 as L;

use rand::Rng as _;

type Msg = cggmp24::key_refresh::Msg<sha2::Sha256, L>;

#[test]
fn aux_gen() {
    // Malformed decommitment in round 1
    let output = "\
        - KeyRefreshError(IoError(SendMessage(FnErr(ExecutionStopped))))\n\
        - KeyRefreshError(Aborted(ProtocolAborted { reason: InvalidDecommitment, parties: [AbortBlame { faulty_party: 0, data_message: 8, proof_message: 0 }] }))\n\
        - KeyRefreshError(Aborted(ProtocolAborted { reason: InvalidDecommitment, parties: [AbortBlame { faulty_party: 0, data_message: 9, proof_message: 1 }] }))\n";
    simulate_aux_gen(
        false,
        |outgoing| {
            match &mut outgoing.msg {
                cggmp24::key_refresh::Msg::Round1(com) => {
                    com.commitment[0] ^= 255;
                }
                cggmp24::key_refresh::Msg::Round3(_) => return Err(ExecutionStopped),
                _ => (),
            };
            Ok(())
        },
        output,
    );

    // Malformed echo message in reliability check round
    let output = "\
        - KeyRefreshError(IoError(SendMessage(FnErr(ExecutionStopped))))\n\
        - KeyRefreshError(Aborted(ProtocolAborted { reason: Round1NotReliable, parties: [AbortBlame { faulty_party: 0, data_message: 8, proof_message: 8 }] }))\n\
        - KeyRefreshError(Aborted(ProtocolAborted { reason: Round1NotReliable, parties: [AbortBlame { faulty_party: 0, data_message: 9, proof_message: 9 }] }))\n";
    simulate_aux_gen(
        true,
        |outgoing| {
            match &mut outgoing.msg {
                cggmp24::key_refresh::Msg::ReliabilityCheck(msg) => {
                    msg.0[0] ^= 255;
                }
                cggmp24::key_refresh::Msg::Round2(_) => return Err(ExecutionStopped),
                _ => (),
            };
            Ok(())
        },
        output,
    );

    // Malformed `params_proof`, aka `\hat \psi_i`
    // Since message in round 2 is protected by commitment scheme, we need to generate decommitment
    // message on our own by mirroring the protocol implementation
    {
        use cggmp24::paillier_zk::fast_paillier::backend::Integer;

        #[derive(udigest::Digestable)]
        #[udigest(tag = "dfns.cggmp24.aux_gen.hash_commitment")]
        #[udigest(bound = "")]
        pub struct HashCom<'a> {
            pub sid: cggmp24::ExecutionId<'a>,
            pub prover: u16,
            pub decommitment: &'a cggmp24::key_refresh::msg::MsgRound2<L>,
        }

        let decommitment = cggmp24::key_refresh::msg::MsgRound2 {
            N: Integer::from(1001),
            hat_N: Integer::from(1007),
            s: Integer::from(2),
            t: Integer::from(3),
            params_proof: cggmp24::,
            rho_bytes: [0xab; 32].into(),
            decommit: [0xcf; 32].into(),
        };
        let output = "\
        - KeyRefreshError(IoError(SendMessage(FnErr(ExecutionStopped))))\n\
        - KeyRefreshError(Aborted(ProtocolAborted { reason: Round1NotReliable, parties: [AbortBlame { faulty_party: 0, data_message: 8, proof_message: 8 }] }))\n\
        - KeyRefreshError(Aborted(ProtocolAborted { reason: Round1NotReliable, parties: [AbortBlame { faulty_party: 0, data_message: 9, proof_message: 9 }] }))\n";
        simulate_aux_gen(
            true,
            |outgoing| {
                match &mut outgoing.msg {
                    cggmp24::key_refresh::Msg::ReliabilityCheck(msg) => {
                        msg.0[0] ^= 255;
                    }
                    cggmp24::key_refresh::Msg::Round2(_) => return Err(ExecutionStopped),
                    _ => (),
                };
                Ok(())
            },
            output,
        );
    }
}

fn simulate_aux_gen(
    reliable_broadcast: bool,
    deviate: impl FnMut(&mut round_based::Outgoing<Msg>) -> Result<(), ExecutionStopped>,
    expected_errors: &str,
) {
    let mut rng = rand_dev::DevRng::new();

    let n = 3;
    let mut primes = cggmp24_tests::cached::PRIMES.iter::<L>();

    // Perform refresh

    let eid: [u8; 32] = rng.gen();
    let eid = cggmp24::ExecutionId::new(&eid);

    let mut sim = round_based::sim::Simulation::empty();

    // Add malicious party
    sim.add_async_party(|party| {
        let party = cggmp24_tests::divert_from_protocol(party, deviate);
        let mut party_rng = rng.fork();
        let pregenerated_data = primes.next().expect("Can't fetch primes");
        async move {
            cggmp24::aux_info_gen(eid, 0, n, pregenerated_data)
                .set_digest::<sha2::Sha256>()
                .enforce_reliable_broadcast(reliable_broadcast)
                .start(&mut party_rng, party)
                .await
        }
    });

    // Add honest parties
    for i in 1..n {
        sim.add_async_party(|party| {
            let party = cggmp24_tests::buffer_outgoing(party);
            let mut party_rng = rng.fork();
            let pregenerated_data = primes.next().expect("Can't fetch primes");
            async move {
                cggmp24::aux_info_gen(eid, i, n, pregenerated_data)
                    .set_digest::<sha2::Sha256>()
                    .enforce_reliable_broadcast(reliable_broadcast)
                    .start(&mut party_rng, party)
                    .await
            }
        });
    }

    let results = sim.run().unwrap().into_vec();

    let parties_succeeded: Vec<usize> = results
        .iter()
        .enumerate()
        .filter_map(|(i, res)| res.is_ok().then_some(i))
        .collect();
    if !parties_succeeded.is_empty() {
        panic!("following parties did not detect abort: {parties_succeeded:?}");
    }

    let errors: String = results
        .into_iter()
        .map(|res| format!("- {:?}\n", res.err().unwrap()))
        .collect();
    if errors != expected_errors {
        eprintln!("Expected output:\n{expected_errors}");
        eprintln!("\nActual output:\n{errors}");
        panic!("Output mismatched");
    }
}

#[derive(thiserror::Error, Debug)]
#[error("execution stopped")]
struct ExecutionStopped;
