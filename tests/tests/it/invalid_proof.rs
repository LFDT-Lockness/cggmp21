//! In these tests, we simulate an adversary sending ZK proofs that do not pass the verification
//! and assert that other parties detect it and return expected error.

fn poison_proof_in_signing_msg<E, D>(
    msg: cggmp24::signing::msg::Msg<E, D>,
) -> Vec<(cggmp24::signing::msg::Msg<E, D>, Vec<&'static str>)>
where
    E: generic_ec::Curve,
    D: digest::Digest,
{
    match msg {
        cggmp24::signing::msg::Msg::Round1a(_msg_round1a) => {
            // there's no ZK proofs in this message
            vec![]
        }
        cggmp24::signing::msg::Msg::Round1b(msg) => vec![
            {
                let mut msg = msg.clone();
                msg.psi0.proof.z1 += 1;
                let msg = cggmp24::signing::msg::Msg::Round1b(msg);
                let errors = vec![
                    "Err(SigningError(Aborted(EncProofOfK([(\
                        AbortBlame { faulty_party: 0, data_message: 0, proof_message: 2 }, \
                        InvalidProof(EqualityCheck(5))\
                    )]))))",
                    "Err(SigningError(Aborted(EncProofOfK([(\
                        AbortBlame { faulty_party: 0, data_message: 1, proof_message: 3 }, \
                        InvalidProof(EqualityCheck(5))\
                    )]))))",
                ];
                (msg, errors)
            },
            {
                let mut msg = msg;
                msg.psi1.proof.z2 += 1;
                let msg = cggmp24::signing::msg::Msg::Round1b(msg);
                let errors = vec![
                    "Err(SigningError(Aborted(EncProofOfK([(\
                        AbortBlame { faulty_party: 0, data_message: 0, proof_message: 2 }, \
                        InvalidProof(EqualityCheck(5))\
                    )]))))",
                    "Err(SigningError(Aborted(EncProofOfK([(\
                        AbortBlame { faulty_party: 0, data_message: 1, proof_message: 3 }, \
                        InvalidProof(EqualityCheck(5))\
                    )]))))",
                ];
                (msg, errors)
            },
        ],
        cggmp24::signing::msg::Msg::Round2(msg) => vec![
            {
                let mut msg = msg.clone();
                msg.tilde_psi.proof.z += generic_ec::Scalar::one();
                let msg = cggmp24::signing::msg::Msg::Round2(msg);
                let errors = vec![
                    "Err(SigningError(Aborted(InvalidPsi([(\
                        AbortBlame { faulty_party: 0, data_message: 14, proof_message: 0 }, \
                        (Some(InvalidProof(EqualityCheck(1))), None, None)\
                    )]))))",
                    "Err(SigningError(Aborted(InvalidPsi([(\
                        AbortBlame { faulty_party: 0, data_message: 15, proof_message: 1 }, \
                        (Some(InvalidProof(EqualityCheck(1))), None, None)\
                    )]))))",
                ];
                (msg, errors)
            },
            {
                let mut msg = msg.clone();
                msg.psi_j.proof.z1 += 1;
                let msg = cggmp24::signing::msg::Msg::Round2(msg);
                let errors = vec![
                    "Err(SigningError(Aborted(InvalidPsi([(\
                        AbortBlame { faulty_party: 0, data_message: 14, proof_message: 0 }, \
                        (None, Some(InvalidProof(EqualityCheck(10))), None)\
                    )]))))",
                    "Err(SigningError(Aborted(InvalidPsi([(\
                        AbortBlame { faulty_party: 0, data_message: 15, proof_message: 1 }, \
                        (None, Some(InvalidProof(EqualityCheck(10))), None)\
                    )]))))",
                ];
                (msg, errors)
            },
            {
                let mut msg = msg;
                msg.hat_psi_j.proof.z1 += 1;
                let msg = cggmp24::signing::msg::Msg::Round2(msg);
                let errors = vec![
                    "Err(SigningError(Aborted(InvalidPsi([(\
                        AbortBlame { faulty_party: 0, data_message: 14, proof_message: 0 }, \
                        (None, None, Some(InvalidProof(EqualityCheck(10))))\
                    )]))))",
                    "Err(SigningError(Aborted(InvalidPsi([(\
                        AbortBlame { faulty_party: 0, data_message: 15, proof_message: 1 }, \
                        (None, None, Some(InvalidProof(EqualityCheck(10))))\
                    )]))))",
                ];
                (msg, errors)
            },
        ],
        cggmp24::signing::msg::Msg::Round3(msg) => vec![{
            let mut msg = msg;
            msg.psi_prime.proof.z += generic_ec::Scalar::one();
            let msg = cggmp24::signing::msg::Msg::Round3(msg);
            let errors = vec![
                "Err(SigningError(Aborted(InvalidPsiPrimePrime([(\
                    AbortBlame { faulty_party: 0, data_message: 22, proof_message: 0 }, \
                    InvalidProof(EqualityCheck(1))\
                )]))))",
                "Err(SigningError(Aborted(InvalidPsiPrimePrime([(\
                    AbortBlame { faulty_party: 0, data_message: 23, proof_message: 1 }, \
                    InvalidProof(EqualityCheck(1))\
                )]))))",
            ];
            (msg, errors)
        }],
        cggmp24::signing::msg::Msg::Round4(msg) => vec![{
            let mut msg = msg;
            msg.partial_sig.sigma += generic_ec::Scalar::one();
            let msg = cggmp24::signing::msg::Msg::Round4(msg);
            let errors = vec![
                "Err(SigningError(Aborted(SignatureInvalid)))",
                "Err(SigningError(Aborted(SignatureInvalid)))",
            ];
            (msg, errors)
        }],
        cggmp24::signing::msg::Msg::ReliabilityCheck(_) => unreachable!(),
    }
}

cggmp24_tests::test_suite! {
    test: invalid_proof_detected_in_signing,
    generics: all_curves,
    suites: { test: () },
}
fn invalid_proof_detected_in_signing<E>()
where
    E: generic_ec::Curve + cggmp24_tests::CurveParams,
    cggmp24_tests::PrecomputedKeyShares: cggmp24_tests::HasAuxOfLevel<E::SecurityLevel>,
    generic_ec::Point<E>: generic_ec::coords::HasAffineX<E>,
{
    let mut rng = rand_dev::DevRng::new();

    let shares = cggmp24_tests::cached::SHARES.get_shares::<E>(Some(3), 5, true);

    let eid: [u8; 32] = rand::Rng::gen(&mut rng);
    let eid = cggmp24::ExecutionId::new(&eid);

    let parties_indexes_at_keygen = [0, 1, 2];

    let mut message_to_sign = [0; 100];
    rand::RngCore::fill_bytes(&mut rng, &mut message_to_sign);
    let message_to_sign = cggmp24::DataToSign::digest::<E::Digest>(&message_to_sign);

    // We poison i-th message sent by party 0
    let mut i = 0;
    // In each message, there are `n` ZK proofs. We try poisoning each j in 0..n
    let mut j = 0;

    loop {
        eprintln!();
        eprintln!("--------------------");
        eprintln!("Message poisoning in round {i} via deviation {j}");
        eprintln!();
        // Each execution has the same source of randomness
        let mut rng = rng.clone();

        let mut expected_errors = None;
        let mut sim = round_based::sim::Simulation::empty();

        // Add malicious party
        let mut deviated_in_round = futures::channel::oneshot::channel();
        let party = round_based::state_machine::wrap_protocol(|party| {
            let mut rng = rng.fork();
            let party = divert_from_protocol(
                party,
                |msg| {
                    let (variations, errors): (Vec<_>, Vec<_>) =
                        poison_proof_in_signing_msg(msg).into_iter().unzip();
                    expected_errors = Some(errors);
                    variations
                },
                i,
                j,
                deviated_in_round.0,
            );
            let key_share = shares[0].clone();
            async move {
                let _guard = ProtocolFinishedGuard(0);
                cggmp24::signing(eid, 0, &parties_indexes_at_keygen, &key_share)
                    .enforce_reliable_broadcast(false)
                    .set_progress_tracer(
                        &mut cggmp24::progress::Stderr::new().with_prefix("malicious"),
                    )
                    .sign(&mut rng, party, &message_to_sign)
                    .await
            }
        });
        let party = WithStderr {
            inner: party,
            prefix: Some("malicious: ".to_owned()),
        };
        sim.add_party(party);

        // Add honest parties
        for i in 1..=2 {
            let party = round_based::state_machine::wrap_protocol(|party| {
                let mut rng = rng.fork();
                let key_share = shares[usize::from(i)].clone();
                async move {
                    let _guard = ProtocolFinishedGuard(i);
                    cggmp24::signing(eid, i, &parties_indexes_at_keygen, &key_share)
                        .enforce_reliable_broadcast(false)
                        .set_progress_tracer(
                            &mut cggmp24::progress::Stderr::new()
                                .with_prefix(format!("honest {i}")),
                        )
                        .sign(&mut rng, party, &message_to_sign)
                        .await
                }
            });
            let party = WithStderr {
                inner: party,
                prefix: Some(format!("party {i}: ")),
            };
            sim.add_party(party);
        }

        let results = sim.run().unwrap().into_vec();
        let (actual_i, possible_deviations) = match deviated_in_round.1.try_recv() {
            Ok(Some(x)) => x,
            Err(_) => {
                // no more deviations left to try
                return;
            }
            Ok(None) => unreachable!(),
        };

        let results = results[1..]
            .iter()
            .map(|r| format!("{r:?}"))
            .collect::<Vec<_>>();
        let expected_results = &expected_errors.unwrap()[j];

        eprintln!(
            "Malicious party deviated in round {actual_i}, via deviation {j} (possible \
            deviations {possible_deviations})"
        );
        eprintln!("{results:?}");

        assert_eq!(
            results, *expected_results,
            "protocol output is different from what was expected"
        );

        i = actual_i;
        if j + 1 < possible_deviations {
            j += 1
        } else {
            i += 1;
            j = 0;
        }
    }
}

/// Simulates malicious party that behaves exactly like honest party except that it sends
/// a corrupted message in one particular round.
///
/// Wraps `party` that honestly executes the protocol. At round `k` such that `k >= round_i`
/// and `!deviate(msg_from_round_k).is_empty()` (so that `deviate` function returns at least
/// one deviation option for that round), replaces the message sent by honest party with
/// `deviate(msg_from_round_k)[deviation_index]`.
///
/// When message has been replaces, fires `deviated_in_round.send((k, deviate(msg_from_round_k).len()))`.
fn divert_from_protocol<M>(
    party: M,
    mut deviate: impl FnMut(M::ProtocolMessage) -> Vec<M::ProtocolMessage>,
    mut round_i: usize,
    deviation_index: usize,
    deviated_in_round: futures::channel::oneshot::Sender<(usize, usize)>,
) -> impl round_based::Mpc<ProtocolMessage = M::ProtocolMessage, ReceiveError = SimStopped>
where
    M: round_based::Mpc<ReceiveError = std::convert::Infallible>,
    M::ProtocolMessage: Clone + round_based::ProtocolMessage,
{
    let party = party.into_party();
    party.map_delivery(move |delivery| {
        use futures::{SinkExt, StreamExt};
        use round_based::{Delivery, ProtocolMessage};

        let (incomings, outgoings) = delivery.split();
        let mut deviated_in_round = Some(deviated_in_round);

        // Incomings channel get notified when deviation happened. After this,
        // reading from channel results into an error.
        let (deviated_tx, deviated_rx) = futures::channel::oneshot::channel();
        let mut deviated_tx = Some(deviated_tx);

        let outgoings = outgoings.with(
            move |mut outgoing: round_based::Outgoing<M::ProtocolMessage>| {
                if usize::from(outgoing.msg.round()) == round_i {
                    // this is the message that we need to poison
                    let variants = deviate(outgoing.msg.clone());
                    if variants.is_empty() {
                        assert_eq!(
                            deviation_index, 0,
                            "deviate function returns lists of different length in different calls"
                        );
                        // there's no deviation possible in this round (e.g. no ZK proof), we proceed
                        // to the next round
                        round_i += 1;
                        return std::future::ready(Ok::<_, M::SendError>(outgoing));
                    }
                    eprintln!("malicious party deviated in round {round_i} via deviation {deviation_index} ({} variants)", variants.len());
                    if let Some(deviated_in_round) = deviated_in_round.take() {
                        deviated_in_round.send((round_i, variants.len())).unwrap();
                    }
                    if let Some(deviated_tx) = deviated_tx.take() {
                        let _ = deviated_tx.send(());
                    }
                    let poisoned_msg = variants.get(deviation_index).expect(
                        "deviate function returns lists of different length in different calls",
                    );
                    outgoing.msg = poisoned_msg.clone();
                    std::future::ready(Ok(outgoing))
                } else {
                    std::future::ready(Ok(outgoing))
                }
            },
        );

        let incomings = incomings.map(|x| x.map_err(|e| -> SimStopped { match e {} }));
        let sim_stopped = futures::stream::once(Box::pin(async {
            let res = deviated_rx.await;
            eprintln!("deviated_rx fired {res:?}");
            Err(SimStopped)
        }));
        let incomings = futures::stream::select(incomings, sim_stopped);

        (incomings, outgoings)
    })
}

#[derive(Debug, thiserror::Error)]
#[error("simulation stopped")]
struct SimStopped;

struct ProtocolFinishedGuard(u16);
impl Drop for ProtocolFinishedGuard {
    fn drop(&mut self) {
        eprintln!("party {} finished", self.0);
    }
}

struct WithStderr<S> {
    inner: S,
    prefix: Option<String>,
}
impl<S> round_based::state_machine::StateMachine for WithStderr<S>
where
    S: round_based::state_machine::StateMachine,
    S::Msg: round_based::ProtocolMessage,
    S::Output: std::fmt::Debug,
{
    type Output = S::Output;
    type Msg = S::Msg;

    fn proceed(&mut self) -> round_based::state_machine::ProceedResult<Self::Output, Self::Msg> {
        use round_based::ProtocolMessage;

        let prefix = self.prefix.as_deref().unwrap_or_default();
        let res = self.inner.proceed();
        match &res {
            round_based::state_machine::ProceedResult::SendMsg(outgoing) => {
                eprintln!(
                    "{prefix}sends msg in round {} to {:?}",
                    outgoing.msg.round(),
                    outgoing.recipient
                );
            }
            round_based::state_machine::ProceedResult::NeedsOneMoreMessage => {
                eprintln!("{prefix}needs one more message");
            }
            round_based::state_machine::ProceedResult::Output(out) => {
                eprintln!("{prefix}finished: {out:?}")
            }
            round_based::state_machine::ProceedResult::Yielded => {
                // no matter...
            }
            round_based::state_machine::ProceedResult::Error(execution_error) => {
                eprintln!("{prefix}execution error: {execution_error:?}");
            }
        }
        res
    }

    fn received_msg(
        &mut self,
        msg: round_based::Incoming<Self::Msg>,
    ) -> Result<(), round_based::Incoming<Self::Msg>> {
        use round_based::ProtocolMessage;

        let prefix = self.prefix.as_deref().unwrap_or_default();
        let sender = msg.sender;
        let round = msg.msg.round();

        let res = self.inner.received_msg(msg);
        if res.is_ok() {
            eprintln!("{prefix}received msg in round {round} from party {sender}",);
        } else {
            eprintln!(
                "{prefix}received msg in round {round} from party {sender}, but state machine rejected it",
            );
        }
        res
    }
}
