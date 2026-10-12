//! In these tests, we simulate an adversary sending ZK proofs that do not pass the verification
//! and assert that other parties detect it and return expected error.

fn poison_proof_in_threshold_keygen_msg<E, L, D>(
    msg: cggmp24::keygen::ThresholdMsg<E, L, D>,
) -> Vec<(cggmp24::keygen::ThresholdMsg<E, L, D>, Vec<&'static str>)>
where
    E: generic_ec::Curve,
    L: cggmp24::security_level::SecurityLevel,
    D: digest::Digest,
{
    match msg {
        cggmp24::keygen::ThresholdMsg::Round1(_msg) => {
            // there are no ZK proofs in this message
            vec![]
        }
        cggmp24::keygen::ThresholdMsg::Round2Broad(mut msg) => vec![{
            msg.decommit.as_mut()[0] ^= 1;
            let errors = vec![
                "Err(KeygenError(Aborted(InvalidDecommitment([\
                    AbortBlame { faulty_party: 0, data_message: 0, proof_message: 28 }\
                ]))))",
                "Err(KeygenError(Aborted(InvalidDecommitment([\
                    AbortBlame { faulty_party: 0, data_message: 1, proof_message: 29 }\
                ]))))",
                "Err(KeygenError(Aborted(InvalidDecommitment([\
                    AbortBlame { faulty_party: 0, data_message: 2, proof_message: 30 }\
                ]))))",
                "Err(KeygenError(Aborted(InvalidDecommitment([\
                    AbortBlame { faulty_party: 0, data_message: 3, proof_message: 31 }\
                ]))))",
            ];
            (cggmp24::keygen::ThresholdMsg::Round2Broad(msg), errors)
        }],
        cggmp24::keygen::ThresholdMsg::Round2Uni(_msg) => {
            // there are no ZK proofs in this message
            vec![]
        }
        cggmp24::keygen::ThresholdMsg::Round3(mut msg) => vec![{
            msg.sch_proof.0 += generic_ec::Scalar::one();
            let errors = vec![
                "Err(KeygenError(Aborted(InvalidSchnorrProof([\
                    AbortBlame { faulty_party: 0, data_message: 28, proof_message: 68 }\
                ]))))",
                "Err(KeygenError(Aborted(InvalidSchnorrProof([\
                    AbortBlame { faulty_party: 0, data_message: 29, proof_message: 69 }\
                ]))))",
                "Err(KeygenError(Aborted(InvalidSchnorrProof([\
                    AbortBlame { faulty_party: 0, data_message: 30, proof_message: 70 }\
                ]))))",
                "Err(KeygenError(Aborted(InvalidSchnorrProof([\
                    AbortBlame { faulty_party: 0, data_message: 31, proof_message: 71 }\
                ]))))",
            ];
            (cggmp24::keygen::ThresholdMsg::Round3(msg), errors)
        }],
        cggmp24::keygen::ThresholdMsg::ReliabilityCheck(_msg) => unreachable!(),
    }
}

#[test]
fn invalid_proof_detected_in_threshold_keygen() {
    // There's no branching on the choice of curve, so we can run this test on one curve only
    use generic_ec::curves::secp256k1::E;

    let mut rng = rand_dev::DevRng::new();

    let eid: [u8; 32] = rand::Rng::gen(&mut rng);
    let eid = cggmp24::ExecutionId::new(&eid);

    // same party uses the same source of randomness across all simulations
    let rng = (0..5).map(|_| rng.fork()).collect::<Vec<_>>();

    sim_malicious_behavior::simulate_malicious_behavior(
        |i| {
            let mut rng = rng[usize::from(i)].clone();
            round_based::state_machine::wrap_protocol(move |party| async move {
                cggmp24::keygen::<E>(eid, i, 5)
                    .set_threshold(3)
                    .enforce_reliable_broadcast(false)
                    .set_progress_tracer(
                        &mut cggmp24::progress::Stderr::new().with_prefix(format!("Party {i}")),
                    )
                    .start(&mut rng, party)
                    .await
                    .map(|_key_share| {
                        // key_share doesn't implement Debug that is needed by
                        // sim_malicious_behavior, we erase it as it's not important in this test
                        ()
                    })
            })
        },
        5,
        poison_proof_in_threshold_keygen_msg,
    );
}

fn poison_proof_in_nonthreshold_keygen_msg<E, L, D>(
    msg: cggmp24::keygen::NonThresholdMsg<E, L, D>,
) -> Vec<(cggmp24::keygen::NonThresholdMsg<E, L, D>, Vec<&'static str>)>
where
    E: generic_ec::Curve,
    L: cggmp24::security_level::SecurityLevel,
    D: digest::Digest,
{
    match msg {
        cggmp24::keygen::NonThresholdMsg::Round1(_msg) => {
            // there are no ZK proofs in this message
            vec![]
        }
        cggmp24::keygen::NonThresholdMsg::Round2(mut msg) => vec![{
            msg.decommit.as_mut()[0] ^= 1;
            let errors = vec![
                "Err(KeygenError(Aborted(InvalidDecommitment([\
                    AbortBlame { faulty_party: 0, data_message: 0, proof_message: 8 }\
                ]))))",
                "Err(KeygenError(Aborted(InvalidDecommitment([\
                    AbortBlame { faulty_party: 0, data_message: 1, proof_message: 9 }\
                ]))))",
            ];
            (cggmp24::keygen::NonThresholdMsg::Round2(msg), errors)
        }],
        cggmp24::keygen::NonThresholdMsg::Round3(mut msg) => vec![{
            msg.sch_proof.0 += generic_ec::Scalar::one();
            let errors = vec![
                "Err(KeygenError(Aborted(InvalidSchnorrProof([\
                    AbortBlame { faulty_party: 0, data_message: 8, proof_message: 16 }\
                ]))))",
                "Err(KeygenError(Aborted(InvalidSchnorrProof([\
                    AbortBlame { faulty_party: 0, data_message: 9, proof_message: 17 }\
                ]))))",
            ];
            (cggmp24::keygen::NonThresholdMsg::Round3(msg), errors)
        }],
        cggmp24::keygen::NonThresholdMsg::ReliabilityCheck(_msg) => unreachable!(),
    }
}

#[test]
fn invalid_proof_detected_in_nonthreshold_keygen() {
    // There's no branching on the choice of curve, so we can run this test on one curve only
    use generic_ec::curves::secp256k1::E;

    let mut rng = rand_dev::DevRng::new();

    let eid: [u8; 32] = rand::Rng::gen(&mut rng);
    let eid = cggmp24::ExecutionId::new(&eid);

    // same party uses the same source of randomness across all simulations
    let rng = (0..3).map(|_| rng.fork()).collect::<Vec<_>>();

    sim_malicious_behavior::simulate_malicious_behavior(
        |i| {
            let mut rng = rng[usize::from(i)].clone();
            round_based::state_machine::wrap_protocol(move |party| async move {
                cggmp24::keygen::<E>(eid, i, 3)
                    .enforce_reliable_broadcast(false)
                    .set_progress_tracer(
                        &mut cggmp24::progress::Stderr::new().with_prefix(format!("Party {i}")),
                    )
                    .start(&mut rng, party)
                    .await
                    .map(|_key_share| {
                        // key_share doesn't implement Debug that is needed by
                        // sim_malicious_behavior, we erase it as it's not important in this test
                        ()
                    })
            })
        },
        3,
        poison_proof_in_nonthreshold_keygen_msg,
    );
}

fn poison_proof_in_aux_gen_msg<D, L>(
    msg: cggmp24::key_refresh::Msg<D, L>,
) -> Vec<(cggmp24::key_refresh::Msg<D, L>, Vec<&'static str>)>
where
    D: digest::Digest,
    L: cggmp24::security_level::SecurityLevel,
{
    match msg {
        cggmp24::key_refresh::Msg::Round1(_msg) => {
            // there are no ZK proofs in this message
            vec![]
        }
        cggmp24::key_refresh::Msg::Round2(mut msg) => vec![{
            // in this round, there are two proofs: decommitment, and params_proof. Poisoning
            // `params_proof` invalidates the decommitment proof which is validated first, so we
            // can't check that sending invalid params_proof results into InvalidParamsProof error
            // (InvalidDecommitment is observed instead).
            // See `invalid_params_proof_detected_in_aux_gen`  test that checks that the `params_proof`
            // is validated by honest parties.
            msg.decommit.as_mut()[0] ^= 1;
            let errors = vec![
                "Err(KeyRefreshError(Aborted(InvalidDecommitment([\
                    (AbortBlame { faulty_party: 0, data_message: 8, proof_message: 0 }, ())\
                ]))))",
                "Err(KeyRefreshError(Aborted(InvalidDecommitment([\
                    (AbortBlame { faulty_party: 0, data_message: 9, proof_message: 1 }, ())\
                ]))))",
            ];
            (cggmp24::key_refresh::Msg::Round2(msg), errors)
        }],
        cggmp24::key_refresh::Msg::Round3(msg) => vec![
            {
                let mut msg = msg.clone();
                msg.mod_proof.proof.points[0].a ^= true;
                let errors = vec![
                    "Err(KeyRefreshError(Aborted(InvalidModProof([(\
                        AbortBlame { faulty_party: 0, data_message: 8, proof_message: 16 }, \
                        InvalidProof(IncorrectFourthRoot)\
                    )]))))",
                    "Err(KeyRefreshError(Aborted(InvalidModProof([(\
                        AbortBlame { faulty_party: 0, data_message: 9, proof_message: 17 }, \
                        InvalidProof(IncorrectFourthRoot)\
                    )]))))",
                ];
                (cggmp24::key_refresh::Msg::Round3(msg), errors)
            },
            {
                let mut msg = msg;
                msg.fac_proof.proof.z1 += cggmp24::backend::Integer::one();
                let errors = vec![
                    "Err(KeyRefreshError(Aborted(InvalidFacProof([\
                        (AbortBlame { faulty_party: 0, data_message: 8, proof_message: 16 }, ())\
                    ]))))",
                    "Err(KeyRefreshError(Aborted(InvalidFacProof([\
                        (AbortBlame { faulty_party: 0, data_message: 9, proof_message: 17 }, ())\
                    ]))))",
                ];
                (cggmp24::key_refresh::Msg::Round3(msg), errors)
            },
        ],
        cggmp24::key_refresh::Msg::ReliabilityCheck(_msg) => unreachable!(),
    }
}

#[test]
fn invalid_proof_detected_in_aux_gen() {
    // There's no branching on the choice of security level, so we can run this test on one security
    // level only
    use cggmp24::security_level::SecurityLevel128 as L;

    let mut rng = rand_dev::DevRng::new();

    let primes = cggmp24_tests::cached::PRIMES
        .iter::<L>()
        .take(3)
        .collect::<Vec<_>>();

    let eid: [u8; 32] = rand::Rng::gen(&mut rng);
    let eid = cggmp24::ExecutionId::new(&eid);

    // same party uses the same source of randomness across all simulations
    let rng = (0..3).map(|_| rng.fork()).collect::<Vec<_>>();

    sim_malicious_behavior::simulate_malicious_behavior(
        |i| {
            let mut rng = rng[usize::from(i)].clone();
            let primes = primes[usize::from(i)].clone();
            round_based::state_machine::wrap_protocol(move |party| async move {
                cggmp24::aux_info_gen(eid, i, 3, primes)
                    .enforce_reliable_broadcast(false)
                    .set_progress_tracer(
                        &mut cggmp24::progress::Stderr::new().with_prefix(format!("Party {i}")),
                    )
                    .start(&mut rng, party)
                    .await
                    .map(|_key_share| {
                        // key_share doesn't implement Debug that is needed by
                        // sim_malicious_behavior, we erase it as it's not important in this test
                        ()
                    })
            })
        },
        3,
        poison_proof_in_aux_gen_msg,
    );
}

/// Simulate malicious party that sends invalid `params_proof` in Round2
///
/// Since parties send commitment to `params_proof` in Round1, we need to simulate malicious party
/// manually to compute a different commitment.
#[test]
fn invalid_params_proof_detected_in_aux_gen() {
    // There's no branching on the choice of security level, so we can run this test on one security
    // level only
    use cggmp24::security_level::SecurityLevel128 as L;

    let mut rng = rand_dev::DevRng::new();

    let primes = cggmp24_tests::cached::PRIMES
        .iter::<L>()
        .take(3)
        .collect::<Vec<_>>();

    let eid: [u8; 32] = rand::Rng::gen(&mut rng);
    let eid = cggmp24::ExecutionId::new(&eid);

    // same party uses the same source of randomness across all simulations
    let rng = (0..3).map(|_| rng.fork()).collect::<Vec<_>>();

    let honest_party = |i| {
        let mut rng = rng[usize::from(i)].clone();
        let primes = primes[usize::from(i)].clone();
        round_based::state_machine::wrap_protocol(move |party| async move {
            cggmp24::aux_info_gen(eid, i, 3, primes)
                .enforce_reliable_broadcast(false)
                .set_progress_tracer(
                    &mut cggmp24::progress::Stderr::new().with_prefix(format!("Party {i}")),
                )
                .start(&mut rng, party)
                .await
        })
    };

    /// Simulated malicious party
    ///
    /// Wraps honest party. Takes msg the honest party sends in round2, modifies params_proof,
    /// computes new commitment, sends it, then sends modified round2 msg, and outputs `None`.
    struct MaliciousParty<'a, H, L: cggmp24::security_level::SecurityLevel> {
        eid: cggmp24::ExecutionId<'a>,
        honest_party: H,
        modified_round2_msg: Option<cggmp24::key_refresh::msg::MsgRound2<L>>,
        stopped: bool,
    }
    impl<'a, H, D, L> round_based::state_machine::StateMachine for MaliciousParty<'a, H, L>
    where
        H: round_based::state_machine::StateMachine<Msg = cggmp24::key_refresh::Msg<D, L>>,
        D: digest::Digest,
        L: cggmp24::security_level::SecurityLevel,
    {
        type Output = Option<H::Output>;
        type Msg = cggmp24::key_refresh::Msg<D, L>;

        fn proceed(
            &mut self,
        ) -> round_based::state_machine::ProceedResult<Self::Output, Self::Msg> {
            use round_based::state_machine::ProceedResult;

            // Send a modified round2 msg with poisoned params_proof
            if let Some(msg) = self.modified_round2_msg.take() {
                self.stopped = true;
                return ProceedResult::SendMsg(round_based::Outgoing {
                    recipient: round_based::MessageDestination::AllParties,
                    msg: cggmp24::key_refresh::Msg::Round2(msg),
                });
            }
            // once we sent malicious msg in round2, simulation is ended
            if self.stopped {
                return ProceedResult::Output(None);
            }
            match self.honest_party.proceed() {
                ProceedResult::SendMsg(outgoing) => {
                    match outgoing.msg {
                        cggmp24::key_refresh::Msg::Round1(_msg) => {
                            // whatever commitment the party sends, we ignore it
                            self.proceed()
                        }
                        cggmp24::key_refresh::Msg::Round2(mut msg) => {
                            // modify the proof inside of msg
                            msg.params_proof.zs[0] += cggmp24::backend::Integer::one();
                            // compute commitment
                            let commitment = udigest::hash::<D>(
                                &udigest::inline_struct!("dfns.cggmp24.aux_gen.hash_commitment" {
                                    sid: self.eid,
                                    prover: 0_u16,
                                    decommitment: &msg,
                                }),
                            );
                            // save the modified msg from round 2 to be sent in the next `proceed`
                            // call
                            self.modified_round2_msg = Some(msg);

                            // send the modified commitment
                            ProceedResult::SendMsg(round_based::Outgoing {
                                recipient: outgoing.recipient,
                                msg: cggmp24::key_refresh::Msg::Round1(
                                    cggmp24::key_refresh::msg::MsgRound1 { commitment },
                                ),
                            })
                        }
                        cggmp24::key_refresh::Msg::Round3(..)
                        | cggmp24::key_refresh::Msg::ReliabilityCheck(..) => unreachable!(),
                    }
                }
                ProceedResult::NeedsOneMoreMessage => ProceedResult::NeedsOneMoreMessage,
                ProceedResult::Output(out) => ProceedResult::Output(Some(out)),
                ProceedResult::Yielded => ProceedResult::Yielded,
                ProceedResult::Error(err) => ProceedResult::Error(err),
            }
        }

        fn received_msg(
            &mut self,
            msg: round_based::Incoming<Self::Msg>,
        ) -> Result<(), round_based::Incoming<Self::Msg>> {
            self.honest_party.received_msg(msg)
        }
    }

    let mut sim = round_based::sim::Simulation::empty();

    // Add the malicious party
    sim.add_party(MaliciousParty {
        eid,
        honest_party: honest_party(0),
        modified_round2_msg: None,
        stopped: false,
    });

    // Add honest parties
    for i in 1..=2 {
        use sim_malicious_behavior::StateMachineExt as _;
        sim.add_party(honest_party(i).map_output(Some));
    }

    let mut results = sim.run().unwrap().into_vec();
    results.remove(0);
    let results = results
        .into_iter()
        .map(|x| Option::unwrap(x))
        .map(|x| {
            // `AuxInfo` doesn't implement `Debug`. We erase it, as it's not important: protocol
            // must fail with an error
            x.map(|_aux_info: cggmp24::key_share::AuxInfo| ())
        })
        .map(|x| format!("{x:?}"))
        .collect::<Vec<_>>();
    eprintln!("Results: {results:?}");
    assert_eq!(
        results,
        [
            "Err(KeyRefreshError(Aborted(InvalidPrmProof([(\
                AbortBlame { faulty_party: 0, data_message: 6, proof_message: 6 }, \
                InvalidProof\
            )]))))",
            "Err(KeyRefreshError(Aborted(InvalidPrmProof([(\
                AbortBlame { faulty_party: 0, data_message: 7, proof_message: 7 }, \
                InvalidProof\
            )]))))"
        ]
    );
}

fn poison_proof_in_signing_msg<E, D>(
    msg: cggmp24::signing::msg::Msg<E, D>,
) -> Vec<(cggmp24::signing::msg::Msg<E, D>, Vec<&'static str>)>
where
    E: generic_ec::Curve,
    D: digest::Digest,
{
    match msg {
        cggmp24::signing::msg::Msg::Round1a(_msg) => {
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

#[test]
fn invalid_proof_detected_in_signing() {
    // There's no branching on the choice of curve, so we can run this test on one curve only
    use generic_ec::curves::secp256k1::E;

    use cggmp24_tests::CurveParams;

    let mut rng = rand_dev::DevRng::new();

    let shares = cggmp24_tests::cached::SHARES.get_shares::<E>(Some(3), 5, true);

    let eid: [u8; 32] = rand::Rng::gen(&mut rng);
    let eid = cggmp24::ExecutionId::new(&eid);

    let parties_indexes_at_keygen = [0, 1, 2];

    let mut message_to_sign = [0; 100];
    rand::RngCore::fill_bytes(&mut rng, &mut message_to_sign);
    let message_to_sign =
        cggmp24::DataToSign::digest::<<E as CurveParams>::Digest>(&message_to_sign);

    // same party uses the same source of randomness across all simulations
    let rng = (0..3).map(|_| rng.fork()).collect::<Vec<_>>();

    sim_malicious_behavior::simulate_malicious_behavior(
        |i| {
            let mut rng = rng[usize::from(i)].clone();
            let key_share = &shares[usize::from(i)];
            round_based::state_machine::wrap_protocol(move |party| async move {
                cggmp24::signing(eid, i, &parties_indexes_at_keygen, key_share)
                    .enforce_reliable_broadcast(false)
                    .set_progress_tracer(
                        &mut cggmp24::progress::Stderr::new().with_prefix(format!("Party {i}")),
                    )
                    .sign(&mut rng, party, &message_to_sign)
                    .await
            })
        },
        3,
        poison_proof_in_signing_msg,
    );
}

/// This module is to be moved into `round_based`
mod sim_malicious_behavior {
    /// Runs multiple simulations of the protocol execution with one of parties behaving exactly
    /// like an honest party except that it sends a corrupted message in one particular round.
    /// Asserts that honest parties terminate with exact expected outcome.
    ///
    /// ## Inputs
    /// Accepts `party` that is used to construct an honest participant of the protocol, amount of
    /// parties `parties_n`, and `deviate` function.
    ///
    /// Deviate function accepts a protocol message, and returns different variats of corrupting
    /// that message and, per each variant, a list of outcomes (converted to string via
    /// [`std::fmt::Debug`]) which honest parties are expected to output if they receive that
    /// message. Typically, we want to corrupt ZK proofs to test that parties abort if invalid proof
    /// is received; since each message may contain multiple ZK proofs, multiple corruption variants
    /// are supported. Deviate function may return no corruption variants (an empty list), then this
    /// message is exluded from the tests and it is never corrupted.
    ///
    /// Deviate function must return lists of the same length for all messages from the same round.
    /// Otherwise, the simulation will panic. Deviate function may (and is expected to) return lists
    /// of different lengths for messages from different rounds.
    ///
    /// ## Simulation
    /// First, a normal protocol execution is carried out without any malicious behavior. In this
    /// phase, simulation learns the structure of the rounds. Deviate function is called on each
    /// message of each round to learn how many possible deviations there are.
    ///
    /// Then, we run a simulation per each round `i`, such that `deviate(msg_from_round_i)` returns
    /// non-empty list of deviations (of length `deviate(msg_from_round_i).len() == k`), and per
    /// each deviation `j` in `0..k`.
    ///
    /// In that simulation, party with index 0 is malicious, and other parties `1..parties_n` are honest.
    /// Malicious party behaves exactly like an honest one, except that in round `i`, instead of sending
    /// `honest_msg`, it sends `deviate(honest_msg)[j].0`.
    ///
    /// Each honest party `y in 1..parties_n` must detect abort in the next round (before receiving
    /// messages from round `i+1`) and output `result[y]`. We assert that `format!("{:?}",
    /// result[y]) == deviate(honest_msg)[j].1[y-1]`.
    pub fn simulate_malicious_behavior<S, T, E>(
        mut party: impl FnMut(u16) -> S,
        parties_n: u16,
        deviate: impl Fn(S::Msg) -> Vec<(S::Msg, Vec<&'static str>)>,
    ) where
        S: round_based::state_machine::StateMachine<Output = Result<T, E>>,
        S::Msg: round_based::ProtocolMessage + Clone + 'static,
        T: std::fmt::Debug,
        E: std::fmt::Debug,
    {
        use round_based::ProtocolMessage;

        assert!(
            parties_n >= 2,
            "there must be at least 2 parties in the protocol simulation, provided \
            parties_n={parties_n}"
        );

        // First, we run a simulation without malicious party.
        // We inspect all messages sent be party 0, and we keep track of how many deviations there
        // are available per each round, and the expected outcomes per each deviation
        let mut deviations_available =
            std::collections::BTreeMap::<u16, Vec<Vec<&'static str>>>::new();
        let mut sim = round_based::sim::Simulation::empty();

        let party0 = party(0).inspect_outgoing_msg(|outgoing: &round_based::Outgoing<S::Msg>| {
            let round_i = outgoing.msg.round();
            let deviations = deviate(outgoing.msg.clone());
            let expected_outcomes: Vec<Vec<&'static str>> = deviations
                .into_iter()
                .map(|(_, outcomes)| outcomes)
                .collect();
            match deviations_available.entry(round_i) {
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert_entry(expected_outcomes);
                }
                std::collections::btree_map::Entry::Occupied(e) => {
                    assert_eq!(
                        *e.get(),
                        expected_outcomes,
                        "`deviate` returned lists of different lengths (or different expected \
                            outcomes) for messages of the same round"
                    );
                }
            }
        });
        let party0 = WithStderr {
            inner: party0,
            prefix: Some("Party 0: ".to_owned()),
        };
        sim.add_party(party0);

        // Add the rest of parties as they are
        for i in 1..parties_n {
            sim.add_party(WithStderr {
                inner: party(i),
                prefix: Some(format!("Party {i}: ")),
            });
        }

        eprintln!("---------------------------");
        eprintln!("First simulation without malicious party");
        eprintln!();
        sim.run()
            .expect("simulation without malicious party failed")
            .expect_ok();

        eprintln!();
        eprintln!("Execution succeeded; structure of rounds:");
        for (round_i, expected_outcomes_per_deviation) in &deviations_available {
            eprintln!(
                "- Round {round_i}: {} possible deviation(s)",
                expected_outcomes_per_deviation.len()
            )
        }

        // Now, simulate protocol execution with party 0 being malicious. In each simulation,
        // malicious party behaves exactly like an honest, except that in `round_i`, instead
        // of sending `honest_msg`, it sends `deviate(honest_msg)[j]`
        for (round_i, deviations_possible_in_round) in deviations_available {
            for (j, expected_outcomes) in (0..).zip(&deviations_possible_in_round) {
                let mut sim = round_based::sim::Simulation::empty();

                // Add malicious party
                let malicious_party = MaliciousParty {
                    honest_party: party(0),
                    deviate: |msg| deviate(msg).into_iter().map(|(x, _)| x).collect(),
                    round_i,
                    deviation_index: j,
                    deviated: false,
                };
                let malicious_party = WithStderr {
                    inner: malicious_party,
                    prefix: Some("Party 0: ".to_owned()),
                };
                sim.add_party(malicious_party);

                // Add honest parties
                for i in 1..parties_n {
                    let party = party(i).map_output(|res| res.map_err(ProtocolError::Inner));
                    let party = WithStderr {
                        inner: party,
                        prefix: Some(format!("Party {i}: ")),
                    };
                    sim.add_party(party);
                }

                eprintln!();
                eprintln!("---------------------------");
                eprintln!(
                    "Simulate malicious party sending corrupted message at round {round_i} via \
                    deviation j={j} (out of {} possible deviations)",
                    deviations_possible_in_round.len()
                );
                // Run simulation
                let mut results = sim.run().expect("simulation failed").into_vec();
                // Output of malicious party is not interesting to us
                let _ = results.remove(0);
                let results: Vec<String> = results
                    .into_iter()
                    // No honest party can return `SimStopped` error by construction
                    .map(|res| match res {
                        Ok(x) => Ok(x),
                        Err(ProtocolError::Inner(e)) => Err(e),
                        Err(ProtocolError::SimStopped) => {
                            unreachable!("unreachable by construction")
                        }
                    })
                    // Stringify the output
                    .map(|res| format!("{res:?}"))
                    .collect();

                eprintln!("Simulation finished, parties output: {results:?}");

                // Assert that output of honest parties matches expectations
                assert_eq!(
                    results, *expected_outcomes,
                    "output of honest parties did not match the expected ones"
                );
            }
        }
    }

    struct MaliciousParty<H, F> {
        honest_party: H,
        deviate: F,
        round_i: u16,
        deviation_index: usize,
        deviated: bool,
    }
    impl<H, F, T, E> round_based::state_machine::StateMachine for MaliciousParty<H, F>
    where
        H: round_based::state_machine::StateMachine<Output = Result<T, E>>,
        H::Msg: round_based::ProtocolMessage,
        F: Fn(H::Msg) -> Vec<H::Msg>,
    {
        type Output = Result<T, ProtocolError<E>>;
        type Msg = H::Msg;

        fn proceed(
            &mut self,
        ) -> round_based::state_machine::ProceedResult<Self::Output, Self::Msg> {
            use round_based::state_machine::ProceedResult;
            use round_based::ProtocolMessage;

            match self.honest_party.proceed() {
                ProceedResult::SendMsg(mut outgoing) => {
                    if outgoing.msg.round() == self.round_i {
                        outgoing.msg =
                            (self.deviate)(outgoing.msg).swap_remove(self.deviation_index);
                        self.deviated = true;
                    }
                    ProceedResult::SendMsg(outgoing)
                }
                ProceedResult::NeedsOneMoreMessage => {
                    if self.deviated {
                        ProceedResult::Output(Err(ProtocolError::SimStopped))
                    } else {
                        ProceedResult::NeedsOneMoreMessage
                    }
                }
                ProceedResult::Output(res) => {
                    ProceedResult::Output(res.map_err(ProtocolError::Inner))
                }
                ProceedResult::Yielded => ProceedResult::Yielded,
                ProceedResult::Error(e) => ProceedResult::Error(e),
            }
        }
        fn received_msg(
            &mut self,
            msg: round_based::Incoming<Self::Msg>,
        ) -> Result<(), round_based::Incoming<Self::Msg>> {
            self.honest_party.received_msg(msg)
        }
    }
    #[derive(Debug, thiserror::Error)]
    enum ProtocolError<E> {
        #[error(transparent)]
        Inner(E),
        #[error("simulation stopped")]
        SimStopped,
    }

    pub struct InspectOutgoingMsg<S, F> {
        inner: S,
        f: F,
    }
    impl<S, F> round_based::state_machine::StateMachine for InspectOutgoingMsg<S, F>
    where
        S: round_based::state_machine::StateMachine,
        F: FnMut(&round_based::Outgoing<S::Msg>),
    {
        type Output = S::Output;
        type Msg = S::Msg;

        fn proceed(
            &mut self,
        ) -> round_based::state_machine::ProceedResult<Self::Output, Self::Msg> {
            use round_based::state_machine::ProceedResult;
            match self.inner.proceed() {
                ProceedResult::SendMsg(outgoing) => {
                    (self.f)(&outgoing);
                    ProceedResult::SendMsg(outgoing)
                }
                x => x,
            }
        }
        fn received_msg(
            &mut self,
            msg: round_based::Incoming<Self::Msg>,
        ) -> Result<(), round_based::Incoming<Self::Msg>> {
            self.inner.received_msg(msg)
        }
    }

    #[expect(dead_code)] // TODO: move to round_based
    pub struct MapOutgoingMsg<S, F> {
        inner: S,
        f: F,
    }
    impl<S, F> round_based::state_machine::StateMachine for MapOutgoingMsg<S, F>
    where
        S: round_based::state_machine::StateMachine,
        F: FnMut(round_based::Outgoing<S::Msg>) -> round_based::Outgoing<S::Msg>,
    {
        type Output = S::Output;
        type Msg = S::Msg;

        fn proceed(
            &mut self,
        ) -> round_based::state_machine::ProceedResult<Self::Output, Self::Msg> {
            use round_based::state_machine::ProceedResult;
            match self.inner.proceed() {
                ProceedResult::SendMsg(outgoing) => ProceedResult::SendMsg((self.f)(outgoing)),
                x => x,
            }
        }
        fn received_msg(
            &mut self,
            msg: round_based::Incoming<Self::Msg>,
        ) -> Result<(), round_based::Incoming<Self::Msg>> {
            self.inner.received_msg(msg)
        }
    }

    pub struct MapOutput<S, F> {
        inner: S,
        f: F,
    }
    impl<S, F, O> round_based::state_machine::StateMachine for MapOutput<S, F>
    where
        S: round_based::state_machine::StateMachine,
        F: FnMut(S::Output) -> O,
    {
        type Output = O;
        type Msg = S::Msg;

        fn proceed(
            &mut self,
        ) -> round_based::state_machine::ProceedResult<Self::Output, Self::Msg> {
            use round_based::state_machine::ProceedResult;

            match self.inner.proceed() {
                ProceedResult::Output(out) => ProceedResult::Output((self.f)(out)),
                ProceedResult::SendMsg(outgoing) => ProceedResult::SendMsg(outgoing),
                ProceedResult::NeedsOneMoreMessage => ProceedResult::NeedsOneMoreMessage,
                ProceedResult::Yielded => ProceedResult::Yielded,
                ProceedResult::Error(execution_error) => ProceedResult::Error(execution_error),
            }
        }
        fn received_msg(
            &mut self,
            msg: round_based::Incoming<Self::Msg>,
        ) -> Result<(), round_based::Incoming<Self::Msg>> {
            self.inner.received_msg(msg)
        }
    }

    pub trait StateMachineExt: round_based::state_machine::StateMachine {
        fn map_output<O, F>(self, f: F) -> MapOutput<Self, F>
        where
            F: FnMut(Self::Output) -> O,
            Self: Sized,
        {
            MapOutput { inner: self, f }
        }

        #[allow(dead_code)] // TODO: to be moved into `round_based`
        fn map_outgoing_msg<F>(self, f: F) -> MapOutgoingMsg<Self, F>
        where
            F: FnMut(round_based::Outgoing<Self::Msg>) -> round_based::Outgoing<Self::Msg>,
            Self: Sized,
        {
            MapOutgoingMsg { inner: self, f }
        }

        fn inspect_outgoing_msg<F>(self, f: F) -> InspectOutgoingMsg<Self, F>
        where
            F: FnMut(&round_based::Outgoing<Self::Msg>),
            Self: Sized,
        {
            InspectOutgoingMsg { inner: self, f }
        }
    }
    impl<S> StateMachineExt for S where S: round_based::state_machine::StateMachine {}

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

        fn proceed(
            &mut self,
        ) -> round_based::state_machine::ProceedResult<Self::Output, Self::Msg> {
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
}
