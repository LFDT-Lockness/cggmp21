//! Final acknowledgement of the refreshed shares.
//!
//! Each party proves knowledge of its new share and echoes every proof it accepts.
//! The round finishes only once a valid proof is held for every index. Early messages
//! sit in a [`round_based::rounds_router::round_buf::RoundBufBounded`] capped at `n`
//! messages from each party for the whole round.

use futures_util::SinkExt;
use generic_ec::{Curve, NonZero, Point, Scalar, SecretScalar};
use generic_ec_zkp::schnorr_pok;
use rand_core::{CryptoRng, RngCore};
use round_based::rounds_router::round_buf::RoundBufBounded;
use round_based::rounds_router::simple_store::RoundInput;
use round_based::rounds_router::{BufferedRound, MessagesStore, RoundsRouter};
use round_based::{Incoming, MessageType, Outgoing, ProtocolMessage, RoundMessage};
use serde::{Deserialize, Serialize};

use crate::errors::{IoError, StdError};
use crate::progress::Tracer;

/// Challenge input for the ACK proof of a new share.
///
/// The fields are the session id, the prover index, `rid`, the ACK commitment, and every new
/// public share, in party order.
pub struct RefreshAck<'a, E: Curve> {
    pub sid: crate::ExecutionId<'a>,
    pub prover: u16,
    pub rid: &'a [u8],
    pub sch_commit: &'a schnorr_pok::Commit<E>,
    pub public_shares: &'a [NonZero<Point<E>>],
}

impl<'a, E: Curve> RefreshAck<'a, E> {
    /// The non-threshold and threshold protocols use different tags.
    pub fn digest_with_tag(self, tag: &'a str) -> impl udigest::Digestable + 'a {
        udigest::inline_struct!(tag {
            sid: self.sid,
            prover: self.prover,
            rid: udigest::Bytes(self.rid),
            sch_commit: self.sch_commit,
            public_shares: self.public_shares,
        })
    }
}

/// Acknowledgement of one party's refreshed share
#[derive(Clone, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct MsgAck<E: Curve> {
    /// `None` when the sender is proving its own new share.
    /// `Some(k)` when this message forwards party `k`'s proof.
    pub k: Option<u16>,
    /// $A^*_k$
    pub A_star: schnorr_pok::Commit<E>,
    /// $\psi^*_k$
    pub psi_star: schnorr_pok::Proof<E>,
}

/// Runs the termination consensus: prove `x*_i`, then echo each newly accepted proof.
///
/// `challenge(prover, commitment)` is the ACK challenge for that prover's commitment and the
/// full vector of new public shares. `into_msg` wraps [`MsgAck`] in the protocol message.
///
/// Returns [`crate::InvalidArgs`] before sending when `i` is outside `0..n` or
/// `public_shares` does not have length `n`.
///
/// The local proof is broadcast with `k: None`. This party does not wait to receive its own
/// proof back. A direct message is a proof of the sender's share. A message with `k: Some(k)`
/// is a proof of party `k`'s share. The first valid proof for a party is kept and echoed. An
/// invalid proof, a duplicate, and an index outside the party set are ignored. This returns
/// once every other party's proof is held.
pub(crate) async fn consensus_on_termination<E, M, S, RecvErr, Out, SendErr, R, F, G>(
    rng: &mut R,
    outgoings: &mut Out,
    rounds: &mut RoundsRouter<M, S>,
    ack_round: &mut BufferedRound<RoundBufBounded<MsgAck<E>>>,
    i: u16,
    n: u16,
    x_star: &NonZero<SecretScalar<E>>,
    public_shares: &[NonZero<Point<E>>],
    tracer: &mut Option<&mut dyn Tracer>,
    mut challenge: F,
    into_msg: G,
) -> Result<(), crate::KeyRefreshError>
where
    E: Curve,
    R: RngCore + CryptoRng,
    M: ProtocolMessage + RoundMessage<MsgAck<E>> + 'static,
    S: futures_util::Stream<Item = Result<Incoming<M>, RecvErr>> + Unpin,
    RecvErr: core::error::Error + Send + Sync + 'static,
    Out: futures_util::Sink<Outgoing<M>, Error = SendErr> + Unpin,
    SendErr: StdError + Send + Sync + 'static,
    F: FnMut(u16, &schnorr_pok::Commit<E>) -> Scalar<E>,
    G: Fn(MsgAck<E>) -> M,
{
    if usize::from(i) >= usize::from(n) {
        return Err(crate::InvalidArgs::PartyIndexOutOfBounds.into());
    }
    if public_shares.len() != usize::from(n) {
        return Err(crate::InvalidArgs::PublicShareCount.into());
    }

    let mut recvd_i = RoundInput::<()>::p2p(i, n);
    let (tau_star, A_star) = schnorr_pok::prover_commits_ephemeral_secret::<E, _>(rng);
    let e_star = challenge(i, &A_star);
    let psi_star = schnorr_pok::prove(&tau_star, &schnorr_pok::Challenge { nonce: e_star }, x_star);
    tracer.round_begins();
    tracer.send_msg();
    outgoings
        .send(Outgoing::broadcast(into_msg(MsgAck {
            k: None,
            A_star,
            psi_star,
        })))
        .await
        .map_err(IoError::send_message)?;
    tracer.msg_sent();

    while recvd_i.wants_more() {
        tracer.receive_msgs();
        let incoming = rounds
            .next_msg_in(ack_round)
            .await
            .map_err(IoError::receive_buffered)?;
        tracer.msgs_received();

        // A direct message proves the sender's share. A forward proves `k`.
        let k = incoming.msg.k.unwrap_or(incoming.sender);
        // This party, a filled slot, and an index past the party set are not open.
        if !recvd_i.needs_msg_from(k) {
            continue;
        }
        // `k` is now used as a subscript, the same way `i` was checked at entry.
        debug_assert!(usize::from(k) < usize::from(n));
        let e_star = challenge(k, &incoming.msg.A_star);
        if incoming
            .msg
            .psi_star
            .verify(
                &incoming.msg.A_star,
                &schnorr_pok::Challenge { nonce: e_star },
                public_shares[usize::from(k)].as_ref(),
            )
            .is_err()
        {
            continue;
        }
        // Record as p2p so a broadcast delivery and a p2p delivery both fit the store.
        recvd_i
            .add_message(Incoming {
                id: incoming.id,
                sender: k,
                msg_type: MessageType::P2P,
                msg: (),
            })
            .map_err(|err| IoError::ReceiveMessage(alloc::boxed::Box::new(err)))?;

        tracer.send_msg();
        outgoings
            .send(Outgoing::broadcast(into_msg(MsgAck {
                k: Some(k),
                A_star: incoming.msg.A_star.clone(),
                psi_star: incoming.msg.psi_star.clone(),
            })))
            .await
            .map_err(IoError::send_message)?;
        tracer.msg_sent();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "state-machine")]
    use alloc::vec::Vec;

    use generic_ec::curves::Secp256k1;
    #[cfg(feature = "state-machine")]
    use generic_ec::{NonZero, Point, Scalar, SecretScalar};
    #[cfg(feature = "state-machine")]
    use generic_ec_zkp::schnorr_pok;
    #[cfg(feature = "state-machine")]
    use rand_core::{CryptoRng, RngCore};

    #[cfg(feature = "state-machine")]
    use round_based::rounds_router::round_buf::RoundBufBounded;
    use round_based::RoundMessage;
    #[cfg(feature = "state-machine")]
    use round_based::{Incoming, MessageType, ProtocolMessage};
    #[cfg(feature = "state-machine")]
    use serde::{Deserialize, Serialize};
    use sha2::Sha256;

    use super::MsgAck;
    #[cfg(feature = "state-machine")]
    use super::RefreshAck;
    use crate::security_level::SecurityLevel128;
    #[cfg(feature = "state-machine")]
    use crate::ExecutionId;

    type E = Secp256k1;

    #[cfg(feature = "state-machine")]
    type SecretShare = NonZero<SecretScalar<E>>;
    #[cfg(feature = "state-machine")]
    type PublicShare = NonZero<Point<E>>;

    #[cfg(feature = "state-machine")]
    fn challenge(
        sid: ExecutionId<'_>,
        rid: &[u8],
        prover: u16,
        A_star: &schnorr_pok::Commit<E>,
        public_shares: &[NonZero<Point<E>>],
    ) -> Scalar<E> {
        let ack = RefreshAck {
            sid,
            prover,
            rid,
            sch_commit: A_star,
            public_shares,
        }
        .digest_with_tag("dfns.cggmp24.key_refresh.test.refresh_ack");
        Scalar::from_hash::<Sha256>(&ack)
    }

    #[cfg(feature = "state-machine")]
    fn sample_shares<R: RngCore + CryptoRng>(
        rng: &mut R,
        n: u16,
    ) -> (Vec<SecretShare>, Vec<PublicShare>) {
        let secrets = (0..n)
            .map(|_| NonZero::<SecretScalar<E>>::random(rng))
            .collect::<Vec<_>>();
        let public_shares = secrets
            .iter()
            .map(|secret| Point::generator() * secret)
            .collect();
        (secrets, public_shares)
    }

    #[cfg(feature = "state-machine")]
    fn prove<R: RngCore + CryptoRng>(
        rng: &mut R,
        sid: ExecutionId<'_>,
        rid: &[u8],
        prover: u16,
        secret: &NonZero<SecretScalar<E>>,
        public_shares: &[NonZero<Point<E>>],
    ) -> MsgAck<E> {
        let (tau_star, A_star) = schnorr_pok::prover_commits_ephemeral_secret::<E, _>(rng);
        let e_star = challenge(sid, rid, prover, &A_star, public_shares);
        let psi_star =
            schnorr_pok::prove(&tau_star, &schnorr_pok::Challenge { nonce: e_star }, secret);
        MsgAck {
            k: None,
            A_star,
            psi_star,
        }
    }

    #[test]
    fn ack_round_number_is_appended() {
        assert_eq!(
            <crate::non_threshold::Msg<E, SecurityLevel128, Sha256> as RoundMessage<MsgAck<E>>>::ROUND,
            6
        );
        assert_eq!(
            <crate::threshold::Msg<E, SecurityLevel128, Sha256> as RoundMessage<MsgAck<E>>>::ROUND,
            6
        );
    }

    #[cfg(feature = "state-machine")]
    #[derive(Clone, ProtocolMessage, Serialize, Deserialize)]
    #[serde(bound = "")]
    enum TestMsg {
        Ack(MsgAck<E>),
    }

    #[cfg(feature = "state-machine")]
    fn ack(msg: &TestMsg) -> &MsgAck<E> {
        match msg {
            TestMsg::Ack(ack) => ack,
        }
    }

    /// Party `i` runs the termination round. Incoming messages are fed through the state machine.
    ///
    /// `None` means the party is still waiting. The stream is not closed, so a missing
    /// acknowledgement does not become an I/O error.
    #[cfg(feature = "state-machine")]
    fn run_party0(
        mut rng: impl RngCore + CryptoRng + 'static,
        secret: SecretShare,
        public_shares: Vec<PublicShare>,
        sid_bytes: [u8; 32],
        rid: [u8; 32],
        i: u16,
        n: u16,
        incoming: Vec<(u16, MsgAck<E>)>,
    ) -> (Vec<MsgAck<E>>, Option<Result<(), crate::KeyRefreshError>>) {
        use round_based::state_machine::{wrap_protocol, ProceedResult, StateMachine};
        use round_based::{Delivery, Mpc, MpcParty};

        let mut party = wrap_protocol(move |party| async move {
            let MpcParty { delivery, .. } = party.into_party();
            let (incomings, mut outgoings) = delivery.split();
            let mut rounds = round_based::rounds_router::RoundsRouter::<TestMsg>::builder();
            let mut ack_round = rounds.add_buffered_round(RoundBufBounded::new(n, usize::from(n)));
            let mut rounds = rounds.listen(incomings);
            let mut tracer = None;
            let sid = ExecutionId::new(&sid_bytes);
            super::consensus_on_termination(
                &mut rng,
                &mut outgoings,
                &mut rounds,
                &mut ack_round,
                i,
                n,
                &secret,
                &public_shares,
                &mut tracer,
                |prover, A_star| challenge(sid, &rid, prover, A_star, &public_shares),
                TestMsg::Ack,
            )
            .await
        });

        let mut sent = Vec::new();
        let mut incoming = incoming.into_iter().enumerate();
        let output = loop {
            match party.proceed() {
                ProceedResult::SendMsg(msg) => sent.push(ack(&msg.msg).clone()),
                ProceedResult::NeedsOneMoreMessage => match incoming.next() {
                    Some((id, (sender, msg))) => {
                        party
                            .received_msg(Incoming {
                                id: u64::try_from(id).expect("message id fits in u64"),
                                sender,
                                msg_type: MessageType::Broadcast,
                                msg: TestMsg::Ack(msg),
                            })
                            .unwrap_or_else(|_| panic!("party rejected an acknowledgement"));
                    }
                    None => break None,
                },
                ProceedResult::Yielded => {}
                ProceedResult::Output(out) => break Some(out),
                ProceedResult::Error(err) => panic!("state machine error: {err}"),
            }
        };
        (sent, output)
    }

    #[cfg(feature = "state-machine")]
    fn echoes(sent: &[MsgAck<E>]) -> &[MsgAck<E>] {
        &sent[1..]
    }

    #[cfg(feature = "state-machine")]
    fn finished(
        output: Option<Result<(), crate::KeyRefreshError>>,
    ) -> Result<(), crate::KeyRefreshError> {
        output.expect("termination consensus is still waiting")
    }

    #[cfg(feature = "state-machine")]
    #[test]
    fn incorrect_inputs_return_before_sending() {
        let mut rng = rand_dev::DevRng::new();
        let (secrets, public_shares) = sample_shares(&mut rng, 3);
        let sid_bytes = [7u8; 32];
        let rid = [9u8; 32];

        let (sent, output) = run_party0(
            rng.fork(),
            secrets[0].clone(),
            public_shares.clone(),
            sid_bytes,
            rid,
            3,
            3,
            alloc::vec![],
        );
        assert!(sent.is_empty());
        assert!(matches!(
            finished(output),
            Err(crate::KeyRefreshError(crate::Reason::InvalidArgs(
                crate::InvalidArgs::PartyIndexOutOfBounds
            )))
        ));

        let (sent, output) = run_party0(
            rng,
            secrets[0].clone(),
            public_shares[..2].to_vec(),
            sid_bytes,
            rid,
            0,
            3,
            alloc::vec![],
        );
        assert!(sent.is_empty());
        assert!(matches!(
            finished(output),
            Err(crate::KeyRefreshError(crate::Reason::InvalidArgs(
                crate::InvalidArgs::PublicShareCount
            )))
        ));
    }

    #[cfg(feature = "state-machine")]
    #[test]
    fn index_past_the_end_is_ignored() {
        let mut rng = rand_dev::DevRng::new();
        let (secrets, public_shares) = sample_shares(&mut rng, 3);
        let sid_bytes = [7u8; 32];
        let rid = [9u8; 32];
        let sid = ExecutionId::new(&sid_bytes);
        let mut out_of_range = prove(&mut rng, sid, &rid, 1, &secrets[1], &public_shares);
        out_of_range.k = Some(3);
        let ack1 = prove(&mut rng, sid, &rid, 1, &secrets[1], &public_shares);
        let ack2 = prove(&mut rng, sid, &rid, 2, &secrets[2], &public_shares);

        let (sent, output) = run_party0(
            rng,
            secrets[0].clone(),
            public_shares,
            sid_bytes,
            rid,
            0,
            3,
            alloc::vec![(1, out_of_range), (1, ack1.clone()), (2, ack2.clone())],
        );
        finished(output).unwrap_or_else(|err| panic!("termination consensus failed: {err}"));
        let echoed = echoes(&sent);
        assert_eq!(echoed.len(), 2);
        assert_eq!(echoed[0].k, Some(1));
        assert_eq!(echoed[0].A_star.0, ack1.A_star.0);
        assert_eq!(echoed[1].k, Some(2));
        assert_eq!(echoed[1].A_star.0, ack2.A_star.0);
    }

    #[cfg(feature = "state-machine")]
    #[test]
    fn direct_acks_complete_and_a_duplicate_is_ignored() {
        let mut rng = rand_dev::DevRng::new();
        let (secrets, public_shares) = sample_shares(&mut rng, 3);
        let sid_bytes = [7u8; 32];
        let rid = [9u8; 32];
        let sid = ExecutionId::new(&sid_bytes);
        let ack1 = prove(&mut rng, sid, &rid, 1, &secrets[1], &public_shares);
        let ack2 = prove(&mut rng, sid, &rid, 2, &secrets[2], &public_shares);

        let (sent, output) = run_party0(
            rng,
            secrets[0].clone(),
            public_shares,
            sid_bytes,
            rid,
            0,
            3,
            alloc::vec![(1, ack1.clone()), (1, ack1.clone()), (2, ack2.clone())],
        );
        finished(output).unwrap_or_else(|err| panic!("termination consensus failed: {err}"));
        let echoed = echoes(&sent);
        assert_eq!(echoed.len(), 2);
        assert_eq!(echoed[0].k, Some(1));
        assert_eq!(echoed[0].A_star.0, ack1.A_star.0);
        assert_eq!(echoed[1].k, Some(2));
        assert_eq!(echoed[1].A_star.0, ack2.A_star.0);
    }

    #[cfg(feature = "state-machine")]
    #[test]
    fn forward_fills_the_relayed_slot() {
        let mut rng = rand_dev::DevRng::new();
        let (secrets, public_shares) = sample_shares(&mut rng, 3);
        let sid_bytes = [7u8; 32];
        let rid = [9u8; 32];
        let sid = ExecutionId::new(&sid_bytes);
        let mut forwarded = prove(&mut rng, sid, &rid, 2, &secrets[2], &public_shares);
        forwarded.k = Some(2);
        let ack1 = prove(&mut rng, sid, &rid, 1, &secrets[1], &public_shares);

        let (sent, output) = run_party0(
            rng,
            secrets[0].clone(),
            public_shares,
            sid_bytes,
            rid,
            0,
            3,
            alloc::vec![(1, forwarded.clone()), (1, ack1.clone())],
        );
        finished(output).unwrap_or_else(|err| panic!("termination consensus failed: {err}"));
        let echoed = echoes(&sent);
        assert_eq!(echoed.len(), 2);
        assert_eq!(echoed[0].k, Some(2));
        assert_eq!(echoed[0].A_star.0, forwarded.A_star.0);
        assert_eq!(echoed[1].k, Some(1));
        assert_eq!(echoed[1].A_star.0, ack1.A_star.0);
    }

    #[cfg(feature = "state-machine")]
    #[test]
    fn missing_slot_does_not_complete() {
        let mut rng = rand_dev::DevRng::new();
        let (secrets, public_shares) = sample_shares(&mut rng, 3);
        let sid_bytes = [7u8; 32];
        let rid = [9u8; 32];
        let sid = ExecutionId::new(&sid_bytes);
        let ack1 = prove(&mut rng, sid, &rid, 1, &secrets[1], &public_shares);

        let (sent, output) = run_party0(
            rng,
            secrets[0].clone(),
            public_shares,
            sid_bytes,
            rid,
            0,
            3,
            alloc::vec![(1, ack1.clone())],
        );
        assert!(output.is_none());
        let echoed = echoes(&sent);
        assert_eq!(echoed.len(), 1);
        assert_eq!(echoed[0].k, Some(1));
        assert_eq!(echoed[0].A_star.0, ack1.A_star.0);
    }

    #[cfg(feature = "state-machine")]
    #[test]
    fn withheld_direct_ack_is_replaced_by_forward() {
        use round_based::state_machine::{wrap_protocol, ProceedResult, StateMachine};
        use round_based::{Delivery, Mpc, MpcParty};

        async fn run<R, Party>(
            mut rng: R,
            party: Party,
            i: u16,
            secret: NonZero<SecretScalar<E>>,
            public_shares: Vec<NonZero<Point<E>>>,
            sid: ExecutionId<'static>,
            rid: [u8; 32],
        ) -> Result<(), crate::KeyRefreshError>
        where
            R: RngCore + CryptoRng,
            Party: Mpc<ProtocolMessage = TestMsg>,
        {
            let MpcParty { delivery, .. } = party.into_party();
            let (incomings, mut outgoings) = delivery.split();
            let mut rounds = round_based::rounds_router::RoundsRouter::<TestMsg>::builder();
            let mut ack_round = rounds.add_buffered_round(RoundBufBounded::new(3, 3));
            let mut rounds = rounds.listen(incomings);
            let mut tracer = None;
            super::consensus_on_termination(
                &mut rng,
                &mut outgoings,
                &mut rounds,
                &mut ack_round,
                i,
                3,
                &secret,
                &public_shares,
                &mut tracer,
                |prover, A_star| challenge(sid, &rid, prover, A_star, &public_shares),
                TestMsg::Ack,
            )
            .await
        }

        fn proceed(
            party: &mut impl StateMachine<Msg = TestMsg, Output = Result<(), crate::KeyRefreshError>>,
        ) -> (Vec<TestMsg>, Option<Result<(), crate::KeyRefreshError>>) {
            let mut sent = Vec::new();
            loop {
                match party.proceed() {
                    ProceedResult::SendMsg(msg) => sent.push(msg.msg),
                    ProceedResult::NeedsOneMoreMessage => return (sent, None),
                    ProceedResult::Yielded => {}
                    ProceedResult::Output(out) => return (sent, Some(out)),
                    ProceedResult::Error(err) => panic!("state machine error: {err}"),
                }
            }
        }

        fn feed(sender: u16, msg: &TestMsg) -> Incoming<TestMsg> {
            Incoming {
                id: 0,
                sender,
                msg_type: MessageType::P2P,
                msg: msg.clone(),
            }
        }

        let mut rng = rand_dev::DevRng::new();
        let (secrets, public_shares) = sample_shares(&mut rng, 3);
        static SID_BYTES: [u8; 32] = [4u8; 32];
        let rid = [6u8; 32];
        let sid = ExecutionId::new(&SID_BYTES);

        let secret0 = secrets[0].clone();
        let secret1 = secrets[1].clone();
        let secret2 = secrets[2].clone();
        let shares0 = public_shares.clone();
        let shares1 = public_shares.clone();
        let shares2 = public_shares;
        let rng0 = rng.fork();
        let rng1 = rng.fork();
        let rng2 = rng.fork();

        let mut party0 =
            wrap_protocol(move |party| run(rng0, party, 0, secret0, shares0, sid, rid));
        let mut party1 =
            wrap_protocol(move |party| run(rng1, party, 1, secret1, shares1, sid, rid));
        let mut party2 =
            wrap_protocol(move |party| run(rng2, party, 2, secret2, shares2, sid, rid));

        let (own0, output) = proceed(&mut party0);
        assert!(output.is_none() && own0.len() == 1);
        let (own2, output) = proceed(&mut party2);
        assert!(output.is_none() && own2.len() == 1);
        let (_own1, output) = proceed(&mut party1);
        assert!(output.is_none());

        // Party 2 accepts party 0 and forwards that proof. Party 1 never sees party 0's direct ACK.
        party2
            .received_msg(feed(0, &own0[0]))
            .unwrap_or_else(|_| panic!("party 2 rejected party 0's ack"));
        let (forward, output) = proceed(&mut party2);
        assert!(output.is_none());
        assert!(matches!(ack(&forward[0]).k, Some(0)));
        assert_eq!(ack(&forward[0]).A_star.0, ack(&own0[0]).A_star.0);

        // Party 1 has its own slot and party 2's direct slot, and is still missing party 0.
        party1
            .received_msg(feed(2, &own2[0]))
            .unwrap_or_else(|_| panic!("party 1 rejected party 2's ack"));
        let (_relay, output) = proceed(&mut party1);
        assert!(output.is_none());

        party1
            .received_msg(feed(2, &forward[0]))
            .unwrap_or_else(|_| panic!("party 1 rejected the forward"));
        let (_relay, output) = proceed(&mut party1);
        output
            .expect("party 1 finishes from party 2's forward")
            .unwrap();
    }
}
