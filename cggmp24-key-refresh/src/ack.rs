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

/// Acknowledgement of one party's refreshed share.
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

/// Prove knowledge of `x*_i` and echo each accepted proof.
///
/// `challenge(prover, commitment)` is the ACK challenge for that prover's commitment and the
/// full vector of new public shares. `into_msg` wraps [`MsgAck`] in the protocol message.
///
/// Returns [`crate::InvalidArgs`] if `i` is outside `0..n` or `public_shares` is not length `n`.
/// Finishes once a valid proof is held for every other party.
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
        // Skip this party, a filled slot, and an index outside the party set.
        if !recvd_i.needs_msg_from(k) {
            continue;
        }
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
        // Store the accepted proof as p2p.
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

#[cfg(all(test, feature = "state-machine"))]
mod tests {
    use alloc::vec::Vec;

    use generic_ec::curves::Secp256k1;
    use generic_ec::{NonZero, Point, Scalar, SecretScalar};
    use generic_ec_zkp::schnorr_pok;
    use rand_core::{CryptoRng, RngCore};

    use round_based::rounds_router::round_buf::RoundBufBounded;
    use round_based::{Incoming, MessageType, ProtocolMessage};
    use serde::{Deserialize, Serialize};
    use sha2::Sha256;

    use super::MsgAck;
    use super::RefreshAck;
    use crate::ExecutionId;

    type E = Secp256k1;

    type SecretShare = NonZero<SecretScalar<E>>;
    type PublicShare = NonZero<Point<E>>;
    type SimParty = (
        Option<MsgAck<E>>,
        Vec<MsgAck<E>>,
        Option<Result<(), crate::KeyRefreshError>>,
    );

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

    #[derive(Clone, ProtocolMessage, Serialize, Deserialize)]
    #[serde(bound = "")]
    enum TestMsg {
        Ack(MsgAck<E>),
    }

    fn ack(msg: &TestMsg) -> &MsgAck<E> {
        match msg {
            TestMsg::Ack(ack) => ack,
        }
    }

    fn start_party(
        mut rng: impl RngCore + CryptoRng + 'static,
        secret: SecretShare,
        public_shares: Vec<PublicShare>,
        sid_bytes: [u8; 32],
        rid: [u8; 32],
        i: u16,
        n: u16,
    ) -> impl round_based::state_machine::StateMachine<
        Msg = TestMsg,
        Output = Result<(), crate::KeyRefreshError>,
    > {
        use round_based::state_machine::wrap_protocol;
        use round_based::{Delivery, Mpc, MpcParty};

        wrap_protocol(move |party| async move {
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
        })
    }

    fn drive(
        party: &mut impl round_based::state_machine::StateMachine<
            Msg = TestMsg,
            Output = Result<(), crate::KeyRefreshError>,
        >,
    ) -> (Vec<MsgAck<E>>, Option<Result<(), crate::KeyRefreshError>>) {
        use round_based::state_machine::ProceedResult;

        let mut sent = Vec::new();
        loop {
            match party.proceed() {
                ProceedResult::SendMsg(msg) => sent.push(ack(&msg.msg).clone()),
                ProceedResult::NeedsOneMoreMessage => return (sent, None),
                ProceedResult::Yielded => {}
                ProceedResult::Output(out) => return (sent, Some(out)),
                ProceedResult::Error(err) => panic!("state machine error: {err}"),
            }
        }
    }

    fn feed(
        party: &mut impl round_based::state_machine::StateMachine<
            Msg = TestMsg,
            Output = Result<(), crate::KeyRefreshError>,
        >,
        id: u64,
        sender: u16,
        msg: MsgAck<E>,
    ) {
        party
            .received_msg(Incoming {
                id,
                sender,
                msg_type: MessageType::Broadcast,
                msg: TestMsg::Ack(msg),
            })
            .unwrap_or_else(|_| panic!("party rejected an acknowledgement"));
    }

    /// Run party `i` on `incoming`.
    ///
    /// Returns its own acknowledgement, the forwards it sent, and the protocol output.
    /// The own acknowledgement is `None` if the party returned before sending.
    /// The output is `None` while the party is still waiting.
    fn sim_party(
        rng: impl RngCore + CryptoRng + 'static,
        secret: SecretShare,
        public_shares: Vec<PublicShare>,
        sid_bytes: [u8; 32],
        rid: [u8; 32],
        i: u16,
        n: u16,
        incoming: Vec<(u16, MsgAck<E>)>,
    ) -> SimParty {
        let mut party = start_party(rng, secret, public_shares, sid_bytes, rid, i, n);
        let (mut sent, mut output) = drive(&mut party);
        let mut incoming = incoming.into_iter().enumerate();
        while output.is_none() {
            match incoming.next() {
                Some((id, (sender, msg))) => {
                    feed(
                        &mut party,
                        u64::try_from(id).expect("message id fits in u64"),
                        sender,
                        msg,
                    );
                    let (more, next) = drive(&mut party);
                    sent.extend(more);
                    output = next;
                }
                None => break,
            }
        }
        let mut sent = sent.into_iter();
        let own = sent.next();
        (own, sent.collect(), output)
    }

    fn make_ack_msg(
        rng: impl RngCore + CryptoRng + 'static,
        secret: SecretShare,
        public_shares: Vec<PublicShare>,
        sid_bytes: [u8; 32],
        rid: [u8; 32],
        prover: u16,
    ) -> MsgAck<E> {
        let n = u16::try_from(public_shares.len()).expect("party count fits in u16");
        let (own, _, _) = sim_party(
            rng,
            secret,
            public_shares,
            sid_bytes,
            rid,
            prover,
            n,
            alloc::vec![],
        );
        own.expect("party sent no acknowledgement")
    }

    fn expect_finished(
        output: Option<Result<(), crate::KeyRefreshError>>,
    ) -> Result<(), crate::KeyRefreshError> {
        output.expect("termination consensus is still waiting")
    }

    #[test]
    fn incorrect_inputs_return_before_sending() {
        let mut rng = rand_dev::DevRng::new();
        let (secrets, public_shares) = sample_shares(&mut rng, 3);
        let sid_bytes = [7u8; 32];
        let rid = [9u8; 32];

        let (own, forwards, output) = sim_party(
            rng.fork(),
            secrets[0].clone(),
            public_shares.clone(),
            sid_bytes,
            rid,
            3,
            3,
            alloc::vec![],
        );
        assert!(own.is_none());
        assert!(forwards.is_empty());
        assert!(matches!(
            expect_finished(output),
            Err(crate::KeyRefreshError(crate::Reason::InvalidArgs(
                crate::InvalidArgs::PartyIndexOutOfBounds
            )))
        ));

        let (own, forwards, output) = sim_party(
            rng,
            secrets[0].clone(),
            public_shares[..2].to_vec(),
            sid_bytes,
            rid,
            0,
            3,
            alloc::vec![],
        );
        assert!(own.is_none());
        assert!(forwards.is_empty());
        assert!(matches!(
            expect_finished(output),
            Err(crate::KeyRefreshError(crate::Reason::InvalidArgs(
                crate::InvalidArgs::PublicShareCount
            )))
        ));
    }

    #[test]
    fn index_past_the_end_is_ignored() {
        let mut rng = rand_dev::DevRng::new();
        let (secrets, public_shares) = sample_shares(&mut rng, 3);
        let sid_bytes = [7u8; 32];
        let rid = [9u8; 32];
        let mut out_of_range = make_ack_msg(
            rng.fork(),
            secrets[1].clone(),
            public_shares.clone(),
            sid_bytes,
            rid,
            1,
        );
        out_of_range.k = Some(3);
        let ack1 = make_ack_msg(
            rng.fork(),
            secrets[1].clone(),
            public_shares.clone(),
            sid_bytes,
            rid,
            1,
        );
        let ack2 = make_ack_msg(
            rng.fork(),
            secrets[2].clone(),
            public_shares.clone(),
            sid_bytes,
            rid,
            2,
        );

        let (_own, echoed, output) = sim_party(
            rng,
            secrets[0].clone(),
            public_shares,
            sid_bytes,
            rid,
            0,
            3,
            alloc::vec![(1, out_of_range), (1, ack1.clone()), (2, ack2.clone())],
        );
        expect_finished(output).unwrap_or_else(|err| panic!("termination consensus failed: {err}"));
        assert_eq!(echoed.len(), 2);
        assert_eq!(echoed[0].k, Some(1));
        assert_eq!(echoed[0].A_star.0, ack1.A_star.0);
        assert_eq!(echoed[1].k, Some(2));
        assert_eq!(echoed[1].A_star.0, ack2.A_star.0);
    }

    #[test]
    fn direct_acks_complete_and_a_duplicate_is_ignored() {
        let mut rng = rand_dev::DevRng::new();
        let (secrets, public_shares) = sample_shares(&mut rng, 3);
        let sid_bytes = [7u8; 32];
        let rid = [9u8; 32];
        let ack1 = make_ack_msg(
            rng.fork(),
            secrets[1].clone(),
            public_shares.clone(),
            sid_bytes,
            rid,
            1,
        );
        let ack2 = make_ack_msg(
            rng.fork(),
            secrets[2].clone(),
            public_shares.clone(),
            sid_bytes,
            rid,
            2,
        );

        let (_own, echoed, output) = sim_party(
            rng,
            secrets[0].clone(),
            public_shares,
            sid_bytes,
            rid,
            0,
            3,
            alloc::vec![(1, ack1.clone()), (1, ack1.clone()), (2, ack2.clone())],
        );
        expect_finished(output).unwrap_or_else(|err| panic!("termination consensus failed: {err}"));
        assert_eq!(echoed.len(), 2);
        assert_eq!(echoed[0].k, Some(1));
        assert_eq!(echoed[0].A_star.0, ack1.A_star.0);
        assert_eq!(echoed[1].k, Some(2));
        assert_eq!(echoed[1].A_star.0, ack2.A_star.0);
    }

    #[test]
    fn forward_fills_the_relayed_slot() {
        let mut rng = rand_dev::DevRng::new();
        let (secrets, public_shares) = sample_shares(&mut rng, 3);
        let sid_bytes = [7u8; 32];
        let rid = [9u8; 32];
        let mut forwarded = make_ack_msg(
            rng.fork(),
            secrets[2].clone(),
            public_shares.clone(),
            sid_bytes,
            rid,
            2,
        );
        forwarded.k = Some(2);
        let ack1 = make_ack_msg(
            rng.fork(),
            secrets[1].clone(),
            public_shares.clone(),
            sid_bytes,
            rid,
            1,
        );

        let (_own, echoed, output) = sim_party(
            rng,
            secrets[0].clone(),
            public_shares,
            sid_bytes,
            rid,
            0,
            3,
            alloc::vec![(1, forwarded.clone()), (1, ack1.clone())],
        );
        expect_finished(output).unwrap_or_else(|err| panic!("termination consensus failed: {err}"));
        assert_eq!(echoed.len(), 2);
        assert_eq!(echoed[0].k, Some(2));
        assert_eq!(echoed[0].A_star.0, forwarded.A_star.0);
        assert_eq!(echoed[1].k, Some(1));
        assert_eq!(echoed[1].A_star.0, ack1.A_star.0);
    }

    #[test]
    fn missing_slot_does_not_complete() {
        let mut rng = rand_dev::DevRng::new();
        let (secrets, public_shares) = sample_shares(&mut rng, 3);
        let sid_bytes = [7u8; 32];
        let rid = [9u8; 32];
        let ack1 = make_ack_msg(
            rng.fork(),
            secrets[1].clone(),
            public_shares.clone(),
            sid_bytes,
            rid,
            1,
        );

        let (_own, echoed, output) = sim_party(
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
        assert_eq!(echoed.len(), 1);
        assert_eq!(echoed[0].k, Some(1));
        assert_eq!(echoed[0].A_star.0, ack1.A_star.0);
    }

    #[test]
    fn withheld_direct_ack_is_replaced_by_forward() {
        let mut rng = rand_dev::DevRng::new();
        let (secrets, public_shares) = sample_shares(&mut rng, 3);
        let sid_bytes = [4u8; 32];
        let rid = [6u8; 32];

        let mut party0 = start_party(
            rng.fork(),
            secrets[0].clone(),
            public_shares.clone(),
            sid_bytes,
            rid,
            0,
            3,
        );
        let mut party1 = start_party(
            rng.fork(),
            secrets[1].clone(),
            public_shares.clone(),
            sid_bytes,
            rid,
            1,
            3,
        );
        let mut party2 = start_party(rng, secrets[2].clone(), public_shares, sid_bytes, rid, 2, 3);

        let (own0, output) = drive(&mut party0);
        assert!(output.is_none() && own0.len() == 1);
        let (own2, output) = drive(&mut party2);
        assert!(output.is_none() && own2.len() == 1);
        let (_own1, output) = drive(&mut party1);
        assert!(output.is_none());

        // Party 2 forwards party 0's proof. Party 1 never sees party 0's direct ACK.
        feed(&mut party2, 0, 0, own0[0].clone());
        let (forward, output) = drive(&mut party2);
        assert!(output.is_none());
        assert!(matches!(forward[0].k, Some(0)));
        assert_eq!(forward[0].A_star.0, own0[0].A_star.0);

        // Party 1 still needs party 0's proof.
        feed(&mut party1, 0, 2, own2[0].clone());
        let (_relay, output) = drive(&mut party1);
        assert!(output.is_none());

        feed(&mut party1, 1, 2, forward[0].clone());
        let (_relay, output) = drive(&mut party1);
        output
            .expect("party 1 finishes from party 2's forward")
            .unwrap();
    }
}

#[cfg(test)]
const _: () = {
    use generic_ec::curves::Secp256k1;
    use sha2::Sha256;
    assert!(
        <crate::non_threshold::Msg<Secp256k1, crate::security_level::SecurityLevel128, Sha256>
            as RoundMessage<MsgAck<Secp256k1>>>::ROUND
            == 6
    );
    assert!(
        <crate::threshold::Msg<Secp256k1, crate::security_level::SecurityLevel128, Sha256>
            as RoundMessage<MsgAck<Secp256k1>>>::ROUND
            == 6
    );
};
