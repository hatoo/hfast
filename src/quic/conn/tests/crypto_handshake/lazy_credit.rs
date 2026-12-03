//! Complete encrypted response cycles with an independent byte/FIN ledger.
use super::*;

fn settled(step: usize) -> (Connection, Peer) {
    let mut params = Vec::new();
    for (id, value) in [
        (4, if step == 0 { 1 << 30 } else { 3 }),
        (5, RESPONSE.len() as u64),
        (6, RESPONSE.len() as u64),
        (7, 3),
        (9, 8),
    ] {
        put_varint(&mut params, id);
        put_varint(&mut params, varint_len(value) as u64);
        put_varint(&mut params, value);
    }
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (mut conn, mut peer) = Peer::from_pair(tls_tickets::production_pair_with_streams(
        crate::quic::endpoint::tls_config(),
        false,
        params,
        cert,
        16384,
    ));
    let mut hello = Vec::new();
    assert!(peer.tls.write_hs(&mut hello).is_none());
    let mut body = Vec::new();
    frame::put_crypto(&mut body, 0, &hello);
    peer.send(&mut conn, Space::Initial, &body);
    peer.drain(&mut conn);
    body.clear();
    frame::put_crypto(&mut body, 0, &peer.finished);
    peer.send(&mut conn, Space::Handshake, &body);
    assert!(!conn.tls.is_handshaking());
    peer.drain(&mut conn);
    for pn in std::mem::take(&mut peer.data_receipts) {
        peer.ack(&mut conn, Space::Data, pn);
    }
    assert_eq!(conn.send_credit.sent, 3);
    assert!(!conn.wants_send());
    assert!(conn.timeout().is_none());
    (conn, peer)
}

fn receive(
    conn: &mut Connection,
    peer: &mut Peer,
    first: usize,
    seen: &mut [usize],
    grant: Option<u64>,
) -> usize {
    let mut charged = 0;
    let packets = peer.drain(conn);
    let mut acknowledged = grant.is_none();
    for (space, pn, plain) in packets {
        assert_eq!(space, Space::Data);
        for f in frame::Frames::new(&plain) {
            match f.unwrap() {
                frame::Frame::Stream {
                    id,
                    offset,
                    data,
                    fin,
                } if id & 3 == 0 => {
                    let i = id as usize / 4 - first;
                    assert!(i < seen.len());
                    assert_eq!(offset as usize, seen[i]);
                    assert_eq!(data, &RESPONSE[seen[i]..seen[i] + data.len()]);
                    assert!(!data.is_empty());
                    seen[i] += data.len();
                    charged += data.len();
                    assert_eq!(fin, seen[i] == RESPONSE.len());
                }
                frame::Frame::Ack {
                    largest,
                    first_range,
                    rest,
                    ..
                } => {
                    if let Some(grant) = grant {
                        acknowledged |= frame::AckRanges::new(largest, first_range, rest)
                            .any(|(lo, hi)| lo <= grant && grant <= hi);
                    }
                }
                frame::Frame::Padding
                | frame::Frame::MaxStreams { .. }
                | frame::Frame::MaxData(_) => {}
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        peer.ack(conn, Space::Data, pn);
    }
    assert!(
        acknowledged,
        "each grant must be authenticated and acknowledged"
    );
    charged
}

#[test]
fn encrypted_credit_cycles_preserve_grants_responses_and_retirement() {
    for slots in [0, 1, 32] {
        for step in [0, 1, 2, RESPONSE.len()] {
            let (mut conn, mut peer) = settled(step);
            let before = (peer.datagrams, peer.wire_bytes);
            let mut completed = 0;
            let mut total = 0;
            let mut grants = 0;
            if slots == 0 {
                for limit in [3, 4, 4, 3, 5] {
                    let mut body = Vec::new();
                    put_varint(&mut body, frame::MAX_DATA);
                    put_varint(&mut body, limit);
                    let pn = u64::from(peer.next_pn);
                    peer.send(&mut conn, Space::Data, &body);
                    assert_eq!(receive(&mut conn, &mut peer, 0, &mut [], Some(pn)), 0);
                    grants += 1;
                }
            }
            // A complete full wave followed by a final short wave.
            for count in [slots, usize::from(slots > 0)] {
                let first = completed;
                let mut seen = vec![0; count];
                let mut body = Vec::new();
                for start in (0..count).step_by(32) {
                    body.clear();
                    for n in start..(start + 32).min(count) {
                        frame::put_stream(&mut body, ((first + n) * 4) as u64, 0, true, b"request");
                    }
                    peer.send(&mut conn, Space::Data, &body);
                }
                let mut received = receive(&mut conn, &mut peer, first, &mut seen, None);
                if step != 0 {
                    assert_eq!(received, 0);
                }
                while received < count * RESPONSE.len() {
                    let amount = step.min(count * RESPONSE.len() - received);
                    assert!(amount > 0);
                    body.clear();
                    put_varint(&mut body, frame::MAX_DATA);
                    put_varint(&mut body, 3 + total as u64 + amount as u64);
                    let pn = u64::from(peer.next_pn);
                    peer.send(&mut conn, Space::Data, &body);
                    assert!(conn.wants_send(), "grant-only traffic must wake the server");
                    assert_eq!(
                        receive(&mut conn, &mut peer, first, &mut seen, Some(pn)),
                        amount
                    );
                    received += amount;
                    total += amount;
                    grants += 1;
                }
                if step == 0 {
                    total += received;
                }
                completed += count;
                assert_eq!(seen, vec![RESPONSE.len(); count]);
                assert_eq!(conn.send_credit.sent, 3 + total as u64);
                assert_eq!(
                    (conn.finished, conn.base_stream),
                    (completed as u64, completed as u64)
                );
                assert_eq!(conn.data_seen, (completed * 7) as u64);
                assert!(
                    conn.streams.is_empty() && conn.ready.is_empty() && conn.unacked.is_empty()
                );
                assert!(
                    conn.send_credit.blocked.is_empty() && conn.send_credit.responses.is_empty()
                );
                assert!(conn.timeout().is_none());
                assert!(!conn.wants_send());
            }
            println!(
                "CREDIT_CYCLE slots={slots} step={step} responses={completed} grants={grants} bytes={total} packets={} wire_bytes={} connection_size={} request_size={}",
                peer.datagrams - before.0,
                peer.wire_bytes - before.1,
                std::mem::size_of::<Connection>(),
                std::mem::size_of::<Request>()
            );
        }
    }
}
