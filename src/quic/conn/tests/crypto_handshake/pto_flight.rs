//! Encrypted flight ledger: ACK loss is separate from missing response data.
use super::*;
use std::collections::BTreeSet;

fn settled() -> (Connection, Peer) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (mut conn, mut peer) = Peer::from_pair(tls_tickets::production_pair_with_streams(
        crate::quic::endpoint::tls_config(),
        false,
        tls_tickets::client_params(),
        cert,
        16_384,
    ));
    let mut hello = Vec::new();
    assert!(peer.tls.write_hs(&mut hello).is_none());
    let mut body = Vec::new();
    frame::put_crypto(&mut body, 0, &hello);
    peer.send(&mut conn, Space::Initial, &body);
    peer.drain(&mut conn);
    peer.complete(&mut conn);
    (conn, peer)
}

fn replies(packets: &[(Space, u64, Vec<u8>)]) -> BTreeSet<u64> {
    packets
        .iter()
        .flat_map(|(_, _, plain)| frame::Frames::new(plain))
        .filter_map(|f| match f.unwrap() {
            frame::Frame::Stream {
                id,
                offset,
                fin,
                data,
            } if id & 3 == 0 => {
                assert_eq!(offset, 0);
                assert_eq!(data, RESPONSE);
                assert!(fin);
                Some(id)
            }
            _ => None,
        })
        .collect()
}

fn ack_all(conn: &mut Connection, peer: &mut Peer, packets: &[(Space, u64, Vec<u8>)]) {
    if packets.is_empty() {
        return;
    }
    let mut ranges: Vec<_> = packets
        .iter()
        .map(|(space, pn, _)| {
            assert_eq!(*space, Space::Data);
            (*pn, *pn)
        })
        .collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (lo, hi) in ranges {
        if let Some(last) = merged.last_mut()
            && lo <= last.1 + 1
        {
            last.1 = last.1.max(hi);
        } else {
            merged.push((lo, hi));
        }
    }
    merged.reverse();
    let mut body = Vec::new();
    frame::put_ack(&mut body, &merged, 0);
    peer.send(conn, Space::Data, &body);
}

fn batch(conn: &mut Connection, peer: &mut Peer, first: u64, count: u64) {
    let mut body = Vec::new();
    for n in first..first + count {
        frame::put_stream(&mut body, n * 4, 0, true, b"request");
    }
    peer.send(conn, Space::Data, &body);
}

#[test]
fn bounded_pto_rotates_across_the_whole_flight_without_acknowledgements() {
    let (mut conn, mut peer) = settled();
    let mut originals = Vec::new();
    for n in 0..128 {
        batch(&mut conn, &mut peer, 1 + n * 32, 32);
        originals.extend(peer.drain(&mut conn));
    }
    let expected = replies(&originals);
    let charged = conn.send_credit.sent;
    let mut probed = BTreeSet::new();
    for _ in 0..64 {
        let before = peer.datagrams;
        conn.on_timeout(conn.timeout().unwrap());
        let packets = peer.drain(&mut conn);
        assert!((1..=2).contains(&(peer.datagrams - before)));
        let ids = replies(&packets);
        assert!(!ids.is_empty());
        assert!(ids.is_subset(&expected));
        probed.extend(ids);
        assert_eq!(conn.finished, 1);
        assert_eq!(conn.send_credit.sent, charged);
    }
    assert_eq!(probed, expected, "unacknowledged cohorts must not starve");
    ack_all(&mut conn, &mut peer, &originals);
    assert_eq!(conn.finished, 4097);
    assert!(conn.streams.is_empty());
    assert!(conn.timeout().is_none());
}

#[test]
fn bounded_pto_recovers_missing_encrypted_tail_and_retires_once() {
    for missing in [1, 2, 5] {
        let (mut conn, mut peer) = settled();
        let mut received = Vec::new();
        for n in 0..32 {
            batch(&mut conn, &mut peer, 1 + n * 32, 32);
            received.extend(peer.drain_filtered(&mut conn, |_| n < 32 - missing));
        }
        let mut delivered = replies(&received);
        assert_eq!(delivered.len(), ((32 - missing) * 32) as usize);
        let charged = conn.send_credit.sent;
        ack_all(&mut conn, &mut peer, &received);
        assert_eq!(conn.finished, delivered.len() as u64 + 1);
        // No ACK is sent for missing ciphertext. Deliver and acknowledge each
        // bounded probe until the entire exact response/FIN ledger is complete.
        for _ in 0..missing {
            if delivered.len() == 1024 {
                break;
            }
            let before = peer.datagrams;
            // An ACK of a probe can establish packet-threshold loss for a
            // larger suffix. Drain that mandatory recovery separately from
            // the bounded work newly selected by a PTO.
            let pto = !conn.wants_send();
            if pto {
                conn.on_timeout(conn.timeout().unwrap());
            }
            let retries = peer.drain(&mut conn);
            assert!(peer.datagrams > before);
            if pto {
                assert!((1..=2).contains(&(peer.datagrams - before)));
            }
            delivered.extend(replies(&retries));
            ack_all(&mut conn, &mut peer, &retries);
            ack_all(&mut conn, &mut peer, &retries);
            assert_eq!(conn.finished, delivered.len() as u64 + 1);
            assert_eq!(conn.send_credit.sent, charged);
        }
        assert_eq!(delivered, (1..=1024).map(|n| n * 4).collect());
        assert!(conn.streams.is_empty());
        assert!(conn.timeout().is_none());
        assert!(!conn.wants_send());
    }
}

#[test]
fn late_unscheduled_ack_preserves_queued_probes_and_cancels_exact_cohorts() {
    let (mut conn, mut peer) = settled();
    let mut originals = Vec::new();
    for n in 0..4 {
        batch(&mut conn, &mut peer, 1 + n * 32, 32);
        originals.extend(peer.drain(&mut conn));
    }
    conn.on_timeout(conn.timeout().unwrap());
    assert_eq!(conn.send_credit.responses.len(), 64);
    assert_eq!(conn.unacked.len(), 64);
    // ACK packet 3 (not selected for PTO), then the original selected copies,
    // before any probe is emitted. Packet 4 remains recoverable in the compact
    // suffix; no ACK is allowed to erase its delivery obligation.
    ack_all(&mut conn, &mut peer, &originals[2..3]);
    assert_eq!(conn.finished, 33);
    ack_all(&mut conn, &mut peer, &originals[..2]);
    assert_eq!(conn.finished, 97);
    assert!(!conn.wants_send());
    assert!(conn.timeout().is_some());
    conn.on_timeout(conn.timeout().unwrap());
    let retry = peer.drain(&mut conn);
    assert_eq!(replies(&retry), replies(&originals[3..]));
    ack_all(&mut conn, &mut peer, &retry);
    ack_all(&mut conn, &mut peer, &originals);
    assert_eq!(conn.finished, 129);
    assert!(conn.timeout().is_none());
}

#[test]
fn encrypted_pto_flight_ledger() {
    for count in [1, 2, 32, 128] {
        let (mut conn, mut peer) = settled();
        let before = (peer.datagrams, peer.wire_bytes);
        let mut originals = Vec::new();
        let mut expected = BTreeSet::new();
        for batch in 0..count {
            let mut body = Vec::new();
            for n in 0..32 {
                let id = (1 + batch * 32 + n) * 4;
                frame::put_stream(&mut body, id, 0, true, b"request");
                expected.insert(id);
            }
            peer.send(&mut conn, Space::Data, &body);
            let packets = peer.drain(&mut conn);
            assert_eq!(packets.len(), 1);
            originals.extend(packets);
        }
        assert_eq!(replies(&originals), expected);
        assert_eq!(conn.finished, 1, "received is not acknowledged");
        let original_wire = (peer.datagrams - before.0, peer.wire_bytes - before.1);
        assert_eq!(original_wire.0, count as usize);
        let charged = conn.send_credit.sent;
        let before = (peer.datagrams, peer.wire_bytes);
        conn.on_timeout(conn.timeout().unwrap());
        let retries = peer.drain(&mut conn);
        let retried = replies(&retries);
        assert!(!retried.is_empty());
        assert!(retried.is_subset(&expected));
        let retry_wire = (peer.datagrams - before.0, peer.wire_bytes - before.1);
        assert_eq!(conn.finished, 1);
        assert_eq!(
            conn.send_credit.sent, charged,
            "retries must not consume credit"
        );
        assert!(conn.timeout().is_some());
        // One late ACK covers the original flight, including any unscheduled
        // replies. Repeated ACKs must not retire them or grant credit twice.
        ack_all(&mut conn, &mut peer, &originals);
        assert_eq!(conn.finished, expected.len() as u64 + 1);
        ack_all(&mut conn, &mut peer, &originals);
        ack_all(&mut conn, &mut peer, &retries);
        assert_eq!(conn.finished, expected.len() as u64 + 1);
        assert!(conn.streams.is_empty());
        assert!(conn.unacked.is_empty());
        assert!(conn.send_credit.responses.is_empty());
        assert!(conn.ready.is_empty());
        assert!(!conn.wants_send());
        assert!(conn.timeout().is_none());
        assert_eq!(conn.send_credit.sent, charged);
        println!(
            "PTO_FLIGHT original_packets={} original_bytes={} retry_packets={} retry_bytes={} replies={} retried={} retired={}",
            original_wire.0,
            original_wire.1,
            retry_wire.0,
            retry_wire.1,
            expected.len(),
            retried.len(),
            conn.finished - 1
        );
    }
}
