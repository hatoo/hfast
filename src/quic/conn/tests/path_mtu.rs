use super::*;
use std::collections::BTreeMap;

fn enabled(cap: u64) -> Connection {
    let mut c = data_connection();
    let (pn, _) = send_data(&mut c);
    acknowledge(&mut c, Space::Data, &[(pn, pn)]);
    c.peer.max_udp_payload_size = cap;
    c.enable_path_mtu_discovery();
    c.start_path_mtu_discovery();
    c
}

fn emit(c: &mut Connection) -> (u64, usize, Vec<u8>) {
    let pn = c.spaces[Space::Data as usize].next_pn;
    // Storage may already contain a previous datagram. Padding must not touch it.
    let mut out = vec![0xa5; 11];
    assert!(c.poll_transmit(&mut out).unwrap());
    assert_eq!(&out[..11], &[0xa5; 11]);
    let size = out.len() - 11;
    let packet = &mut out[11..];
    let keys = c.local_keys(Space::Data).unwrap();
    let offset = 1 + c.peer_cid.len();
    let (_, len) = unprotect_header(keys.header.as_ref(), packet, offset).unwrap();
    let (header, payload) = packet.split_at_mut(offset + len);
    let plain = keys
        .packet
        .decrypt_in_place(pn, header, payload)
        .unwrap()
        .to_vec();
    (pn, size, plain)
}

fn promote(c: &mut Connection, cap: usize) -> [u64; 2] {
    let mut numbers = [0; 2];
    for (i, expected) in [1200, cap].into_iter().enumerate() {
        let (pn, size, plain) = emit(c);
        assert_eq!(size, expected);
        assert_eq!(plain[0], frame::PING as u8);
        assert!(plain[1..].iter().all(|&b| b == 0));
        assert!(c.rtt_probe.is_none());
        assert!(c.loss_timeout().is_none());
        acknowledge(c, Space::Data, &[(pn, pn)]);
        numbers[i] = pn;
    }
    assert_eq!(c.path_mtu.as_ref().unwrap().current(), cap);
    numbers
}

#[test]
fn opt_in_and_completed_handshake_are_required_and_capped_peers_allocate_no_state() {
    let (mut c, finished) = data_connection_before_finished();
    c.enable_path_mtu_discovery();
    c.start_path_mtu_discovery();
    assert!(c.path_mtu.is_none());
    finish_handshake(&mut c, &finished);
    assert_eq!(c.path_mtu.as_ref().unwrap().probe_size(), Some(1200));
    assert!(data_connection().path_mtu.is_none());
    assert!(enabled(1200).path_mtu.is_none());
    assert!(!enabled(1200).wants_send());
}

#[test]
fn encrypted_probes_have_exact_size_for_all_cid_and_packet_number_widths() {
    for cap in [1201, 1300, 1400, 65527] {
        for cid in [0, 8, 20] {
            for pn in [2, 128, 32768, 8388608] {
                let mut c = enabled(cap);
                c.peer_cid = ConnectionId::new(&[1; 20][..cid]).unwrap();
                c.spaces[Space::Data as usize].next_pn = pn;
                c.spaces[Space::Data as usize].largest_acked = None;
                promote(&mut c, cap.min(1400) as usize);
                assert!(!c.wants_send());
                assert!(c.timeout().is_none());
            }
        }
    }
}

#[test]
fn sparse_wrong_space_and_forged_acks_cannot_promote() {
    let (mut c, peer, _) = key_updates::pair(true);
    let (pn, _) = send_data(&mut c);
    acknowledge(&mut c, Space::Data, &[(pn, pn)]);
    c.enable_path_mtu_discovery();
    c.start_path_mtu_discovery();
    let (base, _, _) = emit(&mut c);
    acknowledge(&mut c, Space::Handshake, &[(base, base)]);
    assert_eq!(c.path_mtu.as_ref().unwrap().probe_size(), None);
    acknowledge(&mut c, Space::Data, &[(base, base)]);
    let (large, _, _) = emit(&mut c);
    acknowledge(&mut c, Space::Data, &[(large + 2, large + 2), (base, base)]);
    assert_eq!(c.path_mtu.as_ref().unwrap().current(), 1200);
    let mut ack = Vec::new();
    frame::put_ack(&mut ack, &[(large, large)], 0);
    let mut bad = peer.packet(&c, 0, &ack);
    *bad.last_mut().unwrap() ^= 1;
    let _ = c.recv(&mut bad);
    assert_eq!(c.path_mtu.as_ref().unwrap().current(), 1200);
    c.recv(&mut peer.packet(&c, 1, &ack)).unwrap();
    assert_eq!(c.path_mtu.as_ref().unwrap().current(), 1400);
    let old = peer.packet(&c, 2, &ack);
    let mut fresh = enabled(65527);
    let _ = fresh.recv(&mut old.clone());
    assert_eq!(fresh.path_mtu.as_ref().unwrap().current(), 1200);
}

#[test]
fn probe_timeouts_do_not_retransmit_application_or_reset_its_timer() {
    let mut c = enabled(1400);
    let (base, _, _) = emit(&mut c);
    acknowledge(&mut c, Space::Data, &[(base, base)]);
    let (probe, _, _) = emit(&mut c);
    assert_eq!(c.pto_count, 0);
    let at = c.timeout().unwrap();
    c.on_timeout(at);
    assert_eq!(c.pto_count, 0);
    assert!(c.rtt_probe.is_none());
    assert!(c.unacked.is_empty());
    acknowledge(&mut c, Space::Data, &[(probe, probe)]);
    assert_eq!(c.path_mtu.as_ref().unwrap().current(), 1200);
    assert_eq!(c.path_mtu.as_ref().unwrap().probe_size(), Some(1400));
    c.closed = true;
    assert!(!c.wants_send());
    assert!(c.timeout().is_none());
    assert!(!c.poll_transmit(&mut Vec::new()).unwrap());
}

#[test]
fn fallback_repacketizes_lost_responses_and_stale_probe_ack_cannot_raise_size() {
    let mut c = enabled(1400);
    let probes = promote(&mut c, 1400);
    for id in (0..64).map(|n| n * 4) {
        c.on_stream(id, 0, b"x", true).unwrap();
    }
    let (lost, size, plain) = emit(&mut c);
    assert!(size > 1200);
    let expected: BTreeMap<_, _> = frame::Frames::new(&plain)
        .filter_map(|f| match f.unwrap() {
            frame::Frame::Stream { id, data, .. } => Some((id, data.to_vec())),
            _ => None,
        })
        .collect();
    let at = c.loss_timeout().unwrap();
    c.on_timeout(at);
    assert_eq!(c.path_mtu.as_ref().unwrap().current(), 1200);
    acknowledge(&mut c, Space::Data, &[(probes[0], probes[1])]);
    assert_eq!(c.path_mtu.as_ref().unwrap().current(), 1200);
    let mut actual = BTreeMap::new();
    for _ in 0..12 {
        if !c.wants_send() {
            break;
        }
        let (pn, size, plain) = emit(&mut c);
        assert!(size <= 1200);
        for f in frame::Frames::new(&plain) {
            if let frame::Frame::Stream {
                id,
                offset,
                fin,
                data,
            } = f.unwrap()
            {
                assert_eq!(offset, 0);
                assert!(fin);
                assert_eq!(data, RESPONSE);
                assert!(actual.insert(id, data.to_vec()).is_none());
            }
        }
        acknowledge(&mut c, Space::Data, &[(pn, pn)]);
    }
    assert_eq!(actual.len(), 64);
    for (id, bytes) in expected {
        assert_eq!(actual[&id], bytes);
    }
    assert_eq!(c.finished, 64);
    assert_eq!(c.send_credit.sent, 3 + 64 * RESPONSE.len() as u64);
    acknowledge(&mut c, Space::Data, &[(lost, lost)]);
    assert_eq!(c.finished, 64);
    assert_eq!(c.path_mtu.as_ref().unwrap().current(), 1200);
}

// Count the actual encrypted packet lifecycle, including both probes, their
// ACK processing, control output and complete response retirement. No timing.
fn lifecycle(discover: bool, window: u64, waves: u64) -> (usize, usize, u64) {
    let mut c = data_connection();
    // Leave room for the normal half-window credit replenishment policy.
    c.max_streams_bidi = window * 2;
    c.streams_credit = Credit::new(window * 2);
    if discover {
        c.enable_path_mtu_discovery();
        c.start_path_mtu_discovery();
    }
    let mut packets = 0;
    let mut bytes = 0;
    let mut responses = 0;
    for wave in 0..=waves {
        if wave > 0 {
            for n in 0..window {
                assert!((wave - 1) * window + n < c.streams_credit.told);
                c.on_stream(((wave - 1) * window + n) * 4, 0, b"x", true)
                    .unwrap();
            }
        }
        while c.wants_send() {
            let (pn, size, plain) = emit(&mut c);
            packets += 1;
            bytes += size;
            for f in frame::Frames::new(&plain) {
                if let frame::Frame::Stream {
                    id,
                    offset,
                    fin,
                    data,
                } = f.unwrap()
                    && id & 3 == 0
                {
                    assert_eq!(offset, 0);
                    assert!(fin);
                    assert_eq!(data, RESPONSE);
                    responses += 1;
                }
            }
            acknowledge(&mut c, Space::Data, &[(pn, pn)]);
        }
    }
    assert_eq!(responses, window * waves);
    assert_eq!(c.finished, responses);
    assert_eq!(
        c.send_credit.sent,
        CONTROL_PRELUDE.len() as u64 + responses * RESPONSE.len() as u64
    );
    assert!(c.unacked.is_empty());
    assert!(c.timeout().is_none());
    (packets, bytes, responses)
}

#[test]
fn complete_encrypted_lifecycle_counts_include_probe_cost_and_short_flights() {
    for (window, waves) in [(1, 1), (32, 1), (64, 1), (32, 64), (64, 64), (128, 32)] {
        let base = lifecycle(false, window, waves);
        let candidate = lifecycle(true, window, waves);
        println!("PMTU_COUNTS window={window} waves={waves} base={base:?} candidate={candidate:?}");
        assert_eq!(base.2, candidate.2);
        if window == 1 {
            assert!(candidate.0 > base.0);
        }
    }
}
