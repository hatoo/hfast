//! Credit and packet admission must precede recovery state for fresh responses.
use super::*;

fn settled(stream: u64, data: u64) -> Connection {
    let mut conn = data_connection();
    let (pn, _) = send_data(&mut conn);
    acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
    conn.peer.initial_max_stream_data_bidi_local = stream;
    conn.peer.initial_max_data = conn.send_credit.sent + data;
    conn.send_credit.initialize(&conn.peer);
    conn
}

fn responses(plain: &[u8]) -> Vec<(u64, u64, Vec<u8>, bool)> {
    frame::Frames::new(plain)
        .filter_map(|f| match f.unwrap() {
            frame::Frame::Stream {
                id,
                offset,
                data,
                fin,
            } if id & 3 == 0 => Some((id, offset, data.to_vec(), fin)),
            _ => None,
        })
        .collect()
}

fn assert_unsent(conn: &mut Connection, id: u64) {
    assert!(!conn.send_credit.responses.contains_key(&id));
    assert!(!conn.unacked.iter().any(|&(_, stream)| stream == id));
    let req = conn.stream_mut(id).unwrap();
    assert_eq!(req.sent, 0);
    assert!(!req.partial);
    assert!(!req.send_done);
}

#[test]
fn unsent_responses_wait_without_recovery_and_resume_on_full_grant() {
    for (stream, data) in [(0, 0), (0, 4096), (25, 0)] {
        for grant_first in [false, true] {
            let mut conn = settled(stream, data);
            let credit = conn.send_credit.sent;
            conn.on_stream(0, 0, b"request", true).unwrap();
            assert!(!conn.poll_transmit(&mut Vec::new()).unwrap());
            assert_unsent(&mut conn, 0);
            assert!(conn.ready.is_empty());
            assert_eq!(conn.send_credit.blocked.contains(&0), stream > 0);
            assert!(conn.timeout().is_none());
            for _ in 0..3 {
                conn.on_max_data(credit + data);
                conn.on_max_stream_data(0, stream);
                assert!(!conn.wants_send());
            }
            // A coalesced grant and an unrelated old ACK must work in either order.
            for grant in [grant_first, !grant_first] {
                if grant {
                    conn.on_max_data(credit + 4096);
                    conn.on_max_stream_data(0, RESPONSE.len() as u64);
                } else {
                    acknowledge(&mut conn, Space::Data, &[(0, 0)]);
                }
            }
            assert_unsent(&mut conn, 0);
            assert_eq!(conn.ready, [0]);
            let (pn, plain) = send_data(&mut conn);
            assert_eq!(responses(&plain), [(0, 0, RESPONSE.to_vec(), true)]);
            assert_eq!(conn.unacked, [(pn, 0)]);
            assert!(conn.send_credit.responses.is_empty());
            assert_eq!(conn.send_credit.sent, credit + RESPONSE.len() as u64);
            assert_eq!(conn.finished, 0);
            acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
            assert_eq!((conn.finished, conn.base_stream), (1, 1));
            assert!(conn.streams.is_empty());
            assert!(conn.timeout().is_none());
        }
    }
}

#[test]
fn unsent_partial_packet_admission_keeps_queue_and_simple_response_eligibility() {
    for id in [0, 64, 16384, 1 << 30, (1 << 62) - 4] {
        for stream_limited in [false, true] {
            let mut conn = settled(
                if stream_limited { 1 } else { 25 },
                if stream_limited { 4096 } else { 1 },
            );
            conn.base_stream = id >> 2;
            conn.finished = conn.base_stream;
            conn.streams_credit.told = conn.streams_limit();
            conn.on_stream(id, 0, b"request", true).unwrap();
            let charged = conn.send_credit.sent;
            let mut body = vec![frame::PING as u8];
            // Independent QUIC varint widths, with explicit zero offset and length.
            let width = match id {
                0..64 => 1,
                64..16384 => 2,
                16384..1073741824 => 4,
                _ => 8,
            };
            let need = 1 + width + 1 + 1 + 1;
            for room in [1, need, need] {
                conn.write_data(&mut body, room, 100);
                assert_eq!(body, [frame::PING as u8]);
                assert_eq!(conn.ready, [id]);
                assert_unsent(&mut conn, id);
                assert!(conn.stream_mut(id).unwrap().queued);
                assert_eq!(conn.send_credit.sent, charged);
                acknowledge(&mut conn, Space::Data, &[(0, 0)]);
                assert_eq!(conn.ready, [id]);
            }
            conn.on_max_data(charged + RESPONSE.len() as u64);
            conn.on_max_stream_data(id, RESPONSE.len() as u64);
            conn.write_data(&mut body, 1200, 101);
            assert_eq!(responses(&body), [(id, 0, RESPONSE.to_vec(), true)]);
            assert_eq!(conn.unacked, [(101, id)]);
            assert!(conn.send_credit.responses.is_empty());
            assert!(!conn.stream_mut(id).unwrap().partial);
        }
    }
}

#[test]
fn first_fragment_at_exact_room_keeps_zero_credit_retries_and_late_ack() {
    let mut conn = settled(1, 1);
    conn.on_stream(0, 0, b"request", true).unwrap();
    let mut body = vec![frame::PING as u8];
    conn.write_data(&mut body, 5, 10);
    assert_unsent(&mut conn, 0);
    conn.write_data(&mut body, 6, 10);
    assert_eq!(responses(&body), [(0, 0, RESPONSE[..1].to_vec(), false)]);
    assert!(conn.stream_mut(0).unwrap().partial);
    assert!(conn.send_credit.responses.contains_key(&0));
    let charged = conn.send_credit.sent;
    conn.on_send_credit_timeout();
    body.clear();
    conn.write_data(&mut body, 1200, 11);
    assert_eq!(responses(&body), [(0, 0, RESPONSE[..1].to_vec(), false)]);
    assert_eq!(conn.send_credit.sent, charged);
    conn.on_send_credit_timeout();
    assert!(conn.on_send_credit_ack(10, 0, &[]));
    assert!(conn.ready.is_empty());
    // Previously sent records remain: ACKing a prefix does not erase its history.
    assert!(conn.send_credit.responses.contains_key(&0));
    conn.on_max_stream_data(0, RESPONSE.len() as u64);
    conn.on_max_data(charged + RESPONSE.len() as u64 - 1);
    body.clear();
    conn.write_data(&mut body, 1200, 12);
    assert_eq!(responses(&body), [(0, 1, RESPONSE[1..].to_vec(), true)]);
    assert!(conn.on_send_credit_ack(12, 0, &[]));
    assert!(!conn.on_send_credit_ack(11, 0, &[]));
    assert_eq!((conn.finished, conn.base_stream), (1, 1));
    assert_eq!(conn.send_credit.sent, 3 + RESPONSE.len() as u64);
    assert!(conn.send_credit.responses.is_empty());
}

#[test]
fn stopping_unsent_response_uses_zero_final_size_and_does_not_wake_it() {
    for (stream, data) in [(0, 4096), (25, 0), (0, 0)] {
        let mut conn = settled(stream, data);
        conn.on_stream(0, 0, b"request", true).unwrap();
        assert!(!conn.poll_transmit(&mut Vec::new()).unwrap());
        assert_unsent(&mut conn, 0);
        let charged = conn.send_credit.sent;
        conn.stop_sending(0, 0x10c);
        conn.stop_sending(0, 0x10c);
        conn.on_max_data(charged + 4096);
        conn.on_max_stream_data(0, 4096);
        let (pn, plain) = send_data(&mut conn);
        assert!(responses(&plain).is_empty());
        assert!(
            frame::Frames::new(&plain)
                .map(Result::unwrap)
                .any(|f| matches!(
                    f,
                    frame::Frame::ResetStream {
                        id: 0,
                        error_code: 0x10c,
                        final_size: 0
                    }
                ))
        );
        assert_eq!(conn.send_credit.sent, charged);
        assert_eq!(conn.finished, 0);
        acknowledge(&mut conn, Space::Data, &[(pn, pn)]);
        assert_eq!((conn.finished, conn.base_stream), (1, 1));
        assert!(conn.ready.is_empty() && conn.send_credit.blocked.is_empty());
        assert!(conn.send_credit.responses.is_empty());
        assert!(conn.timeout().is_none());
    }
}
