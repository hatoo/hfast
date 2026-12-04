use super::*;

fn header(kind: u8, flags: u8, stream: u32, len: usize) -> Vec<u8> {
    let mut bytes = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, flags];
    bytes.extend_from_slice(&stream.to_be_bytes());
    bytes
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    [header(kind, flags, stream, payload.len()), payload.to_vec()].concat()
}

fn goaway(last: u32) -> Vec<u8> {
    frame(7, 0, 0, &[last.to_be_bytes(), 6_u32.to_be_bytes()].concat())
}

fn deliver(conn: &mut Conn, out: &mut Vec<u8>, bytes: &[u8]) {
    assert_eq!(conn.drive(bytes, out), Some(bytes.len()));
}

#[test]
fn every_oversized_header_is_rejected_without_waiting_for_payload() {
    for len in [16_385, 16_777_215] {
        for kind in [DATA, HEADERS, SETTINGS, CONTINUATION, 0xff] {
            let mut out = Vec::new();
            let mut conn = Conn::new(&mut out);
            let (stream, last) = match kind {
                DATA => {
                    deliver(&mut conn, &mut out, &frame(HEADERS, 4, 1, b"\x83\x86\x84"));
                    (1, 1)
                }
                CONTINUATION => {
                    deliver(&mut conn, &mut out, &frame(HEADERS, 1, 3, b"\x82"));
                    (3, 3)
                }
                HEADERS => (1, 0),
                _ => (0, 0),
            };
            out.clear();
            let bytes = header(kind, 4, stream, len);
            for cut in 0..9 {
                assert_eq!(conn.drive(&bytes[..cut], &mut out), Some(0));
                assert!(!conn.is_closing());
                assert!(out.is_empty());
            }
            deliver(&mut conn, &mut out, &bytes);
            assert!(conn.is_closing(), "kind {kind}, len {len}");
            assert_eq!(out, goaway(last));
            assert_eq!(conn.receive_uncredited, 0);
        }
    }
}

#[test]
fn complete_oversized_headers_never_create_a_response() {
    let mut out = Vec::new();
    let mut conn = Conn::new(&mut out);
    out.clear();
    deliver(&mut conn, &mut out, &frame(HEADERS, 5, 1, &[0; 16_385]));
    assert_eq!(out, goaway(0));
    assert!(conn.is_closing());
    assert_eq!(conn.last_stream, 0);
}

#[test]
fn peer_maximum_does_not_raise_our_incoming_limit() {
    let mut out = Vec::new();
    let mut conn = Conn::new(&mut out);
    deliver(
        &mut conn,
        &mut out,
        &frame(SETTINGS, 0, 0, &[0, 5, 0, 255, 255, 255]),
    );
    assert!(out.ends_with(SETTINGS_ACK));
    out.clear();
    deliver(&mut conn, &mut out, &header(HEADERS, 5, 1, 16_385));
    assert_eq!(out, goaway(0));
}

#[test]
fn exact_limit_frames_and_larger_fragmented_messages_still_work() {
    let mut out = Vec::new();
    let mut conn = Conn::new(&mut out);
    out.clear();
    // The limit belongs to a single frame, not the whole field block/body.
    let first = frame(HEADERS, 0, 1, &[0; 16_384]);
    assert_eq!(conn.drive(&first[..first.len() - 1], &mut out), Some(0));
    assert!(out.is_empty());
    deliver(&mut conn, &mut out, &first);
    assert!(out.is_empty());
    deliver(
        &mut conn,
        &mut out,
        &frame(CONTINUATION, 4, 1, &[0; 16_384]),
    );
    let mut expected = Vec::new();
    respond(&mut expected, 1);
    assert_eq!(out, expected);
    out.clear();
    deliver(&mut conn, &mut out, &frame(0xff, 0, 0, &[0; 16_384]));
    assert!(out.is_empty());
    for _ in 0..2 {
        deliver(&mut conn, &mut out, &frame(DATA, 0, 1, &[0; 16_384]));
    }
    assert_eq!(out, frame(WINDOW_UPDATE, 0, 0, &32_768_u32.to_be_bytes()));
    assert_eq!(conn.receive_uncredited, 0);
    assert!(!conn.is_closing());
}

#[test]
fn error_keeps_prior_output_and_cancels_pending_response_credit() {
    let mut out = Vec::new();
    let mut conn = Conn::new(&mut out);
    deliver(
        &mut conn,
        &mut out,
        &frame(SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 0]),
    );
    for stream in [1, 3] {
        deliver(
            &mut conn,
            &mut out,
            &frame(HEADERS, 5, stream, b"\x82\x86\x84"),
        );
    }
    deliver(&mut conn, &mut out, &frame(RST_STREAM, 0, 1, &[0; 4]));
    deliver(
        &mut conn,
        &mut out,
        &frame(WINDOW_UPDATE, 0, 3, &5_u32.to_be_bytes()),
    );
    assert!(conn.pending.iter().any(|p| p.stream == 3 && p.sent == 5));
    let prior = out.clone();
    deliver(&mut conn, &mut out, &header(HEADERS, 5, 5, 16_385));
    assert_eq!(out, [prior, goaway(3)].concat());
    assert!(conn.pending.is_empty());
    assert_eq!((conn.resume_at, conn.retired), (0, 0));
    let saved = out.clone();
    deliver(
        &mut conn,
        &mut out,
        &frame(WINDOW_UPDATE, 0, 3, &8_u32.to_be_bytes()),
    );
    deliver(&mut conn, &mut out, &frame(HEADERS, 5, 7, b"\x82\x86\x84"));
    deliver(&mut conn, &mut out, &header(DATA, 0, 3, 16_777_215));
    assert_eq!(out, saved, "closing cannot emit another response or GOAWAY");
}

#[test]
fn valid_prefix_precedes_error_and_trailing_request_is_discarded() {
    let mut out = Vec::new();
    let mut conn = Conn::new(&mut out);
    out.clear();
    let input = [
        frame(HEADERS, 5, 7, b"\x82\x86\x84"),
        header(HEADERS, 5, 9, 16_385),
        frame(HEADERS, 5, 11, b"\x82\x86\x84"),
    ]
    .concat();
    deliver(&mut conn, &mut out, &input);
    let mut expected = Vec::new();
    respond(&mut expected, 7);
    expected.extend_from_slice(&goaway(7));
    assert_eq!(out, expected);
    assert!(conn.is_closing());
}
