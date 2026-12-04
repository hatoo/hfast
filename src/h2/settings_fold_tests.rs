use super::*;

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut wire = ((payload.len() as u32) << 8 | u32::from(kind))
        .to_be_bytes()
        .to_vec();
    wire.push(flags);
    wire.extend_from_slice(&stream.to_be_bytes());
    wire.extend_from_slice(payload);
    wire
}

fn settings(entries: &[(u16, u32)]) -> Vec<u8> {
    let mut payload = Vec::new();
    for (id, value) in entries {
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&value.to_be_bytes());
    }
    frame(SETTINGS, 0, 0, &payload)
}

fn copy(conn: &Conn) -> Conn {
    Conn {
        pending: conn
            .pending
            .iter()
            .map(|p| Pending {
                stream: p.stream,
                window: p.window,
                sent: p.sent,
            })
            .collect(),
        header_table: match conn.header_table {
            HeaderTable::Default => HeaderTable::Default,
            HeaderTable::ZeroPending => HeaderTable::ZeroPending,
            HeaderTable::Zero => HeaderTable::Zero,
        },
        ..*conn
    }
}

// Reference semantics: apply every entry in wire order, checking each stream
// with wider arithmetic before moving to the next entry. Resume only after ACK.
fn sequential(conn: &mut Conn, entries: &[(u16, u32)], out: &mut Vec<u8>) {
    for &(id, value) in entries {
        let error = match id {
            1 if value < 4096 && conn.header_table == HeaderTable::Default => {
                conn.header_table = HeaderTable::ZeroPending;
                None
            }
            4 if value > MAX_WINDOW => Some(FLOW_CONTROL_ERROR),
            4 => {
                let delta = i64::from(value) - i64::from(conn.initial_window);
                for p in &mut conn.pending {
                    if p.sent as usize == BODY.len() {
                        continue;
                    }
                    let Ok(window) = i32::try_from(i64::from(p.window) + delta) else {
                        conn.fail(out, 0, FLOW_CONTROL_ERROR);
                        return;
                    };
                    p.window = window;
                }
                conn.initial_window = value;
                if delta > 0 {
                    conn.resume_at = 0;
                }
                None
            }
            2 if value > 1 => Some(PROTOCOL_ERROR),
            5 if !(16_384..=16_777_215).contains(&value) => Some(PROTOCOL_ERROR),
            _ => None,
        };
        if let Some(error) = error {
            conn.fail(out, 0, error);
            return;
        }
    }
    out.extend_from_slice(SETTINGS_ACK);
    conn.resume(out);
}

fn equivalent(actual: &Conn, expected: &Conn) {
    assert_eq!(actual.closing, expected.closing);
    assert_eq!(actual.send_window, expected.send_window);
    assert_eq!(actual.resume_at, expected.resume_at);
    assert_eq!(actual.retired, expected.retired);
    let ledger = |c: &Conn| {
        c.pending
            .iter()
            .map(|p| (p.stream, p.window, p.sent))
            .collect::<Vec<_>>()
    };
    assert_eq!(ledger(actual), ledger(expected));
    // GOAWAY discards the queue and permanently disables frame processing.
    // Unused window/table settings on that terminal connection are immaterial.
    if !actual.closing {
        assert_eq!(actual.initial_window, expected.initial_window);
        assert!(actual.header_table == expected.header_table);
    }
}

fn compare(start: &Conn, entries: &[(u16, u32)]) -> Conn {
    let mut actual = copy(start);
    let mut expected = copy(start);
    let mut wire_out = Vec::new();
    let mut model_out = Vec::new();
    let wire = settings(entries);
    assert_eq!(actual.drive(&wire, &mut wire_out), Some(wire.len()));
    sequential(&mut expected, entries, &mut model_out);
    assert_eq!(wire_out, model_out, "entries={entries:?}");
    equivalent(&actual, &expected);
    // Subsequent frames must observe the same state, including terminal drain.
    for wire in [
        frame(HEADERS, 5, start.last_stream + 2, b"\x82"),
        frame(WINDOW_UPDATE, 0, 0, &100u32.to_be_bytes()),
        frame(PING, 0, 0, b"complete"),
    ] {
        wire_out.clear();
        model_out.clear();
        assert_eq!(
            actual.drive(&wire, &mut wire_out),
            expected.drive(&wire, &mut model_out)
        );
        assert_eq!(wire_out, model_out);
        equivalent(&actual, &expected);
    }
    actual
}

fn fixture(initial: u32, windows: &[i32]) -> Conn {
    let mut conn = Conn::new(&mut Vec::new());
    conn.initial_window = initial;
    conn.send_window = 0;
    conn.last_stream = 2 * windows.len() as u32 + 1;
    conn.pending = windows
        .iter()
        .enumerate()
        .map(|(i, &window)| Pending {
            stream: 2 * i as u32 + 1,
            window,
            sent: (i % BODY.len()) as u8,
        })
        .collect();
    conn.resume_at = conn.pending.iter().take_while(|p| p.window <= 0).count();
    conn
}

#[test]
fn intermediate_extrema_preserve_both_signed_overflows_and_error_order() {
    for (start, overflow) in [
        (fixture(0, &[i32::MAX, 0]), MAX_WINDOW),
        (fixture(MAX_WINDOW, &[i32::MIN, 0]), 0),
    ] {
        let back = start.initial_window;
        for entries in [
            vec![(4, overflow), (4, back)],
            vec![(4, overflow), (2, 2), (4, back)],
            vec![(2, 2), (4, overflow), (4, back)],
            vec![(4, overflow), (1, 0), (5, 1)],
            vec![(4, back), (5, 1), (4, overflow)],
            vec![(4, overflow), (4, u32::MAX)],
        ] {
            assert!(compare(&start, &entries).closing);
        }
    }
}

#[test]
fn boundary_windows_and_zero_final_delta_match_sequential_updates() {
    for initial in [0, 1, 13, INITIAL_WINDOW, MAX_WINDOW - 1, MAX_WINDOW] {
        let start = fixture(initial, &[i32::MIN, -13, -1, 0, 1, 13, i32::MAX]);
        for value in [0, 1, 13, INITIAL_WINDOW, MAX_WINDOW - 1, MAX_WINDOW] {
            compare(&start, &[(4, value), (4, initial)]);
            compare(&start, &[(4, initial), (1, 0), (4, value)]);
        }
        compare(&start, &[(4, initial); 2730]);
    }
}

#[test]
fn transient_increase_rewinds_cursor_even_when_final_limit_is_unchanged() {
    let mut start = fixture(10, &[0, -3]);
    start.resume_at = 2;
    let wire = settings(&[(4, 11), (4, 10)]);
    let mut out = Vec::new();
    assert_eq!(start.drive(&wire, &mut out), Some(wire.len()));
    assert_eq!(out, SETTINGS_ACK);
    assert_eq!(start.resume_at, 0);
    assert_eq!(start.pending[0].window, 0);
    assert_eq!(start.pending[1].window, -3);
}

#[test]
fn reset_tombstones_ignore_extrema_while_partial_bodies_keep_credit() {
    let mut start = fixture(20, &[0, i32::MAX, -5, 0, 0]);
    let reset = frame(RST_STREAM, 0, 3, &[0; 4]);
    assert_eq!(start.drive(&reset, &mut Vec::new()), Some(reset.len()));
    assert_eq!(start.retired, 1);
    assert!(!compare(&start, &[(4, 0), (4, 100), (4, 20)]).closing);
    assert!(!compare(&start, &[(4, 100), (1, 0), (4, 25)]).closing);
}

#[test]
fn every_transport_split_defers_incomplete_settings_without_changing_output() {
    for entries in [
        vec![(4, 0), (1, 0), (4, 20), (4, 13)],
        vec![(4, MAX_WINDOW), (4, 0), (2, 2)],
        vec![(2, 2), (4, MAX_WINDOW)],
    ] {
        let wire = settings(&entries);
        for split in 0..=wire.len() {
            let mut conn = fixture(7, &[0, -2, 4]);
            conn.send_window = 20;
            let mut expected = copy(&conn);
            let mut model = Vec::new();
            sequential(&mut expected, &entries, &mut model);
            let mut out = Vec::new();
            let used = conn.drive(&wire[..split], &mut out).unwrap();
            if split < wire.len() {
                assert_eq!(used, 0);
                assert!(out.is_empty());
            }
            assert_eq!(conn.drive(&wire[used..], &mut out), Some(wire.len() - used));
            assert_eq!(out, model, "split={split}");
            equivalent(&conn, &expected);
        }
    }
}

#[test]
fn randomized_settings_match_sequential_model_with_partial_and_retired_streams() {
    let mut seed = 0x5c498a113u64;
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as u32
    };
    for round in 0..4096 {
        let initial = [0, 13, INITIAL_WINDOW, MAX_WINDOW, random() & MAX_WINDOW][round % 5];
        let n = [0, 1, 7, 64][round % 4];
        let windows: Vec<_> = (0..n)
            .map(|_| match random() % 7 {
                0 => i32::MIN,
                1 => i32::MAX,
                _ => random() as i32 % 101,
            })
            .collect();
        let mut conn = fixture(initial, &windows);
        conn.send_window = if round % 3 == 0 { 0 } else { 50 };
        for i in (2..n).step_by(5) {
            conn.pending[i].sent = BODY.len() as u8;
            conn.retired += 1;
        }
        let entries: Vec<_> = (0..random() % 96)
            .map(|_| match random() % 12 {
                0 => (1, random() % 5000),
                1 => (2, random() % 4),
                2 => (
                    5,
                    [0, 16_384, 16_777_215, 16_777_216][random() as usize % 4],
                ),
                3 => (77, random()),
                _ => (
                    4,
                    [initial, 0, 13, MAX_WINDOW, u32::MAX, random() & MAX_WINDOW]
                        [random() as usize % 6],
                ),
            })
            .collect();
        compare(&conn, &entries);
    }
}
