#!/usr/bin/env python3
"""Independent H2 incoming frame limits, response accounting and final drain.

hyper-h2 checks responses and GOAWAY. Raw oversized declarations deliberately
bypass its outgoing frame limit; no missing payload is ever supplied to the
header-only cases. These are correctness checks, not throughput measurements.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time

import h2.events
import h2.settings
import hpack


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


flow = load("h2-flow-control-check")
data = load("h2-data-check")


def header(kind, stream, size, flags=0):
    return size.to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big")


def block(size):
    """An independently encoded and decoded valid field block of exact size."""
    fields = [(b":method", b"GET"), (b":scheme", b"http"),
              (b":authority", b"localhost"), (b":path", b"/")]
    padding = size - 32
    for _ in range(5):
        expected = fields + [(b"x-pad", b"!" * padding)]
        wire = hpack.Encoder().encode(expected, huffman=False)
        if len(wire) == size:
            assert hpack.Decoder(max_header_list_size=2 * size).decode(wire, raw=True) == expected
            return wire
        padding += size - len(wire)
    raise AssertionError("could not construct exact field block")


def drain_error(peer, wire, last, expected):
    """Require one complete FRAME_SIZE_ERROR and socket teardown, never timeout."""
    peer.send(peer.client.data_to_send() + wire)
    errors = []
    reset_after_goaway = False
    while True:
        try:
            received = peer.sock.recv(65536)
        except ConnectionResetError:
            # Closing with unread offending bytes can reset TCP, but the exact
            # GOAWAY and every expected response must already have arrived.
            reset_after_goaway = True
            break
        if not received:
            break
        assert not errors, "output after GOAWAY"
        for event in peer.client.receive_data(received):
            if isinstance(event, h2.events.ConnectionTerminated):
                errors.append((int(event.error_code), event.last_stream_id))
            elif isinstance(event, h2.events.ResponseReceived):
                state = peer.states[event.stream_id]
                assert not state["headers"]
                fields = dict(event.headers)
                assert fields[b":status"] == b"200"
                assert fields[b"content-length"] == b"13"
                assert fields[b"content-type"] == b"text/plain"
                state["headers"] = True
            elif isinstance(event, h2.events.DataReceived):
                state = peer.states[event.stream_id]
                assert state["headers"] and not state["ended"]
                assert event.flow_controlled_length == len(event.data)
                state["body"].extend(event.data)
                assert flow.BODY.startswith(state["body"])
            elif isinstance(event, h2.events.StreamEnded):
                state = peer.states[event.stream_id]
                assert not state["ended"] and state["body"] == flow.BODY
                state["ended"] = True
            else:
                raise AssertionError(f"unexpected event before GOAWAY: {event}")
    assert errors == [(6, last)], errors
    assert set(peer.states) == set(expected), (peer.states, expected)
    for stream, (length, ended) in expected.items():
        if length is None:
            assert peer.states[stream] == dict(headers=False, body=bytearray(), ended=False, reset=None)
        else:
            peer.expect(stream, length, ended)
    return dict(error=6, last_stream=last, responses=sum(e for _, e in expected.values()),
                body_bytes=sum(n or 0 for n, _ in expected.values()),
                eof=not reset_after_goaway, reset_after_goaway=reset_after_goaway)


def oversized(port, kind, size, cut, complete=False, peer_max=False):
    peer = flow.Peer(port)
    try:
        expected, last, stream = {}, 0, 0
        if peer_max:
            peer.client.update_settings({h2.settings.SettingCodes.MAX_FRAME_SIZE: 16777215})
            peer.exchange()
        if kind == 0:
            stream = peer.request(post=True)
            peer.exchange()
            peer.expect(stream, 13, True)
            expected, last = {stream: (13, True)}, stream
        elif kind == 1:
            stream = 1
        elif kind == 9:
            stream = peer.request()
            peer.client.data_to_send()  # Send this field block in raw pieces.
            peer.send(flow.frame(1, stream, b"\x82", flags=1))
            data.consumed(port, peer.sock)
            expected, last = {stream: (None, False)}, stream
        wire = header(kind, stream, size, 4 if kind in [1, 9] else 0)
        if complete:
            wire += block(size) if kind == 1 else bytes(size)
        peer.send(wire[:cut])
        data.consumed(port, peer.sock)
        result = drain_error(peer, wire[cut:], last, expected)
        assert peer.window_updates == [], peer.window_updates
        return dict(case="oversized", kind=kind, declared=size, cut=cut,
                    complete=complete, peer_max=peer_max, **result)
    finally:
        peer.close()


def first_settings(port, cut):
    # A first SETTINGS declaration is rejected without completing its payload.
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        wire = header(4, 0, 16386)  # Divisible by six; only the maximum is wrong.
        sock.sendall(data.halfclose.PREFACE + wire[:cut])
        settings = bytearray()
        while len(settings) < 21:
            part = sock.recv(21 - len(settings))
            assert part, "EOF before server SETTINGS"
            settings.extend(part)
        assert settings == flow.frame(4, 0, bytes.fromhex("00037fffffff00047fffffff"))
        data.consumed(port, sock)
        sock.sendall(wire[cut:])
        received = bytearray()
        while part := sock.recv(65536):
            received.extend(part)
        assert received == flow.frame(7, 0, bytes.fromhex("0000000000000006"))
        return dict(case="first-settings", cut=cut, error=6, responses=0, eof=True)


def valid(port, size, split):
    peer = flow.Peer(port)
    try:
        stream = peer.request(post=True)
        peer.client.data_to_send()
        payload = block(size)
        pieces = [payload[i:i + 16384] for i in range(0, len(payload), 16384)]
        wire = b"".join(flow.frame(1 if i == 0 else 9, stream, p,
                                   flags=4 if i == len(pieces) - 1 else 0)
                        for i, p in enumerate(pieces))
        if split:
            peer.send(wire[:-1])
            data.consumed(port, peer.sock)
            wire = wire[-1:]
        peer.exchange(wire)
        peer.expect(stream, 13, True)
        # Exact-limit DATA and ignored extension frames remain legal; headers
        # and ignored payload must not earn request connection credit.
        peer.client.send_data(stream, bytes(16384))
        peer.client.send_data(stream, bytes(16384), end_stream=True)
        peer.exchange(flow.frame(255, 0, bytes(16384)))
        assert peer.window_updates == [(0, 32768)]
        fresh = peer.request()
        peer.exchange()
        peer.expect(fresh, 13, True)
        return dict(case="valid", field_bytes=size, split=split, responses=2,
                    uploaded_bytes=32768, returned_credit=32768)
    finally:
        peer.close()


def queued(port, partial=False):
    peer = flow.Peer(port, initial=0 if partial else 65535)
    try:
        count = 2 if partial else 4000
        streams = [peer.request() for _ in range(count)]
        if partial:
            peer.exchange()
            peer.client.reset_stream(streams[0])
            peer.grant(5, streams[-1])
            peer.exchange()
            # Record the locally initiated reset as cancelled, not completed.
            expected = {streams[0]: (0, False), streams[-1]: (5, False)}
        else:
            expected = {s: (13, True) for s in streams}
        result = drain_error(peer, header(1, streams[-1] + 2, 16385), streams[-1], expected)
        return dict(case="partial-credit" if partial else "queued-responses", **result)
    finally:
        peer.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--threads", type=int, default=1)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    rows = []
    report = dict(binary=str(binary), sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                  threads=args.threads, cases=rows)
    with tempfile.TemporaryFile(mode="w+") as log:
        server = subprocess.Popen([str(binary), "--tcp", str(port), "--quic", "0",
                                   "--threads", str(args.threads)], stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 5
            while True:
                assert server.poll() is None
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.1):
                        break
                except OSError:
                    assert time.monotonic() < deadline
                    time.sleep(.02)
            for kind in [0, 1, 4, 9, 255]:
                for size in [16385, 16777215]:
                    for cut in range(9):
                        rows.append(oversized(port, kind, size, cut))
            for kind in [0, 1, 4, 9, 255]:
                rows.append(oversized(port, kind, 16385, 0, complete=True))
            rows.append(oversized(port, 1, 16385, 8, peer_max=True))
            for cut in range(9):
                rows.append(first_settings(port, cut))
            for size in [16384, 16385, 1048576]:
                for split in [False, True]:
                    rows.append(valid(port, size, split))
            rows.extend([queued(port), queued(port, partial=True)])
            report["passed"] = True
        finally:
            server.terminate()
            server.wait(timeout=5)
            log.seek(0)
            report["server_log"] = log.read()
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                with args.output.open("x") as output:
                    json.dump(report, output, indent=2)
                    output.write("\n")
            print(json.dumps(report, indent=2))
            assert server.returncode in [-15, 0], report["server_log"]


if __name__ == "__main__":
    main()
