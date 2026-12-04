"""Failure controls for the independent frame-limit and completion oracle."""
import importlib.util
from pathlib import Path
import socket
import unittest

import h2.config
import h2.connection


spec = importlib.util.spec_from_file_location(
    "frame_size", Path(__file__).with_name("h2-frame-size-check.py"))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class Socket:
    def __init__(self, parts):
        self.parts = iter(parts)

    def recv(self, _):
        part = next(self.parts, b"")
        if isinstance(part, Exception):
            raise part
        return part

    def sendall(self, _):
        pass


def peer(parts):
    value = check.flow.Peer.__new__(check.flow.Peer)
    value.client = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True))
    value.client.initiate_connection()
    value.client.receive_data(check.flow.frame(4, 0, b""))
    value.client.data_to_send()
    value.sock = Socket(parts)
    value.fragmented = False
    value.states = {}
    value.request()
    return value


def reply(body=check.flow.BODY, end=True):
    fields = check.hpack.Encoder().encode([
        (b":status", b"200"), (b"content-length", b"13"), (b"content-type", b"text/plain")])
    return (check.flow.frame(1, 1, fields, flags=4)
            + check.flow.frame(0, 1, body, flags=int(end)))


def goaway(code=6, last=1):
    return check.flow.frame(7, 0, last.to_bytes(4, "big") + code.to_bytes(4, "big"))


class FrameSizeOracle(unittest.TestCase):
    def test_exact_response_and_error_survive_every_transport_split(self):
        wire = reply() + goaway()
        for cut in range(1, len(wire)):
            p = peer([wire[:cut], wire[cut:]])
            result = check.drain_error(p, b"", 1, {1: (13, True)})
            self.assertEqual(result["responses"], 1)

    def test_reset_is_accepted_only_after_complete_response_and_error(self):
        result = check.drain_error(peer([reply() + goaway(), ConnectionResetError()]),
                                   b"", 1, {1: (13, True)})
        self.assertTrue(result["reset_after_goaway"])
        self.assertFalse(result["eof"])
        with self.assertRaises(AssertionError):
            check.drain_error(peer([ConnectionResetError()]), b"", 1, {1: (13, True)})

    def test_missing_wrong_or_truncated_error_fails(self):
        for error in [b"", goaway(1), goaway(last=0), goaway()[:-1]]:
            with self.subTest(error=error), self.assertRaises(AssertionError):
                check.drain_error(peer([reply() + error]), b"", 1, {1: (13, True)})

    def test_missing_response_or_end_stream_fails(self):
        for response in [b"", reply(end=False)]:
            with self.subTest(response=response), self.assertRaises(AssertionError):
                check.drain_error(peer([response + goaway()]), b"", 1, {1: (13, True)})

    def test_wrong_body_fails(self):
        with self.assertRaises(AssertionError):
            check.drain_error(peer([reply(b"Xello, World!") + goaway()]),
                              b"", 1, {1: (13, True)})

    def test_timeout_is_never_a_successful_rejection(self):
        with self.assertRaises(socket.timeout):
            check.drain_error(peer([reply(), socket.timeout()]), b"", 1, {1: (13, True)})

    def test_trailing_output_fails(self):
        with self.assertRaises(AssertionError):
            check.drain_error(peer([reply() + goaway(), goaway()]), b"", 1, {1: (13, True)})


if __name__ == "__main__":
    unittest.main()
