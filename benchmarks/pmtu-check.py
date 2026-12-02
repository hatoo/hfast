#!/usr/bin/env python3
"""Untimed, bounded QUIC PMTU experiment with pinned independent aioquic 1.3.

The relay acts on UDP lengths, including dropped ciphertext. The client observes
authenticated PING/PADDING probes and validates every complete HTTP response.
Counts include handshakes, probes, retries, responses, ACKs and final close.
This fixture is not a throughput benchmark.
"""

import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import tempfile
import time

from aioquic import tls
from aioquic.buffer import Buffer
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.packet import pull_quic_transport_parameters, push_quic_transport_parameters

from quic_recovery import Client, require


class Relay(asyncio.DatagramProtocol):
    def __init__(self, target, case):
        self.target, self.case = target, case
        self.peer = None
        self.limit = 1200 if case == "probe-loss" else 65527
        self.trace = []
        self.failure = None
        self.changed = False
        self.held = None

    def connection_made(self, transport):
        self.transport = transport

    def error_received(self, error):
        self.failure = error

    def datagram_received(self, data, source):
        try:
            require(len(self.trace) < 20000, "bounded trace exhausted")
            server = source == self.target
            if not server:
                require(self.peer in (None, source), "unexpected relay peer")
                self.peer = source
            destination = self.peer if server else self.target
            action = "pass"
            if server and self.case == "handshake-loss" and not self.changed and data[0] & 0xf0 == 0xc0:
                self.changed = True
                action = "drop"
            elif server and len(data) > self.limit:
                action = "drop"
            elif server and len(data) > 1200 and not self.changed:
                if self.case == "probe-reorder":
                    self.changed = True
                    self.held = (data, destination)
                    action = "hold"
                elif self.case == "probe-duplicate":
                    self.changed = True
                    action = "duplicate"
            self.trace.append(dict(direction="server" if server else "client",
                                   length=len(data), action=action,
                                   sha256=hashlib.sha256(data).hexdigest()))
            if action in ("drop", "hold"):
                return
            self.transport.sendto(data, destination)
            if action == "duplicate":
                self.transport.sendto(data, destination)
            if server and len(data) > 1200 and self.held:
                # A new probe was sent after timeout. Deliver the expired probe
                # twice after the fresh one; it must not create another phase.
                held, address = self.held
                self.held = None
                self.transport.sendto(held, address)
                self.transport.sendto(held, address)
        except Exception as error:
            self.failure = error


class Peer(Client):
    def __init__(self, *args, cap, **kwargs):
        super().__init__(*args, **kwargs)
        self.cap = cap
        self.wire = []
        self.probes = []
        self.started = {}
        self.latencies = {}
        self.hooked = False
        self.phase = "handshake"
        serialize = self._quic._serialize_transport_parameters

        def parameters():
            tp = pull_quic_transport_parameters(Buffer(data=serialize()))
            tp.max_udp_payload_size = cap
            out = Buffer(capacity=4096)
            push_quic_transport_parameters(out, tp)
            require(pull_quic_transport_parameters(Buffer(data=out.data)).max_udp_payload_size == cap,
                    "wrong advertised receive cap")
            return out.data

        self._quic._serialize_transport_parameters = parameters

    def datagram_received(self, data, addr):
        if not self.hooked:
            crypto = self._quic._cryptos[tls.Epoch.ONE_RTT]
            decrypt = crypto.decrypt_packet

            def observe(*args, **kwargs):
                result = decrypt(*args, **kwargs)
                header, plain, pn = result
                # An exact probe has no STREAM/CRYPTO/control/ACK contents.
                probe = plain[:1] == b"\x01" and not any(plain[1:])
                row = dict(pn=pn, length=len(args[0]), probe=probe, phase=self.phase,
                           key_phase=(header[0] & 4) >> 2)
                self.wire.append(row)
                if probe:
                    self.probes.append(row)
                return result

            crypto.decrypt_packet = observe
            self.hooked = True
        if self.cap is not None and len(data) > self.cap:
            self.failure = RuntimeError("server exceeded advertised UDP payload cap")
        super().datagram_received(data, addr)

    def quic_event_received(self, event):
        super().quic_event_received(event)
        for stream, row in self.ledger.streams.items():
            if row["ends"] and stream not in self.latencies:
                self.latencies[stream] = time.monotonic_ns() - self.started[stream]

    async def batch(self, method, count):
        self.check()
        for _ in range(count):
            stream = self._quic.get_next_available_stream_id()
            self.ledger.register(stream, method)
            self.started[stream] = time.monotonic_ns()
            headers = [(b":method", method.encode()), (b":scheme", b"https"),
                       (b":authority", b"localhost"), (b":path", b"/")]
            post = method == "POST"
            if post:
                headers.append((b"content-length", b"9"))
            self.http.send_headers(stream, headers, end_stream=not post)
            if post:
                self.http.send_data(stream, b"test", end_stream=False)
                self.http.send_data(stream, b" body", end_stream=True)
        self.transmit()
        while self.ledger.missing():
            self.changed.clear()
            self.check()
            await self.changed.wait()
        self.check()


async def until(client, predicate):
    while not predicate():
        client.check()
        await asyncio.sleep(0.002)


async def exchange(port, relay, args, cap, report):
    config = QuicConfiguration(is_client=True, alpn_protocols=["h3"],
                               initial_rtt=0.02, idle_timeout=10,
                               cipher_suites=[getattr(tls.CipherSuite, args.cipher)])
    config.verify_mode = ssl.CERT_NONE
    client = Peer(QuicConnection(configuration=config), cap=cap)
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: client, local_addr=("127.0.0.1", 0))
    expected_probe = args.enable and cap != 1200
    expected_count = 0
    try:
        client.connect(("127.0.0.1", port))
        await client.wait_connected()
        await client.ping()
        if expected_probe:
            if args.case == "probe-loss":
                await until(client, lambda: sum(r["action"] == "drop" for r in relay.trace) == 3)
            else:
                target = min(cap or 65527, 1400)
                await until(client, lambda: any(r["length"] == target for r in client.probes))
            await client.ping()
        for wave in range(args.waves):
            client.phase = f"wave-{wave}"
            if args.case == "key-update":
                start = len(client.wire)
                client.request_key_update()
                await client.ping()
                require(any(r["key_phase"] == (wave + 1) % 2 for r in client.wire[start:]),
                        "new key generation not confirmed")
            if args.case == "path-reduction" and wave == 1:
                require(any(r["length"] > 1200 and not r["probe"] for r in client.wire),
                        "large application packet never exercised")
                relay.limit = 1200
            await client.batch("POST" if wave % 2 else "GET", args.window)
            expected_count += args.window
            await client.ping()
        if args.case == "path-reduction":
            await until(client, lambda: sum(r["length"] == 1200 for r in client.probes) >= 2)
            await client.ping()
            client.phase = "after-fallback"
            await client.batch("GET", args.window)
            expected_count += args.window
            await client.ping()
            require(any(r["action"] == "drop" for r in relay.trace), "path reduction dropped nothing")
            require(all(r["length"] <= 1200 for r in client.wire if r["phase"] == "after-fallback"),
                    "oversized output after fallback")
        report["responses"] = client.ledger.finish(expected_count)
        require(len(client.latencies) == expected_count, "missing latency samples")
        require(all(t >= 0 for t in client.latencies.values()), "invalid latency sample")
        report["latencies_ns"] = client.latencies
        if expected_probe:
            require(any(r["length"] == 1200 for r in client.probes), "missing base confirmation")
        else:
            require(not client.probes, "unexpected probe for disabled/capped peer")
            require(all(r["length"] <= 1200 for r in client.wire), "unconfirmed large datagram")
        if args.case == "handshake-loss":
            require(sum(r["action"] == "drop" for r in relay.trace) == 1, "handshake loss not exercised")
        if args.case == "key-update":
            require(any(r["length"] > 1200 and not r["probe"] for r in client.wire),
                    "large packets not exercised after key update")
        client.check()
    finally:
        client.closing = True
        waiters = [client._connected_waiter, *client._ping_waiters.values()]
        client._connected_waiter = None
        client._ping_waiters.clear()
        for waiter in waiters:
            if waiter is not None and not waiter.done():
                waiter.cancel()
        client.close()
        try:
            await asyncio.wait_for(client.wait_closed(), 0.5)
        except TimeoutError:
            report["forced_transport_close"] = True
        for handle in (client._timer, client._transmit_task):
            if handle is not None:
                handle.cancel()
        transport.close()
        await client.transport_closed.wait()
        report.update(wire=client.wire, probes=client.probes, registered=len(client.ledger.streams),
                      missing=client.ledger.missing(), client_error=str(client.failure) if client.failure else None)
        client.check()


async def run(args):
    cap = None if args.cap == "default" else int(args.cap)
    report = dict(case=args.case, cap=cap, enabled=args.enable, threads=args.threads,
                  window=args.window, waves=args.waves, cipher=args.cipher, binary=str(args.binary),
                  sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest())
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
        relay = Relay(("127.0.0.1", port), args.case)
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: relay, local_addr=("127.0.0.1", 0))
    environment = os.environ.copy()
    environment["HFAST_EXPERIMENTAL_PMTU"] = "1" if args.enable else "0"
    with tempfile.TemporaryFile() as log:
        server = await asyncio.create_subprocess_exec(str(args.binary), "--tcp", "0", "--quic", str(port),
            "--threads", str(args.threads), "--max-streams", str(args.window * 2),
            env=environment, stdout=log, stderr=log)
        try:
            # Readiness is the authenticated exchange itself, bounded by wait_for.
            await asyncio.wait_for(exchange(transport.get_extra_info("sockname")[1], relay, args, cap, report), 15)
            require(server.returncode is None, "server exited")
            require(relay.failure is None, f"relay failed: {relay.failure}")
            require(relay.held is None, "unreleased probe")
            report["passed"] = True
        except Exception as error:
            report.update(passed=False, error=f"{type(error).__name__}: {error}")
        finally:
            if server.returncode is None:
                server.terminate()
                await asyncio.wait_for(server.wait(), 2)
            transport.close()
            log.seek(0)
            report.update(trace=relay.trace, server_log=log.read().decode(), exit=server.returncode)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: report.get(k) for k in ("case", "cap", "enabled", "passed", "error", "registered", "missing")}))
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--enable", action="store_true")
    parser.add_argument("--cap", choices=("1200", "1300", "1400", "default"), default="1400")
    parser.add_argument("--case", choices=("clean", "probe-loss", "probe-duplicate", "probe-reorder", "path-reduction", "key-update", "handshake-loss"), default="clean")
    parser.add_argument("--cipher", choices=("AES_128_GCM_SHA256", "AES_256_GCM_SHA384", "CHACHA20_POLY1305_SHA256"), default="AES_128_GCM_SHA256")
    parser.add_argument("--threads", type=int, choices=(1, 2), default=1)
    parser.add_argument("--window", type=int, default=128)
    parser.add_argument("--waves", type=int, default=4)
    args = parser.parse_args()
    args.binary = args.binary.resolve()
    if (args.output.exists() or not args.binary.is_file() or not 1 <= args.window <= 1024 or
            not 2 <= args.waves <= 64 or args.window * args.waves > 8192):
        parser.error("need new output, existing binary and bounded window/waves")
    if args.case != "clean" and (not args.enable or args.cap == "1200"):
        parser.error("fault cases require enabled probing and cap > 1200")
    asyncio.run(run(args))
