# Experimental single-plateau QUIC path MTU discovery

`HFAST_EXPERIMENTAL_PMTU=1` opts a server into this prototype. The default is
unchanged. There is no accepted throughput improvement. Current shb and xdp-http
advertise a 1200-byte receive cap, so neither exercises larger server output.

The endpoint first enables Linux `IP_PMTUDISC_PROBE`: packets carry DF and are
not fragmented or limited by an unvalidated cached ICMP PMTU. Failure disables
discovery. After the TLS handshake completes, eligible connections allocate a
bounded state object. They confirm a 1200-byte PING/PADDING datagram, then probe
`min(peer_cap, 1400)`. Only an authenticated Data-space ACK covering the exact
outstanding probe packet number raises the sending limit. Probe output is a
standalone datagram with no application data; all Initial/Handshake and coalesced
datagrams remain limited to 1200 bytes. The advertised receive cap is unchanged.

One probe can be outstanding. Its timer is `max(3 * PTO, 1 second)`, with at most
three attempts per size. Probe loss does not trigger application retransmission
or change RTT/PTO samples. A failed search retains the base size and waits ten
minutes before trying again. A failed base confirmation stops the connection.
There is no periodic confirmation timer at the confirmed upper plateau.

One outstanding large application packet acts as a conservative delivery
monitor. Its separate deadline prevents progress on small packets from masking
a black hole. An application PTO or expiry of that deadline reduces the limit
to 1200, reconfirms the base size, and starts a ten-minute raise cooldown.
Application retransmission remains in the original recovery machinery. Late
probe ACKs cannot reverse fallback. Monitoring a single representative packet
can fall back on ordinary isolated loss even if other large packets arrived;
this is a deliberate conservative prototype tradeoff. The experiment ignores
ICMP PTB inputs, discovers only one plateau, and retains the existing fixed
address/no-migration endpoint model and existing recovery limitations.

References: [RFC 9000 §14](https://www.rfc-editor.org/rfc/rfc9000.html#section-14)
and [RFC 8899 §5](https://www.rfc-editor.org/rfc/rfc8899.html#section-5).

## Verification

`cargo test path_mtu -- --nocapture` exercises actual encrypted output and prints
packet/byte counts for post-handshake response lifecycles. Both variants include
control output, response/FIN verification and ACK retirement. The enabled variant
includes base/search probes. This is a deterministic packetization model; it
excludes sockets, kernel scheduling and handshake costs, and proves no speedup.
The separate `pmtu` tests cover timers, bounded attempts, caps and GSO boundaries.

The pinned independent aioquic fixture uses a bounded UDP relay, verifies the
advertised receive cap, decrypts probe observations, validates status/body/FIN for
every response, and retains every request latency sample. It counts the complete
exchange, including handshake, probes/retries, ACKs, application and close traffic.
It is an untimed correctness/packet-count fixture, not a throughput benchmark.

```
python benchmarks/pmtu-check.py target/release/hfast --enable --cap 1400 \
  --case path-reduction --threads 2 --output /tmp/pmtu-new-report.json
```

Cases: clean, probe-loss, probe-duplicate, probe-reorder, path-reduction,
handshake-loss and key-update (three selectable TLS ciphers). Clean
cases also support cap1200, cap1300, or an omitted parameter (`--cap default`).
Run clean cases without `--enable` against the frozen baseline as a control.
Outputs must be new paths. Raw reports include all exact response/sample ledgers
and ciphertext hashes. Python callback instrumentation makes timings unsuitable
for performance attribution.

The original crypto-recovery and key-update fixtures assert a fixed 1200-byte
ceiling regardless of the peer's transport parameters. Run those unchanged in
default mode; the new fixture exercises the opt-in larger-packet cases.
