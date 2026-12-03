# Experimental bounded response replay on PTO

One probe timeout previously promoted every outstanding compact response to
range recovery and retransmitted the full response flight. The candidate
selects the two oldest response packet cohorts by their latest transmission.
Unselected responses retain their original ACK identities and compact storage.
Replayed cohorts move behind untouched ones on later PTOs. Already queued
packet-threshold losses remain eligible independently of this selection.

This limits newly scheduled **response** work. CRYPTO, control/credit, resets,
fresh application data and previously detected losses retain their existing
scheduling. It does not impose a global two-datagram limit or repair all QUIC
recovery limitations.

The encrypted regression ledger can be run with:

```sh
cargo test --release --locked crypto_handshake::pto_flight -- --nocapture
cargo test --release --locked pto_fragment_cohorts_rotate_without_recharging_credit
```

The ledger completes a real rustls handshake, authenticates every emitted
response, withholds ACKs, and finally ACKs original and retry packets. It checks
exact bytes, FIN, credit, retirement and duplicate ACK handling. Separate cases
drop encrypted tail packets before delivery and exercise repeated PTOs, late
unscheduled ACKs, fragmentation and progress across 128 packet cohorts.

Against hfast `66437831fa428a96b13329d0c92e1130dc6e56b2`, identical release
workloads on 2026-12-03 produced:

| Original packets | Responses | Baseline retry datagrams/bytes | Candidate retry datagrams/bytes |
| ---: | ---: | ---: | ---: |
| 1 | 32 | 1 / 971 | 1 / 971 |
| 2 | 64 | 2 / 1,957 | 2 / 1,957 |
| 32 | 1,024 | 28 / 31,433 | 2 / 1,957 |
| 128 | 4,096 | 111 / 125,864 | 2 / 1,959 |

Every response was received before the PTO and retired exactly once after the
late original ACK. An independent aioquic 1.3.0 peer with 512 responses observed
18 original packets and 14 versus 2 replay packets at both one and two server
workers, with all responses validated and no replay after acknowledgement.

Instrumented full send–PTO–ACK cycles at 128 packets measured 9,774 versus 681
allocation/reallocation calls and approximately 68.7% fewer server-region user
instructions. The 1/2-packet cycles instead cost approximately 1.1–1.3% more
instructions, with identical allocations. Counts were repeated in reversed
order; these figures include packet preparation, encryption, ACK processing
and retirement, and exclude TLS setup, peer work, UDP syscalls and kernel work.

Status: **AWAITING_PERFORMANCE_VALIDATION**. Debug/release correctness tests,
independent protocol checks and fixed-client WSL/veth guards passed, but these
resource counts establish neither an end-to-end throughput gain nor acceptance
for merging. Own-baseline H3 comparisons and independent confirmation on a
qualified host, with fixed shb and xdp-http clients, remain required.
