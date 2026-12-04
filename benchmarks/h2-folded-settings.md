# Fold repeated HTTP/2 initial-window settings

A SETTINGS frame can contain multiple INITIAL_WINDOW_SIZE entries. Previously,
each changed entry walked every unfinished response. No DATA can be sent until
the complete frame is processed. Summarizing the minimum, maximum and final
limits lets the server validate every intermediate signed overflow and update
the queue once: O(entries + pending responses), instead of O(entries × pending).
Unchanged limits still avoid the queue entirely. Every positive intermediate
change still rewinds the resume cursor. No fields or allocations were added.

Stop at the first invalid setting. An overflow in the valid prefix must take
precedence over that later error. A terminal GOAWAY clears pending responses and
disables further frame processing; unused window/table values after failure have
no observable effect. Successful credit, output ordering and body bytes are
identical to the sequential reference model.

## Validation

Measured on 2026-12-04, baseline `8629036`, Rust 1.100.0, locked release builds,
fat LTO and one codegen unit. Separate targets and immutable executables; only
the server changed. Six new Rust tests include 4096 randomized comparisons,
signed boundaries, positive excursions with zero net delta, errors in both
orders, tombstones, partial bodies and every transport split. All 462 debug and
462 release tests pass; all 70 H2 tests also pass on Rust 1.91. Production strict Clippy
and formatting pass. All-target strict Clippy has the same four pre-existing
test-only diagnostics on baseline and candidate; none are suppressed.

Independent hyper-h2: 30 flow-control cases including repeated unequal windows,
cancelled/partial responses and error precedence; 8 continuation cases,
11 DATA cases and 113 frame-limit cases each with 1/2 server workers. General H1,
hyper-h2 and aioquic interoperability passes. New contracts also pass on the
baseline; final-delta-only and wrong-error-priority mutants fail 3 and 2 tests.

## Narrow native result

`h2-folded-settings-peer.rs` uses 512 fresh TCP connections per run, 16,384 requests
per connection in batches 256, fixed request headers and 13-byte responses.
Blocked mode advertises zero stream credit, receives every header, sends one
SETTINGS frame containing 1024 alternating 1/0 window values, then grants 13 bytes.
Every frame/header/body/END_STREAM/ACK/PING/EOF is checked and every request
latency retained. Deliberate credit withholding is included in latency.
Ordinary mode grants 13 bytes initially and sends no alternating SETTINGS.

WSL2 loopback, one server worker on CPU0 and peer on CPU17 on different physical cores;
no physical-NIC or AF_XDP performance claim. Full-workload warmup before every
trial, no competing benchmarks or compilation. Primary AB/BA/AB pairs and
separate BA/AB/BA confirmation use identical workloads and the same fixed peer.

| Workload | Primary median throughput change | Confirmation |
| --- | ---: | ---: |
| Repeated unequal SETTINGS, pending bodies | +150.225% | +152.403% |
| Ordinary immediate responses | -1.207% | +1.040% |

Every affected pair gains 148.466–160.644%; even the slowest candidate exceeds
the fastest baseline by 148.466%. Affected server CPU decreases 77.857%/77.976%
and p99 decreases 64.438%/65.407%. This is a gain for repeated window changes
within one frame, not a general HTTP/2 speedup.

Ordinary p99 changes are noisy: primary median +35.038%, confirmation +13.250%,
individual pairs -15.666..+53.717%. Ordinary tail-latency equivalence is **not**
established, and no ordinary-path speedup is claimed. All 24 measured processes
preserve 201,326,592 responses, 200 statuses and latency samples with zero errors.

Reversed full-parser software -instruction/allocation/visit probes (96 processes)
confirm the mechanism. At 16,384 pending streams, one frame's visits fall from
16,777,216 to 16,384; complete-cycle instructions fall 69.290%. At 1/64 pending streams
the instruction changes are -12.698%/-59.027%. Unchanged-window, one-change and
ordinary controls differ by +0.191%, +0.057..+0.087% and -0.043%. Allocations and
72-byte Conn size are unchanged. Instruction counts are not hardware -cycle or
end-to-end measurements.

## Reproduce

Build baseline and candidate with separate Cargo targets. Build the fixed peer:

```sh
rustc --edition=2024 -D warnings -O -C lto=fat -C codegen-units=1 \
  benchmarks/h2-folded-settings-peer.rs -o /tmp/h2-folded-settings-peer
```

Start a one-worker server with `--tcp PORT --quic 0 --threads 1`, then run:

```sh
printf x | taskset -c 17 /tmp/h2-folded-settings-peer PORT 16384 256 512 blocked samples.bin
```

The peer prints `warmup-complete` before reading the start byte; for CPU accounting,
wait for that marker and sample the server before supplying it. Use `ordinary`
in place of `blocked` for the guard. Alternate frozen server executables and
reverse the order for confirmation. Keep every sample file unique. Independent
correctness: `python benchmarks/h2-flow-control-check.py /path/to/hfast`.

Local complete raw evidence, scripts, hashes and commands:
`optimization-results/c498-settings-fold-20261204/`. No raw latency arrays are
committed. The installed comparison runner exercises both frozen shb and xdp-http
clients against explicit baseline/candidate server paths; its separate ordinary
H1/H2/H3 guard results are recorded with the experiment and PR.

The ordinary AF_XDP guards passed 48processes (warmup and measured) across H1/H2/H3
with 1/2 client workers and 4 server workers: 46,320,694 xdp-http samples and 37,216,274
shb samples. There were 17,371 explicit unresolved shb duration budgets; none were
counted as completed. There were no unexpected errors or dispatch drops.
This is WSL/veth SKB/copy, offloads disabled, fixed disjoint CPU pools 17/19 and
0/2/4/6. It is correctness evidence and does not extend the repeated-SETTINGS
throughput claim to either ordinary client workload.
