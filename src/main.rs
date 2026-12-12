//! A server whose only job is to not be the bottleneck
//!
//! It answers every request with `Hello, World!` over HTTP/1.1, HTTP/2 or
//! HTTP/3, and exists so that a load generator pointed at it is measuring the
//! load generator. See README.md for what it skips and why that is allowed.

mod h1;
mod h2;
mod h3;
mod quic;
mod sys;
mod tcp;

const DEFAULT_TCP: u16 = 8083;
const DEFAULT_QUIC: u16 = 8443;
/// Concurrent HTTP/3 requests allowed per connection. Generous enough for any
/// load generator's default and cheap enough not to matter; see `quic::transport::Local`.
const DEFAULT_MAX_STREAMS: u32 = 1024;

fn main() {
    let mut tcp_port = DEFAULT_TCP;
    let mut quic_port = DEFAULT_QUIC;
    let mut threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut max_streams = DEFAULT_MAX_STREAMS;
    let mut quic_busy_poll = false;
    let mut udp_receive_buffer = 0;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .and_then(|v| v.parse().ok())
                .unwrap_or_else(|| usage())
        };
        match arg.as_str() {
            "--tcp" => tcp_port = value() as u16,
            "--quic" => quic_port = value() as u16,
            "--threads" => threads = value(),
            "--max-streams" => max_streams = value() as u32,
            "--quic-busy-poll" => quic_busy_poll = true,
            "--udp-receive-buffer" => {
                udp_receive_buffer = value();
                if udp_receive_buffer > sys::MAX_UDP_RECEIVE_BUFFER as usize {
                    usage();
                }
            }
            _ => usage(),
        }
    }
    if tcp_port == 0 && quic_port == 0 {
        usage();
    }

    let mut running = Vec::new();
    if quic_port != 0 {
        eprintln!("hfast: HTTP/3 on udp/{quic_port}, {threads} threads");
        running.push(std::thread::spawn(move || {
            quic::endpoint::serve(
                quic_port,
                threads,
                max_streams,
                udp_receive_buffer as libc::c_int,
                quic_busy_poll,
            )
        }));
    }
    if tcp_port != 0 {
        eprintln!("hfast: HTTP/1.1 and HTTP/2 on tcp/{tcp_port}, {threads} threads");
        // One listener and one io_uring per thread, sharing the port through
        // SO_REUSEPORT, so no two of them ever touch the same memory. They are
        // bound here rather than in the workers so that the order they join the
        // group in is known: the steering program returns a CPU number, and the
        // socket at that index has to be the one whose worker runs there.
        let listeners: Vec<_> = (0..threads).map(|_| sys::tcp_listener(tcp_port)).collect();
        sys::attach_reuseport_cbpf(listeners[0], threads as u32);
        for (cpu, lfd) in listeners.iter().skip(1).enumerate() {
            let lfd = *lfd;
            running.push(std::thread::spawn(move || tcp::worker(lfd, cpu + 1)));
        }
        tcp::worker(listeners[0], 0);
    }
    for t in running {
        let _ = t.join();
    }
}

fn usage() -> ! {
    eprintln!(
        "usage: hfast [--tcp PORT] [--quic PORT] [--threads N] [--max-streams N]\n\
         [--udp-receive-buffer BYTES] [--quic-busy-poll]\n\
         \n\
         HTTP/1.1 and HTTP/2 (cleartext, told apart by the client's first\n\
         bytes) share the TCP port; HTTP/3 has the UDP one. A port of 0\n\
         turns that side off, which is worth doing when measuring the other:\n\
         each side takes a full set of threads.\n\
         \n\
         --max-streams is how many HTTP/3 requests a connection may have in\n\
         flight. Raising it costs server CPU per request, so raise it only to\n\
         what the load generator actually asks for; leaving it below that\n\
         measures this limit instead.\n\
         \n\
         --quic-busy-poll continuously polls each HTTP/3 worker's UDP socket.\n\
         This can reduce wakeup latency but keeps a CPU busy per worker even\n\
         when idle. TCP workers are unaffected.\n\
         \n\
         --udp-receive-buffer requests up to 4194304 bytes per QUIC worker;\n\
         0 keeps the host default. Linux doubles the request and may cap it.\n\
         Larger queues can prevent burst loss but increase queueing latency\n\
         and kernel memory use.\n\
         \n\
         defaults: --tcp {DEFAULT_TCP}  --quic {DEFAULT_QUIC}  --threads <cores>  \
         --max-streams {DEFAULT_MAX_STREAMS} --udp-receive-buffer 0"
    );
    std::process::exit(2)
}
