use std::cell::{Cell, RefCell};
use std::error::Error;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aya::programs::Program;
use aya::EbpfLoader;
use aya::maps::HashMap as AyaHashMap;
use aya::maps::MapData;
use dnscordon::{BytePacketBuffer, DnsPacket, DnsRecord, IncomingDnsPacket, QueryType, ResultCode};

/// Number of worker threads in the pool.
const NUM_WORKERS: usize = 100;

/// Upstream recursive DNS server the queries are forwarded to.
const UPSTREAM: &str = "192.168.178.1:53";

/// Timeout for upstream responses, in milliseconds. The whole tunable
/// expression is const, so adjusting this single value adjusts the timeout.
/// A query whose upstream answer does not arrive within this window is
/// answered with SERVFAIL (see the worker fallback in `main`).
const UPSTREAM_TIMEOUT_MS: u64 = 4_000;
const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(UPSTREAM_TIMEOUT_MS);

/// Directory in bpffs under which the eBPF maps and the matcher program
/// are pinned (the maps themselves are declared `pinned` in the eBPF
/// crate, i.e. `PinningType::ByName`, so the loader pins/reuses them here).
const BPF_PIN_DIR: &str = "/sys/fs/bpf/dnscordon";

/// Path of the compiled eBPF object (`dnscordon-ebpf` crate, built with
/// `cargo +nightly build --target bpfel-unknown-none --release -Zbuild-std=core`).
const EBPF_OBJECT: &str = "dnscordon-ebpf/target/bpfel-unknown-none/release/dnscordon-ebpf";

thread_local! {
    /// One UDP client socket per worker thread, connected to the upstream
    /// server with a read timeout. Workers never poll; they use plain
    /// blocking I/O instead.
    static UPSTREAM_SOCKET: RefCell<UdpSocket> = RefCell::new({
        let socket = UdpSocket::bind("0.0.0.0:0")
            .expect("failed to bind upstream client socket");
        socket
            .connect(UPSTREAM)
            .expect("failed to connect upstream client socket");
        socket
            .set_read_timeout(Some(UPSTREAM_TIMEOUT))
            .expect("failed to set upstream read timeout");
        socket
    });
}

/// Master handle to the listening socket, set once by `main` right after
/// the bind. Every worker thread clones its own handle from it — the
/// kernel socket itself is shared by all of them (same local address and
/// port), and a blocking `recv_from` on any clone receives any queued
/// datagram. That makes the kernel itself the dispatcher between the
/// workers: a waking worker gets exactly one ready datagram, and the rest
/// of the pool stays asleep. No worker ever processes another worker's
/// query, and no single thread is involved in the receipt of *all*
/// queries.
static LISTENER: OnceLock<UdpSocket> = OnceLock::new();

thread_local! {
    /// One handle of the listening socket per worker thread: cloned once
    /// from `LISTENER`, so it refers to the same underlying kernel socket
    /// and replies carry the same source address/port the client queried.
    /// Receiving the query and sending its answer both go through this
    /// one clone, so the full request cycle runs on this thread alone.
    static RESPONDER_SOCKET: RefCell<UdpSocket> = RefCell::new({
        let listener = LISTENER
            .get()
            .expect("main registers the listener before workers run");
        listener
            .try_clone()
            .expect("failed to clone listening socket for worker thread")
    });
}

thread_local! {
    /// Number (index 0..NUM_WORKERS) of this worker thread, set once
    /// before its receive loop starts. A request handled on the thread
    /// reads it to tag its log output. Unset (usize::MAX) on any thread
    /// outside the pool.
    static WORKER_ID: Cell<usize> = Cell::new(usize::MAX);
}

/// One log entry for the logger thread. Everything the request path
/// might print is funneled through the logging channel as one of these;
/// only the logger thread ever writes to stdout/stderr (see `main`), so
/// terminal backpressure can never stall a worker or the main loop.
enum LogEvent {
    /// A received query or a resolved answer, formatted by `log_packet`.
    Packet(IncomingDnsPacket),
    /// A completed client response (the `answered` line).
    Answered {
        /// Worker number (`WORKER_ID` of the answering thread).
        worker: usize,
        source: SocketAddr,
        bytes: usize,
        questions: usize,
        elapsed_ms: u128,
        truncated: bool,
    },
    /// An error message that used to be a synchronous `eprintln!` in the
    /// request path. Formatted eagerly by the sender.
    Failure(String),
}

/// Handles to the eBPF kernel sets of answered IPv4/IPv6 addresses
/// (the `dns_block_v4`/`dns_block_v6` hash maps of the eBPF object).
/// Shared by all workers through `Arc<Mutex<...>>`.
struct BlockLists {
    v4: AyaHashMap<MapData, u32, u8>,
    v6: AyaHashMap<MapData, u128, u8>,
}

/// Load the eBPF object, pin its maps under `BPF_PIN_DIR`, and return
/// handles to the two hash sets. There are two paths to the maps:
///
/// 1. The object can be loaded (requires privileges + a built eBPF object):
///    `EbpfLoader` creates the maps and, because they are declared `pinned`
///    (`PinningType::ByName`) with `BPF_PIN_DIR` as the default pin
///    directory, they are created (first run) or reused (subsequent runs,
///    restarts of the resolver) at `/sys/fs/bpf/dnscordon/<map>`.
/// 2. The maps are already pinned from a previous run and can be opened
///    by path without loading the program.
///
/// On any failure the resolver keeps running without the kernel sets;
/// answers are just not fed into them.
fn load_block_lists() -> Option<BlockLists> {
    let mut bpf = match EbpfLoader::new()
        .default_map_pin_directory(BPF_PIN_DIR)
        .load_file(EBPF_OBJECT)
    {
        Ok(bpf) => bpf,
        Err(e) => {
            eprintln!(
                "eBPF: matcher program not loaded ({e}); pin directory {BPF_PIN_DIR}; \
                 answers are not fed to kernel sets"
            );
            return None;
        }
    };

    let v4 = bpf
        .take_map("dns_block_v4")
        .and_then(|map| AyaHashMap::try_from(map).ok())
        .expect("eBPF object must contain dns_block_v4");
    let v6 = bpf
        .take_map("dns_block_v6")
        .and_then(|map| AyaHashMap::try_from(map).ok())
        .expect("eBPF object must contain dns_block_v6");

    // Load the matcher program and pin it, so it stays loaded and can be
    // loaded by path (via bpf_obj_get) and referenced from firewall rules
    // (see FIREWALL.md). Pinning requires the program FD, which only
    // exists once the program is *loaded* — merely parsing the ELF (what
    // `load_file` does) is not enough, and pinning an unloaded program
    // fails with aya's `PinError::NoFd`.
    match bpf.program_mut("dnscordon_match") {
        Some(Program::SocketFilter(prog)) => {
            let pin_path = PathBuf::from(BPF_PIN_DIR).join("dnscordon_match");
            if let Err(e) = prog.load() {
                eprintln!("eBPF: failed to load program 'dnscordon_match': {e}");
            } else if let Err(e) = prog.pin(&pin_path) {
                eprintln!(
                    "eBPF: failed to pin program 'dnscordon_match' at {}: {e}",
                    pin_path.display()
                );
            }
        }
        Some(_) => eprintln!("eBPF: program dnscordon_match is not a socket filter"),
        None => eprintln!("eBPF: program dnscordon_match not found in object"),
    }

    Some(BlockLists { v4, v6 })
}

/// A fresh, OS-generated 16-bit transaction ID. Used for the upstream leg
/// of every query so that the ID's entropy is the resolver's choice, not
/// the client's: even a client that sends predictable (e.g. sequential)
/// IDs cannot make the upstream conversation guessable by an off-path
/// attacker (RFC 5452). The client's own ID is remembered separately and
/// restored on the answer before it is returned.
fn random_transaction_id() -> Result<u16, Box<dyn Error>> {
    let mut bytes = [0u8; 2];
    getrandom::fill(&mut bytes).map_err(|e| format!("OS RNG failed: {e}"))?;
    Ok(u16::from_be_bytes(bytes))
}

/// Forward the query to the upstream server (const `UPSTREAM`), wait for
/// its answer (up to `UPSTREAM_TIMEOUT`), deserialize it, and return it to
/// the caller. The received packet is first handed to the logging thread,
/// and the answered addresses are added to the eBPF kernel sets.
fn handle_query(
    incoming: IncomingDnsPacket,
    log_tx: &mpsc::Sender<LogEvent>,
    block_lists: &Arc<Mutex<Option<BlockLists>>>,
) -> Result<DnsPacket, Box<dyn Error>> {
    let _ = log_tx.send(LogEvent::Packet(incoming.clone()));

    let mut query = incoming.packet;
    query.header.recursion_desired = true;

    // The upstream conversation runs under our own random transaction ID;
    // the client's ID is kept aside and restored on the answer below.
    let client_id = query.header.id;
    query.header.id = random_transaction_id()?;

    // Serialize the query for the upstream.
    let mut out_buffer = BytePacketBuffer::new();
    query.write(&mut out_buffer)?;

    // One UDP client socket per worker thread (thread-local), connected
    // to the upstream, with a read timeout. This thread-local socket may
    // still carry *late* datagrams: answers to earlier queries on the
    // same thread that arrived after their read had already timed out.
    // Expect them, and do not mistake them for the answer to the current
    // query: an upstream answer is accepted only if both the transaction
    // ID and the entire question section match the query that was just
    // sent. Anything else is ignored, and the loop keeps waiting for
    // further packets. The overall wait is bounded by `UPSTREAM_TIMEOUT`
    // from the moment the query was sent: each iteration's read timeout
    // is set to the time remaining, so late packets cannot push the
    // total wait past the deadline. On expiry the recv error surfaces
    // and makes the caller answer SERVFAIL with the client's own query,
    // carrying the correct ID by construction.
    let answer = UPSTREAM_SOCKET.with(|socket| -> Result<DnsPacket, Box<dyn Error>> {
        let socket = socket.borrow();
        socket.send(&out_buffer.buf[..out_buffer.pos])?;

        let started = Instant::now();
        loop {
            let remaining = UPSTREAM_TIMEOUT.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err("upstream timed out".into());
            }
            socket.set_read_timeout(Some(remaining))?;

            let mut in_buffer = BytePacketBuffer::new();
            socket.recv(&mut in_buffer.buf)?;

            let packet = match DnsPacket::from_buffer(&mut in_buffer) {
                Ok(packet) => packet,
                Err(e) => {
                    // A datagram we cannot parse is not an answer to
                    // wait for either: log it, drop it, keep waiting.
                    let _ = log_tx.send(LogEvent::Failure(format!(
                        "ignoring unparseable upstream datagram: {e}"
                    )));
                    continue;
                }
            };

            if packet.header.id != query.header.id || packet.questions != query.questions {
                let _ = log_tx.send(LogEvent::Failure(format!(
                    "ignoring late/foreign upstream packet (id {}, {} question(s))",
                    packet.header.id,
                    packet.questions.len()
                )));
                continue;
            }

            // Restore the client's transaction ID: the upstream leg used
            // our own random ID, but the client matched its query by the
            // ID *it* chose, so the answer must carry that one.
            let mut answer = packet;
            answer.header.id = client_id;
            return Ok(answer);
        }
    })?;

    // Also forward the resolved records to the logger so the log output
    // contains the qname and the formatted IP addresses. Only the answer
    // records are sent: the client's query (with the qname) was already
    // logged above, and the upstream answer merely echoes the question
    // section.
    let mut resolved = DnsPacket::new();
    resolved.answers = answer.answers.clone();
    let _ = log_tx.send(LogEvent::Packet(IncomingDnsPacket {
        source: incoming.source,
        timestamp: incoming.timestamp,
        packet: resolved,
    }));

    // Feed the answered addresses into the eBPF kernel sets. Insertion is
    // best effort: if the maps are unavailable (unprivileged run) the
    // insertions are skipped and resolution continues unaffected.
    if let Some(lists) = block_lists
        .lock()
        .expect("block list lock poisoned")
        .as_mut()
    {
        for record in &answer.answers {
            let result = match record {
                DnsRecord::A { addr, .. } => lists.v4.insert(u32::from(*addr), 1, 0),
                DnsRecord::AAAA { addr, .. } => lists.v6.insert(u128::from(*addr), 1, 0),
                _ => Ok(()),
            };
            if let Err(e) = result {
                let _ = log_tx.send(LogEvent::Failure(format!(
                    "eBPF: failed to insert address into kernel set: {e}"
                )));
            }
        }
    }

    Ok(answer)
}

/// Echo the qname and payload (A/AAAA addresses) of a received packet to
/// stdout. Only A and AAAA packets are of interest; everything else is
/// silently ignored.
fn log_packet(incoming: &IncomingDnsPacket) {
    let requestor = incoming.source.ip();
    let timestamp = incoming.timestamp;

    for question in &incoming.packet.questions {
        match question.qtype {
            QueryType::A => println!("[{timestamp}] {requestor} query {} A", question.name),
            QueryType::AAAA => {
                println!("[{timestamp}] {requestor} query {} AAAA", question.name)
            }
            _ => {}
        }
    }

    for record in &incoming.packet.answers {
        match record {
            DnsRecord::A { domain, addr, .. } => {
                println!("[{timestamp}] {requestor} answer {} A {}", domain, addr)
            }
            DnsRecord::AAAA { domain, addr, .. } => {
                println!("[{timestamp}] {requestor} answer {} AAAA {}", domain, addr)
            }
            _ => {}
        }
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    // Dev knob: override the bind address so a second instance can run
    // alongside the production one (e.g. DNSCORDON_BIND=127.0.0.1:5353).
    let addr_server: SocketAddr = std::env::var("DNSCORDON_BIND")
        .unwrap_or_else(|_| "127.0.0.1:53".to_string())
        .parse()?;
    eprintln!("dnscordon listening on {addr_server}, upstream {UPSTREAM}");

    // Fire-and-forget logging channel: the workers (via `handle_query`)
    // write log events into it, and a single dedicated thread reads —
    // and *prints* — them. NOTHING in the request path ever writes to
    // stdout/stderr itself: if the terminal ever stops draining (frozen
    // pane, flow control), only the logger thread can block — the
    // resolver keeps answering clients, events just queue in the channel.
    // There is no feedback from that thread, so a plain std mpsc channel
    // suffices.
    let (log_tx, log_rx) = mpsc::channel::<LogEvent>();

    // The listening socket is created with std and shared by *all*
    // workers: every worker clones it, and each clone refers to the same
    // underlying kernel socket (same local address/port). A datagram
    // arriving on the port is handed by the kernel to exactly one of the
    // sleeping `recv_from` calls — the kernel is the dispatcher between
    // the workers. There is no separate acceptor thread, no mio event
    // loop, no job channel, and no receiver mutex. The main thread does
    // not touch the socket after registering it in `LISTENER`, so its
    // loop cannot stall query intake.
    let socket = UdpSocket::bind(addr_server)?;
    LISTENER
        .set(socket)
        .expect("listener is registered exactly once");

    // Start the logger thread: it waits for events on the channel and is
    // the ONLY place stdout/stderr are written from the request path. If
    // its terminal stops draining, only this thread stalls; workers keep
    // resolving (events just queue up in the channel).
    let _logger = thread::Builder::new()
        .name("dns-logger".to_string())
        .spawn(move || {
            while let Ok(event) = log_rx.recv() {
                match event {
                    LogEvent::Packet(incoming) => log_packet(&incoming),
                    LogEvent::Answered {
                        worker,
                        source,
                        bytes,
                        questions,
                        elapsed_ms,
                        truncated,
                    } => println!(
                        "[worker {worker}] answered {source} with {bytes} bytes \
                         ({questions} question(s)) in {elapsed_ms} ms{}",
                        if truncated { " [TC]" } else { "" }
                    ),
                    LogEvent::Failure(message) => eprintln!("{message}"),
                }
            }
        })
        .expect("failed to spawn logger thread");

    // Load the eBPF matcher and its pinned kernel sets (best effort:
    // without privileges the resolver still works, just without the sets).
    let block_lists = Arc::new(Mutex::new(load_block_lists()));

    // Spawn the workers. Each worker performs the ENTIRE request cycle
    // itself, start to finish, on its own clone of the listening socket:
    //
    //   blocking recv_from -> parse (timestamp at receipt) -> forward
    //   upstream (thread-local socket, up to UPSTREAM_TIMEOUT) -> fall
    //   back to SERVFAIL -> serialize -> send_to (blocking) -> log
    //
    // so no worker ever waits for another thread, and every step except
    // the eBPF set insertions is per-thread state.
    let mut workers = Vec::with_capacity(NUM_WORKERS);
    for id in 0..NUM_WORKERS {
        let log_tx = log_tx.clone();
        let block_lists = Arc::clone(&block_lists);
        let handle = thread::Builder::new()
            .name(format!("worker-{id}"))
            .spawn(move || {
                WORKER_ID.with(|cell| cell.set(id));

                loop {
                    // Freshly zeroed buffer every cycle: parsing advances
                    // the buffer cursor, and a stale cursor (or stale
                    // bytes) from an earlier datagram must never leak
                    // into the parse of the next one.
                    let mut buffer = BytePacketBuffer::new();
                    let (len, source) = match RESPONDER_SOCKET
                        .with(|socket| socket.borrow().recv_from(&mut buffer.buf))
                    {
                        Ok(received) => received,
                        Err(e) => {
                            // e.g. a stale ICMP error from an earlier
                            // send surfacing here (ECONNREFUSED): the
                            // socket itself is fine, keep receiving.
                            let _ = log_tx
                                .send(LogEvent::Failure(format!("failed to receive query: {e}")));
                            continue;
                        }
                    };

                    // The timestamp (ms since the Unix epoch) is generated
                    // here, at receipt time, on the worker that will
                    // handle the query.
                    let timestamp = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .expect("system clock is before the Unix epoch")
                        .as_millis();
                    let packet = match DnsPacket::from_buffer(&mut buffer) {
                        Ok(packet) => packet,
                        Err(e) => {
                            // Malformed (or crafted, count-overflowing)
                            // query: drop it and keep serving. Without a
                            // parsed question section there is nothing to
                            // answer.
                            let _ = log_tx.send(LogEvent::Failure(format!(
                                "failed to parse query from {source} ({len} bytes): {e}; dropping"
                            )));
                            continue;
                        }
                    };
                    let incoming = IncomingDnsPacket {
                        source,
                        timestamp,
                        packet,
                    };

                    let started = Instant::now();
                    let mut answer =
                        match handle_query(incoming.clone(), &log_tx, &block_lists) {
                            Ok(answer) => answer,
                            Err(e) => {
                                // Upstream failure or timeout: refuse with
                                // SERVFAIL echoing the client's query (ID
                                // and question section are correct by
                                // construction).
                                let _ = log_tx.send(LogEvent::Failure(format!(
                                    "upstream resolution failed for {source}: {e}"
                                )));
                                let mut fallback = incoming.packet;
                                fallback.header.response = true;
                                fallback.header.rescode = ResultCode::SERVFAIL;
                                fallback
                            }
                        };

                    let mut out_buffer = BytePacketBuffer::new();
                    if let Err(e) = answer.write(&mut out_buffer) {
                        // Should not happen (overflow sets TC instead of
                        // failing), but one packet must never fail the
                        // worker: answer SERVFAIL instead.
                        let _ = log_tx.send(LogEvent::Failure(format!(
                            "failed to serialize answer to {}: {e}",
                            incoming.source
                        )));
                        answer.header.response = true;
                        answer.header.rescode = ResultCode::SERVFAIL;
                        answer.answers.clear();
                        answer.authorities.clear();
                        answer.resources.clear();
                        out_buffer = BytePacketBuffer::new();
                        if let Err(e) = answer.write(&mut out_buffer) {
                            let _ = log_tx.send(LogEvent::Failure(format!(
                                "failed to serialize SERVFAIL to {}: {e}; dropping",
                                incoming.source
                            )));
                            continue;
                        }
                    }

                    // The answer is sent from this same worker through
                    // its receiving clone: same underlying socket, so
                    // the reply carries the source address/port the
                    // client queried — and no other thread is involved.
                    let sent = RESPONDER_SOCKET.with(|socket| {
                        socket
                            .borrow()
                            .send_to(&out_buffer.buf[..out_buffer.pos], incoming.source)
                    });
                    match sent {
                        Ok(bytes) => {
                            let _ = log_tx.send(LogEvent::Answered {
                                worker: WORKER_ID.get(),
                                source: incoming.source,
                                bytes,
                                questions: answer.questions.len(),
                                elapsed_ms: started.elapsed().as_millis(),
                                truncated: answer.header.truncated_message,
                            });
                        }
                        Err(e) => {
                            let _ = log_tx.send(LogEvent::Failure(format!(
                                "[worker {}] failed to send answer to {}: {e}",
                                WORKER_ID.get(),
                                incoming.source
                            )));
                        }
                    }
                }
            })
            .expect("failed to spawn worker thread");
        workers.push(handle);
    }

    // Nothing more for the main thread to do: the workers own their
    // clones, the original handle is parked in `LISTENER`, and the logger
    // owns the channel. Park forever instead of exiting — which would
    // kill the workers — and instead of joining, which would require the
    // workers' infinite loops to end.
    loop {
        thread::park();
    }
}
