use std::cell::RefCell;
use std::error::Error;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aya::EbpfLoader;
use aya::maps::HashMap as AyaHashMap;
use aya::maps::{Map, MapData};
use mio::net::UdpSocket as MioUdpSocket;
use mio::{Events, Interest, Poll, Token};

use dnscordon::{BytePacketBuffer, DnsPacket, DnsRecord, IncomingDnsPacket, QueryType, ResultCode};

/// Token identifying the listening UDP socket in the mio poll registry.
const SERVER: Token = Token(0);

/// Token identifying the response channel in the mio poll registry.
/// Whenever a worker sends an answer, the channel's waker makes the
/// poll return this token so the main thread can read the message.
const RESPONSE: Token = Token(1);

/// Number of worker threads in the pool.
const NUM_WORKERS: usize = 4;

/// Upstream recursive DNS server the queries are forwarded to.
const UPSTREAM: &str = "9.9.9.9:53";

/// Timeout for upstream responses, in milliseconds. The whole tunable
/// expression is const, so adjusting this single value adjusts the timeout.
const UPSTREAM_TIMEOUT_MS: u64 = 2000;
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
///    directly without loading any program (`MapData::from_pin`).
///
/// If neither works (e.g. no privileges / bpffs not writable), `None` is
/// returned and address insertion is skipped; the resolver keeps working.
fn load_block_lists() -> Option<BlockLists> {
    let v4_path = PathBuf::from(BPF_PIN_DIR).join("dns_block_v4");
    let v6_path = PathBuf::from(BPF_PIN_DIR).join("dns_block_v6");

    // Path 2 first: if the maps are already pinned, open them without
    // loading the program again.
    if let (Ok(v4), Ok(v6)) = (MapData::from_pin(&v4_path), MapData::from_pin(&v6_path)) {
        let (v4, v6) = (
            AyaHashMap::try_from(Map::from_map_data(v4).ok()?).ok()?,
            AyaHashMap::try_from(Map::from_map_data(v6).ok()?).ok()?,
        );
        eprintln!("eBPF: reusing pinned maps {BPF_PIN_DIR}/dns_block_v4 and dns_block_v6");
        return Some(BlockLists { v4, v6 });
    }

    // Path 1: load the object; the maps get created and pinned by the loader.
    let mut bpf = match EbpfLoader::new()
        .default_map_pin_directory(BPF_PIN_DIR)
        .load_file(EBPF_OBJECT)
    {
        Ok(bpf) => bpf,
        Err(e) => {
            eprintln!("eBPF: matcher program not loaded ({e}); answers are not fed to kernel sets");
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

    // Pin the matcher program so it stays loaded and can be referenced
    // from firewall rules by path (see FIREWALL.md).
    match bpf.program_mut("dnscordon_match") {
        Some(prog) => {
            if let Err(e) = prog.pin(PathBuf::from(BPF_PIN_DIR).join("dnscordon_match")) {
                eprintln!("eBPF: failed to pin program dnscordon_match: {e}");
            }
        }
        None => eprintln!("eBPF: program dnscordon_match not found in object"),
    }

    Some(BlockLists { v4, v6 })
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut poll = Poll::new()?;
    let mut events = Events::with_capacity(128);

    let addr_server = "127.0.0.1:5353".parse()?;
    let mut server = MioUdpSocket::bind(addr_server)?;

    // Fire-and-forget logging channel: workers (via `handle_query`) write
    // received packets into it, and a single dedicated thread reads them.
    // There is no feedback from that thread, so a plain std mpsc channel
    // suffices (no mio registration needed anywhere).
    let (log_tx, log_rx) = mpsc::channel::<IncomingDnsPacket>();

    // Single response channel pair, usable by multiple threads:
    // - `response_tx` is `Clone` and gets cloned into every worker job, so
    //   every worker thread can send its answer through the same channel.
    // - `response_rx` implements `mio::event::Source` (backed by a `Waker`),
    //   so only the main thread registers and polls it.
    let (response_tx, mut response_rx) = mio_channel::channel::<IncomingDnsPacket>();

    poll.registry()
        .register(&mut response_rx, RESPONSE, Interest::READABLE)?;

    poll.registry()
        .register(&mut server, SERVER, Interest::READABLE)?;

    // Thread pool (as in the Rust Book). The single request channel pair is
    // shared by all worker threads: the sender stays with the pool, the
    // receiver is wrapped in an `Arc<Mutex<...>>` and cloned to each worker,
    // which pulls jobs from it with a *blocking* `recv()` (no polling).
    let pool = ThreadPool::new(NUM_WORKERS);

    // Start the logger thread: it waits for packets on the channel and
    // echoes A/AAAA queries to stdout.
    let _logger = thread::Builder::new()
        .name("dns-logger".to_string())
        .spawn(move || {
            while let Ok(incoming) = log_rx.recv() {
                log_packet(&incoming);
            }
        })
        .expect("failed to spawn logger thread");

    // Load the eBPF matcher and its pinned kernel sets (best effort:
    // without privileges the resolver still works, just without the sets).
    let block_lists = Arc::new(Mutex::new(load_block_lists()));

    let mut buffer = BytePacketBuffer::new();

    loop {
        // Event-driven: we only wake up for socket reads or when a worker
        // answers. The workers never poll anything.
        poll.poll(&mut events, None)?;

        for event in events.iter() {
            match event.token() {
                SERVER => {
                    // Deserialize the incoming DNS request and hand it to
                    // exactly one worker of the pool (mpsc semantics). The
                    // timestamp (ms since the Unix epoch) is generated here,
                    // in the main thread, at receipt time.
                    let (_len, from_addr) = server.recv_from(&mut buffer.buf)?;
                    let packet = DnsPacket::from_buffer(&mut buffer)?;
                    let incoming = IncomingDnsPacket {
                        source: from_addr,
                        timestamp: SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .expect("system clock is before the Unix epoch")
                            .as_millis(),
                        packet,
                    };
                    let tx = response_tx.clone();
                    let log_tx = log_tx.clone();
                    let block_lists = Arc::clone(&block_lists);

                    pool.execute(move || {
                        // The worker forwards the query to the upstream server,
                        // waits for the answer, and passes it back to the main
                        // thread via the channel. If the upstream fails, the
                        // client gets a SERVFAIL echo of its own query.
                        let answer = match handle_query(incoming.clone(), &log_tx, &block_lists) {
                            Ok(answer) => answer,
                            Err(e) => {
                                eprintln!("upstream query failed: {e}");
                                let mut fallback = incoming.packet;
                                fallback.header.response = true;
                                fallback.header.rescode = ResultCode::SERVFAIL;
                                fallback
                            }
                        };
                        tx.send(IncomingDnsPacket {
                            source: incoming.source,
                            timestamp: incoming.timestamp,
                            packet: answer,
                        })
                        .expect("response channel is still open in main");
                    });

                    buffer = BytePacketBuffer::new();
                }
                RESPONSE => {
                    // Drain all answers the workers have sent so far.
                    while let Ok(mut answer) = response_rx.try_recv() {
                        let mut out_buffer = BytePacketBuffer::new();
                        answer.packet.write(&mut out_buffer)?;
                        let bytes =
                            server.send_to(&out_buffer.buf[..out_buffer.pos], answer.source)?;
                        println!(
                            "answered {} with {} bytes ({} question(s))",
                            answer.source,
                            bytes,
                            answer.packet.questions.len()
                        );
                    }
                }
                _ => unreachable!(),
            }
        }
    }
}

/// Forward the query to the upstream server (const `UPSTREAM`), wait for
/// its answer (up to `UPSTREAM_TIMEOUT`), deserialize it, and return it to
/// the caller. The received packet is first handed to the logging thread,
/// and the answered addresses are added to the eBPF kernel sets.
fn handle_query(
    incoming: IncomingDnsPacket,
    log_tx: &mpsc::Sender<IncomingDnsPacket>,
    block_lists: &Arc<Mutex<Option<BlockLists>>>,
) -> Result<DnsPacket, Box<dyn Error>> {
    let _ = log_tx.send(incoming.clone());

    let mut query = incoming.packet;
    query.header.recursion_desired = true;

    // Serialize the query for the upstream.
    let mut out_buffer = BytePacketBuffer::new();
    query.write(&mut out_buffer)?;

    // One UDP client socket per worker thread (thread-local), connected to
    // the upstream, with a read timeout: `recv` below fails once the timeout
    // elapses.
    let answer = UPSTREAM_SOCKET.with(|socket| {
        let socket = socket.borrow();
        socket.send(&out_buffer.buf[..out_buffer.pos])?;

        let mut in_buffer = BytePacketBuffer::new();
        socket.recv(&mut in_buffer.buf)?;

        DnsPacket::from_buffer(&mut in_buffer)
    })?;

    // Also forward the resolved records to the logger so the log output
    // contains the qname and the formatted IP addresses. Only the answer
    // records are sent: the client's query (with the qname) was already
    // logged above, and the upstream answer merely echoes the question
    // section.
    let mut resolved = DnsPacket::new();
    resolved.answers = answer.answers.clone();
    let _ = log_tx.send(IncomingDnsPacket {
        source: incoming.source,
        timestamp: incoming.timestamp,
        packet: resolved,
    });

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
                eprintln!("eBPF: failed to insert address into kernel set: {e}");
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

// ---------------------------------------------------------------------------
// Thread pool (modeled after the Rust Book, "A Simple ThreadPool")
// ---------------------------------------------------------------------------

type Job = Box<dyn FnOnce() + Send + 'static>;

struct Worker {
    _id: usize,
    thread: Option<thread::JoinHandle<()>>,
}

pub struct ThreadPool {
    workers: Vec<Worker>,
    sender: Option<mpsc::Sender<Job>>,
}

impl ThreadPool {
    pub fn new(size: usize) -> ThreadPool {
        assert!(size > 0);

        let (sender, receiver) = mpsc::channel();
        let receiver = Arc::new(Mutex::new(receiver));

        let mut workers = Vec::with_capacity(size);
        for id in 0..size {
            workers.push(Worker::new(id, Arc::clone(&receiver)));
        }

        ThreadPool {
            workers,
            sender: Some(sender),
        }
    }

    pub fn execute<F>(&self, f: F)
    where
        F: FnOnce() + Send + 'static,
    {
        let job = Box::new(f);
        // Each job goes to exactly one worker (mpsc semantics).
        self.sender
            .as_ref()
            .expect("sender exists until the pool is dropped")
            .send(job)
            .expect("workers exist until the pool is dropped");
    }
}

impl Drop for ThreadPool {
    fn drop(&mut self) {
        // Drop the sender first so the workers' blocking `recv()` returns
        // `Err` and their loops end.
        drop(self.sender.take());

        for worker in &mut self.workers {
            if let Some(thread) = worker.thread.take() {
                thread.join().expect("worker thread must not panic");
            }
        }
    }
}

impl Worker {
    fn new(id: usize, receiver: Arc<Mutex<mpsc::Receiver<Job>>>) -> Worker {
        let thread = thread::Builder::new()
            .name(format!("worker-{id}"))
            .spawn(move || {
                // Blocking receive: the worker sleeps until a job arrives,
                // no polling involved.
                while let Ok(job) = receiver.lock().unwrap().recv() {
                    job();
                }
            })
            .expect("failed to spawn worker thread");

        Worker {
            _id: id,
            thread: Some(thread),
        }
    }
}
