use std::error::Error;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use mio::net::UdpSocket;
use mio::{Events, Interest, Poll, Token};

use dnscordon::{BytePacketBuffer, DnsPacket, DnsRecord, IncomingDnsPacket, QueryType};

/// Token identifying the listening UDP socket in the mio poll registry.
const SERVER: Token = Token(0);

/// Token identifying the response channel in the mio poll registry.
/// Whenever a worker sends an answer, the channel's waker makes the
/// poll return this token so the main thread can read the message.
const RESPONSE: Token = Token(1);

/// Number of worker threads in the pool.
const NUM_WORKERS: usize = 4;

fn main() -> Result<(), Box<dyn Error>> {
    let mut poll = Poll::new()?;
    let mut events = Events::with_capacity(128);

    let addr_server = "127.0.0.1:53".parse()?;
    let mut server = UdpSocket::bind(addr_server)?;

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

                    pool.execute(move || {
                        // The worker runs the (empty) mock resolver and passes
                        // the query back to the main thread via the channel.
                        let answer = handle_query(incoming.clone(), &log_tx);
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

/// Placeholder resolver: the mock simply echoes the query back, marked as a
/// response, and forwards the received packet to the logging thread.
/// This is where real resolution logic would live later.
fn handle_query(
    mut incoming: IncomingDnsPacket,
    log_tx: &mpsc::Sender<IncomingDnsPacket>,
) -> DnsPacket {
    let _ = log_tx.send(incoming.clone());
    incoming.packet.header.response = true;
    incoming.packet.header.recursion_available = true;
    incoming.packet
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
