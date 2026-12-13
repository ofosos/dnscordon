//! Automated tests for oversized and compressed DNS packets.
//!
//! Four scenarios, each for queries and responses:
//!
//! 1. **Oversized** — a packet whose serialization cannot fit into the
//!    fixed 512-byte buffer. `write` must succeed anyway, truncating the
//!    overflowing section, patching the header counts and setting the TC
//!    (truncated) bit, so the client knows to retry over TCP.
//! 2. **Compressed-decompresses-to-oversized** — a wire packet that is
//!    small only because it uses RFC 1035 compression pointers; its
//!    logical (decompressed) content exceeds 512 bytes. Parsing must
//!    succeed, and re-serialization must use compression again so it fits
//!    without truncation (TC must stay clear).
//!
//! In every case the produced bytes must re-parse into a consistent
//! packet: header counts matching the sections actually present. This is
//! a regression test for the crash from `error.txt`, where one answer
//! packet that no longer fit aborted the whole resolver with
//! `Error: "End of buffer"`.

use dnscordon::{BytePacketBuffer, DnsPacket, DnsQuestion, DnsRecord, QueryType};
use std::net::Ipv4Addr;

/// The `domain` field of a record (records don't expose a common accessor).
fn domain_of(rec: &DnsRecord) -> &str {
    match rec {
        DnsRecord::A { domain, .. }
        | DnsRecord::NS { domain, .. }
        | DnsRecord::CNAME { domain, .. }
        | DnsRecord::MX { domain, .. }
        | DnsRecord::AAAA { domain, .. }
        | DnsRecord::UNKNOWN { domain, .. } => domain,
    }
}

/// A question with a name of `labels` labels of `label_len` bytes each,
/// e.g. `long_name(40, 5)` -> 5 labels a 40 chars = 210-byte name.
fn long_question(labels: usize, label_len: usize, tag: &str) -> DnsQuestion {
    DnsQuestion {
        name: (0..labels)
            .map(|i| {
                format!(
                    "{}{}",
                    "a".repeat(label_len - 2),
                    char::from(b'0' + i as u8)
                )
            })
            .chain([tag.to_string()])
            .collect::<Vec<_>>()
            .join("."),
        qtype: QueryType::A,
    }
}

/// Round-trip check: re-parse `buffer` (containing `expected_tc`) and
/// verify the header matches the sections actually present, proving the
/// written message is well-formed. Returns the re-parsed packet.
fn reparse(buffer: &BytePacketBuffer, expected_tc: bool) -> DnsPacket {
    let mut parse_buffer = BytePacketBuffer::new();
    parse_buffer.buf.copy_from_slice(&buffer.buf);
    let packet =
        DnsPacket::from_buffer(&mut parse_buffer).expect("written message must re-parse cleanly");
    assert_eq!(
        packet.header.truncated_message, expected_tc,
        "TC bit mismatch on re-parse"
    );
    assert_eq!(
        packet.header.questions,
        packet.questions.len() as u16,
        "question count mismatch on re-parse"
    );
    assert_eq!(
        packet.header.answers,
        packet.answers.len() as u16,
        "answer count mismatch on re-parse"
    );
    assert_eq!(
        packet.header.authoritative_entries,
        packet.authorities.len() as u16,
        "authority count mismatch on re-parse"
    );
    assert_eq!(
        packet.header.resource_entries,
        packet.resources.len() as u16,
        "resource count mismatch on re-parse"
    );
    packet
}

/// Serialize a packet and assert the result stays within the buffer.
/// Overflow never becomes an error: the packet is truncated with TC set.
fn write_and_check(packet: &mut DnsPacket) -> (BytePacketBuffer, bool) {
    let mut buffer = BytePacketBuffer::new();
    packet
        .write(&mut buffer)
        .expect("oversized packets must truncate, not error");
    assert!(
        buffer.pos <= 512,
        "wrote {} bytes past the buffer",
        buffer.pos - 512
    );
    let truncated = packet.header.truncated_message;
    (buffer, truncated)
}

// ---------------------------------------------------------------- queries

/// Four questions with unique 130+-byte names: ~548 bytes uncompressed and
/// incompressible (no shared suffixes). Must truncate with TC set instead
/// of failing, and the written counts must match what actually fits.
#[test]
fn oversized_query_truncates_with_tc() {
    let mut packet = DnsPacket::new();
    packet.header.id = 0x1234;
    for i in 0..4 {
        packet
            .questions
            .push(long_question(4, 33, &format!("q{i}")));
    }

    let (buffer, truncated) = write_and_check(&mut packet);
    assert!(truncated, "TC bit must be set when a question overflows");
    assert!(
        packet.header.questions < 4,
        "the overflowing question must be dropped from the counts"
    );

    let reparsed = reparse(&buffer, true);
    assert!(
        !reparsed.questions.is_empty(),
        "at least one question must survive truncation"
    );
    assert_eq!(
        reparsed.questions[0].name, packet.questions[0].name,
        "surviving question must be intact"
    );
}

/// A wire-format query that is small only through compression: question 1
/// carries a 250-byte name, question 2 points back at it (2 bytes instead
/// of 250). On the wire: 12 + 254 + 6 = 272 bytes; decompressed: ~524
/// bytes. It must re-serialize below 512 (compression kicks in again) and
/// keep TC clear.
#[test]
fn compressed_query_decompressing_oversized_round_trips() {
    let name = (0..5)
        .map(|i| format!("{}{}", "b".repeat(48), char::from(b'0' + i as u8)))
        .collect::<Vec<_>>()
        .join(".");

    // Build the compressed query by hand: header, Q1 (full name, A/IN),
    // Q2 (compression pointer 0xC00C to the name, AAAA/IN).
    let mut raw = vec![0x12, 0x34, 0x01, 0x00, 0, 2, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        raw.push(label.len() as u8);
        raw.extend_from_slice(label.as_bytes());
    }
    raw.push(0);
    raw.extend_from_slice(&[0, 1, 0, 1]); // Q1: A IN
    raw.extend_from_slice(&[0xC0, 0x0C, 0, 28, 0, 1]); // Q2: pointer, AAAA IN
    assert!(raw.len() < 512, "compressed query must fit ({})", raw.len());
    let decompressed_len = 12 + 2 * (name.len() + 2) + 8;
    assert!(decompressed_len > 512, "decompressed form must exceed 512");

    let mut parse_buffer = BytePacketBuffer::new();
    parse_buffer.buf[..raw.len()].copy_from_slice(&raw);
    let mut packet =
        DnsPacket::from_buffer(&mut parse_buffer).expect("compressed query must parse");
    assert_eq!(packet.questions.len(), 2);
    assert_eq!(packet.questions[1].name, name, "pointer must decompress");
    assert_eq!(packet.questions[1].qtype, QueryType::AAAA);

    let (buffer, truncated) = write_and_check(&mut packet);
    assert!(
        !truncated,
        "compression must keep the query under 512: no TC"
    );
    assert!(buffer.pos < 512);

    let reparsed = reparse(&buffer, false);
    assert_eq!(reparsed.questions.len(), 2, "no question may be lost");
    assert_eq!(reparsed.questions[0].name, name);
    assert_eq!(reparsed.questions[1].name, name);
}

// -------------------------------------------------------------- responses

/// Sixteen answers with unique 40+-byte names and addresses: far over 512
/// even with compression (nothing is shared). Must truncate with TC set.
/// This mirrors the crash scenario from error.txt (many AAAA/CNAME
/// records whose uncompressed re-write exceeded the buffer).
#[test]
fn oversized_response_truncates_with_tc() {
    let mut packet = DnsPacket::new();
    packet.header.id = 0x4321;
    packet.header.response = true;
    packet.questions.push(DnsQuestion {
        name: "cloudfront.net".to_string(),
        qtype: QueryType::AAAA,
    });
    for i in 0..16 {
        packet.answers.push(DnsRecord::A {
            domain: format!(
                "{}.d2cct0tqefq1nn.cloudfront.net",
                "c".repeat(30) + &i.to_string()
            ),
            addr: Ipv4Addr::new(104, 20, 23, i as u8),
            ttl: 60,
        });
    }

    let (buffer, truncated) = write_and_check(&mut packet);
    assert!(truncated, "TC bit must be set when answers overflow");
    assert!(packet.header.answers < 16);

    let reparsed = reparse(&buffer, true);
    assert!(
        !reparsed.answers.is_empty(),
        "at least one answer must survive"
    );
    // The question section precedes the answers, so it survives intact.
    assert_eq!(reparsed.questions.len(), 1);
    assert_eq!(reparsed.questions[0].name, "cloudfront.net");
}

/// A wire-format response that is small only through compression: the
/// question carries a 230-byte name and 12 answers point back at it.
/// Wire size: 12 + 234 + 12*20 = 486 bytes; decompressed: ~1030 bytes.
/// It must parse, re-serialize under 512 via compression, and keep TC
/// clear — no truncation, no answers lost.
#[test]
fn compressed_response_decompressing_oversized_round_trips() {
    let name = (0..5)
        .map(|i| format!("{}{}", "d".repeat(44), char::from(b'0' + i as u8)))
        .collect::<Vec<_>>()
        .join(".");

    // Build the compressed response by hand: header (1 question, 12
    // answers, AA + QR), question, then 12 A records whose name is a
    // pointer to offset 0x0C (the question name) and rdata is 4 bytes.
    let mut raw = vec![0x56, 0x78, 0x81, 0x80, 0, 1, 0, 12, 0, 0, 0, 0];
    let name_at = raw.len() as u16; // = 12 = 0x0C
    for label in name.split('.') {
        raw.push(label.len() as u8);
        raw.extend_from_slice(label.as_bytes());
    }
    raw.push(0);
    raw.extend_from_slice(&[0, 1, 0, 1]); // question: A IN
    for i in 0..12u8 {
        raw.extend_from_slice(&[(0xC0 | (name_at >> 8)) as u8, (name_at & 0xFF) as u8]);
        raw.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4]); // A IN TTL60 RDLEN4
        raw.extend_from_slice(&[104, 20, 23, i]); // rdata
    }
    assert!(
        raw.len() < 512,
        "compressed response must fit ({})",
        raw.len()
    );
    assert!(
        raw.len() + 11 * (name.len() + 2) > 512,
        "decompressed form must exceed 512"
    );

    let mut parse_buffer = BytePacketBuffer::new();
    parse_buffer.buf[..raw.len()].copy_from_slice(&raw);
    let mut packet =
        DnsPacket::from_buffer(&mut parse_buffer).expect("compressed response must parse");
    assert_eq!(
        packet.answers.len(),
        12,
        "all 12 compressed answers must parse"
    );
    assert_eq!(domain_of(&packet.answers[5]), name);

    let (buffer, truncated) = write_and_check(&mut packet);
    assert!(
        !truncated,
        "compression must keep the response under 512: no TC"
    );

    let reparsed = reparse(&buffer, false);
    assert_eq!(reparsed.answers.len(), 12, "no answer may be lost");
    assert_eq!(domain_of(&reparsed.answers[11]), name);
}

/// Baseline: an ordinary response (one question, few answers sharing the
/// question's name) round-trips without truncation *and* actually uses
/// compression pointers (a shared suffix is emitted as 0xC0xx).
#[test]
fn ordinary_response_uses_compression() {
    let mut packet = DnsPacket::new();
    packet.header.id = 0x0001;
    packet.header.response = true;
    packet.questions.push(DnsQuestion {
        name: "example.com".to_string(),
        qtype: QueryType::A,
    });
    for i in 0..3 {
        packet.answers.push(DnsRecord::A {
            domain: "example.com".to_string(),
            addr: Ipv4Addr::new(104, 20, 23, 100 + i),
            ttl: 300,
        });
    }

    let (buffer, truncated) = write_and_check(&mut packet);
    assert!(!truncated);

    // The first answer's name must be a compression pointer to the
    // question's name at offset 12 (0xC00C), not a full re-write. The
    // question occupies 13 bytes of name + 4 bytes of type/class, so the
    // answer starts at 12 + 17.
    let answer_name_at = 12 + 13 + 4;
    let name_bytes = &buffer.buf[answer_name_at..answer_name_at + 2];
    assert_eq!(
        name_bytes,
        &[0xC0, 0x0C],
        "answer names must compress to a pointer"
    );

    reparse(&buffer, false);
}
