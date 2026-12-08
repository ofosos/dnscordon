//! dnscordon's eBPF companion crate.
//!
//! One program and two kernel hash sets are exported:
//!
//! Programs:
//! * `dnscordon_match` — a socket filter acting as a *matcher* for
//!   iptables (`-m bpf --object-pinned ...`) and for nftables (via the
//!   xtables compat layer, see FIREWALL.md). It returns 1 ("packet
//!   matches") if the IPv4 or IPv6 source or destination address of the
//!   packet is present in one of the kernel sets below, and 0 otherwise.
//!   It never drops or accepts anything — the verdict is left to the
//!   firewall rule it is referenced from.
//!
//! Maps (both pinned, filled by the userspace resolver with the addresses
//! it has answered queries for):
//! * `dns_block_v4`: IPv4 addresses, key = the four address octets as a
//!   big-endian `u32`, value `1`.
//! * `dns_block_v6`: IPv6 addresses, key = the sixteen octets as a
//!   big-endian `u128`, value `1`.
//!
//! Build (nightly + bpf-linker required):
//!
//! ```sh
//! cargo +nightly build --target bpfel-unknown-none --release
//! ```

#![no_std]
#![no_main]

use aya_ebpf::cty::c_long;
use aya_ebpf::macros::{map, socket_filter};
use aya_ebpf::maps::HashMap;
use aya_ebpf::programs::SkBuffContext;

/// Kernel set of IPv4 addresses answered by the resolver. Pinned by name,
/// so the loader creates it under `/sys/fs/bpf/dnscordon/` on first run and
/// reuses it on subsequent runs.
#[map(name = "dns_block_v4")]
static BLOCK_V4: HashMap<u32, u8> = HashMap::pinned(16 * 1024, 0);

/// Kernel set of IPv6 addresses answered by the resolver. Pinned by name,
/// so the loader creates it under `/sys/fs/bpf/dnscordon/` on first run and
/// reuses it on subsequent runs.
#[map(name = "dns_block_v6")]
static BLOCK_V6: HashMap<u128, u8> = HashMap::pinned(16 * 1024, 0);

/// The matcher for iptables and nftables (xtables compat). It is loaded as
/// a `BPF_PROG_TYPE_SOCKET_FILTER` (section `socket`), which is exactly
/// what the iptables `bpf` match and nftables' compat layer expect from a
/// pinned object.
///
/// The skb seen from netfilter starts at the network header (the
/// iptables-extensions man page's `tcpdump -ddd` example reads `ip->proto`
/// at byte 9, confirming this). The program therefore parses the IP header
/// directly:
///
/// * IPv4: src address at bytes 12..16, dst at 16..20,
/// * IPv6: src address at bytes 8..24, dst at 24..40.
///
/// Return value: `1` if the packet's source or destination address is in
/// the corresponding kernel set (rule matches), `0` otherwise. This is a
/// pure matcher — no dropping, redirecting or accepting happens here.
#[socket_filter]
pub fn dnscordon_match(ctx: SkBuffContext) -> i64 {
    match try_match(&ctx) {
        Ok(true) => 1,
        // No match, unparseable or truncated packet: don't match.
        _ => 0,
    }
}

/// Packet matching logic, factored out so the error handling (truncated
/// packets etc.) stays out of the program entry point.
fn try_match(ctx: &SkBuffContext) -> Result<bool, c_long> {
    let version: u8 = ctx.load(0)?;
    match version >> 4 {
        4 => {
            let src = load_be_u32(ctx, 12)?;
            let dst = load_be_u32(ctx, 16)?;
            Ok(unsafe { BLOCK_V4.get(&src).is_some() } || unsafe {
                BLOCK_V4.get(&dst).is_some()
            })
        }
        6 => {
            let src = load_be_u128(ctx, 8)?;
            let dst = load_be_u128(ctx, 24)?;
            Ok(unsafe { BLOCK_V6.get(&src).is_some() } || unsafe {
                BLOCK_V6.get(&dst).is_some()
            })
        }
        // Not an IP packet (e.g. ARP): never matches.
        _ => Ok(false),
    }
}

/// Read a big-endian `u32` from `offset`. Byte-wise reads keep the result
/// independent of the eBPF target's native byte order.
#[inline]
fn load_be_u32(ctx: &SkBuffContext, offset: usize) -> Result<u32, c_long> {
    let b0: u8 = ctx.load(offset)?;
    let b1: u8 = ctx.load(offset + 1)?;
    let b2: u8 = ctx.load(offset + 2)?;
    let b3: u8 = ctx.load(offset + 3)?;
    Ok((b0 as u32) << 24 | (b1 as u32) << 16 | (b2 as u32) << 8 | b3 as u32)
}

/// Read a big-endian `u128` from `offset`, composed of four big-endian
/// 32-bit groups (matches the key layout the userspace resolver inserts,
/// `u128::from(Ipv6Addr)`).
#[inline]
fn load_be_u128(ctx: &SkBuffContext, offset: usize) -> Result<u128, c_long> {
    let mut value: u128 = 0;
    for i in 0..4 {
        let group = load_be_u32(ctx, offset + i * 4)? as u128;
        value |= group << (96 - i * 32);
    }
    Ok(value)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
