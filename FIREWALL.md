# Firewall integration: dnscordon-ebpf as a matcher

This follows the Cloudflare "programmable packet filtering" model
(https://blog.cloudflare.com/programmable-packet-filtering-with-magic-firewall/):
the eBPF program is only a **matcher** — it answers "does this packet match?"
— while the firewall (iptables or nftables) keeps ownership of the verdict
(drop, accept, log, rate-limit, ...).

## How it works

The eBPF object (`dnscordon-ebpf`) contains:

* `dnscordon_match` — a `BPF_PROG_TYPE_SOCKET_FILTER` (ELF section
  `socket`). This is the program type both the iptables `bpf` match
  (`xt_bpf`) and the nftables xtables-compat layer expect. For every
  packet it parses the IP header at offset 0 and checks whether the
  source or destination address (IPv4 or IPv6) is present in one of the
  two kernel hash sets:
  * `dns_block_v4` — IPv4 addresses (`u32` keys),
  * `dns_block_v6` — IPv6 addresses (`u128` keys).

  It returns `1` (match) or `0` (no match). It never drops or accepts
  anything.
* `dns_block_v4` / `dns_block_v6` — the two pinned hash maps, filled by
  the dnscordon resolver with every address it has answered a DNS query
  for (see `handle_query` in `src/main.rs`). Pinning means the sets
  survive across restarts of the resolver.

The userspace resolver pins everything under `/sys/fs/bpf/dnscordon/`
when it loads the object (first run: it creates the pins; later runs: it
reuses the already-pinned maps):

```
/sys/fs/bpf/dnscordon/dnscordon_match    # the matcher program
/sys/fs/bpf/dnscordon/dns_block_v4       # answered IPv4 addresses
/sys/fs/bpf/dnscordon/dns_block_v6       # answered IPv6 addresses
```

## 1. Build and load

```sh
# eBPF object (needs nightly + bpf-linker):
rustup toolchain install nightly
rustup component add rust-src --toolchain nightly
# Install bpf-linker via cargo-binstall (prebuilt static binary).
# NOTE: plain `cargo install bpf-linker` builds from source and requires a
# matching LLVM development package (it links against the host LLVM and
# needs `llvm-config` on PATH, e.g. llvm23-devel for the default llvm-23
# feature) — without it the build fails with "could not find llvm-config".
cargo install cargo-binstall --locked   # add --version 1.27.0 on older rustc
cargo binstall -y bpf-linker
# `-Zbuild-std=core` is required: bpfel-unknown-none is a tier-3 target
# without prebuilt core, so core (and compiler_builtins) must be built from
# source — this is also why the nightly toolchain + rust-src are needed.
cargo +nightly build --manifest-path dnscordon-ebpf/Cargo.toml \
    --target bpfel-unknown-none --release -Zbuild-std=core

# Run the resolver (root, so it can load/pin the object and bind :53):
sudo mkdir -p /sys/fs/bpf/dnscordon
sudo target/debug/dnscordon
```

Check the pins exist:

```sh
sudo bpftool prog show pinned /sys/fs/bpf/dnscordon/dnscordon_match
sudo bpftool map show pinned /sys/fs/bpf/dnscordon/dns_block_v4
```

The resolver now populates the sets live: every A/AAAA answer it
forwards from the upstream is inserted into `dns_block_v4`/`dns_block_v6`
(`[timestamp] 127.0.0.1 answer example.com A 104.20.23.154` in the log
means `104.20.23.154` was just added to the v4 set).

## 2. nftables drop rule

Mainline nftables has **no native eBPF expression**; the supported way
to reference the pinned matcher is the xtables compatibility layer
(the `bpf` match compiled into `nft`, via iptables-nft), which stores
the rule in the nftables ruleset. On distros that default to
iptables-nft (most current ones), the rule appears in `nft list ruleset`
automatically:

```sh
sudo nft add table ip filter
sudo nft add chain ip filter INPUT '{ type filter hook input priority filter; }'
# Using iptables-nft so the rule lands in the nftables ruleset:
sudo iptables-nft -A INPUT -m bpf --object-pinned /sys/fs/bpf/dnscordon/dnscordon_match -j DROP

# Verify it in the nftables ruleset:
sudo nft list chain ip filter INPUT
```

The chain shows the compat expression (e.g. `match bpf 1` /
`xt match "bpf"` in `nft monitor trace`), and packets whose src/dst
address is in the sets are dropped by nftables — the verdict is the
rule's `-j DROP`, not the eBPF program.

To remove:

```sh
sudo iptables-nft -D INPUT -m bpf --object-pinned /sys/fs/bpf/dnscordon/dnscordon_match -j DROP
```

## 3. iptables drop rule

```sh
sudo iptables -A INPUT -m bpf --object-pinned /sys/fs/bpf/dnscordon/dnscordon_match -j DROP

# Verify:
sudo iptables -L INPUT -v   # shows the rule as "bpf --object-pinned ..."
```

With classic iptables (iptables-legacy) the same command inserts the
`xt_bpf` match, which pins a reference to the pinned program — the
program is then kept loaded by the rule itself, even across dnscordon
restarts.

To remove:

```sh
sudo iptables -D INPUT -m bpf --object-pinned /sys/fs/bpf/dnscordon/dnscordon_match -j DROP
```

## 4. Testing the whole pipeline

```sh
# On the machine running dnscordon + the firewall rule (any host that
# uses dnscordon as its resolver):
dig example.com A          # adds the A records to dns_block_v4
ping -c1 104.20.23.154    # should now be dropped (100% packet loss)

# Watch the set fill up:
sudo bpftool map dump pinned /sys/fs/bpf/dnscordon/dns_block_v4
```

## Why one program for both APIs

iptables' `-m bpf` (`xt_bpf`) and nftables' compat layer both call the
same kernel interface: they load a pinned `BPF_PROG_TYPE_SOCKET_FILTER`
and run it per packet (`sk_filter` on the skb). One pinned object
therefore serves both firewall APIs — with classic iptables it is
referenced through `xt_bpf` directly, and on nftables through the
xtables compat expressions inside the native ruleset.

## Caveats

* `xt_bpf` sees the skb starting at the network header (offset 0 =
  first byte of the IP header). The matcher accounts for this.
* The matcher only reads the sets; it never inserts. Set entries are
  only added by the resolver (userspace) — a dropped rule therefore
  only affects addresses that were actually resolved through dnscordon.
* If dnscordon runs unprivileged (no bpffs access), the maps stay
  absent and the matcher (if referenced by a firewall rule) matches
  nothing.
