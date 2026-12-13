# dnscordon - DNS based allowlist for outgoing packets

This repository contains the dnscordon forwarding DNS resolver
and the dnscordon-ebpf ip matching engine.

dnscordon acts as a man in the middle for all local dns traffic.
All IP adresses returned from a DNS query will be matched by the
dnscordon-ebpf ip matching engine.

This scheme provides additional defenses to clear AdTech-based threats.

Modern browsers and apps are more and more switching over to
DoH to avert local DNS controls. To stop this development and
allow for local network controls (e.g. PiHole) to be effective,
we block all traffic that was not whitelisted from an official
DNS upstream.

Let's make life a bit harder for malware authors.

This is an AI coded proof-of-concept, in need for additional QA.

## Try it

Make sure BPF-FS is mounted and create the dnscordon directory.

```
$ sudo mkdir /sys/fs/bpf/dnscordon
```

Build the eBPF code in `dnscordon-ebpf`.

```
$ rustup toolchain install nightly
$ rustup component add rust-src --toolchain nightly
$ cargo install cargo-binstall --locked   # add --version 1.27.0 on older rustc
$ cargo binstall -y bpf-linker
$ cargo +nightly build --manifest-path dnscordon-ebpf/Cargo.toml \
    --target bpfel-unknown-none --release -Zbuild-std=core
```

Build and run the dnscordon service.

```
$ cargo build
$ sudo target/debug/dnscordon
```

Enable IP tables/NFT filtering for output packets.

```
$ sudo iptables-nft -A OUTPUT -m bpf --object-pinned /sys/fs/bpf/dnscordon/dnscordon_match -j ACCEPT
$ sudo iptables-nft -A OUTPUT -p udp --dport 53 -j ACCEPT
$ sudo iptables-nft -A OUTPUT -p udp --sport 53 -j ACCEPT
$ sudo iptables-nft -A OUTPUT -p udp --dport 123 -j ACCEPT
$ sudo iptables-nft -A OUTPUT -p udp --sport 123 -j ACCEPT
$ sudo iptables-nft -P OUTPUT DROP
```

Traffic to an IP which was not returned in a DNS response will be
blocked. It's a good idea to point your system resolver to `127.0.0.1`
to continue surfing (or what you do).
