# dnscordon - DNS based IP filtering

## Try it

Make sure BPF-FS is mounted and create the dnscordon directory.

```
$ sudo mkdir /sys/fs/bpf/dnscordon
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
