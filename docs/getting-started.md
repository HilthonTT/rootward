# Getting started

rootward does two jobs, and you can use either or both:

- A **resolver** looks up any name on the internet for your devices. This is what your provider's DNS server does today.
- An **authoritative server** answers for domains you own.

This page goes from nothing to a working server, then through four common setups. Each has a ready-made file in [`config/examples/`](../config/examples).

## 1. Install

With [Rust](https://rustup.rs) 1.88 or newer:

```sh
git clone https://github.com/HilthonTT/rootward
cd rootward
cargo build --release
sudo install -m 755 target/release/rootward /usr/local/bin/
```

Or download a build from the Releases page, or [use Docker](operations.md#deployment).

## 2. Try it

Without a configuration, rootward is a resolver on port 2053 of your own machine:

```sh
rootward
```

Ask it something from a second terminal:

```sh
dig @127.0.0.1 -p 2053 example.com
```

No `dig`? The repository has a small replacement:

```console
$ cargo run -q -p rootward-resolver --example lookup -- example.com A @127.0.0.1:2053
; NOERROR, flags: ad
example.com. 254 IN A 172.66.147.243
example.com. 254 IN A 104.20.23.154
```

The `ad` flag means the answer's DNSSEC signatures were checked. A domain whose signatures are broken gets an error, and the reason:

```console
$ cargo run -q -p rootward-resolver --example lookup -- dnssec-failed.org A @127.0.0.1:2053
; SERVFAIL, flags:
; extended error 9: no DNSKEY of dnssec-failed.org. matches its DS set
```

Press Ctrl-C to stop the server. If the lookups fail instead, see [Troubleshooting](#troubleshooting).

## 3. Pick a setup

Check a configuration before you use it. This reads everything, and changes nothing:

```console
$ rootward --config config/examples/authoritative.toml --check
configuration OK (1 zone(s))
```

All four files listen on port 53, which needs root or, better, the [systemd unit](../contrib/systemd/rootward.service). To try one as a normal user, change `listen` to a port above 1023.

### A resolver for your home or office

[`home-resolver.toml`](../config/examples/home-resolver.toml) answers your own network only, and gives your machines names under `home.arpa`:

```toml
[server]
listen = ["0.0.0.0:53", "[::]:53"]

[recursion]
allow = ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12", "fc00::/7"]

[[zones]]
origin = "home.arpa"
file = "zones/home.arpa.zone"
```

The names go in [a zone file](../config/examples/zones/home.arpa.zone), one per line:

```text
nas      IN A    192.168.1.10
media    IN CNAME nas
```

Then make your router's DHCP settings hand out this machine's address as the DNS server.

> Keep `allow` limited to your own networks. A resolver open to everyone will be used to attack others.

### Private lookups through a public resolver

[`encrypted-forwarding.toml`](../config/examples/encrypted-forwarding.toml) sends every question over an encrypted connection, so the network you are on can't read or change it:

```toml
[server]
listen = ["127.0.0.1:53", "[::1]:53"]

[recursion]
allow = ["127.0.0.0/8", "::1/128"]
forwarders = [
    "tls://1.1.1.1#cloudflare-dns.com",
    "https://9.9.9.9/dns-query#dns.quad9.net",
]
```

The part after `#` is the name the server's certificate must have. rootward still checks DNSSEC itself.

### The name server of your domain

[`authoritative.toml`](../config/examples/authoritative.toml) serves `example.com` and signs it:

```toml
[server]
listen = ["0.0.0.0:53", "[::]:53"]

[recursion]
enabled = false

[[zones]]
origin = "example.com"
file = "zones/example.com.zone"
dnssec = { keys = "/var/lib/rootward/keys" }
allow_transfer = ["192.0.2.54"]
notify = ["192.0.2.54"]
```

1. Put your records in [the zone file](../config/examples/zones/example.com.zone), with the public addresses of your name servers as `ns1` and `ns2`.
2. Start rootward. The first start creates the signing keys and logs a DS record.
3. Check it from another machine: `dig @<your server> www.example.com`. The `aa` flag means the answer comes from your zone.
4. At your registrar, set the name servers to `ns1.example.com` and `ns2.example.com`, with their addresses ("glue").
5. Once that works, give the registrar the DS record. From then on resolvers insist on valid signatures, so back up the keys first.

After editing the zone file, run `sudo systemctl reload rootward` (or `kill -HUP <pid>`).

### A second name server

Domains are expected to have two name servers. [`secondary.toml`](../config/examples/secondary.toml) runs on the other machine and copies the zone, signatures included:

```toml
[recursion]
enabled = false

[[zones]]
origin = "example.com"
primaries = ["192.0.2.53"]
file = "/var/lib/rootward/example.com.zone"
```

The primary must list this machine in both `allow_transfer` and `notify`. Changes then arrive within a second or so of a reload. The log shows it:

```text
INFO NOTIFY received client=192.0.2.53 zone=example.com.
INFO zone transferred in zone=example.com. primary=192.0.2.53:53 serial=2026010102 records=36
```

## 4. Keep it running

On Linux with systemd:

```sh
sudo mkdir -p /etc/rootward
sudo cp -r config/examples/authoritative.toml config/examples/zones /etc/rootward/
sudo mv /etc/rootward/authoritative.toml /etc/rootward/rootward.toml
sudo cp contrib/systemd/rootward.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now rootward
journalctl -u rootward -f
```

With `metrics_listen = "127.0.0.1:9153"` under `[server]`, you can see what it is doing:

```console
$ curl http://127.0.0.1:9153/health
ok
$ curl -s http://127.0.0.1:9153/metrics | grep queries_total
```

## Use it from Rust

The server is built from three library crates that work on their own:

```toml
[dependencies]
rootward-proto = { git = "https://github.com/HilthonTT/rootward" }
rootward-resolver = { git = "https://github.com/HilthonTT/rootward" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Look up a name with DNSSEC validation:

```rust
use rootward_proto::RecordType;
use rootward_resolver::{Resolver, ResolverConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // into_shared allows it to refresh popular answers in the background.
    let resolver = Resolver::new(ResolverConfig::default()).into_shared();
    let answer = resolver.resolve("example.com", RecordType::A).await?;
    println!("DNSSEC: {}", answer.security);
    for record in &answer.answers {
        println!("{record}");
    }
    Ok(())
}
```

`answer.security` is `Secure`, `Insecure` (the domain isn't signed) or `Bogus` (the signatures are wrong: don't use the answer).

Complete programs to start from:

| Example | Run it | Shows |
| --- | --- | --- |
| [`messages`](../crates/proto/examples/messages.rs) | `cargo run -p rootward-proto --example messages` | Parsing zone files, building and reading DNS messages |
| [`lookup`](../crates/resolver/examples/lookup.rs) | `cargo run -p rootward-resolver --example lookup -- example.com` | Resolving names, or asking one server |
| [`embedded`](../crates/server/examples/embedded.rs) | `cargo run -p rootward-server --example embedded` | A DNS server inside your program, for example in tests |

## Troubleshooting

| What you see | What to do |
| --- | --- |
| `cannot bind listeners: Permission denied` | Ports below 1024 need root or `CAP_NET_BIND_SERVICE`. Use the systemd unit, or a port such as 2053. |
| `cannot bind listeners: Address already in use` | Something else has port 53, on many desktops `systemd-resolved`. Listen on this machine's own address instead of `0.0.0.0`, or set `DNSStubListener=no` in `/etc/systemd/resolved.conf` and restart it. |
| Every lookup is `SERVFAIL`; the debug log says root servers `answered REFUSED` or timed out | Your network intercepts or blocks DNS. Use [encrypted forwarders](#private-lookups-through-a-public-resolver). |
| `REFUSED`, *recursion not allowed* | The client isn't in `recursion.allow`. |
| `REFUSED`, *recursion is disabled* | The name isn't in a zone this server hosts. |
| `SERVFAIL` for a single domain | Look at the extended error. If it is about DNSSEC, the domain itself is misconfigured. `dig +cd` shows the answer without the check. |
| A zone change doesn't show | Reload the server. Without online signing, also raise the serial, or secondaries won't copy the change. |

`RUST_LOG=debug rootward --config ...` logs every query and why it was answered as it was.

## Where to go next

- [Configuration](configuration.md): every setting
- [Hosting zones](zones.md): DNSSEC and secondaries in more detail
- [Encrypted DNS](encrypted-dns.md): offering DoT, DoH and DoQ to your clients
- [Operations](operations.md): monitoring and deployment
