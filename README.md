<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-dark.svg">
    <img src="assets/brand/logo.svg" alt="kitsune-dns" width="480">
  </picture>
</p>

<p align="center">
  A concurrent, caching, DNSSEC-validating recursive resolver and authoritative DNS server, written in Rust.
</p>

<p align="center">
  <a href="https://github.com/HilthonTT/federation/actions/workflows/ci.yml"><img src="https://github.com/HilthonTT/federation/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/rust-1.88%2B-orange.svg" alt="MSRV 1.88">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT license"></a>
</p>

---

## Features

- **Recursive resolution** from the root servers, or via upstream forwarders (plain DNS, DNS-over-TLS or DNS-over-HTTPS), with CNAME chasing, per-request query budgets and **QNAME minimisation** (RFC 9156). Upstream servers are picked by measured round-trip time, and a slow server's question goes to the next one in parallel.
- **DNSSEC validation** (RFC 4033–4035, 5155): a chain of trust anchored at the built-in IANA root keys (KSK-2017 and KSK-2024). Supports RSA/SHA-1/256/512, ECDSA P-256/P-384 and Ed25519, and verifies authenticated denial of existence with both NSEC and NSEC3, including opt-out. Also checks the "no closer match" proof behind wildcard answers and CNAMEs synthesized from DNAME (RFC 6672). Bogus answers become `SERVFAIL`, with an Extended DNS Error (RFC 8914) saying which check failed. Validated answers get the `AD` flag. Clients can opt out with `CD`.
- **Cache poisoning defenses** besides DNSSEC: random query IDs and source ports, connected sockets, reply/question matching, bailiwick scrubbing of every upstream response, downgrade-resistant proofs of insecure delegations, and glue that is never served as an answer.
- **Authoritative zones** from standard zone files: referrals with glue, wildcards, CNAME and DNAME, empty non-terminals, negative answers with SOA, and DNSSEC records for signed zones.
- **Primary and secondary** roles: AXFR and IXFR out (RFC 5936, 1995), per-zone transfer ACLs, NOTIFY sent and received (RFC 1996), and secondaries that follow the SOA refresh/retry/expire timers and survive restarts from a local copy.
- **Zone signing**: online signing that re-signs zones before their signatures expire, or offline with `kitsunedns sign-zone`. ECDSA P-256 keys, NSEC or NSEC3 (with opt-out) denial, and the DS record for your registrar.
- **Caching** with TTL decay, negative caching (RFC 2308), aggressive use of validated NSEC/NSEC3 records (RFC 8198), bounded size, short lifetimes for bogus data, and **query coalescing** so a burst of identical questions costs one upstream resolution. **Serve-stale** (RFC 8767) answers from expired data when upstream servers are down, and **prefetching** refreshes popular answers before they expire.
- **Transports**: UDP and TCP on every listen address, plus **DNS-over-TLS** (RFC 7858), **DNS-over-HTTPS** (RFC 8484, HTTP/2 and HTTP/1.1) and **DNS-over-QUIC** (RFC 9250). EDNS(0), truncation with TCP fallback, and bounded concurrency so overload drops work instead of exhausting memory.
- **Abuse resistance**: response rate limiting (RRL) with slip, and per-client query quotas, both by network prefix.
- **Operations**: Prometheus `/metrics` and `/health`, TOML configuration, `--check`, recursion ACLs, reload of zones and TLS certificates on `SIGHUP`, graceful shutdown, structured logs, Docker image and a hardened systemd unit.

## Quick start

```sh
cargo build --release
./target/release/kitsunedns --config config/kitsunedns.toml
```

In another terminal:

```sh
dig @127.0.0.1 -p 2053 example.com +dnssec      # recursive, validated (flags: ad)
dig @127.0.0.1 -p 2053 www.example.internal     # authoritative (flags: aa)
dig @127.0.0.1 -p 2053 dnssec-failed.org        # SERVFAIL: broken DNSSEC
dig @127.0.0.1 -p 2053 dnssec-failed.org +cd    # answered anyway with checking disabled
```

Without `--config`, kitsunedns runs as a validating recursive resolver on `127.0.0.1:2053`.

## Configuration

All settings live in one TOML file. [`config/kitsunedns.toml`](config/kitsunedns.toml) documents every key with its default value. Run `kitsunedns --config <file> --check` to validate a configuration and its zone files without starting the server.

| Section | Purpose |
| --- | --- |
| `[server]` | Listen addresses (UDP+TCP, DoT, DoH, DoQ, metrics), EDNS buffer size, concurrency and connection limits |
| `[tls]` | Certificate and key for the encrypted transports |
| `[recursion]` | On/off, client ACL, forwarders, DNSSEC validation, aggressive NSEC, timeouts |
| `[cache]` | Size and TTL bounds |
| `[rate_limit]` | Response rate limiting and per-client query quotas |
| `[[zones]]` | Authoritative zones: primary (`file`, optional `dnssec`) or secondary (`primaries`), transfer ACL and NOTIFY targets |

> **Never open recursion to the internet** (`allow = ["0.0.0.0/0"]`) on a public address. Open resolvers get abused for DDoS amplification, so kitsunedns warns at startup if you do.

Log verbosity follows `RUST_LOG` (for example `RUST_LOG=debug`). Logs go to stderr.

## Hosting your own zones

Write a standard zone file (see [`config/zones/example.internal.zone`](config/zones/example.internal.zone)) and list it under `[[zones]]`.

### DNSSEC

Let kitsunedns sign the zone itself:

```toml
[[zones]]
origin = "example.com"
file = "zones/example.com.zone"
dnssec = { keys = "/var/lib/kitsunedns/keys", nsec3 = true }
```

The first start creates a key-signing key and a zone-signing key (back them up: they are private) and logs the DS record to publish at your registrar. kitsunedns re-signs the zone when the file changes on `SIGHUP`, and on its own halfway through the signature validity (14 days by default), bumping the serial and notifying secondaries each time.

To sign offline instead, run `kitsunedns sign-zone` (add `--nsec3` and `--opt-out` for NSEC3) and serve the signed output as a plain zone file. Then you have to re-sign on a schedule yourself.

### Secondaries

```toml
# on the primary
[[zones]]
origin = "example.com"
file = "zones/example.com.zone"
allow_transfer = ["192.0.2.53"]
notify = ["192.0.2.53"]

# on the secondary
[[zones]]
origin = "example.com"
primaries = ["198.51.100.1"]
file = "/var/lib/kitsunedns/example.com.zone"   # optional local copy
```

## Encrypted DNS

Point `[tls]` at a PEM certificate and key, for example from Let's Encrypt, and add listeners:

```toml
[server]
dot_listen = ["0.0.0.0:853"]       # DNS-over-TLS
doh_listen = ["0.0.0.0:443"]       # DNS-over-HTTPS at /dns-query
doq_listen = ["0.0.0.0:853"]       # DNS-over-QUIC (UDP)

[tls]
cert_file = "/etc/letsencrypt/live/dns.example.com/fullchain.pem"
key_file = "/etc/letsencrypt/live/dns.example.com/privkey.pem"
```

`SIGHUP` reloads renewed certificates without dropping the listeners. Test with `kdig +tls @host`, `kdig +https @host`, `kdig +quic @host` or `curl --doh-url https://host/dns-query`.

## Monitoring

Set `server.metrics_listen = "127.0.0.1:9153"` to expose Prometheus metrics at `/metrics` and a liveness probe at `/health`. They cover queries per transport, responses per rcode, DNSSEC outcomes, cache hits, coalesced and NSEC-synthesized answers, upstream queries, RRL actions, and zone transfers, refreshes and signings. The endpoint has no authentication, so keep it on loopback or a private network.

## Deployment

- **Binaries**: every `v*` tag publishes builds for Linux (x86_64, aarch64), macOS (Apple silicon, Intel) and Windows on the Releases page.
- **Docker**: `docker run -p 53:2053/udp -p 53:2053/tcp ghcr.io/hilthontt/kitsunedns`. Mount your own `/etc/kitsunedns` to change the config.
- **systemd**: [`contrib/systemd/kitsunedns.service`](contrib/systemd/kitsunedns.service) binds port 53 through a capability rather than root, and enables systemd's sandboxing. Its only writable directory is `/var/lib/kitsunedns`: keep signing keys and secondary zone copies there.

## Project layout

```text
bin/              the `kitsunedns` executable: CLI, config, signals
crates/proto/     wire format, zone files, DNSSEC primitives and signer
crates/resolver/  cache, aggressive NSEC cache, upstream client, iterative recursor,
                  chain-of-trust validator
crates/server/    authoritative zones, request handler, ACLs, RRL, transports (UDP, TCP,
                  DoT, DoH, DoQ), zone transfers, online signing, metrics
fuzz/             cargo-fuzz targets (outside the workspace; needs nightly)
config/           example configuration and zone
contrib/          systemd unit
```

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) walks through how a query flows through these crates.

## Development

```sh
cargo test --workspace                                         # unit + integration tests
cargo test -p kitsunedns-resolver --test live -- --ignored       # against the real internet
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
cargo bench                                                    # criterion benchmarks; reports in target/criterion
```

Fuzz targets for the message parser, zone file parser, names and the request handler live in [`fuzz/`](fuzz). They need nightly Rust and [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz):

```sh
fuzz/seed.sh                                                   # seed the corpora
cargo +nightly fuzz run message                                # or zonefile, name, handler
```

The integration test in [`crates/server/tests/hierarchy.rs`](crates/server/tests/hierarchy.rs) runs a private signed DNS tree (root, TLD and zones) on loopback addresses. It checks validation, broken and stripped signatures, insecure delegations, and a malicious server attempting cache poisoning. It needs Linux, which routes all of `127.0.0.0/8` to loopback.

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## Limitations

Known gaps:

- Zone transfers are authorized by source address only. There is no TSIG (RFC 8945), so only allow transfers over networks you trust.
- IXFR is answered with a full zone (allowed by RFC 1995). kitsunedns doesn't keep zone history to send differences.
- No dynamic updates (RFC 2136), DNS cookies (RFC 7873) or catalog zones.
- Online signing uses ECDSA P-256 and doesn't roll keys automatically.
- TLS uses the `ring` crypto provider, which has no post-quantum key exchange.

## License

[MIT](LICENSE)
