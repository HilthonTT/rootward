<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-dark.svg">
    <img src="assets/brand/logo.svg" alt="rootward" width="480">
  </picture>
</p>

<p align="center">
  A concurrent, caching, DNSSEC-validating recursive resolver and authoritative DNS server, written in Rust.
</p>

<p align="center">
  <a href="https://github.com/HilthonTT/rootward/actions/workflows/ci.yml"><img src="https://github.com/HilthonTT/rootward/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/rust-1.88%2B-orange.svg" alt="MSRV 1.88">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT license"></a>
</p>

---

- **Recursive resolver** from the root servers or through forwarders, with QNAME minimisation, serve-stale and prefetching.
- **DNSSEC** validation from the IANA root keys, and online or offline zone signing.
- **Authoritative server** for your own zones, as a primary or a secondary (AXFR, IXFR, NOTIFY).
- **Encrypted DNS**: DNS-over-TLS, DNS-over-HTTPS and DNS-over-QUIC, besides UDP and TCP.
- **Built for the open internet**: cache-poisoning defenses, rate limiting, connection limits.
- **Easy to run**: one TOML file, reload on `SIGHUP`, Prometheus metrics, Docker image, hardened systemd unit.

## Quick start

```sh
cargo build --release
./target/release/rootward --config config/rootward.toml
```

In another terminal:

```sh
dig @127.0.0.1 -p 2053 example.com +dnssec      # recursive, validated (flags: ad)
dig @127.0.0.1 -p 2053 www.example.internal     # authoritative (flags: aa)
dig @127.0.0.1 -p 2053 dnssec-failed.org        # SERVFAIL: broken DNSSEC
```

No `dig`? Use `cargo run -p rootward-resolver --example lookup -- example.com A @127.0.0.1:2053`.

Without `--config`, rootward runs as a validating recursive resolver on `127.0.0.1:2053`.

**New to this? Follow [Getting started](docs/getting-started.md)**, with ready-made configurations for:

- [a home or office resolver](config/examples/home-resolver.toml)
- [private lookups over encrypted connections](config/examples/encrypted-forwarding.toml)
- [the name server of your domain](config/examples/authoritative.toml), and [a second one](config/examples/secondary.toml)

Or use it as a library:

```rust
let resolver = Resolver::new(ResolverConfig::default()).into_shared();
let answer = resolver.resolve("example.com", RecordType::A).await?;
println!("{} records, DNSSEC: {}", answer.answers.len(), answer.security);
```

## Documentation

| | |
| --- | --- |
| [Getting started](docs/getting-started.md) | Install, first queries, four common setups, use from Rust, troubleshooting |
| [Features](docs/features.md) | Everything rootward does, with the RFCs, and its known limitations |
| [Configuration](docs/configuration.md) | The config file, reloading it, and the open-resolver warning |
| [Hosting zones](docs/zones.md) | Zone files, DNSSEC signing, primaries and secondaries |
| [Encrypted DNS](docs/encrypted-dns.md) | DoT, DoH and DoQ listeners and certificates |
| [Operations](docs/operations.md) | Monitoring, deployment, reloads and shutdown |
| [Development](docs/development.md) | Project layout, tests, fuzzing and benchmarks |
| [Understanding the code](docs/internals.md) | For developers: the life of a query, DNSSEC validation, the rules the code depends on, how to extend it |
| [Architecture](docs/ARCHITECTURE.md) | How a query flows through the crates |

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
