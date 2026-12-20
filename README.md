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

- **Recursive resolver** from the root servers or through forwarders, with QNAME minimisation, serve-stale and prefetching.
- **DNSSEC** validation from the IANA root keys, and online or offline zone signing.
- **Authoritative server** for your own zones, as a primary or a secondary (AXFR, IXFR, NOTIFY).
- **Encrypted DNS**: DNS-over-TLS, DNS-over-HTTPS and DNS-over-QUIC, besides UDP and TCP.
- **Built for the open internet**: cache-poisoning defenses, rate limiting, connection limits.
- **Easy to run**: one TOML file, reload on `SIGHUP`, Prometheus metrics, Docker image, hardened systemd unit.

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
```

Without `--config`, kitsunedns runs as a validating recursive resolver on `127.0.0.1:2053`.

## Documentation

| | |
| --- | --- |
| [Features](docs/features.md) | Everything kitsunedns does, with the RFCs, and its known limitations |
| [Configuration](docs/configuration.md) | The config file, reloading it, and the open-resolver warning |
| [Hosting zones](docs/zones.md) | Zone files, DNSSEC signing, primaries and secondaries |
| [Encrypted DNS](docs/encrypted-dns.md) | DoT, DoH and DoQ listeners and certificates |
| [Operations](docs/operations.md) | Monitoring, deployment, reloads and shutdown |
| [Development](docs/development.md) | Project layout, tests, fuzzing and benchmarks |
| [Architecture](docs/ARCHITECTURE.md) | How a query flows through the crates |

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
