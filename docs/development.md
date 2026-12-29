# Development

## Project layout

```text
bin/src/                     the `rootward` executable
  main.rs                    command line
  server.rs                  startup, SIGHUP reload, shutdown
  sign_zone.rs               the sign-zone command
  config/                    the TOML file, and its conversion to library settings
crates/proto/src/            wire format, zone files, DNSSEC primitives; no I/O
  rdata/  zonefile/  dnssec/
crates/resolver/src/         cache, upstream client, recursion, validation
  recursor/                  walking the delegation tree, CNAMEs, coalescing
  validator.rs               DNSSEC chain of trust
crates/server/src/
  handler/                   what to answer to whom
  zone/                      hosted zones: lookup, loading, signing, transfers
  transport/                 UDP, TCP, DoT, DoH, DoQ, connection limits
  acl.rs ratelimit.rs metrics.rs
fuzz/                        cargo-fuzz targets (outside the workspace; needs nightly)
config/                      default configuration, and examples/ for common setups
crates/*/examples/           small programs that use the libraries
contrib/                     systemd unit
```

[Understanding the code](internals.md) explains how it works and where to start reading, and [ARCHITECTURE.md](ARCHITECTURE.md) lists what each module does.

## Tests and tools

```sh
cargo test --workspace                                         # unit + integration tests
cargo test -p rootward-resolver --test live -- --ignored       # against the real internet
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
cargo bench                                                    # criterion benchmarks; reports in target/criterion
```

## Fuzzing

Fuzz targets for the message parser, zone file parser, names and the request handler live in [`fuzz/`](../fuzz). They need nightly Rust and [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz):

```sh
fuzz/seed.sh                                                   # seed the corpora
cargo +nightly fuzz run message                                # or zonefile, name, handler
```

## The DNSSEC hierarchy test

The integration test in [`crates/server/tests/hierarchy.rs`](../crates/server/tests/hierarchy.rs) runs a private signed DNS tree (root, TLD and zones) on loopback addresses. It checks validation, broken and stripped signatures, insecure delegations, and a malicious server attempting cache poisoning. It needs Linux, which routes all of `127.0.0.0/8` to loopback.

## Benchmarks

`cargo bench` runs the [criterion](https://github.com/bheisler/criterion.rs) benchmarks: message parsing and encoding and zone file parsing (`crates/proto/benches`), the answer cache (`crates/resolver/benches`), and requests through the handler (`crates/server/benches`). Criterion compares each run with the previous one and keeps its reports in `target/criterion`. Run one group with, for example, `cargo bench -p rootward-server -- handler/`.

See [CONTRIBUTING.md](../CONTRIBUTING.md) for guidelines.
