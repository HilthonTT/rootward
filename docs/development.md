# Development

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

[ARCHITECTURE.md](ARCHITECTURE.md) walks through how a query flows through these crates.

## Tests and tools

```sh
cargo test --workspace                                         # unit + integration tests
cargo test -p kitsunedns-resolver --test live -- --ignored       # against the real internet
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

`cargo bench` runs the [criterion](https://github.com/bheisler/criterion.rs) benchmarks: message parsing and encoding and zone file parsing (`crates/proto/benches`), the answer cache (`crates/resolver/benches`), and requests through the handler (`crates/server/benches`). Criterion compares each run with the previous one and keeps its reports in `target/criterion`. Run one group with, for example, `cargo bench -p kitsunedns-server -- handler/`.

See [CONTRIBUTING.md](../CONTRIBUTING.md) for guidelines.
