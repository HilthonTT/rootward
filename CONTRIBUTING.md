# Contributing to rootward

Thanks for helping! Bug reports, fixes, tests and documentation are all welcome.

## Getting started

```sh
git clone https://github.com/HilthonTT/rootward
cd rootward
cargo test --workspace
```

You need Rust 1.88 or newer. The full integration suite runs on Linux. On macOS and Windows the loopback DNS hierarchy test is skipped.

[Understanding the code](docs/internals.md) shows where to start reading, how a query is answered, and how to add record types and settings.

## Before opening a pull request

1. `cargo fmt --all`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo test --workspace`
4. Add tests for behavior changes. Parsing code should get tests for malformed input too: everything on the wire is attacker-controlled. If you change a parser, run its fuzz target for a few minutes (`fuzz/seed.sh`, then `cargo +nightly fuzz run message`). A crash it finds belongs in a unit test.
5. Cite the RFC section when implementing protocol behavior.
6. Add an entry under *Unreleased* in `CHANGELOG.md` for user-visible changes.

## Code guidelines

- No `unsafe` (enforced by the workspace lints).
- Never panic on network input. Return an error and let the server answer `FORMERR` or `SERVFAIL`.
- Treat anything learned from upstream servers as untrusted. Keep the bailiwick and DNSSEC checks in the resolver path.
- Keep names in normalized form (see `rootward_proto::name`) and compare them label-wise with the helpers there.

## Reporting security issues

Please don't open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).
