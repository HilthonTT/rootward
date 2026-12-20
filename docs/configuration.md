# Configuration

All settings live in one TOML file. [`config/kitsunedns.toml`](../config/kitsunedns.toml) documents every key with its default value. Run `kitsunedns --config <file> --check` to validate a configuration and its zone files without starting the server.

| Section | Purpose |
| --- | --- |
| `[server]` | Listen addresses (UDP+TCP, DoT, DoH, DoQ, metrics), EDNS buffer size, concurrency and connection limits (in total and per client) |
| `[tls]` | Certificate and key for the encrypted transports |
| `[recursion]` | On/off, client ACL, forwarders, DNSSEC validation, aggressive NSEC, timeouts |
| `[cache]` | Size and TTL bounds |
| `[rate_limit]` | Response rate limiting and per-client query quotas |
| `[[zones]]` | Authoritative zones: primary (`file`, optional `dnssec`) or secondary (`primaries`), transfer ACL and NOTIFY targets |

> **Never open recursion to the internet** (`allow = ["0.0.0.0/0"]`) on a public address. Open resolvers get abused for DDoS amplification, so kitsunedns warns at startup if you do.

Log verbosity follows `RUST_LOG` (for example `RUST_LOG=debug`). Logs go to stderr.

## Reloading

Send `SIGHUP` (`systemctl reload kitsunedns`) to apply changes without dropping queries:

- **Applied at once**: `[[zones]]` (zones are added, removed or restarted with new settings), `recursion.allow` and `[rate_limit]`. Zone files and the TLS certificate are re-read too.
- **Applied after a restart**: everything else in `[server]`, `[tls]`, `[recursion]` and `[cache]`. A reload logs which of these sections changed.

Everything must load, or nothing changes: a typo in the file or a missing zone file is logged, and the server keeps its previous configuration.
