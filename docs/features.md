# Features

- **Recursive resolution** from the root servers, or via upstream forwarders (plain DNS, DNS-over-TLS or DNS-over-HTTPS), with CNAME chasing, per-request query budgets and **QNAME minimisation** (RFC 9156). Upstream servers are picked by measured round-trip time, and a slow server's question goes to the next one in parallel.
- **DNSSEC validation** (RFC 4033–4035, 5155): a chain of trust anchored at the built-in IANA root keys (KSK-2017 and KSK-2024). Supports RSA/SHA-1/256/512, ECDSA P-256/P-384 and Ed25519, and verifies authenticated denial of existence with both NSEC and NSEC3, including opt-out. Also checks the "no closer match" proof behind wildcard answers and CNAMEs synthesized from DNAME (RFC 6672). Bogus answers become `SERVFAIL`, with an Extended DNS Error (RFC 8914) saying which check failed. Validated answers get the `AD` flag. Clients can opt out with `CD`.
- **Cache poisoning defenses** besides DNSSEC: random query IDs and source ports, connected sockets, reply/question matching, bailiwick scrubbing of every upstream response, downgrade-resistant proofs of insecure delegations, and glue that is never served as an answer.
- **Authoritative zones** from standard zone files: referrals with glue, wildcards, CNAME and DNAME, empty non-terminals, negative answers with SOA, and DNSSEC records for signed zones.
- **Primary and secondary** roles: AXFR and IXFR out (RFC 5936, 1995), per-zone transfer ACLs, NOTIFY sent and received (RFC 1996), and secondaries that follow the SOA refresh/retry/expire timers and survive restarts from a local copy.
- **Zone signing**: online signing that re-signs zones before their signatures expire, or offline with `kitsunedns sign-zone`. ECDSA P-256 keys, NSEC or NSEC3 (with opt-out) denial, and the DS record for your registrar.
- **Caching** with TTL decay, negative caching (RFC 2308), aggressive use of validated NSEC/NSEC3 records (RFC 8198), bounded size, short lifetimes for bogus data, and **query coalescing** so a burst of identical questions costs one upstream resolution. **Serve-stale** (RFC 8767) answers from expired data when upstream servers are down, and **prefetching** refreshes popular answers before they expire.
- **Transports**: UDP and TCP on every listen address, plus **DNS-over-TLS** (RFC 7858), **DNS-over-HTTPS** (RFC 8484, HTTP/2 and HTTP/1.1) and **DNS-over-QUIC** (RFC 9250). EDNS(0), truncation with TCP fallback, and bounded concurrency so overload drops work instead of exhausting memory. Queries on one TCP or TLS connection are answered as they finish, so a slow lookup doesn't hold up the rest (RFC 7766). UDP replies leave from the address the query was sent to, also on a wildcard listener, and echo the question's capitalization for clients that randomize it (DNS 0x20).
- **Abuse resistance**: response rate limiting (RRL) with slip and per-client query quotas, both by network prefix, and a cap on the connections one client may hold.
- **Operations**: Prometheus `/metrics` and `/health`, TOML configuration, `--check`, recursion ACLs, configuration, zone and certificate reload on `SIGHUP`, graceful shutdown that finishes queries in progress, structured logs, Docker image and a hardened systemd unit.

## Limitations

- Zone transfers are authorized by source address only. There is no TSIG (RFC 8945), so only allow transfers over networks you trust.
- IXFR is answered with a full zone (allowed by RFC 1995). kitsunedns doesn't keep zone history to send differences.
- No dynamic updates (RFC 2136), DNS cookies (RFC 7873) or catalog zones.
- Online signing uses ECDSA P-256 and doesn't roll keys automatically.
- TLS uses the `ring` crypto provider, which has no post-quantum key exchange.
