# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- The project is renamed from *oakdns* to **rootward**, with a new logo and banner. This renames the binary, the crates (`rootward-proto`, `rootward-resolver`, `rootward-server`), the sample config (`config/rootward.toml`), the `ROOTWARD_CONFIG` environment variable, the systemd unit, the Docker image and the Prometheus metric prefix (`rootward_`).

### Added
- A [getting-started guide](docs/getting-started.md), sample configurations for common setups (`config/examples/`), and example programs for the three library crates.
- DNS-over-TLS (RFC 7858), DNS-over-HTTPS (RFC 8484) and DNS-over-QUIC (RFC 9250) listeners, sharing one certificate that `SIGHUP` reloads.
- Response rate limiting (RRL) with slip, and per-client query quotas (`[rate_limit]`).
- Zone transfers: AXFR and IXFR (served as a full zone) with per-zone ACLs, and NOTIFY.
- Secondary zones that follow SOA refresh/retry/expire, accept NOTIFY from their primaries, and keep a local copy.
- Online DNSSEC signing (`dnssec = { keys = ... }` on a zone), with automatic re-signing before signatures expire.
- NSEC3 signing, with opt-out (`sign-zone --nsec3 --opt-out`).
- DNAME support (RFC 6672) in authoritative zones and the resolver.
- Aggressive use of validated NSEC/NSEC3 records (RFC 8198, `recursion.aggressive_nsec`).
- Query coalescing: concurrent identical questions share one resolution.
- Prometheus metrics at `/metrics` and a `/health` probe (`server.metrics_listen`).
- Forwarding over DNS-over-TLS and DNS-over-HTTPS: `forwarders = ["tls://1.1.1.1#cloudflare-dns.com", "https://9.9.9.9/dns-query#dns.quad9.net"]`. Certificates are checked against the system's root store, plus `recursion.forwarder_ca_file` if set. DoT connections are reused, and DoH queries share one HTTP/2 connection per forwarder.
- QNAME minimisation (RFC 9156, `recursion.qname_minimisation`, on by default): the root and TLD servers see only the labels they need to give a referral, not the full name being resolved. Servers that answer the shortened queries with NXDOMAIN or an error are asked the full question.
- Serve-stale (RFC 8767): when resolution fails, expired answers are served for up to `cache.serve_stale_secs` (1 day by default, 0 disables) with a 30-second TTL and the *Stale Answer* extended error.
- Prefetching: a cached answer that is asked for in the last tenth of its lifetime is refreshed in the background (`cache.prefetch`, on by default). Library users enable it by creating the resolver with `Resolver::into_shared`.
- Extended DNS Errors (RFC 8914) on SERVFAIL and REFUSED responses to EDNS clients: which DNSSEC check failed (for example *DNSKEY Missing*, *RRSIGs Missing*, *NSEC Missing*, *Signature Expired*), *No Reachable Authority* when no upstream server answered, and *Prohibited* when recursion isn't allowed.
- Fuzz targets (`fuzz/`) for the message parser, zone file parser, names and the request handler, with a smoke run in CI.
- `SIGHUP` re-reads the configuration file: zones are added, removed or restarted with new settings, and `recursion.allow` and `[rate_limit]` change at once. Changes to other sections are logged and apply after a restart. If anything fails to load, the previous configuration stays.
- A per-client connection limit, `server.max_connections_per_client` (64 by default), shared by TCP, DoT, DoH and DoQ.
- Criterion benchmarks (`cargo bench`) for the wire format, zone file parsing, the answer cache and the request handler.

### Changed
- `ResolverConfig::forwarders` is a list of `Upstream`s (address and protocol). `SocketAddr` converts with `.into()`.
- Upstream servers are chosen by smoothed round-trip time instead of at random. Servers that keep failing are held back with exponential backoff, and when a server is slow to answer the next one is asked in parallel (at most three at once). The `rootward_upstream_hedged_queries_total` metric counts those parallel queries.
- The answer cache is split into 16 independently locked shards that each evict their least recently used answer. Previously one lock covered the whole cache, and a full cache sorted every entry while holding it.
- The delegation and zone-trust caches evict their least recently used entries when full instead of being emptied, so a flood of lookups in random zones can no longer flush them.
- Queries on one TCP or DoT connection are answered concurrently (up to 32 at once), each as soon as it is ready, so a slow recursive lookup no longer delays the answers behind it.
- Shutting down stops accepting queries and finishes those in progress, for up to 5 seconds, before exiting. Previously they were cut off.
- The README is shorter; the details moved to `docs/`, which release archives now include.

### Fixed
- **Security:** one response could make the resolver check hundreds of thousands of signatures by combining many keys and signatures with the same key tag (KeyTrap, CVE-2023-50387). The checks are now limited to 16 per record set and 200 per client request.
- **Security:** the resolver hashed a name again for every NSEC3 record it was compared with, so a response with many records and iterations kept a CPU core busy (CVE-2023-50868). Each name is now hashed once.
- **Security:** a negative answer from a hosted signed zone searched all its NSEC or NSEC3 records, hashing the name for each, so queries for random names in a large zone could overload the server. The records are now indexed.
- **Security:** once the rate limiter tracked its maximum of 100,000 client networks, every query from a new one searched the whole table, so a flood from forged addresses could overload the server. It is now searched at most once a second.
- **Security:** QUIC packets with a forged source address took connection slots, which TCP, DoT, DoH and DoQ share. DNS-over-QUIC clients now have to confirm their address first, which costs new connections one round trip.
- **Security:** answers to RRSIG questions got the `AD` flag although nothing signs an RRSIG record, so forged ones were passed on as authentic.
- **Security:** a DS record with a SHA-1 digest was accepted even when the zone also has one with SHA-256 or SHA-384 (RFC 4509 section 3), and one signed by the child zone itself was accepted at all.
- `rootward --check` created missing DNSSEC keys and raised the saved zone serial. Run as root, that left keys the service couldn't read. It no longer writes anything.
- The end of a long reply over DNS-over-TLS could stay in the server's buffer when the client read slowly, so the client waited in vain.
- A DNS-over-HTTPS forwarder whose connection died silently (as after a NAT timeout) failed every query until the operating system gave up on it. A new connection is made after a timeout.
- A secondary zone whose first primary sends an invalid zone is transferred from the next one.
- `recursion.query_timeout_ms = 0` and `max_queries_per_request = 0`, which make every lookup fail, are rejected.
- A name that exists only as part of a longer one (`b.example` when there is `a.b.example`) could get NXDOMAIN from cached NSEC records (`recursion.aggressive_nsec`). So could names matching a wildcard of that kind.
- An NSEC record that lists record types no longer proves that a name has none when the question is ANY.
- An answer that follows a wildcard CNAME into another zone keeps the proof for the wildcard. Validating clients behind rootward rejected such answers.
- NSEC and NSEC3 type bitmaps whose windows are repeated or out of order are rejected as malformed (RFC 4034 section 4.1.2). Found by fuzzing.
- The validator now checks the "no closer match" proof for wildcard-expanded answers and wildcard NODATA responses, and accepts CNAMEs synthesized from a validated DNAME.
- Authoritative NODATA answers for DS at an NSEC3 opt-out delegation include the closest-encloser proof.
- Responses spell the question name the way the client did. Names were lowercased, which breaks clients that randomize capitalization to detect spoofing (DNS 0x20).
- UDP replies leave from the address the query was sent to. On a wildcard listener (`0.0.0.0`, `[::]`) of a host with several addresses, they could leave from another address, and clients drop those.
- New DNSSEC private keys are created readable only by their owner. They used to be written first and restricted afterwards, and an existing key file is never overwritten.
- The systemd unit gives the service a writable `/var/lib/rootward` (`StateDirectory=`). Its read-only file system kept online signing from creating keys and secondaries from saving their zone copies.
- **Security:** the last NSEC record of a signed zone was accepted as proof that names in other zones don't exist, so a forged NXDOMAIN could pass DNSSEC validation. An NSEC now only covers names in its own zone.
- **Security:** the NSEC record of a wildcard, renamed to an existing name, was accepted as proof that the name lacks a record type.
- NXDOMAIN answers proven by an NSEC3 opt-out span no longer get the `AD` flag (RFC 5155 section 9.2).
- The next name of NSEC records keeps its case. Negative answers from signed zones with uppercase names failed validation (RFC 6840 section 5.1).
- Names inside NAPTR, RP, AFSDB, KX, PX and similar records are decompressed and lowercased. They were passed on as compression pointers into another message, and could fail validation.
- UDP referrals that lose the addresses of name servers inside the delegated zone set TC, so clients retry over TCP (RFC 9471).
- CDS and CDNSKEY records are signed with the key-signing key, as parents require (RFC 7344 section 4.1).
- SOA timers of 2^31 and above are accepted in zone files. A secondary could save such a zone but not load it again.
- A request that ran out of its query budget during DNSSEC validation marked the zone as bogus for every client. Its failure is no longer cached.
- Serve-stale never returns data that wasn't validated, such as name server addresses cached by internal lookups.
- A CNAME to a missing name in another signed zone on the same server resolves to NXDOMAIN instead of SERVFAIL.
- Negative answers behind a CNAME are cached for the shorter of the CNAME's TTL and the SOA's negative TTL.
- Validated answers are cached no longer than their signatures allow (RFC 4035 section 5.3.3).
- Lookups cancelled by their only client no longer stay in the table of running lookups.
- Listening on `0.0.0.0` and `[::]` with the same port works on Linux. The sample configuration does so and failed to start with "Address already in use".
- **Security:** a DNS-over-HTTPS client that never finished its request held a connection forever and kept a CPU core busy. Request bodies now time out after `tcp_idle_timeout_secs`.
- Cancelling one DNS-over-QUIC query no longer closes the whole connection.
- Connections refused by the total limit no longer leave a permanent entry per client address in memory.
- A CNAME that leads out of a hosted zone is resolved for clients that may use recursion. They got the CNAME alone, which stub resolvers can't follow. If the target can't be resolved, the answer is SERVFAIL.
- Secondaries ask every primary before deciding they are up to date, so one that lags behind no longer hides a newer zone on another.
- A restart no longer revives a secondary zone past its SOA expiry: the saved copy's modification time records the last contact with a primary.
- Names matching a wildcard that exists only as part of a longer name (`x.*.example`) get NODATA instead of NXDOMAIN (RFC 4592).
- Listing a zone twice is rejected on `SIGHUP` too, as it is at startup.

## [0.2.0] - 2026-12-16

The project is renamed from *federation* to **oakdns** and rebuilt as a Cargo workspace.

### Added
- Concurrent UDP and TCP server with bounded concurrency, EDNS(0) and truncation.
- Iterative resolver with bailiwick checking, a delegation cache and per-request query budgets, plus a forwarding mode.
- DNSSEC validation up to the IANA root trust anchors, including NSEC/NSEC3 denial of existence.
- Answer cache with negative caching (RFC 2308).
- Authoritative zones from zone files, with referrals, wildcards and DNSSEC for pre-signed zones.
- `oakdns sign-zone` for ECDSA P-256 zone signing.
- TOML configuration, recursion ACLs, `--check`, SIGHUP zone reload, graceful shutdown.
- CI (fmt, clippy, tests on Linux/macOS/Windows, MSRV, docs, cargo-deny, Docker), release builds and container images.

### Changed
- Name compression when writing, preserved unknown record types (RFC 3597), and EDNS extended response codes.

### Fixed
- Compression pointers that point forward or loop are rejected.
- Out-of-bailiwick records from upstream servers are discarded instead of trusted.
- Bailiwick checks compare whole labels, so `evilexample.com` is not treated as part of `example.com`.
- Upstream replies must match the query ID and question, and arrive on a random source port.
- Upstream timeouts no longer block the server.

[Unreleased]: https://github.com/HilthonTT/rootward/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/HilthonTT/rootward/releases/tag/v0.2.0
