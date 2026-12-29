# Architecture

What each module does. To follow a query through them step by step, read [Understanding the code](internals.md).

rootward is a Cargo workspace with one binary and three library crates. Dependencies only point downward:

```text
bin (rootward) ──► rootward-server ──► rootward-resolver ──► rootward-proto
```

## `rootward-proto`

Everything about bytes and records, with no I/O:

- `wire`: a bounds-checked `Reader` (compression pointers must point backwards) and a size-limited `Writer` that compresses names.
- `header`, `types`, `rdata`, `record`, `message`: typed messages, with EDNS(0) split out of the additional section. `rdata` has one file per format: `wire`, `text` (zone files) and `bitmap` (NSEC types). Unknown types round-trip as opaque bytes (RFC 3597).
- `name`: names are stored *normalized*: lowercase, no trailing dot, escaped. Compare them label-wise with `is_subdomain`, never with `ends_with`.
- `zonefile`: an RFC 1035 master-file parser: `lexer` splits lines into tokens, `rdata` parses the data of each record type.
- `dnssec`: key tags, DS digests, signature verification (`ring`), canonical RRset encoding, NSEC/NSEC3 proofs, root trust anchors, and the zone signer.

## `rootward-resolver`

- `encrypted`: DoT and DoH exchanges with forwarders, with kept-open TLS connections and one HTTP/2 connection per DoH forwarder.
- `client`: one upstream exchange. Random ID and source port, a connected UDP socket, reply/question matching, TCP on truncation.
- `servers`: a smoothed round-trip time per upstream server. `query_servers` asks the fastest first, holds back servers that keep failing, and asks the next server in parallel when one is slow ("hedging").
- `recursor`: `Resolver::resolve` (`mod.rs`) checks the cache, then either asks forwarders or walks down from the closest known delegation (`iterate`). Every response is **scrubbed** to the bailiwick of the zone whose servers sent it before anything is used (`response`). Referrals must point strictly downward towards the query name. With QNAME minimisation, each zone's servers are asked about one more label (type A) until they refer the resolver further down. CNAME chains that leave a zone are re-resolved from scratch (`assemble`). `context` holds what one client request may still spend.
- `validator`: for each RRset, finds the signer's zone and its trusted keys. A zone's keys are trusted when its DNSKEY RRset is signed by a key matching the parent's validated DS set (or a root anchor). A zone is *insecure* only when the parent proves, with signed NSEC/NSEC3, that the delegation exists and has no DS. Zone trust is memoized with a TTL. Wildcard-expanded RRsets (fewer RRSIG labels than owner labels) also need a denial proving no closer match exists. CNAMEs that a validated DNAME accounts for are accepted unsigned.
- `cache`: whole answers keyed by `(name, type)`, with TTL decay. Expired answers stay for serve-stale (RFC 8767) until `stale_ttl` runs out. A hit in the last tenth of an answer's lifetime starts a background refresh (prefetch). Split into shards with their own locks, each a bounded LRU (`lru`). The delegation and zone-trust caches use the same LRU.
- `aggressive`: validated NSEC/NSEC3 records from secure negative answers, per zone in canonical order, used to answer later NXDOMAIN/NODATA questions without asking upstream (RFC 8198).
- Concurrent `resolve` calls for the same `(name, type)` share one in-flight resolution. If the leading request is cancelled, a waiting one takes over.

## `rootward-server`

- `zone`: `Zone::lookup` (`lookup.rs`) implements RFC 1034 §4.3.2: referrals with glue, CNAME chains, DNAME, wildcards, empty non-terminals and negative answers, adding RRSIG/NSEC/NSEC3 for DO queries to signed zones, which `denial_index` finds by binary search. `ZoneSet` (`set.rs`) is an immutable set of shared zones that picks the most specific one. Changes build a new set and swap it in.
- `handler`: request policy (`mod.rs`), outgoing transfers and incoming NOTIFY (`transfer.rs`), and the finishing touches on replies (`reply.rs`). Malformed requests get `FORMERR`, then the query quota, opcode, class and EDNS checks. NOTIFY wakes the matching secondary. Authoritative data comes first, then recursion for clients in the ACL. Bogus answers become `SERVFAIL` unless `CD` is set, and DNSSEC records are stripped for clients without `DO`. UDP responses pass through RRL. On stream transports, AXFR/IXFR produce a sequence of messages.
- `ratelimit`: token buckets per client prefix (/24, /56) for queries, and per (prefix, response kind) for RRL.
- `transport`: one task per UDP query (`udp`, bounded by a semaphore), and one task per TCP, DoT (`stream`), DoH or DoQ connection (bounded by `limits`, with idle timeouts). Every transport ends in `Handler::handle` or `handle_stream`.
- `transport::{tls, doh, doq}`: a reloadable certificate store shared by all rustls configurations (ALPN `dot`, `h2`/`http/1.1`, `doq`), RFC 8484 GET/POST handling on hyper, and RFC 9250 stream framing on quinn.
- `zone::manager`: loads zones from the configuration and runs one task per dynamic zone. Secondaries refresh from their primaries via `zone::transfer` (SOA check, then AXFR). Online-signed zones are re-signed via `zone::signing`. `reload` re-reads files, keeps unchanged zones, and notifies secondaries when a serial changes.
- `metrics`: relaxed atomic counters in the handler, rendered in Prometheus text format together with the resolver's `Stats`.

## `bin`

CLI parsing and logging (`main`), TOML configuration (`config`, with the conversion to library settings in `config/convert.rs`), startup, SIGHUP reload (zones, TLS certificate, cache) and graceful shutdown on SIGINT/SIGTERM (`server`), and the `sign-zone` command (`sign_zone`).
