# Understanding the code

A guide for developers who want to read, debug or change rootward. [Architecture](ARCHITECTURE.md) lists what each module does. This page follows the data through them, and explains the rules the code depends on.

New to DNS? The words used here are explained in the [glossary](#glossary).

## Where to start reading

Four crates, each using only the ones to its right:

```text
rootward (bin) ──► rootward-server ──► rootward-resolver ──► rootward-proto
command line       who gets which      finding answers       bytes, names,
and config file    answer, sockets     on the internet       DNSSEC math
```

A good order, about 2,200 lines in all:

1. `crates/proto/src/message.rs`: what a DNS message is. Skim `rdata/mod.rs` beside it.
2. `crates/server/src/handler/mod.rs`: `Handler::respond` decides how each question is answered. Everything else hangs off it.
3. `crates/server/src/zone/lookup.rs`: `Zone::lookup`, answers from hosted zones.
4. `crates/resolver/src/recursor/mod.rs`: `Resolver::resolve`, answers from the internet.
5. `crates/resolver/src/validator.rs`: whether to believe them.

Run it with `RUST_LOG=debug` while you read: each query logs which path it took.

## The main types

| Type | Crate | What it is |
| --- | --- | --- |
| `Message` | proto | One DNS message: header, questions, three record sections, EDNS |
| `Record`, `RData` | proto | A name, TTL and typed data. Types without their own variant are `RData::Unknown` and pass through unchanged |
| `Security` | proto | The DNSSEC verdict: `Secure`, `Insecure`, `Bogus` or `Indeterminate` (not checked) |
| `Resolver` | resolver | Caches, server statistics and configuration. Shared through an `Arc` |
| `Answer` | resolver | What `resolve` returns and the cache stores: rcode, records, `Security`, and the reason if it is bogus |
| `Ctx` | resolver | What one client request may still spend, passed to every nested lookup |
| `Zone`, `ZoneSet` | server | A hosted zone, and all of them. Neither changes after it is built |
| `Handler` | server | Turns request bytes into reply bytes. Knows nothing about sockets |
| `Server` | server | The sockets. Knows nothing about DNS beyond framing |
| `ZoneManager` | server | Background tasks that load, sign and transfer zones |

## The life of a query

### From the socket to the handler

```text
transport/udp.rs     one task per datagram ─────────────┐
transport/stream.rs  TCP and DoT: one task per          │
                     connection, up to 32 queries each  ├─► Handler::handle
transport/doh.rs     HTTP request body or ?dns=         │   Handler::handle_stream
transport/doq.rs     one QUIC stream per query ─────────┘
```

Every transport passes the raw bytes, the client's address and a `Transport` value, and sends back the bytes it gets. `handle_stream` differs from `handle` in one way: it can return several messages, which zone transfers need.

### In the handler

`Handler::handle_message` does what applies to every request:

1. Parse. A request that can't be parsed gets `FORMERR`, and a message that is itself a response gets nothing (or two servers could answer each other forever).
2. Check the client's query quota (`RateLimiter::allow_query`).
3. Call `respond` for the actual answer.
4. On UDP, apply response rate limiting (`RateLimiter::check_response`): send, send truncated, or drop.
5. Encode, cutting the reply to the size the client accepts and setting `TC` if something had to go.

`Handler::respond` picks the source of the answer:

```text
                         ┌─ a hosted zone has the name ──► Zone::lookup ──► aa
question ──► checks ─────┤                                  │ CNAME out of the zone
(opcode, class, type)    │                                  ▼
                         ├─ client may recurse ──────────► Resolver::resolve
                         └─ otherwise ───────────────────► REFUSED
```

A `Bogus` answer from the resolver becomes `SERVFAIL` unless the client set `CD`. `AD` is only set for `Secure` answers.

### In a hosted zone

`Zone::lookup` follows RFC 1034 section 4.3.2. In order: a delegation at or above the name gives a referral, a DNAME above it redirects, then come an exact match, a wildcard, and finally NXDOMAIN. A name with nothing but longer names below it (an *empty non-terminal*) exists, and gets an empty answer rather than NXDOMAIN.

If the client asked for DNSSEC records (`DO`), signatures and proofs are added on the way. `DenialIndex` finds the NSEC or NSEC3 record that covers a name by binary search. Scanning would let one question for a missing name cost time proportional to the zone.

### In the resolver

```text
Resolver::resolve            answer cache ──► hit: done (and maybe refresh in the background)
  └ coalesced                same question already in progress? wait for that one
     └ resolve_inner         cache again, then cached NSEC proofs (aggressive.rs)
        ├ fetch              ask forwarders, or
        │  └ iterate         walk down from the closest known zone:
        │     └ query_servers   fastest server first, a second one if it is slow
        │        └ client::query   one UDP exchange, TCP if truncated
        └ assemble           follow CNAMEs, validate, cap TTLs
           ├ validate_response    (validator.rs)
           └ resolve_inner        for a CNAME into another zone
```

`resolve` is for clients. `resolve_inner` is for everything nested: addresses of name servers, DS and DNSKEY records, CNAME targets. Nested lookups share the `Ctx` of the request that caused them, which is what stops a hostile zone from turning one question into thousands.

An example, looking up `www.example.com` with nothing cached:

1. `closest_delegation` knows no zone on the way, so it returns the root servers.
2. `iterate` asks a root server for `com` (type A). QNAME minimisation: the root needn't know more. The reply is a referral to the `com` servers.
3. It asks one of those for `example.com`, and is referred again.
4. It asks an `example.com` server for the full name, and gets an answer.
5. After each reply, `scrub` removes records outside the zone that was asked, and `referral_cut` accepts only referrals that lead closer to the name.
6. `assemble` picks the relevant records and has them validated. That causes more lookups: the DNSKEY records of `example.com`, its DS record in `com`, and the same for `com`, up to the root keys built into the program.

## DNSSEC validation

The question for each set of records is: *does a chain of signatures lead from the root key to it?*

```text
root key (built in) ─signs─► DS of com ─matches─► key of com ─signs─► DS of example.com ─► …
```

- `zone_trust(zone)` answers for a zone, and remembers the answer in `Resolver::trust`: `Secure(keys)`, `Insecure` or `Bogus`.
- `compute_trust` works it out: get the parent's DS records (through `resolve_inner`, so they are validated the same way, one level up), find a key that matches, and check that this key signed the zone's key set.
- `validate_rrset` checks one record set against the keys of the zone that signed it.
- `validate_negative` checks that something *doesn't* exist, with the pure functions in `crates/proto/src/dnssec/denial.rs`.

The verdicts of all parts are combined with `Security::and`, which keeps the worst.

**The most important rule: missing proof is `Bogus`, never `Insecure`.** Anybody on the path can strip signatures. A zone only counts as unsigned if its parent *proves*, with a signed NSEC or NSEC3 record, that it has no DS record. When in doubt, fail closed: `zone_of`, for example, falls back to the root, which is signed.

## Rules the code depends on

- **Names are normalized strings**: lowercase, no final dot, special characters escaped. The root is `""`. Use `name::normalize` on anything from outside, and `name::fqdn` to print. Compare with `name::is_subdomain`, never `ends_with`: `badexample.com` ends with `example.com`.
- **Sort names with `name::canonical_key`** or `canonical_cmp`. DNSSEC order goes by label from the right, unlike string order.
- **Never panic on network input.** `Reader` checks every read, and parse functions return errors. `expect` is for things only our own code can break, such as a poisoned lock.
- **Everything from upstream is hostile until validated.** Lookups made with `validate = false` are cached as `Indeterminate`, and are never served to a client that expects validation.
- **Anything that grows is bounded**, because attackers choose the keys. See the table below.
- **`proto` does no I/O**, and `Handler` never touches a socket. That is why both can be fuzzed and tested without a network.

### Limits

| Limit | Value | Where | Protects against |
| --- | --- | --- | --- |
| Upstream queries per request | 150 (configurable) | `max_queries_per_request` | Zones that cause endless lookups |
| Signature checks per request | 200 | `recursor/context.rs` | KeyTrap (CVE-2023-50387) |
| Signature checks per record set | 16 | `validator.rs` | The same, within one answer |
| NSEC3 iterations | 150 | `dnssec/denial.rs` | Expensive hashes (CVE-2023-50868) |
| Nested lookups | 16 deep | `recursor/mod.rs` | Zones that depend on each other |
| Referrals, CNAMEs | 30, 12 | `recursor/iterate.rs`, `assemble.rs` | Loops |
| Compression pointers per name | 64, backwards only | `wire.rs` | Loops inside a message |
| Known delegations, zone trust | 10,000 each | `Lru` maps in `Resolver` | Memory |
| Tracked client networks | 100,000 | `ratelimit.rs` | Memory, and time spent under the lock |
| UDP queries, connections | 4096, 512 (configurable) | `transport/config.rs` | Overload: excess work is dropped, not queued |

A request that runs out of its own budget sets `Ctx::exhausted`. Its failure is then not cached: it says something about the request, not about the zone.

## Concurrency

Everything runs on one multi-threaded Tokio runtime.

- **Locks are `std::sync` ones, held briefly and never across an `.await`.** The one exception is `doh_conns` in `encrypted.rs`, a Tokio lock held while connecting, so that queries wait for one connection instead of each opening their own.
- **Zones are replaced, not changed.** `Handler` holds an `Arc<ZoneSet>`. A reload builds a new set and swaps the `Arc`, so a query in progress keeps the zones it started with.
- **The cache is split into shards** with a lock each, so queries rarely wait for one another.
- **Identical questions share one lookup.** `coalesced` keeps a `OnceCell` per question in progress. If the task doing the work is cancelled, one of those waiting takes over, and `InflightGuard` removes the entry after the last one.
- **Shutdown** (`Server::run`): stop accepting, tell connections to finish, then wait until every semaphore permit is back, or for `shutdown_grace`.

`ZoneManager` runs a task for each zone that changes by itself: `run_secondary` follows the primary's timers and wakes up on NOTIFY, and `run_signer` signs again before signatures expire. `reconfigure`, on SIGHUP, loads everything first and only then swaps, so a mistake in the file changes nothing.

## How to…

### Add a record type

Unknown types already work as opaque data, so this is only for types whose content matters.

1. `crates/proto/src/types.rs`: add it to `record_types!`.
2. `crates/proto/src/rdata/mod.rs`: add an `RData` variant, and its arm in `rtype`. If it points at a host, also in `target_name`.
3. `rdata/wire.rs`: `decode` and `encode`. Only the types of RFC 1035 may compress names (RFC 3597 section 4).
4. `rdata/text.rs`: how it is written in zone files.
5. `crates/proto/src/zonefile/rdata.rs`: how it is read from them.
6. Test the round trip, and truncated input.

The compiler points out most places you miss.

### Add a setting

1. `bin/src/config/mod.rs`: the field, its default, and a check in `validate` if some values make no sense.
2. `bin/src/config/convert.rs`: pass it to `ServerConfig` or `ResolverConfig`.
3. `config/rootward.toml`: document it, with its default. A test loads this file.
4. If it can change without a restart, apply it in `apply_config` (`bin/src/server.rs`).

### Add a metric

For the resolver, add a counter to `stats.rs`. For the server, add one to `Metrics`. Then print it in `metrics::render`.

### Add a transport

Write a function like `serve_tcp` in `crates/server/src/transport/`: take a slot from `ConnectionSlots` for each connection, pass queries to `Handler::handle_stream`, and stop when `stopping` completes. Bind its socket in `Server::bind_with_tls` and start it in `Server::run`.

## Tests

| To test | Look at |
| --- | --- |
| Parsing, names, proofs | Unit tests beside the code, and `crates/proto/tests/` with real signed data |
| Resolving and validating | `crates/server/tests/hierarchy.rs`: a private root, TLD and zones on loopback, some broken on purpose |
| A hostile upstream server | `crates/resolver/tests/hostile_upstream.rs`: `resolver(tamper)` lets a test change each answer. `forged_denial.rs` does the same for proofs |
| Transports | `crates/server/tests/`: `encrypted.rs`, `pipelining.rs`, `connections.rs`, `listeners.rs` |
| Zones | `transfer.rs`, `signing.rs`, `reload.rs`, `zones.rs` in the same folder |
| Crashes on odd input | `fuzz/` |

When you fix a bug, first write the test and see it fail. For security checks that is the only evidence that the test exercises the check at all.

[Development](development.md) has the commands, and [CONTRIBUTING.md](../CONTRIBUTING.md) what a pull request needs.

## Glossary

| Term | Meaning |
| --- | --- |
| **Zone** | A part of the DNS tree under one administration, such as `example.com` and the names below it |
| **Delegation**, **referral** | A zone handing a subtree to other servers, and the reply that says so |
| **Glue** | Addresses of name servers sent along with a referral |
| **Bailiwick** | The names a server may speak for. The rest of its reply is ignored |
| **RRset** | All records with the same name and type. The unit that is signed |
| **RRSIG** | A signature over an RRset |
| **DNSKEY**, **DS** | A zone's public key, and its digest in the parent zone |
| **NSEC**, **NSEC3** | Signed records that prove which names and types *don't* exist. NSEC3 hides names behind hashes |
| **NXDOMAIN**, **NODATA** | The name doesn't exist; it exists, but not with this type |
| **EDNS**, **DO**, **CD**, **AD** | The DNS extension mechanism, and its flags: send DNSSEC records, don't check, checked |
| **AXFR**, **IXFR**, **NOTIFY** | Copying a zone, copying its changes, and announcing that there are some |
| **RRL** | Response rate limiting: not letting forged queries flood a victim with replies |
