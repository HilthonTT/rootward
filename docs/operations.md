# Operations

## Monitoring

Set `server.metrics_listen = "127.0.0.1:9153"` to expose Prometheus metrics at `/metrics` and a liveness probe at `/health`. They cover queries per transport, responses per rcode, DNSSEC outcomes, cache hits, coalesced and NSEC-synthesized answers, upstream queries, RRL actions, and zone transfers, refreshes and signings. The endpoint has no authentication, so keep it on loopback or a private network.

## Deployment

- **Binaries**: every `v*` tag publishes builds for Linux (x86_64, aarch64), macOS (Apple silicon, Intel) and Windows on the Releases page.
- **Docker**: `docker run -p 53:2053/udp -p 53:2053/tcp ghcr.io/hilthontt/kitsunedns`. Mount your own `/etc/kitsunedns` to change the config.
- **systemd**: [`contrib/systemd/kitsunedns.service`](../contrib/systemd/kitsunedns.service) binds port 53 through a capability rather than root, and enables systemd's sandboxing. Its only writable directory is `/var/lib/kitsunedns`: keep signing keys and secondary zone copies there.

## Reloads and shutdown

`SIGHUP` reloads the configuration, zones and TLS certificate (see [Configuration](configuration.md#reloading)). On `SIGTERM` or Ctrl-C, kitsunedns stops accepting queries, finishes the ones in progress (for up to 5 seconds), closes its connections and exits.
