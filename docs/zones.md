# Hosting zones

Write a standard zone file (see [`config/zones/example.internal.zone`](../config/zones/example.internal.zone)) and list it under `[[zones]]`.

## DNSSEC

Let kitsunedns sign the zone itself:

```toml
[[zones]]
origin = "example.com"
file = "zones/example.com.zone"
dnssec = { keys = "/var/lib/kitsunedns/keys", nsec3 = true }
```

The first start creates a key-signing key and a zone-signing key (back them up: they are private) and logs the DS record to publish at your registrar. kitsunedns re-signs the zone when the file changes on `SIGHUP`, and on its own halfway through the signature validity (14 days by default), bumping the serial and notifying secondaries each time.

To sign offline instead, run `kitsunedns sign-zone` (add `--nsec3` and `--opt-out` for NSEC3) and serve the signed output as a plain zone file. Then you have to re-sign on a schedule yourself.

## Secondaries

```toml
# on the primary
[[zones]]
origin = "example.com"
file = "zones/example.com.zone"
allow_transfer = ["192.0.2.53"]
notify = ["192.0.2.53"]

# on the secondary
[[zones]]
origin = "example.com"
primaries = ["198.51.100.1"]
file = "/var/lib/kitsunedns/example.com.zone"   # optional local copy
```

Adding or removing a zone, or changing its settings, takes a `SIGHUP` (see [Configuration](configuration.md#reloading)).
