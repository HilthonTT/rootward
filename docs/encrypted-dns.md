# Encrypted DNS

Point `[tls]` at a PEM certificate and key, for example from Let's Encrypt, and add listeners:

```toml
[server]
dot_listen = ["0.0.0.0:853"]       # DNS-over-TLS
doh_listen = ["0.0.0.0:443"]       # DNS-over-HTTPS at /dns-query
doq_listen = ["0.0.0.0:853"]       # DNS-over-QUIC (UDP)

[tls]
cert_file = "/etc/letsencrypt/live/dns.example.com/fullchain.pem"
key_file = "/etc/letsencrypt/live/dns.example.com/privkey.pem"
```

`SIGHUP` reloads renewed certificates without dropping the listeners. Test with `kdig +tls @host`, `kdig +https @host`, `kdig +quic @host` or `curl --doh-url https://host/dns-query`.

All encrypted connections count toward `server.max_tcp_connections` and `server.max_connections_per_client`.
