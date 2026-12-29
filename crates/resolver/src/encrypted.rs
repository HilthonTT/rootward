//! Upstream queries over DNS-over-TLS (RFC 7858) and DNS-over-HTTPS
//! (RFC 8484), for forwarders.
//!
//! DoT connections are kept open and reused, one query at a time each.
//! DoH uses one HTTP/2 connection per forwarder, which carries any number
//! of queries at once.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rootward_proto::message::MAX_MESSAGE_LEN;
use rootward_proto::{Error, Message, Result};
use rustls::ClientConfig;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::client::is_reply_to;

/// How a forwarder is reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Protocol {
    /// Plain DNS over UDP, with TCP for truncated replies.
    Plain,
    /// DNS over TLS. The certificate must be valid for `server_name`, or
    /// for the IP address when there is none.
    Tls { server_name: Option<String> },
    /// DNS over HTTPS, POSTing to `path` (usually `/dns-query`).
    Https {
        server_name: Option<String>,
        path: String,
    },
}

/// A forwarder: where it is and how to talk to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upstream {
    pub addr: SocketAddr,
    pub protocol: Protocol,
}

impl From<SocketAddr> for Upstream {
    fn from(addr: SocketAddr) -> Upstream {
        Upstream {
            addr,
            protocol: Protocol::Plain,
        }
    }
}

impl fmt::Display for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.protocol {
            Protocol::Plain => write!(f, "{}", self.addr),
            Protocol::Tls { server_name } => {
                write!(f, "tls://{}", self.addr)?;
                server_name.iter().try_for_each(|n| write!(f, "#{n}"))
            }
            Protocol::Https { server_name, path } => {
                write!(f, "https://{}{path}", self.addr)?;
                server_name.iter().try_for_each(|n| write!(f, "#{n}"))
            }
        }
    }
}

impl Upstream {
    /// Parses `ip`, `ip:port`, `[v6]:port`, `tls://ip[:port][#name]` or
    /// `https://ip[:port][/path][#name]`. Bare IPs mean port 53, 853 for
    /// TLS and 443 for HTTPS. The address must be an IP (there is nothing
    /// to resolve a host name with yet); `#name` is the name to check the
    /// server's certificate against.
    pub fn parse(s: &str) -> std::result::Result<Upstream, String> {
        let invalid = || format!("invalid forwarder {s:?}");
        let (rest, name) = match s.split_once('#') {
            Some((rest, name)) if !name.is_empty() => (rest, Some(name.to_string())),
            Some(_) => return Err(invalid()),
            None => (s, None),
        };
        let addr = |hostport: &str, port: u16| {
            hostport
                .parse::<SocketAddr>()
                .or_else(|_| {
                    hostport
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .parse::<std::net::IpAddr>()
                        .map(|ip| SocketAddr::new(ip, port))
                })
                .map_err(|_| {
                    format!("invalid forwarder {s:?}: use an IP address, with the TLS name after #")
                })
        };
        if let Some(hostport) = rest.strip_prefix("tls://") {
            return Ok(Upstream {
                addr: addr(hostport, 853)?,
                protocol: Protocol::Tls { server_name: name },
            });
        }
        if let Some(url) = rest.strip_prefix("https://") {
            let (hostport, path) = match url.find('/') {
                Some(i) => (&url[..i], &url[i..]),
                None => (url, "/dns-query"),
            };
            return Ok(Upstream {
                addr: addr(hostport, 443)?,
                protocol: Protocol::Https {
                    server_name: name,
                    path: path.to_string(),
                },
            });
        }
        if name.is_some() || rest.contains("://") {
            return Err(invalid());
        }
        Ok(Upstream::from(addr(rest, 53)?))
    }

    fn server_name(&self) -> Result<ServerName<'static>> {
        let name = match &self.protocol {
            Protocol::Tls { server_name } | Protocol::Https { server_name, .. } => {
                server_name.clone()
            }
            Protocol::Plain => None,
        };
        match name {
            Some(n) => {
                ServerName::try_from(n).map_err(|e| Error::Config(format!("invalid TLS name: {e}")))
            }
            None => Ok(ServerName::IpAddress(self.addr.ip().into())),
        }
    }
}

/// Idle DoT connections kept per forwarder.
const MAX_IDLE_DOT: usize = 4;

/// Shared TLS state and open connections for encrypted forwarders.
pub(crate) struct EncryptedClient {
    dot: TlsConnector,
    doh: TlsConnector,
    idle_dot: Mutex<HashMap<SocketAddr, Vec<TlsStream<TcpStream>>>>,
    doh_conns: tokio::sync::Mutex<HashMap<SocketAddr, SendRequest<Full<Bytes>>>>,
}

impl EncryptedClient {
    /// Trusts the system's root certificates plus `extra_roots`.
    pub(crate) fn new(extra_roots: &[CertificateDer<'static>]) -> EncryptedClient {
        let mut roots = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for e in &native.errors {
            tracing::debug!(error = %e, "cannot load a system root certificate");
        }
        roots.add_parsable_certificates(native.certs);
        roots.add_parsable_certificates(extra_roots.iter().cloned());
        let config = |alpn: &[&[u8]]| {
            #[allow(deprecated)]
            let provider = rustls::crypto::ring::default_provider();
            let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .expect("ring supports the default TLS versions")
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
            TlsConnector::from(Arc::new(config))
        };
        EncryptedClient {
            dot: config(&[b"dot"]),
            doh: config(&[b"h2"]),
            idle_dot: Mutex::new(HashMap::new()),
            doh_conns: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    pub(crate) async fn query(
        &self,
        upstream: &Upstream,
        msg: &Message,
        wait: Duration,
    ) -> Result<Message> {
        let exchange = async {
            match &upstream.protocol {
                Protocol::Tls { .. } => self.dot_exchange(upstream, msg).await,
                Protocol::Https { path, .. } => self.doh_exchange(upstream, path, msg).await,
                Protocol::Plain => Err(Error::Config("not an encrypted forwarder".into())),
            }
        };
        // Connection setup costs extra round trips, like TCP.
        let result = tokio::time::timeout(wait * 2, exchange)
            .await
            .unwrap_or(Err(Error::Timeout));
        // An HTTP/2 connection whose peer or NAT binding silently vanished
        // looks open until TCP gives up, many minutes later. After a timeout,
        // start over with a new one; queries in progress on the old one keep
        // it alive. (If the lock is taken, somebody is connecting already.)
        if matches!(result, Err(Error::Timeout))
            && let Ok(mut conns) = self.doh_conns.try_lock()
        {
            conns.remove(&upstream.addr);
        }
        result
    }

    async fn connect(
        &self,
        upstream: &Upstream,
        tls: &TlsConnector,
    ) -> Result<TlsStream<TcpStream>> {
        let tcp = TcpStream::connect(upstream.addr).await?;
        tcp.set_nodelay(true)?;
        Ok(tls.connect(upstream.server_name()?, tcp).await?)
    }

    async fn dot_exchange(&self, upstream: &Upstream, msg: &Message) -> Result<Message> {
        let bytes = msg.to_bytes(MAX_MESSAGE_LEN)?;
        let mut framed = Vec::with_capacity(bytes.len() + 2);
        framed.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        framed.extend_from_slice(&bytes);

        let idle = self
            .idle_dot
            .lock()
            .expect("dot pool lock")
            .get_mut(&upstream.addr)
            .and_then(Vec::pop);
        // A kept connection may have been closed by the server meanwhile:
        // then try once more on a new one.
        let (mut stream, reply) = match idle {
            Some(mut stream) => match dot_roundtrip(&mut stream, &framed).await {
                Ok(reply) => (stream, reply),
                Err(_) => {
                    let mut stream = self.connect(upstream, &self.dot).await?;
                    let reply = dot_roundtrip(&mut stream, &framed).await?;
                    (stream, reply)
                }
            },
            None => {
                let mut stream = self.connect(upstream, &self.dot).await?;
                let reply = dot_roundtrip(&mut stream, &framed).await?;
                (stream, reply)
            }
        };
        let resp = Message::from_bytes(&reply)?;
        if !is_reply_to(&resp, msg) {
            let _ = stream.shutdown().await;
            return Err(Error::malformed("DoT reply does not match the query"));
        }
        let mut pool = self.idle_dot.lock().expect("dot pool lock");
        let idle = pool.entry(upstream.addr).or_default();
        if idle.len() < MAX_IDLE_DOT {
            idle.push(stream);
        }
        Ok(resp)
    }

    async fn doh_sender(&self, upstream: &Upstream) -> Result<SendRequest<Full<Bytes>>> {
        let mut conns = self.doh_conns.lock().await;
        if let Some(sender) = conns.get(&upstream.addr)
            && !sender.is_closed()
        {
            return Ok(sender.clone());
        }
        let stream = self.connect(upstream, &self.doh).await?;
        let (sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .map_err(|e| Error::Resolve(format!("DoH handshake with {upstream}: {e}")))?;
        let addr = upstream.addr;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::debug!(%addr, error = %e, "DoH connection closed");
            }
        });
        conns.insert(upstream.addr, sender.clone());
        Ok(sender)
    }

    async fn doh_exchange(
        &self,
        upstream: &Upstream,
        path: &str,
        msg: &Message,
    ) -> Result<Message> {
        let mut sender = self.doh_sender(upstream).await?;
        let authority = match &upstream.protocol {
            Protocol::Https {
                server_name: Some(name),
                ..
            } if upstream.addr.port() == 443 => name.clone(),
            Protocol::Https {
                server_name: Some(name),
                ..
            } => format!("{name}:{}", upstream.addr.port()),
            _ => upstream.addr.to_string(),
        };
        // RFC 8484 section 4.1: use ID 0 so responses are cache friendly;
        // HTTP/2 itself matches responses to requests.
        let mut query = msg.clone();
        query.header.id = 0;
        let request = hyper::Request::post(format!("https://{authority}{path}"))
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(Full::new(Bytes::from(query.to_bytes(MAX_MESSAGE_LEN)?)))
            .map_err(|e| Error::Resolve(format!("DoH request: {e}")))?;
        sender
            .ready()
            .await
            .map_err(|e| Error::Resolve(format!("DoH connection to {upstream}: {e}")))?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| Error::Resolve(format!("DoH request to {upstream}: {e}")))?;
        if response.status() != hyper::StatusCode::OK {
            return Err(Error::Resolve(format!(
                "{upstream} answered HTTP {}",
                response.status()
            )));
        }
        let body = Limited::new(response.into_body(), MAX_MESSAGE_LEN)
            .collect()
            .await
            .map_err(|e| Error::Resolve(format!("DoH response from {upstream}: {e}")))?
            .to_bytes();
        let mut resp = Message::from_bytes(&body)?;
        if !is_reply_to(&resp, &query) {
            return Err(Error::malformed("DoH reply does not match the query"));
        }
        resp.header.id = msg.header.id;
        Ok(resp)
    }
}

async fn dot_roundtrip(stream: &mut TlsStream<TcpStream>, framed: &[u8]) -> Result<Vec<u8>> {
    stream.write_all(framed).await?;
    stream.flush().await?;
    let len = stream.read_u16().await? as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_forwarders() {
        let p = |s| Upstream::parse(s).unwrap();
        assert_eq!(
            p("9.9.9.9"),
            Upstream::from(SocketAddr::from(([9, 9, 9, 9], 53)))
        );
        assert_eq!(p("[::1]:5353").addr, "[::1]:5353".parse().unwrap());
        assert_eq!(p("::1").addr, "[::1]:53".parse().unwrap());

        let dot = p("tls://1.1.1.1#cloudflare-dns.com");
        assert_eq!(dot.addr, "1.1.1.1:853".parse().unwrap());
        assert_eq!(
            dot.protocol,
            Protocol::Tls {
                server_name: Some("cloudflare-dns.com".into())
            }
        );
        assert_eq!(dot.to_string(), "tls://1.1.1.1:853#cloudflare-dns.com");
        assert_eq!(p("tls://[2620:fe::fe]:8853").addr.port(), 8853);
        assert_eq!(p("tls://[2620:fe::fe]").addr.port(), 853);

        let doh = p("https://1.1.1.1#cloudflare-dns.com");
        assert_eq!(doh.addr, "1.1.1.1:443".parse().unwrap());
        assert_eq!(
            doh.protocol,
            Protocol::Https {
                server_name: Some("cloudflare-dns.com".into()),
                path: "/dns-query".into()
            }
        );
        let custom = p("https://[2606:4700::1111]:8443/resolve");
        assert_eq!(custom.addr.port(), 8443);
        assert!(
            matches!(custom.protocol, Protocol::Https { ref path, server_name: None } if path == "/resolve")
        );

        for bad in [
            "nope",
            "tls://dns.google",
            "https://cloudflare-dns.com/dns-query",
            "quic://1.1.1.1",
            "1.1.1.1#name",
            "tls://1.1.1.1#",
        ] {
            assert!(Upstream::parse(bad).is_err(), "{bad} accepted");
        }
    }
}
