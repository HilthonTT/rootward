//! DNS over TCP and TLS: length-prefixed messages (RFC 1035 section 4.2.2,
//! RFC 7858), answered concurrently.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rootward_proto::header::HEADER_LEN;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use super::limits::{ConnectionSlots, Slot, accept};
use super::{ServerConfig, stopping};
use crate::handler::{Handler, Transport};

/// How long saying goodbye may take when closing a connection.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// Queries answered at once on one connection; more wait to be read.
const MAX_PIPELINED: usize = 32;

pub(super) async fn serve_tcp(
    listener: TcpListener,
    handler: Arc<Handler>,
    limit: Arc<ConnectionSlots>,
    idle: Duration,
    stop: watch::Receiver<bool>,
) {
    loop {
        let Some((stream, peer, permit)) = accept(&listener, &limit).await else {
            continue;
        };
        tokio::spawn(serve_connection(
            stream,
            peer,
            handler.clone(),
            idle,
            permit,
            Transport::Tcp,
            stop.clone(),
        ));
    }
}

pub(super) async fn serve_dot(
    listener: TcpListener,
    tls: TlsAcceptor,
    handler: Arc<Handler>,
    limit: Arc<ConnectionSlots>,
    config: ServerConfig,
    stop: watch::Receiver<bool>,
) {
    loop {
        let Some((stream, peer, permit)) = accept(&listener, &limit).await else {
            continue;
        };
        let tls = tls.clone();
        let handler = handler.clone();
        let config = config.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            match timeout(config.tls_handshake_timeout, tls.accept(stream)).await {
                Ok(Ok(stream)) => {
                    serve_connection(
                        stream,
                        peer,
                        handler,
                        config.tcp_idle_timeout,
                        permit,
                        Transport::Tls,
                        stop,
                    )
                    .await
                }
                _ => tracing::debug!(%peer, "TLS handshake failed"),
            }
        });
    }
}

/// Serves length-prefixed queries on one connection until it goes idle.
///
/// Queries are answered concurrently and each reply is sent as soon as it is
/// ready (RFC 7766 section 6.2.1.1), so a slow recursive lookup doesn't hold
/// up the answers behind it.
async fn serve_connection<S>(
    stream: S,
    peer: SocketAddr,
    handler: Arc<Handler>,
    idle: Duration,
    _slot: Slot,
    transport: Transport,
    mut stop: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    // Reading runs on its own task, so a message half read when a reply is
    // ready isn't lost.
    let (frames, mut incoming) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let read = tokio::spawn(async move {
        while let Some(frame) = read_frame(&mut reader, idle).await {
            if frames.send(frame).await.is_err() {
                return;
            }
        }
    });
    let mut answering = JoinSet::new();
    let mut reading = true;
    loop {
        tokio::select! {
            frame = incoming.recv(), if reading && answering.len() < MAX_PIPELINED => match frame {
                Some(data) => {
                    let handler = handler.clone();
                    answering.spawn(async move {
                        handler.handle_stream(&data, peer.ip(), transport).await
                    });
                }
                // The client went quiet or closed: finish what was asked.
                None => reading = false,
            },
            // Shutting down: answer what was asked, read nothing more.
            _ = stopping(&mut stop), if reading => {
                reading = false;
                read.abort();
            }
            Some(done) = answering.join_next() => {
                let Ok(replies) = done else { continue };
                if write_replies(&mut writer, replies, idle).await.is_err() {
                    break;
                }
            }
            else => break,
        }
    }
    read.abort();
    // Over TLS this tells the client that nothing was cut off.
    let _ = timeout(CLOSE_TIMEOUT, writer.shutdown()).await;
}

/// Reads one length-prefixed message, or `None` when the connection is
/// closed, idle for too long, or sends something too short to be DNS.
async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R, idle: Duration) -> Option<Vec<u8>> {
    let len = timeout(idle, reader.read_u16()).await.ok()?.ok()? as usize;
    if len < HEADER_LEN {
        return None;
    }
    let mut buf = vec![0u8; len];
    timeout(idle, reader.read_exact(&mut buf))
        .await
        .ok()?
        .ok()?;
    Some(buf)
}

async fn write_replies<W: AsyncWrite + Unpin>(
    writer: &mut W,
    replies: Vec<Vec<u8>>,
    idle: Duration,
) -> io::Result<()> {
    for resp in replies {
        let mut framed = Vec::with_capacity(resp.len() + 2);
        framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        framed.extend_from_slice(&resp);
        timeout(idle, writer.write_all(&framed))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    }
    // A TLS stream may still hold the end of a reply that the socket had no
    // room for; only a flush is sure to send it.
    timeout(idle, writer.flush())
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn long_replies_over_tls_arrive_whole() {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls_pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            )
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        // A connection that takes only 1 KiB until the client reads.
        let (near, far) = tokio::io::duplex(1024);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let (writer, reader) = tokio::join!(
            TlsAcceptor::from(Arc::new(server)).accept(near),
            connector.connect(name, far)
        );
        let (mut writer, mut reader) = (writer.unwrap(), reader.unwrap());
        // The writer stays open, as on a connection waiting for more queries.
        let write = async {
            let sent = write_replies(&mut writer, vec![vec![7; 9000]], Duration::from_secs(5));
            sent.await.unwrap();
            std::future::pending::<()>().await
        };
        let read = async {
            let mut buf = vec![0; 9002];
            reader.read_exact(&mut buf).await.unwrap();
        };
        tokio::select! {
            _ = write => unreachable!(),
            read = timeout(Duration::from_secs(3), read) => read.expect("the whole reply"),
        }
    }
}
