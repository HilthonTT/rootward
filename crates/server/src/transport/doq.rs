//! DNS over QUIC (RFC 9250): one query per bidirectional stream, each
//! message prefixed with its 2-byte length, message ID 0.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use quinn::{Connection, ReadToEndError, RecvStream, SendStream, VarInt};
use rootward_proto::header::HEADER_LEN;
use rootward_proto::message::MAX_MESSAGE_LEN;
use tokio::sync::watch;
use tokio::task::JoinSet;

use super::limits::ConnectionSlots;
use super::stopping;
use crate::handler::{Handler, Transport};

/// RFC 9250 section 4.3 error codes.
const DOQ_NO_ERROR: u32 = 0x0;
const DOQ_PROTOCOL_ERROR: u32 = 0x2;

pub(crate) fn server_config(
    tls: Arc<rustls::ServerConfig>,
    idle: Duration,
) -> Result<quinn::ServerConfig, String> {
    let crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|e| e.to_string())?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(100))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .max_idle_timeout(Some(idle.try_into().map_err(|e| format!("{e}"))?));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

pub(crate) async fn serve(
    endpoint: quinn::Endpoint,
    handler: Arc<Handler>,
    limit: Arc<ConnectionSlots>,
    stop: watch::Receiver<bool>,
) {
    while let Some(incoming) = endpoint.accept().await {
        // A first packet's source address may be forged. Have the client prove
        // that it receives packets there (RFC 9000 section 8.1.2) before it
        // gets a connection slot, or a few forged packets a second could use
        // up all of them, or all those of another client.
        if !incoming.remote_address_validated() {
            if incoming.may_retry() {
                let _ = incoming.retry();
            } else {
                incoming.refuse();
            }
            continue;
        }
        let Some(permit) = limit.take(incoming.remote_address().ip()) else {
            incoming.refuse();
            continue;
        };
        let handler = handler.clone();
        let mut stop = stop.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let conn = match incoming.await {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!(error = %e, "QUIC handshake failed");
                    return;
                }
            };
            let client = conn.remote_address().ip();
            let mut streams = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = conn.accept_bi() => {
                        let Ok((send, recv)) = accepted else { break };
                        streams.spawn(serve_stream(
                            conn.clone(),
                            send,
                            recv,
                            handler.clone(),
                            client,
                        ));
                    }
                    // Finished streams needn't be kept.
                    Some(_) = streams.join_next() => {}
                    // Shutting down: answer the open streams, then close.
                    _ = stopping(&mut stop) => {
                        while streams.join_next().await.is_some() {}
                        conn.close(VarInt::from_u32(DOQ_NO_ERROR), b"shutting down");
                        break;
                    }
                }
            }
        });
    }
}

async fn serve_stream(
    conn: Connection,
    mut send: SendStream,
    mut recv: RecvStream,
    handler: Arc<Handler>,
    client: IpAddr,
) {
    let data = match recv.read_to_end(MAX_MESSAGE_LEN + 2).await {
        Ok(data) => data,
        Err(ReadToEndError::TooLong) => {
            conn.close(VarInt::from_u32(DOQ_PROTOCOL_ERROR), b"bad stream");
            return;
        }
        // The client cancelled this query (RFC 9250 section 4.3.1); its other
        // queries go on.
        Err(ReadToEndError::Read(_)) => return,
    };
    let well_formed = data.len() >= 2 + HEADER_LEN
        && u16::from_be_bytes([data[0], data[1]]) as usize == data.len() - 2;
    // The message ID must be 0 (RFC 9250 section 4.2.1).
    if !well_formed || data[2..4] != [0, 0] {
        conn.close(VarInt::from_u32(DOQ_PROTOCOL_ERROR), b"protocol error");
        return;
    }
    for resp in handler
        .handle_stream(&data[2..], client, Transport::Quic)
        .await
    {
        let mut framed = (resp.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&resp);
        if send.write_all(&framed).await.is_err() {
            return;
        }
    }
    let _ = send.finish();
}
