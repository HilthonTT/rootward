//! The UDP listener.

use std::sync::Arc;

use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use rootward_proto::header::HEADER_LEN;
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

use crate::handler::{Handler, Transport};

/// Serves UDP queries.
///
/// Replies leave from the address each query was sent to. On a socket bound
/// to a wildcard address (`0.0.0.0`, `[::]`) of a host with several
/// addresses, the kernel would otherwise pick the source address by route,
/// and clients drop replies from an address they didn't ask.
pub(super) async fn serve_udp(
    socket: Arc<UdpSocket>,
    state: Arc<UdpSocketState>,
    handler: Arc<Handler>,
    limit: Arc<Semaphore>,
) {
    // With receive offload (GRO), one read can return several datagrams
    // from the same client, laid end to end.
    let mut buf = vec![0u8; 65_535 * state.gro_segments().max(1)];
    loop {
        let mut meta = [RecvMeta::default()];
        let received = socket
            .async_io(Interest::READABLE, || {
                let mut bufs = [std::io::IoSliceMut::new(&mut buf)];
                state.recv((&*socket).into(), &mut bufs, &mut meta)
            })
            .await;
        if let Err(e) = received {
            // e.g. ICMP port unreachable surfacing on some platforms.
            tracing::debug!(error = %e, "UDP receive error");
            continue;
        }
        let [meta] = meta;
        let stride = if meta.stride == 0 {
            meta.len
        } else {
            meta.stride
        };
        for datagram in buf[..meta.len].chunks(stride.max(1)) {
            if datagram.len() < HEADER_LEN {
                continue;
            }
            let peer = meta.addr;
            let Ok(permit) = limit.clone().try_acquire_owned() else {
                tracing::warn!(%peer, "query limit reached, dropping UDP query");
                continue;
            };
            let data = datagram.to_vec();
            let (socket, state, handler) = (socket.clone(), state.clone(), handler.clone());
            let local = meta.dst_ip;
            tokio::spawn(async move {
                let _permit = permit;
                let Some(resp) = handler.handle(&data, peer.ip(), Transport::Udp).await else {
                    return;
                };
                let transmit = Transmit {
                    destination: peer,
                    ecn: None,
                    contents: &resp,
                    segment_size: None,
                    src_ip: local,
                };
                let sent = socket
                    .async_io(Interest::WRITABLE, || {
                        state.try_send((&*socket).into(), &transmit)
                    })
                    .await;
                if let Err(e) = sent {
                    tracing::debug!(%peer, error = %e, "UDP send failed");
                }
            });
        }
    }
}
