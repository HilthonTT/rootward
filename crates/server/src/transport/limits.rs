//! Limits on connections, in total and per client.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// A limit as a semaphore permit count.
pub(super) fn permits(limit: usize) -> u32 {
    limit.clamp(1, Semaphore::MAX_PERMITS.min(u32::MAX as usize)) as u32
}

/// Connection limits: a total, and a share of it per client address, so
/// one client can't hold every connection.
pub(crate) struct ConnectionSlots {
    total: Arc<Semaphore>,
    per_client: std::sync::Mutex<std::collections::HashMap<IpAddr, usize>>,
    max_per_client: usize,
}

/// One open connection's place within the limits, given back when dropped.
pub(crate) struct Slot {
    _permit: OwnedSemaphorePermit,
    slots: Arc<ConnectionSlots>,
    client: IpAddr,
}

impl ConnectionSlots {
    pub(super) fn new(total: Arc<Semaphore>, max_per_client: usize) -> Arc<ConnectionSlots> {
        Arc::new(ConnectionSlots {
            total,
            per_client: Default::default(),
            max_per_client: max_per_client.max(1),
        })
    }

    /// A slot for a new connection from `client`, if both limits allow one.
    pub(crate) fn take(self: &Arc<Self>, client: IpAddr) -> Option<Slot> {
        // Peers on a dual-stack socket show up as IPv4-mapped addresses.
        let client = client.to_canonical();
        let mut per_client = self.per_client.lock().unwrap_or_else(|e| e.into_inner());
        let open = per_client.get(&client).copied().unwrap_or(0);
        if open >= self.max_per_client {
            tracing::warn!(%client, "per-client connection limit reached, closing connection");
            return None;
        }
        let Ok(permit) = self.total.clone().try_acquire_owned() else {
            tracing::warn!(%client, "connection limit reached, closing connection");
            return None;
        };
        // Only now, so that refused clients leave no entry behind.
        per_client.insert(client, open + 1);
        Some(Slot {
            _permit: permit,
            slots: self.clone(),
            client,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut per_client = self
            .slots
            .per_client
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(open) = per_client.get_mut(&self.client) {
            *open -= 1;
            if *open == 0 {
                per_client.remove(&self.client);
            }
        }
    }
}

/// Accepts a TCP connection within the connection limits.
pub(super) async fn accept(
    listener: &TcpListener,
    limit: &Arc<ConnectionSlots>,
) -> Option<(TcpStream, SocketAddr, Slot)> {
    let (stream, peer) = match listener.accept().await {
        Ok(x) => x,
        Err(e) => {
            tracing::warn!(error = %e, "accept failed");
            tokio::time::sleep(Duration::from_millis(50)).await;
            return None;
        }
    };
    let slot = limit.take(peer.ip())?;
    Some((stream, peer, slot))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn refused_connections_leave_no_trace() {
        let slots = ConnectionSlots::new(Arc::new(Semaphore::new(1)), 8);
        let ip = |n: u8| IpAddr::from([192, 0, 2, n]);
        let held = slots.take(ip(1)).unwrap();
        for n in 2..10 {
            assert!(slots.take(ip(n)).is_none());
        }
        assert_eq!(slots.per_client.lock().unwrap().len(), 1);
        drop(held);
        assert!(slots.per_client.lock().unwrap().is_empty());
        assert!(slots.take(ip(2)).is_some());
    }
}
