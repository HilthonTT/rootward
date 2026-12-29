//! Opening listening sockets.

use std::io;
use std::net::SocketAddr;

use socket2::{Domain, Socket, Type};
use tokio::net::TcpListener;

/// Whether `addr` is `[::]` and `listen` has an IPv4 address on the same port.
/// An IPv6 wildcard socket normally takes IPv4 traffic too, so the two only
/// fit side by side when the IPv6 one is limited to IPv6.
pub(super) fn shares_port(addr: SocketAddr, listen: &[SocketAddr]) -> bool {
    addr.is_ipv6()
        && addr.ip().is_unspecified()
        && listen
            .iter()
            .any(|a| a.is_ipv4() && a.port() == addr.port())
}

/// Binds a non-blocking socket.
pub(super) fn bind_socket(addr: SocketAddr, kind: Type, v6only: bool) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), kind, None)?;
    if v6only {
        socket.set_only_v6(true)?;
    }
    #[cfg(unix)]
    if kind == Type::STREAM {
        // As TcpListener::bind does, so a restart can bind at once.
        socket.set_reuse_address(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

pub(super) fn listen_tcp(addr: SocketAddr, v6only: bool) -> io::Result<TcpListener> {
    let socket = bind_socket(addr, Type::STREAM, v6only)?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}
