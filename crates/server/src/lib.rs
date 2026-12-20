//! The kitsunedns DNS server: authoritative zones, recursion via
//! [`kitsunedns_resolver`], and concurrent UDP/TCP transports.

pub mod acl;
pub mod authority;
pub mod doh;
mod doq;
pub mod handler;
pub mod manager;
pub mod metrics;
pub mod ratelimit;
pub mod signing;
pub mod tls;
pub mod transfer;
pub mod transport;

pub use acl::Acl;
pub use authority::{AuthAnswer, Zone, ZoneSet};
pub use handler::{Handler, Transport};
pub use manager::{ZoneConfig, ZoneManager, ZoneSource, load_zones};
pub use metrics::Metrics;
pub use ratelimit::{RateLimitConfig, RateLimiter};
pub use signing::SigningConfig;
pub use tls::CertStore;
pub use transport::{Server, ServerConfig};
