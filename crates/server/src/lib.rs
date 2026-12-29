//! The rootward DNS server: authoritative zones, recursion via
//! [`rootward_resolver`], and concurrent UDP/TCP transports.

pub mod acl;
pub mod authority;
mod denial_index;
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
pub use manager::{ZoneConfig, ZoneManager, ZoneSource, check_zones, load_zones};
pub use metrics::Metrics;
pub use ratelimit::{RateLimitConfig, RateLimiter};
pub use signing::SigningConfig;
pub use tls::CertStore;
pub use transport::{Server, ServerConfig};
