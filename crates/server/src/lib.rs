//! The rootward DNS server: authoritative zones, recursion via
//! [`rootward_resolver`], and concurrent UDP/TCP transports.

pub mod acl;
pub mod handler;
pub mod metrics;
pub mod ratelimit;
pub mod transport;
pub mod zone;

pub use acl::Acl;
pub use handler::{Handler, Transport};
pub use metrics::Metrics;
pub use ratelimit::{RateLimitConfig, RateLimiter};
pub use transport::tls::CertStore;
pub use transport::{Server, ServerConfig};
pub use zone::manager::{ZoneConfig, ZoneManager, ZoneSource, check_zones, load_zones};
pub use zone::signing::SigningConfig;
pub use zone::{AuthAnswer, Zone, ZoneSet};

// Where these modules were before they got folders.
pub use transport::{doh, tls};
pub use zone::{self as authority, manager, signing, transfer};
