//! DNS wire protocol and DNSSEC primitives for kitsunedns.
//!
//! Names are kept in normalized presentation form throughout (see [`name`]).

pub mod dnssec;
pub mod error;
pub mod header;
pub mod message;
pub mod name;
pub mod rdata;
pub mod record;
pub mod time;
pub mod types;
pub mod wire;
pub mod zonefile;

pub use error::{Error, Result};
pub use header::Header;
pub use message::{Edns, ExtendedError, Message, Question};
pub use rdata::RData;
pub use record::Record;
pub use types::{Rcode, RecordType};
