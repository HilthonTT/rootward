//! What one client request may spend and what it has learned.

use rootward_proto::{ExtendedError, RecordType};

/// Signature checks per client request. Checking is slow, and a hostile
/// zone can send any number of keys and signatures that all have to be tried
/// against each other (KeyTrap, CVE-2023-50387). Ordinary requests need one
/// or two per zone and record set.
const MAX_SIGNATURE_CHECKS: u32 = 200;

/// Per-request bookkeeping shared by every nested lookup.
#[derive(Default)]
pub(crate) struct Ctx {
    pub(super) queries: u32,
    /// A background refresh: this question skips the cache once.
    pub(super) refresh: Option<(String, RecordType)>,
    /// This request ran into its own query budget or nesting limit, so a
    /// validation failure says nothing about the zone and isn't cached.
    pub(crate) exhausted: bool,
    /// Signatures checked so far.
    pub(super) signature_checks: u32,
    /// The first DNSSEC failure seen, reported as an Extended DNS Error.
    pub(super) bogus_reason: Option<ExtendedError>,
}

impl Ctx {
    /// Accounts for checking one more signature. False when this request
    /// has checked as many as it may, which makes what's left bogus.
    pub(crate) fn may_check_signature(&mut self) -> bool {
        if self.signature_checks >= MAX_SIGNATURE_CHECKS {
            self.exhausted = true;
            return false;
        }
        self.signature_checks += 1;
        true
    }

    /// Records why validation failed, unless an earlier failure (usually
    /// the root cause) is already recorded.
    pub(crate) fn bogus(&mut self, code: u16, text: impl Into<String>) {
        if self.bogus_reason.is_none() {
            self.bogus_reason = Some(ExtendedError::new(code, text));
        }
    }
}
