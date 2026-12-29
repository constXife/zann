//! Native selection leases for the shared browser wire model.
pub use crate::browser_ipc::{
    BrowserContext, BrowserMatch, BrowserScope, CapturedLogin, LinkOutcome, PasskeyMatches,
    PasskeyRequest, PasskeyResponse, WebsiteSignIn,
};
pub use zann_core::BROWSER_PAGE_LIMIT;
pub use zann_passkey as passkey_engine;

#[derive(Clone)]
pub struct BrowserCursor {
    /// None while catching up on committed changes before the first result.
    pub after_id: Option<String>,
    pub scope: BrowserScope,
}

pub enum BrowserLookup {
    Index(Option<BrowserCursor>),
    Rows {
        scope: BrowserScope,
        ids: Vec<String>,
    },
}

/// A nonblocking, one-shot signal. Implementations must never reenter the vault.
pub type LoginInvalidation = dyn Fn() + Send + Sync;

pub struct BrowserMatches {
    pub revision: String,
    pub keys: Vec<crate::browser_ipc::MatchKey>,
    pub items: Vec<BrowserMatch>,
    pub scope: BrowserScope,
    pub next_cursor: Option<BrowserCursor>,
}

/// Snapshot retained only by the native channel, never serialized to Chromium.
pub struct LinkTarget {
    pub id: String,
    pub path: String,
    pub version: i64,
    pub checksum: String,
}

pub struct LinkTargets {
    pub scope: BrowserScope,
    pub origin: String,
    pub choices: Vec<LinkTarget>,
    pub more: bool,
}
