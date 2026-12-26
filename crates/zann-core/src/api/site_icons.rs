//! Account-private assets exchanged independently of credential revisions.
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{VaultEncryptionType, SITE_ICON_RGBA_BYTES};

pub const PAGE_LIMIT: usize = 32;
pub const MAX_BODY_BYTES: usize = 256 * 1024;
pub const MAX_ICONS_PER_VAULT: i64 = 16_384;
pub const MAX_HOST_BYTES: usize = 253;
pub const MAX_SEALED_BYTES: usize = SITE_ICON_RGBA_BYTES + MAX_HOST_BYTES + 128;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SiteIconExchange {
    pub vault_id: Uuid,
    pub encryption_type: VaultEncryptionType,
    pub after: i64,
    pub upload: Vec<SiteIconPacket>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SiteIconPage {
    pub icons: Vec<SequencedSiteIcon>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SequencedSiteIcon {
    pub seq: i64,
    pub icon: SiteIconPacket,
}

pub type SiteIconRasters = std::collections::BTreeMap<String, Vec<u8>>;

/// Local persistence input for the account-authorized exchange.
pub struct SiteIconBatch {
    pub after: i64,
    pub upload: SiteIconRasters,
}

pub struct SiteIconCommit {
    pub after: i64,
    pub next: i64,
    pub uploaded_hosts: Vec<String>,
    pub downloaded: SiteIconRasters,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SiteIconPacket {
    Personal { tag: String, sealed: Vec<u8> },
    Shared { host: String, rgba: Vec<u8> },
}

pub fn valid_tag(tag: &str) -> bool {
    tag.len() == 64
        && tag
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Fixed raster bytes followed by its UTF-8 host. The caller validates the
/// canonical host before using it as an authority or encryption index.
pub fn pack(host: &str, rgba: &[u8]) -> Vec<u8> {
    [rgba, host.as_bytes()].concat()
}

pub fn unpack(bytes: &[u8]) -> Option<(&str, &[u8])> {
    let (rgba, host) = bytes.split_at_checked(SITE_ICON_RGBA_BYTES)?;
    if host.is_empty() || host.len() > MAX_HOST_BYTES {
        return None;
    }
    Some((std::str::from_utf8(host).ok()?, rgba))
}
