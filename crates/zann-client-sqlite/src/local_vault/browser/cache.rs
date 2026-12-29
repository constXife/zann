//! Session-local matching only. Keep only browser-visible metadata and matching rules.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use zann_autofill::{LoginIndex, LoginSites};
use zann_db::local::{KeyWrapType, LocalItem};
use zann_db::services::BrowserLoginPage;
use zeroize::Zeroizing;

// Only compiled pattern engines are evictable. Charge both engine budgets.
const MAX_WEIGHT: usize = 32 * 1024 * 1024;

type KeyRevision = (zann_core::VaultKind, KeyWrapType, String);

#[derive(Default)]
pub(in crate::local_vault) struct MatcherCache {
    pub(super) revision: Revision,
    pub(super) scope: Option<(BrowserScope, KeyRevision, Uuid)>,
    pub(in crate::local_vault) watch: Option<Arc<zann_db::SqliteChangeWatch>>,
    pub(super) pending_changes: bool,
    pub(super) index: LoginIndex<Uuid>,
    pub(in crate::local_vault) checkpoint: i64,
    pub(in crate::local_vault) build_error: Option<LocalError>,
    pub(super) coverage: Coverage,
    entries: BTreeMap<Uuid, Entry>,
    recency: BTreeSet<(u64, Uuid)>,
    clock: u64,
    weight: usize,
    #[cfg(test)]
    opens: usize,
}

/// Resetting the cache (including on lock) also invalidates every subscriber.
/// Only the browser adapter owns a strong reference to each notification.
pub(super) struct Revision {
    pub id: String,
    pub observers: Vec<std::sync::Weak<LoginInvalidation>>,
}
impl Default for Revision {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4().simple().to_string(),
            observers: Vec::new(),
        }
    }
}
impl Drop for Revision {
    fn drop(&mut self) {
        for observer in self.observers.iter().filter_map(std::sync::Weak::upgrade) {
            observer();
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(super) enum Coverage {
    #[default]
    Empty,
    Building {
        through: Option<Uuid>,
    },
    Complete,
}

impl Coverage {
    pub(super) fn after_page(
        through: Option<Uuid>,
        rows: &[LocalItem],
        next: Option<Uuid>,
    ) -> Self {
        match next {
            Some(id) => Self::Building { through: Some(id) },
            None if through.is_none() && rows.is_empty() => Self::Empty,
            None => Self::Complete,
        }
    }
}

struct Entry {
    digest: String,
    title: Zeroizing<String>,
    username: Result<Option<Zeroizing<String>>, ()>,
    matcher: Option<Arc<LoginMatcher>>,
    sites: Option<LoginSites>,
    used: u64,
}

impl MatcherCache {
    pub(super) fn bind(&mut self, scope: &BrowserScope, page: &BrowserLoginPage<'_>) {
        let revision = page.key_revision();
        let head = page.revision;
        if !self
            .scope
            .as_ref()
            .is_some_and(|(s, k, epoch)| s == scope && k == &revision && *epoch == head.epoch)
            || self.checkpoint < head.oldest - 1
            || self.checkpoint > head.seq
            // After the first import every login is new. Scan in item order
            // instead of replaying the entire import before returning a match.
            || (matches!(self.coverage, Coverage::Empty) && self.checkpoint != head.seq)
        {
            // Never use partial coverage after a key/epoch change or a journal gap.
            *self = Self {
                scope: Some((scope.clone(), revision, head.epoch)),
                checkpoint: head.seq,
                coverage: Coverage::Building { through: None },
                ..Self::default()
            };
        }
    }

    pub(super) fn remove(&mut self, id: Uuid) {
        self.index.remove(id);
        if let Some(entry) = self.entries.remove(&id) {
            if let Some(matcher) = entry.matcher {
                self.weight -= matcher.regex_cache_weight();
                self.recency.remove(&(entry.used, id));
            }
        }
    }

    pub(super) fn open(
        &mut self,
        page: &BrowserLoginPage<'_>,
        row: &LocalItem,
    ) -> LocalResult<EncryptedPayload> {
        #[cfg(test)]
        {
            self.opens += 1;
        }
        page.open(row).map_err(policy)
    }

    pub(super) fn index_row(
        &mut self,
        page: &BrowserLoginPage<'_>,
        row: &LocalItem,
    ) -> LocalResult<()> {
        let digest = zann_crypto::vault_crypto::payload_checksum(&row.payload_enc);
        if let Some(entry) = self.entries.get_mut(&row.id) {
            if entry.digest == digest {
                entry.title = Zeroizing::new(row.name.clone());
                return Ok(());
            }
        }
        self.remove(row.id);
        let payload = self.open(page, row)?;
        if !payload
            .fields
            .get("url")
            .is_some_and(|field| field.kind == zann_core::FieldKind::Url && !field.value.is_empty())
        {
            return Ok(());
        }
        let sites = LoginSites::from_payload(&payload).map_err(policy)?;
        let (matcher, sites) = if sites.has_patterns() {
            (sites.compile().map_err(policy)?, Some(sites))
        } else {
            (sites.into_matcher().map_err(policy)?, None)
        };
        self.index.replace(row.id, &matcher);
        let username = public_username(&payload)
            .map(|user| {
                (user.len() <= zann_core::BROWSER_MAX_USERNAME_BYTES)
                    .then(|| Zeroizing::new(user.to_owned()))
                    .ok_or(())
            })
            .transpose();
        self.entries.insert(
            row.id,
            Entry {
                digest,
                title: Zeroizing::new(row.name.clone()),
                username,
                sites,
                matcher: None,
                used: 0,
            },
        );
        self.retain_matcher(row.id, Arc::new(matcher));
        Ok(())
    }

    fn retain_matcher(&mut self, id: Uuid, matcher: Arc<LoginMatcher>) {
        let weight = matcher.regex_cache_weight();
        if weight > 0 {
            while self.weight + weight > MAX_WEIGHT {
                let Some((_, oldest)) = self.recency.pop_first() else {
                    return;
                };
                let entry = self.entries.get_mut(&oldest).expect("indexed regex");
                self.weight -= entry
                    .matcher
                    .take()
                    .expect("compiled regex")
                    .regex_cache_weight();
            }
            self.clock += 1;
            self.weight += weight;
            self.recency.insert((self.clock, id));
        }
        let entry = self.entries.get_mut(&id).expect("indexed login");
        entry.used = self.clock;
        entry.matcher = Some(matcher);
    }

    pub(super) fn matcher(&mut self, id: Uuid) -> LocalResult<Arc<LoginMatcher>> {
        let entry = self
            .entries
            .get_mut(&id)
            .ok_or_else(|| LocalError::InvalidArgument("browser index out of date".into()))?;
        if let Some(matcher) = &entry.matcher {
            if entry.sites.is_some() {
                self.recency.remove(&(entry.used, id));
                self.clock += 1;
                entry.used = self.clock;
                self.recency.insert((entry.used, id));
            }
            return Ok(matcher.clone());
        }
        let sites = entry
            .sites
            .as_ref()
            .expect("only regex engines are evicted");
        let matcher = Arc::new(sites.compile().map_err(policy)?);
        self.retain_matcher(id, matcher.clone());
        Ok(matcher)
    }

    pub(super) fn match_item(
        &mut self,
        id: Uuid,
        frame: &SiteUrl,
    ) -> LocalResult<Option<BrowserMatch>> {
        let matcher = self.matcher(id)?;
        let Some((match_quality, saved_host)) = matcher.best_match(frame) else {
            return Ok(None);
        };
        let entry = &self.entries[&id];
        let username = entry
            .username
            .as_ref()
            .map_err(|_| LocalError::InvalidArgument("browser username size bound".into()))?;
        Ok(Some(BrowserMatch {
            item_id: id.to_string(),
            title: entry.title.to_string(),
            username: username.as_ref().map(|user| user.to_string()),
            saved_host: saved_host.to_owned(),
            match_quality,
        }))
    }

    /// Called only after authenticating the current row with the current key.
    pub(super) fn fill_matcher(
        &mut self,
        row: &LocalItem,
        payload: &EncryptedPayload,
    ) -> LocalResult<Arc<LoginMatcher>> {
        if self.entries.get(&row.id).is_some_and(|entry| {
            entry.digest == zann_crypto::vault_crypto::payload_checksum(&row.payload_enc)
        }) {
            return self.matcher(row.id);
        }
        Ok(Arc::new(
            LoginMatcher::from_payload(payload).map_err(policy)?,
        ))
    }
}

#[cfg(test)]
mod tests;
