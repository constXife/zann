//! Inputs, relevance ranking, and safe match evidence for a search of one unlocked native vault.
use chrono::{DateTime, Utc};
use std::{cmp::Reverse, collections::BTreeMap, fmt};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    item_policy::{ceremony_field_visible, field_label_key, field_masked, website_field},
    EncryptedPayload, FieldKind,
};

/// Relevance tier of an item match for a non-empty search query.
///
/// Ordered from highest priority (`ExactName`) to lowest (`SecondaryField`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum SearchMatchTier {
    /// Case-insensitive exact match of the item name.
    ExactName = 0,
    /// Case-insensitive prefix match at the start of the item name.
    NamePrefix = 1,
    /// Every alphanumeric query token matches the start of a word in the item name.
    NameWordStart = 2,
    /// Match outside name word starts (path, type, field labels, notes, or mixed fields).
    SecondaryField = 3,
}

impl SearchMatchTier {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::ExactName),
            1 => Some(Self::NamePrefix),
            2 => Some(Self::NameWordStart),
            3 => Some(Self::SecondaryField),
            _ => None,
        }
    }
}

/// Relevance rank of an item name for a search query.
///
/// Smaller values rank higher (appear earlier in search results).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ItemSearchRank {
    pub tier: SearchMatchTier,
    /// Character length of the item name for `NamePrefix` matches so shorter
    /// prefix matches appear first; `0` for all other tiers so tie-breaking
    /// proceeds directly to recency and item id.
    pub prefix_name_len: u32,
}

/// Complete strict total-order sort key for paginated search results.
///
/// Ordering (ascending = appears earlier):
/// 1. `rank.tier` ascending (`ExactName` -> `NamePrefix` -> `NameWordStart` -> `SecondaryField`)
/// 2. `rank.prefix_name_len` ascending (for `NamePrefix` only)
/// 3. `updated_at` descending
/// 4. `id` descending
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ItemSearchSortKey {
    pub rank: ItemSearchRank,
    pub updated_at: Reverse<DateTime<Utc>>,
    pub id: Reverse<Uuid>,
}

impl ItemSearchSortKey {
    #[must_use]
    pub const fn new(rank: ItemSearchRank, updated_at: DateTime<Utc>, id: Uuid) -> Self {
        Self {
            rank,
            updated_at: Reverse(updated_at),
            id: Reverse(id),
        }
    }

    #[must_use]
    pub fn encode_cursor(&self) -> String {
        format!(
            "r|{}|{}|{}|{}",
            self.rank.tier.as_u8(),
            self.rank.prefix_name_len,
            self.updated_at.0.to_rfc3339(),
            self.id.0,
        )
    }

    #[must_use]
    pub fn decode_cursor(cursor: &str) -> Option<Self> {
        let mut parts = cursor.split('|');
        if parts.next()? != "r" {
            return None;
        }
        let tier = SearchMatchTier::from_u8(parts.next()?.parse().ok()?)?;
        let prefix_name_len: u32 = parts.next()?.parse().ok()?;
        if tier != SearchMatchTier::NamePrefix && prefix_name_len != 0 {
            return None;
        }
        let ts_raw = parts.next()?;
        let id_raw = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        let updated_at = DateTime::parse_from_rfc3339(ts_raw)
            .ok()?
            .with_timezone(&Utc);
        let id = Uuid::parse_str(id_raw).ok()?;
        Some(Self::new(
            ItemSearchRank {
                tier,
                prefix_name_len,
            },
            updated_at,
            id,
        ))
    }
}

/// Prepared normalized search query for ranking candidate item names.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SearchRanker {
    normalized: String,
    tokens: Vec<String>,
}

impl fmt::Debug for SearchRanker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SearchRanker(<redacted>)")
    }
}

impl SearchRanker {
    #[must_use]
    pub fn new(raw: &str) -> Option<Self> {
        let normalized = normalize_text(raw);
        if normalized.is_empty() {
            return None;
        }
        let tokens = alphanumeric_tokens(&normalized)
            .map(str::to_owned)
            .collect();
        Some(Self { normalized, tokens })
    }

    #[must_use]
    pub fn rank_name(&self, name: &str) -> ItemSearchRank {
        let normalized_name = normalize_text(name);
        if normalized_name == self.normalized {
            return ItemSearchRank {
                tier: SearchMatchTier::ExactName,
                prefix_name_len: 0,
            };
        }
        if normalized_name.starts_with(&self.normalized) {
            let char_len = u32::try_from(name.trim().chars().count()).unwrap_or(u32::MAX);
            return ItemSearchRank {
                tier: SearchMatchTier::NamePrefix,
                prefix_name_len: char_len,
            };
        }
        if !self.tokens.is_empty()
            && self.tokens.iter().all(|query_token| {
                alphanumeric_tokens(&normalized_name)
                    .any(|name_token| name_token.starts_with(query_token.as_str()))
            })
        {
            return ItemSearchRank {
                tier: SearchMatchTier::NameWordStart,
                prefix_name_len: 0,
            };
        }
        ItemSearchRank {
            tier: SearchMatchTier::SecondaryField,
            prefix_name_len: 0,
        }
    }

    #[must_use]
    pub fn sort_key(&self, name: &str, updated_at: DateTime<Utc>, id: Uuid) -> ItemSearchSortKey {
        ItemSearchSortKey::new(self.rank_name(name), updated_at, id)
    }
}

fn normalize_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for word in input.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        for ch in word.chars() {
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
        }
    }
    out
}

fn alphanumeric_tokens(input: &str) -> impl Iterator<Item = &str> {
    input
        .split(|c: char| !c.is_alphanumeric())
        .filter(|token| !token.is_empty())
}

#[derive(Clone)]
pub struct VaultQuery {
    terms: Zeroizing<Vec<String>>,
    ranker: SearchRanker,
    // Field keys and their public, localized captions from the UI catalogue.
    labels: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub enum SearchMatch {
    Metadata,
    Fields(Vec<String>),
    Note,
}

impl fmt::Debug for SearchMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SearchMatch(<redacted>)")
    }
}

impl fmt::Debug for VaultQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultQuery(<redacted>)")
    }
}

impl VaultQuery {
    pub fn new(text: &str, labels: BTreeMap<String, String>) -> Option<Self> {
        let ranker = SearchRanker::new(text)?;
        let mut terms = Zeroizing::new(
            text.split_whitespace()
                .map(str::to_lowercase)
                .collect::<Vec<_>>(),
        );
        terms.sort_unstable();
        terms.dedup();
        (!terms.is_empty()).then_some(Self {
            terms,
            ranker,
            labels,
        })
    }

    #[must_use]
    pub fn rank_name(&self, name: &str) -> ItemSearchRank {
        self.ranker.rank_name(name)
    }

    #[must_use]
    pub fn sort_key(
        &self,
        name: &str,
        reason: &SearchMatch,
        updated_at: DateTime<Utc>,
        id: Uuid,
    ) -> ItemSearchSortKey {
        let rank = match reason {
            SearchMatch::Metadata => self.ranker.rank_name(name),
            SearchMatch::Fields(_) | SearchMatch::Note => ItemSearchRank {
                tier: SearchMatchTier::SecondaryField,
                prefix_name_len: 0,
            },
        };
        ItemSearchSortKey::new(rank, updated_at, id)
    }

    /// Literal FTS5 prefix terms for the existing title/path/type index.
    pub fn metadata_fts(&self) -> String {
        self.terms
            .iter()
            .map(|s| format!("\"{}\"*", s.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(" ")
    }

    pub fn payload_match(
        &self,
        title: &str,
        path: &str,
        type_id: &str,
        payload: &EncryptedPayload,
        website_host: impl Fn(&str) -> Option<String>,
    ) -> Option<SearchMatch> {
        if payload.type_id != type_id {
            return None;
        }
        let mut covered = vec![false; self.terms.len()];
        for value in [title, path, type_id] {
            let value = value.to_lowercase();
            for (found, term) in covered.iter_mut().zip(self.terms.iter()) {
                *found |= value
                    .split(|c: char| !c.is_alphanumeric())
                    .any(|word| word.starts_with(term));
            }
        }

        // Keep one deterministic label per term, even when a short query
        // matches hundreds of custom fields. Prefer exact, then shorter labels.
        let mut evidence = vec![None; self.terms.len()];
        for (key, field) in &payload.fields {
            if !ceremony_field_visible(type_id, key) {
                continue;
            }
            let Some(display_key) = field_label_key(type_id, field.kind, key) else {
                continue;
            };
            // Only the canonical host is eligible, including links marked Never.
            // Paths, queries, rule bodies and arbitrary URL fields stay private.
            let website =
                type_id == "login" && display_key == "url" && field.kind == FieldKind::Url;
            let host = if website && !field_masked(type_id, key, field) {
                website_host(&field.value)
            } else {
                None
            };
            let label = self
                .labels
                .get(display_key)
                .map_or(display_key, String::as_str)
                .to_lowercase();
            let entered = if website { display_key } else { key }.to_lowercase();
            for (index, term) in self.terms.iter().enumerate() {
                let candidate = if label.contains(term) {
                    (label != *term, label.len(), display_key)
                } else if entered.contains(term) {
                    (
                        entered != *term,
                        entered.len(),
                        if website { display_key } else { key.as_str() },
                    )
                } else if host.as_ref().is_some_and(|host| host.contains(term)) {
                    (true, label.len(), display_key)
                } else {
                    continue;
                };
                if evidence[index].is_none_or(|current| candidate < current) {
                    evidence[index] = Some(candidate);
                }
                covered[index] = true;
            }
        }
        if covered.iter().all(|found| *found) {
            let mut labels: Vec<_> = evidence
                .into_iter()
                .flatten()
                .map(|(_, _, key)| key.to_owned())
                .collect();
            labels.sort();
            labels.dedup();
            return (!labels.is_empty()).then_some(SearchMatch::Fields(labels));
        }

        // Outside the host projection above, only unmasked note values
        // can supply evidence. Never inspect rule text or payload.extra.
        for (key, field) in &payload.fields {
            if field.kind != FieldKind::Note
                || (type_id == "login" && website_field(key).is_some())
                || field_masked(type_id, key, field)
                || !ceremony_field_visible(&payload.type_id, key)
            {
                continue;
            }
            let note = Zeroizing::new(field.value.to_lowercase());
            for (found, term) in covered.iter_mut().zip(self.terms.iter()) {
                if !*found && note.contains(term) {
                    *found = true;
                }
            }
            if covered.iter().all(|x| *x) {
                return Some(SearchMatch::Note);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn schema_masked_card_values_are_not_searchable_as_notes() {
        let payload = EncryptedPayload::from_bytes(
            br#"{"v":1,"typeId":"card","fields":{"number":{"kind":"note","value":"hiddenmarker"},"notes":{"kind":"note","value":"publicmarker"}}}"#,
        ).expect("valid card payload");
        let find = |term| {
            VaultQuery::new(term, BTreeMap::new())
                .expect("nonempty search term")
                .payload_match("", "", "card", &payload, |_| None)
        };
        assert_eq!(find("hiddenmarker"), None);
        assert_eq!(find("publicmarker"), Some(SearchMatch::Note));
    }

    fn ts(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000 + secs, 0)
            .single()
            .expect("valid timestamp")
    }

    #[test]
    fn batt_prefix_orders_shorter_names_before_newer_longer_names() {
        let ranker = SearchRanker::new("batt").expect("ranker");
        let mut items = vec![
            ("battle.net друг марго", ts(40), Uuid::from_u128(4)),
            ("Battle.net Margo", ts(30), Uuid::from_u128(3)),
            ("Battle.net (2)", ts(20), Uuid::from_u128(2)),
            ("Battle.net", ts(10), Uuid::from_u128(1)),
        ];
        items.sort_by_key(|(name, updated_at, id)| ranker.sort_key(name, *updated_at, *id));
        let names: Vec<_> = items.into_iter().map(|(name, _, _)| name).collect();
        assert_eq!(
            names,
            vec![
                "Battle.net",
                "Battle.net (2)",
                "Battle.net Margo",
                "battle.net друг марго",
            ]
        );
    }

    #[test]
    fn full_priority_hierarchy_orders_all_tiers_and_tie_breakers() {
        let ranker = SearchRanker::new("Battle.net").expect("ranker");
        let mut items = vec![
            ("Other game", ts(100), Uuid::from_u128(10)),
            ("Account for Battle.net", ts(90), Uuid::from_u128(9)),
            ("My Battle.net", ts(80), Uuid::from_u128(8)),
            ("Battle.net Margo", ts(70), Uuid::from_u128(7)),
            ("Battle.net (2)", ts(50), Uuid::from_u128(5)),
            ("Battle.net (3)", ts(60), Uuid::from_u128(6)),
            ("battle.net", ts(10), Uuid::from_u128(1)),
        ];
        items.sort_by_key(|(name, updated_at, id)| ranker.sort_key(name, *updated_at, *id));
        let names: Vec<_> = items.into_iter().map(|(name, _, _)| name).collect();
        assert_eq!(
            names,
            vec![
                "battle.net",
                "Battle.net (3)",
                "Battle.net (2)",
                "Battle.net Margo",
                "Account for Battle.net",
                "My Battle.net",
                "Other game",
            ]
        );
    }

    #[test]
    fn unicode_cyrillic_and_cursor_validation() {
        let ranker = SearchRanker::new("Марго").expect("ranker");
        assert_eq!(ranker.rank_name("марго").tier, SearchMatchTier::ExactName);
        assert_eq!(
            ranker.rank_name("МАРГО почта"),
            ItemSearchRank {
                tier: SearchMatchTier::NamePrefix,
                prefix_name_len: 11,
            }
        );
        assert_eq!(
            ranker.rank_name("battle.net друг марго").tier,
            SearchMatchTier::NameWordStart
        );

        let key = ItemSearchSortKey::new(
            ItemSearchRank {
                tier: SearchMatchTier::NamePrefix,
                prefix_name_len: 14,
            },
            ts(42),
            Uuid::from_u128(99),
        );
        let encoded = key.encode_cursor();
        assert_eq!(ItemSearchSortKey::decode_cursor(&encoded), Some(key));

        let plain = format!("{}|{}", ts(42).to_rfc3339(), Uuid::from_u128(99));
        assert!(ItemSearchSortKey::decode_cursor(&plain).is_none());
        let bad_len = format!("r|0|10|{}|{}", ts(42).to_rfc3339(), Uuid::from_u128(99));
        assert!(ItemSearchSortKey::decode_cursor(&bad_len).is_none());
    }
}
