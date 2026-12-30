//! Local list projections. A search streams one vault from a single SQLite
//! snapshot, keeping a bounded top-K heap for relevance-ranked pagination and
//! exact counts across all matches.
use std::cmp::Ordering;
use std::collections::BinaryHeap;

use chrono::{DateTime, Utc};
use futures_util::TryStreamExt;
use sqlx_core::{from_row::FromRow, row::Row};
use uuid::Uuid;
use zann_core::{
    item_subtitle,
    vault_search::{ItemSearchSortKey, SearchMatch, VaultQuery},
    EncryptedPayload, ItemCounts, ItemListParams, ItemPreview, ItemPreviewPage, ServiceError,
    ServiceResult,
};

use super::{LocalServices, VaultPayloadKeys};
use crate::local::{LocalItem, LocalItemRepo};

type Cursor = (DateTime<Utc>, Uuid);

fn parse_cursor(cursor: &str) -> Option<Cursor> {
    let (ts, id) = cursor.split_once('|')?;
    Some((
        DateTime::parse_from_rfc3339(ts).ok()?.with_timezone(&Utc),
        Uuid::parse_str(id).ok()?,
    ))
}

fn list_error(err: sqlx_core::Error) -> ServiceError {
    ServiceError::new("item_list_failed", err.to_string())
}

#[derive(Default)]
struct ListPage {
    items: Vec<ItemPreview>,
    hosts: Vec<Option<String>>,
    counts: ItemCounts,
    next_cursor: Option<String>,
}

struct RankedEntry {
    key: ItemSearchSortKey,
    preview: ItemPreview,
    host: Option<String>,
}

impl PartialEq for RankedEntry {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl Eq for RankedEntry {}

impl PartialOrd for RankedEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for RankedEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key.cmp(&other.key)
    }
}

fn build_preview(
    item: LocalItem,
    payload: Option<&EncryptedPayload>,
    reason: Option<SearchMatch>,
) -> (ItemPreview, Option<String>) {
    let subtitle = match reason {
        None | Some(SearchMatch::Metadata) => payload.and_then(|p| item_subtitle(&item.type_id, p)),
        Some(SearchMatch::Fields(_) | SearchMatch::Note) => None,
    };
    let host = payload
        .and_then(|p| zann_autofill::LoginMatcher::login_site(p).ok())
        .map(|url| url.host().to_owned());
    let card_network = payload.and_then(|p| zann_core::item_card_network(&item.type_id, p));
    let preview = ItemPreview {
        id: item.id,
        vault_id: item.vault_id,
        path: item.path,
        name: item.name,
        type_id: item.type_id,
        subtitle,
        search_match: reason,
        custom_icon: payload.and_then(zann_core::ItemIcon::from_payload),
        favicon_rgba: None,
        card_network,
        sync_status: item.sync_status,
        updated_at: item.updated_at,
        deleted_at: item.deleted_at,
    };
    (preview, host)
}

impl ListPage {
    fn push(
        &mut self,
        item: LocalItem,
        payload: Option<&EncryptedPayload>,
        reason: Option<SearchMatch>,
    ) {
        let (preview, host) = build_preview(item, payload, reason);
        self.hosts.push(host);
        self.items.push(preview);
    }
}

impl LocalServices<'_> {
    pub(super) async fn list_page(
        &self,
        storage: Uuid,
        vault: Uuid,
        params: ItemListParams,
    ) -> ServiceResult<ItemPreviewPage> {
        let limit = params.limit.unwrap_or(200).clamp(1, 1000) as usize;
        let (search_cursor, browse_cursor) =
            match (params.query.is_some(), params.cursor.as_deref()) {
                (true, Some(cursor)) => (
                    Some(
                        ItemSearchSortKey::decode_cursor(cursor)
                            .ok_or_else(|| ServiceError::new("invalid_cursor", "invalid cursor"))?,
                    ),
                    None,
                ),
                (false, Some(cursor)) => (
                    None,
                    Some(
                        parse_cursor(cursor)
                            .ok_or_else(|| ServiceError::new("invalid_cursor", "invalid cursor"))?,
                    ),
                ),
                (_, None) => (None, None),
            };
        let keys = self.vault_payload_keys(storage, vault).await?;
        let mut page = if let Some(query) = params.query {
            self.search_page(
                &keys,
                &query,
                params.updated,
                params.include_deleted,
                limit,
                search_cursor,
            )
            .await?
        } else {
            let repo = LocalItemRepo::new(self.pool);
            let mut page = ListPage {
                counts: repo
                    .list_counts(storage, vault, params.updated)
                    .await
                    .map_err(list_error)?,
                ..ListPage::default()
            };
            let items = repo
                .list_by_vault_paged(
                    storage,
                    vault,
                    params.updated,
                    params.include_deleted,
                    limit as i64 + 1,
                    browse_cursor,
                )
                .await
                .map_err(list_error)?;
            let has_more = items.len() > limit;
            for item in items.into_iter().take(limit) {
                // A damaged payload remains browsable by its public metadata.
                let payload = self.open_payload(&keys, item.id, &item.payload_enc).ok();
                page.push(item, payload.as_ref(), None);
            }
            page.next_cursor = page
                .items
                .last()
                .filter(|_| has_more)
                .map(|item| format!("{}|{}", item.updated_at.to_rfc3339(), item.id));
            page
        };
        let icons = self
            .read_site_icons(
                storage,
                vault,
                &keys.primary,
                page.hosts.iter().flatten().map(String::as_str),
            )
            .await
            .map_err(|err| ServiceError::new("site_icon_read", err.to_string()))?;
        for (item, host) in page.items.iter_mut().zip(page.hosts) {
            item.favicon_rgba = host.and_then(|h| icons.get(&h).cloned());
        }
        Ok(ItemPreviewPage {
            items: page.items,
            next_cursor: page.next_cursor,
            total_count: page.counts.all
                + if params.include_deleted {
                    page.counts.trash
                } else {
                    0
                },
            counts: page.counts,
        })
    }

    async fn search_page(
        &self,
        keys: &VaultPayloadKeys,
        query: &VaultQuery,
        updated: Option<zann_core::UpdatedRange>,
        include_deleted: bool,
        limit: usize,
        cursor: Option<ItemSearchSortKey>,
    ) -> ServiceResult<ListPage> {
        let mut select = sqlx_core::query_builder::QueryBuilder::new(
            "SELECT i.*, EXISTS (SELECT 1 FROM items_cache_fts WHERE rowid = i.rowid AND items_cache_fts MATCH ",
        );
        select
            .push_bind(query.metadata_fts())
            .push(") AS metadata_hit");
        let mut scoped =
            LocalItemRepo::scoped_list(select, keys.vault.storage_id, keys.vault.id, updated);
        LocalItemRepo::order_list(&mut scoped);
        let mut rows = scoped.build().fetch(self.pool);
        let keep = limit.saturating_add(1);
        let mut top: BinaryHeap<RankedEntry> = BinaryHeap::with_capacity(keep);
        let mut counts = ItemCounts::default();
        while let Some(row) = rows.try_next().await.map_err(list_error)? {
            let item = LocalItem::from_row(&row).map_err(list_error)?;
            let payload = self.open_payload(keys, item.id, &item.payload_enc).ok();
            let reason = if row.try_get::<bool, _>("metadata_hit").map_err(list_error)? {
                SearchMatch::Metadata
            } else if let Some(reason) = payload.as_ref().and_then(|payload| {
                query.payload_match(&item.name, &item.path, &item.type_id, payload, |value| {
                    zann_autofill::SiteUrl::parse(value)
                        .ok()
                        .map(|url| url.host().to_owned())
                })
            }) {
                reason
            } else {
                continue;
            };
            if item.deleted_at.is_some() {
                counts.trash += 1;
                if !include_deleted {
                    continue;
                }
            } else {
                counts.all += 1;
                *counts.by_type.entry(item.type_id.clone()).or_default() += 1;
            }
            let key = query.sort_key(&item.name, &reason, item.updated_at, item.id);
            if cursor.is_some_and(|after| key <= after) {
                continue;
            }
            if top.len() < keep {
                let (preview, host) = build_preview(item, payload.as_ref(), Some(reason));
                top.push(RankedEntry { key, preview, host });
            } else if top.peek().is_some_and(|worst| key < worst.key) {
                top.pop();
                let (preview, host) = build_preview(item, payload.as_ref(), Some(reason));
                top.push(RankedEntry { key, preview, host });
            }
        }
        let mut ranked = top.into_sorted_vec();
        let has_more = ranked.len() > limit;
        if has_more {
            ranked.truncate(limit);
        }
        let next_cursor = if has_more {
            ranked.last().map(|entry| entry.key.encode_cursor())
        } else {
            None
        };
        let mut items = Vec::with_capacity(ranked.len());
        let mut hosts = Vec::with_capacity(ranked.len());
        for entry in ranked {
            items.push(entry.preview);
            hosts.push(entry.host);
        }
        Ok(ListPage {
            items,
            hosts,
            counts,
            next_cursor,
        })
    }
}
