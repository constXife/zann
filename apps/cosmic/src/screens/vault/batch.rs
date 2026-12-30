//! Multi-selection holds the revisions the user actually chose, never item payloads.
use super::*;
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

pub type Rows = BTreeMap<String, String>;

#[derive(Default)]
pub(super) struct Batch {
    pub rows: Rows,
    anchor: Option<String>,
    pending: Option<(u64, Arc<AtomicBool>)>,
}

impl Drop for Batch {
    fn drop(&mut self) {
        if let Some((_, cancel)) = &self.pending {
            cancel.store(true, Ordering::Relaxed)
        }
    }
}
impl Batch {
    pub fn loading(&self) -> bool {
        self.pending.is_some()
    }
}

fn range(rows: &[&ItemSummary], anchor: &str, id: &str) -> Option<Rows> {
    let from = rows.iter().position(|r| r.id == anchor)?;
    let to = rows.iter().position(|r| r.id == id)?;
    Some(
        rows[from.min(to)..=from.max(to)]
            .iter()
            .map(|r| (r.id.clone(), r.revision.clone()))
            .collect(),
    )
}

impl State {
    pub fn selection_count(&self) -> usize {
        self.batch.rows.len() + usize::from(self.selected_item_id().is_some())
    }
    pub(super) fn selected_rows(&self) -> Rows {
        if let Some(id) = self.selected_item_id() {
            return self
                .items
                .iter()
                .find(|r| r.summary.id == id)
                .map(|r| Rows::from([(id.to_owned(), r.summary.revision.clone())]))
                .unwrap_or_default();
        }
        self.batch.rows.clone()
    }

    pub(super) fn select_row(&mut self, id: String, session: &Session) -> Outcome {
        let visible = self.visible();
        let Some(row) = visible.iter().find(|item| item.id == id) else {
            return Outcome::None;
        };
        let mut anchor = id.clone();
        let rows = if self.modifiers.shift() {
            if let Some(start) = self.batch.anchor.as_deref().or(self.selected_item_id()) {
                anchor = start.to_owned();
            }
            let Some(rows) = range(&visible, &anchor, &id) else {
                return Outcome::None;
            };
            rows
        } else if self.modifiers.control() {
            let mut rows = self.selected_rows();
            if rows.remove(&id).is_none() {
                rows.insert(id, row.revision.clone());
            }
            rows
        } else {
            self.results.cursor = None;
            self.saved_outside = None;
            return Outcome::Task(self.load_detail(id, session));
        };
        self.set_batch(rows, Some(anchor), session)
    }

    fn set_batch(&mut self, rows: Rows, anchor: Option<String>, session: &Session) -> Outcome {
        self.clear_selection();
        self.results.cursor = None;
        self.saved_outside = None;
        if rows.len() == 1 {
            if let Some(id) = rows
                .keys()
                .next()
                .filter(|id| self.items.iter().any(|item| &item.summary.id == *id))
            {
                return Outcome::Task(self.load_detail(id.clone(), session));
            }
        }
        self.batch.anchor = anchor;
        self.batch.rows = rows;
        Outcome::None
    }

    pub(super) fn select_all(&mut self, session: &Session) -> Outcome {
        if !self.can_focus_search()
            || self.searching
            || self.list_error.is_some()
            || self.batch.loading()
        {
            return Outcome::None;
        }
        let mut rows: Rows = self
            .visible_rows()
            .map(|r| (r.summary.id.clone(), r.summary.revision.clone()))
            .collect();
        let Some(mut cursor) = self.next_cursor.clone() else {
            return self.set_batch(rows, None, session);
        };
        let filter = self.filter();
        let query = (!self.applied_query.is_empty()).then(|| self.applied_query.clone());
        let dates = self.applied_dates;
        let facade = session.facade();
        let cancel = Arc::new(AtomicBool::new(false));
        self.clear_selection();
        let request = crate::backend::next_view_request();
        self.batch.pending = Some((request, cancel.clone()));
        Outcome::Task(cosmic::task::future(async move {
            let result = off_thread(move || {
                loop {
                    if cancel.load(Ordering::Relaxed) {
                        return Ok(Rows::new());
                    }
                    let page = local::items_page(
                        &facade,
                        Some(cursor),
                        query.clone(),
                        dates,
                        local::PAGE_LIMIT,
                    )?;
                    for row in page.items {
                        let item = zann_ui_core::item::ItemView {
                            title: row.title,
                            path: row.path,
                            type_id: row.type_id,
                            deleted: row.deleted,
                        };
                        if filter.matches(&item) {
                            rows.entry(row.id).or_insert(row.revision);
                        }
                    }
                    let Some(next) = page.next_cursor else { break };
                    cursor = next;
                }
                Ok(rows)
            })
            .await;
            Message::BatchReady(request, result)
        }))
    }

    pub(super) fn batch_ready(
        &mut self,
        request: u64,
        result: Result<Rows, String>,
        session: &Session,
    ) -> Outcome {
        if self.batch.pending.as_ref().map(|p| p.0) != Some(request) {
            return Outcome::None;
        }
        self.batch.pending = None;
        match result {
            Ok(rows) => self.set_batch(rows, None, session),
            Err(err) => {
                self.error = Some(err);
                Outcome::None
            }
        }
    }
}
