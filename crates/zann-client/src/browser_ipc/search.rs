//! Profile-local ranking and progressive publication of authenticated login pages.
use super::{
    decode_array, BrowserContext, BrowserMatch, BrowserScope, BrowserUsage, MatchKey, MatchPage,
    Request, MATCH_KEY_LIMIT,
};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use zann_core::BROWSER_PAGE_LIMIT;

pub const SEARCH_DEADLINE_MS: f64 = 30_000.0;
pub const SEARCH_MAX_PAGES: u32 = 4096;
pub const SEARCH_MAX_MATCHES: usize = 8192;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SearchError {
    #[error("Invalid login search response. Refresh to search again.")]
    Protocol,
    #[error("The selected desktop vault changed. Refresh to search again.")]
    SelectionChanged,
    #[error("Login search timed out. Refresh to start a new search.")]
    Timeout,
    #[error("Login search exceeded its resource limit.")]
    Limit,
}
type Result<T> = std::result::Result<T, SearchError>;

enum State {
    Index(Option<String>),
    IndexPending,
    Rows,
    RowsPending(usize),
    Closed,
}

#[derive(Serialize)]
pub struct LoginSearchResult {
    pub revision: String,
    pub items: Vec<BrowserMatch>,
    pub scope: BrowserScope,
    pub total: usize,
}
pub struct LoginSearch {
    context: BrowserContext,
    state: State,
    scope: Option<BrowserScope>,
    revision: Option<String>,
    keys: Vec<MatchKey>,
    native_order: HashMap<String, usize>,
    position: usize,
    cursors: HashSet<String>,
    elapsed_ms: f64,
}

impl LoginSearch {
    pub fn new(context: BrowserContext) -> super::Result<Self> {
        context.credential_context()?;
        Ok(Self {
            context,
            state: State::Index(None),
            scope: None,
            revision: None,
            keys: Vec::new(),
            native_order: HashMap::new(),
            position: 0,
            cursors: HashSet::new(),
            elapsed_ms: 0.0,
        })
    }
    /// Project loaded rows by their original delivery offsets. Always start
    /// from native order, including when MRU entries have been evicted.
    pub fn ranked_positions(&self, usage: &BrowserUsage, server: &str) -> Result<Vec<u32>> {
        let scope = self.scope.as_ref().ok_or(SearchError::Protocol)?;
        let mut rows: Vec<_> = self.keys[..self.position].iter().enumerate().collect();
        rows.sort_by_cached_key(|(_, key)| self.native_order[&key.0]);
        usage
            .rank_by(server, scope, &mut rows, |(_, key)| (&key.0, key.1))
            .map_err(|_| SearchError::Protocol)?;
        Ok(rows.into_iter().map(|(index, _)| index as u32).collect())
    }

    /// The platform adapter supplies elapsed monotonic milliseconds, never wall time.
    fn check_time(&mut self, elapsed_ms: f64) -> Result<()> {
        if !elapsed_ms.is_finite() || elapsed_ms < self.elapsed_ms {
            return Err(SearchError::Protocol);
        }
        self.elapsed_ms = elapsed_ms;
        if elapsed_ms >= SEARCH_DEADLINE_MS {
            return Err(SearchError::Timeout);
        }
        Ok(())
    }
    pub fn request(&mut self, elapsed_ms: f64) -> Result<Request> {
        let state = std::mem::replace(&mut self.state, State::Closed);
        self.check_time(elapsed_ms)?;
        let context = self.context.clone();
        match state {
            State::Index(cursor) => {
                self.state = State::IndexPending;
                Ok(Request::Query { context, cursor })
            }
            State::Rows => {
                let end = (self.position + BROWSER_PAGE_LIMIT as usize).min(self.keys.len());
                let ids = self.keys[self.position..end]
                    .iter()
                    .map(|k| k.0.clone())
                    .collect();
                let scope = self.scope.clone().ok_or(SearchError::Protocol)?;
                self.state = State::RowsPending(end);
                Ok(Request::LoginPage {
                    context,
                    scope,
                    ids,
                })
            }
            _ => Err(SearchError::Protocol),
        }
    }

    /// No labels can be published until the global order is known. Every row
    /// must still match the requested identity, quality and vault generation.
    pub fn accept_page(
        &mut self,
        page: MatchPage,
        elapsed_ms: f64,
        usage: &BrowserUsage,
        server: &str,
    ) -> Result<Option<LoginSearchResult>> {
        let state = std::mem::replace(&mut self.state, State::Closed);
        self.check_time(elapsed_ms)?;
        let MatchPage {
            revision,
            mut items,
            keys,
            scope,
            next_cursor,
        } = page;
        if items.len() > BROWSER_PAGE_LIMIT as usize || keys.len() > MATCH_KEY_LIMIT {
            return Err(SearchError::Protocol);
        }
        decode_array::<16>(&revision).map_err(|_| SearchError::Protocol)?;
        if self.revision.get_or_insert_with(|| revision.clone()) != &revision {
            return Err(SearchError::SelectionChanged);
        }
        match &self.scope {
            Some(expected) if expected != &scope => return Err(SearchError::SelectionChanged),
            None => self.scope = Some(scope.clone()),
            _ => {}
        }
        let total = match state {
            State::IndexPending
                if keys.is_empty() && next_cursor.is_none() && self.cursors.is_empty() =>
            {
                for (index, item) in items.iter().enumerate() {
                    if self
                        .native_order
                        .insert(item.item_id.clone(), index)
                        .is_some()
                    {
                        return Err(SearchError::Protocol);
                    }
                }
                usage
                    .rank(server, &scope, &mut items)
                    .map_err(|_| SearchError::Protocol)?;
                self.keys = items
                    .iter()
                    .map(|row| (row.item_id.clone(), row.match_quality))
                    .collect();
                self.position = items.len();
                items.len()
            }
            State::IndexPending if items.is_empty() => {
                for key in keys {
                    if self
                        .native_order
                        .insert(key.0.clone(), self.keys.len())
                        .is_some()
                    {
                        return Err(SearchError::Protocol);
                    }
                    if self.keys.len() == SEARCH_MAX_MATCHES {
                        return Err(SearchError::Limit);
                    }
                    self.keys.push(key);
                }
                if let Some(cursor) = next_cursor {
                    decode_array::<32>(&cursor).map_err(|_| SearchError::Protocol)?;
                    if !self.cursors.insert(cursor.clone()) {
                        return Err(SearchError::Protocol);
                    }
                    if self.cursors.len() >= SEARCH_MAX_PAGES as usize {
                        return Err(SearchError::Limit);
                    }
                    self.state = State::Index(Some(cursor));
                    return Ok(None);
                }
                usage
                    .rank_by(server, &scope, &mut self.keys, |k| (&k.0, k.1))
                    .map_err(|_| SearchError::Protocol)?;
                if !self.keys.is_empty() {
                    self.state = State::Rows;
                    return Ok(None);
                }
                0
            }
            State::RowsPending(end) if keys.is_empty() && next_cursor.is_none() => {
                let expected = &self.keys[self.position..end];
                if items.len() != expected.len()
                    || items.iter().zip(expected).any(|(item, (id, quality))| {
                        item.item_id != *id || item.match_quality != *quality
                    })
                {
                    return Err(SearchError::Protocol);
                }
                self.position = end;
                if end < self.keys.len() {
                    self.state = State::Rows;
                }
                self.keys.len()
            }
            _ => return Err(SearchError::Protocol),
        };
        Ok(Some(LoginSearchResult {
            revision,
            items,
            scope,
            total,
        }))
    }
}
