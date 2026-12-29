//! Filtering and window projection of an already authorized, ranked login list.
//! No URL admission, usage writer or toolkit geometry lives here.
use crate::filter::TextQuery;

pub const MAX_LOGIN_QUERY_CHARS: usize = 256;

pub trait LoginListItem {
    fn title(&self) -> &str;
    fn username(&self) -> Option<&str>;
}
#[derive(Debug, thiserror::Error)]
#[error("Login search is limited to 256 characters.")]
pub struct QueryTooLong;

pub struct LoginList<T> {
    items: Vec<T>,
    order: Vec<usize>,
    indices: Vec<usize>,
    query: TextQuery,
}
impl<T: LoginListItem> LoginList<T> {
    pub fn new(items: Vec<T>) -> Self {
        let indices: Vec<_> = (0..items.len()).collect();
        Self {
            items,
            order: indices.clone(),
            indices,
            query: TextQuery::new(""),
        }
    }
    pub fn append(&mut self, items: impl IntoIterator<Item = T>) {
        for item in items {
            if self
                .query
                .matches(std::iter::once(item.title()).chain(item.username()))
            {
                self.indices.push(self.items.len());
            }
            self.order.push(self.items.len());
            self.items.push(item);
        }
    }
    pub fn total(&self) -> usize {
        self.items.len()
    }
    pub fn len(&self) -> usize {
        self.indices.len()
    }
    pub fn is_empty(&self) -> bool {
        self.indices.is_empty()
    }
    /// Delivery offsets are stable across MRU changes and further appends.
    pub fn reorder(&mut self, order: &[u32]) -> Option<bool> {
        if order.len() != self.items.len() {
            return None;
        }
        if self
            .order
            .iter()
            .copied()
            .eq(order.iter().map(|&n| n as usize))
        {
            return Some(false);
        }
        let mut seen = vec![false; order.len()];
        for &offset in order {
            if std::mem::replace(seen.get_mut(offset as usize)?, true) {
                return None;
            }
        }
        self.order = order.iter().map(|&n| n as usize).collect();
        self.refilter();
        Some(true)
    }
    /// Stable narrowing only: preserve match-quality/MRU order from the owner.
    pub fn filter(&mut self, query: &str) -> Result<usize, QueryTooLong> {
        if query.chars().count() > MAX_LOGIN_QUERY_CHARS {
            return Err(QueryTooLong);
        }
        self.query = TextQuery::new(query);
        self.refilter();
        Ok(self.len())
    }
    fn refilter(&mut self) {
        self.indices = self
            .order
            .iter()
            .copied()
            .filter(|&index| {
                let item = &self.items[index];
                self.query
                    .matches(std::iter::once(item.title()).chain(item.username()))
            })
            .collect();
    }
    pub fn window(&self, start: usize, limit: usize) -> Option<Vec<&T>> {
        let end = start.saturating_add(limit).min(self.len());
        Some(
            self.indices
                .get(start..end)?
                .iter()
                .map(|index| &self.items[*index])
                .collect(),
        )
    }
}
