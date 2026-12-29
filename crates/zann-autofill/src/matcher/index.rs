//! Candidate selection only. A bucket hit never grants permission to fill.
use super::*;
use std::collections::{hash_map::RandomState, BTreeSet};
use std::hash::BuildHasher;
use std::ops::Bound::{Excluded, Unbounded};

/// Keep small, process-private bucket keys independently of matcher eviction.
/// Hash collisions can only add candidates for LoginMatcher to check.
#[derive(Hash)]
enum Key<'a> {
    Exact(&'a SiteUrl),
    Origin(&'a Origin),
    Domain(&'a Origin),
    Pattern,
}

pub struct LoginIndex<Id> {
    hash: RandomState,
    buckets: HashMap<u64, BTreeSet<Id>>,
    by_id: HashMap<Id, Vec<u64>>,
}

impl<Id> Default for LoginIndex<Id> {
    fn default() -> Self {
        Self {
            hash: RandomState::new(),
            buckets: HashMap::new(),
            by_id: HashMap::new(),
        }
    }
}

impl<Id: Copy + Ord + std::hash::Hash> LoginIndex<Id> {
    pub fn remove(&mut self, id: Id) {
        if let Some(keys) = self.by_id.remove(&id) {
            for key in keys {
                if let Some(bucket) = self.buckets.get_mut(&key) {
                    bucket.remove(&id);
                    if bucket.is_empty() {
                        self.buckets.remove(&key);
                    }
                }
            }
        }
    }

    pub fn replace(&mut self, id: Id, matcher: &LoginMatcher) {
        self.remove(id);
        // Host and domain grants also appear in exact for quality ranking.
        // Exact-only URLs use a narrower bucket including path and query.
        let mut keys: Vec<_> = matcher
            .exact
            .iter()
            .map(|url| {
                let origin = url.origin();
                if matcher.hosts.contains(&origin) {
                    self.hash.hash_one(Key::Origin(&origin))
                } else {
                    self.hash.hash_one(Key::Exact(url))
                }
            })
            .chain(
                matcher
                    .domains
                    .keys()
                    .map(|domain| self.hash.hash_one(Key::Domain(domain))),
            )
            .collect();
        if !matcher.patterns.is_empty() {
            keys.push(self.hash.hash_one(Key::Pattern));
        }
        keys.sort_unstable();
        keys.dedup();
        keys.shrink_to_fit();
        if !keys.is_empty() {
            for key in &keys {
                self.buckets.entry(*key).or_default().insert(id);
            }
            self.by_id.insert(id, keys);
        }
    }

    /// Read at most limit IDs per source. Sorted sets preserve stable pagination
    /// even for a very common host or a login appearing in multiple buckets.
    pub fn candidates(&self, target: &SiteUrl, after: Option<Id>, limit: usize) -> Vec<Id> {
        let mut ids = BTreeSet::new();
        let mut add = |key| {
            if let Some(bucket) = self.buckets.get(&self.hash.hash_one(key)) {
                ids.extend(
                    bucket
                        .range((after.map_or(Unbounded, Excluded), Unbounded))
                        .take(limit)
                        .copied(),
                );
            }
        };
        let origin = target.origin();
        let domain = target
            .registrable_domain()
            .map(|domain| target.domain_origin(domain));
        add(Key::Exact(target));
        add(Key::Origin(&origin));
        if let Some(domain) = &domain {
            add(Key::Domain(domain));
        }
        add(Key::Pattern);
        ids.into_iter().take(limit).collect()
    }
}
