//! Bounded matching and page projection over the unlocked session's index.
use super::*;
use zann_client::browser_ipc::MATCH_KEY_LIMIT;

impl MatcherCache {
    pub(super) fn query_index(
        &mut self,
        scope: BrowserScope,
        frame: &SiteUrl,
        cursor: Option<BrowserCursor>,
        directory: bool,
    ) -> LocalResult<BrowserMatches> {
        let continuing = cursor.is_some();
        let after = match cursor {
            Some(cursor) if cursor.scope == scope => cursor
                .after_id
                .as_deref()
                .map(Uuid::parse_str)
                .transpose()
                .map_err(policy)?,
            Some(_) => {
                return Err(LocalError::InvalidArgument(
                    "browser selection changed".into(),
                ))
            }
            None => None,
        };
        let limit = if directory {
            MATCH_KEY_LIMIT
        } else {
            BROWSER_PAGE_LIMIT as usize
        };
        let mut ids = self.index.candidates(frame, after, limit + 1);
        let next_cursor = (ids.len() > limit).then(|| {
            ids.truncate(limit);
            BrowserCursor {
                scope: scope.clone(),
                after_id: ids.last().map(ToString::to_string),
            }
        });
        let mut items = Vec::new();
        let mut keys = Vec::new();
        if directory && (continuing || ids.len() > BROWSER_PAGE_LIMIT as usize) {
            for id in ids {
                if let Some(quality) = self.matcher(id)?.match_quality(frame) {
                    keys.push((id.to_string(), quality));
                }
            }
        } else {
            for id in ids {
                items.extend(self.match_item(id, frame)?);
            }
        }
        Ok(BrowserMatches {
            revision: self.revision.id.clone(),
            keys,
            items,
            scope,
            next_cursor,
        })
    }

    fn rows(
        &mut self,
        scope: BrowserScope,
        frame: &SiteUrl,
        ids: Vec<String>,
    ) -> LocalResult<BrowserMatches> {
        if ids.is_empty() || ids.len() > BROWSER_PAGE_LIMIT as usize {
            return Err(LocalError::InvalidArgument("invalid login page".into()));
        }
        let mut items = Vec::with_capacity(ids.len());
        for id in ids {
            let id = Uuid::parse_str(&id).map_err(policy)?;
            items
                .push(self.match_item(id, frame)?.ok_or_else(|| {
                    LocalError::InvalidArgument("login no longer matches".into())
                })?);
        }
        Ok(BrowserMatches {
            revision: self.revision.id.clone(),
            keys: vec![],
            items,
            scope,
            next_cursor: None,
        })
    }
}

impl LocalVault {
    pub(in crate::local_vault) fn check_login_revision(
        &self,
        revision: &str,
        observer: Option<std::sync::Weak<LoginInvalidation>>,
        sink: &mut dyn FnMut(bool) -> LocalResult<()>,
    ) -> LocalResult<()> {
        let _lease = self.context_gate.read().expect("lock poisoned");
        self.unlocked_account_key(None)?;
        let mut cache = self.ready_index(&self.browser_scope()?)?;
        if cache.revision.id != revision {
            return sink(false);
        }
        if let Some(observer) = observer {
            let observers = &mut cache.revision.observers;
            observers.retain(|o| o.strong_count() != 0);
            observers.push(observer);
        }
        // Keep the selection lease through authenticated delivery.
        drop(cache);
        sink(true)
    }

    pub(in crate::local_vault) fn browser_lookup(
        &self,
        context: BrowserContext,
        lookup: BrowserLookup,
        sink: &mut dyn FnMut(BrowserMatches) -> LocalResult<()>,
    ) -> LocalResult<()> {
        self.query_page(context, lookup, true, sink)
    }

    pub fn browser_query(
        &self,
        context: BrowserContext,
        cursor: Option<BrowserCursor>,
        sink: &mut dyn FnMut(BrowserMatches) -> LocalResult<()>,
    ) -> LocalResult<()> {
        self.query_page(context, BrowserLookup::Index(cursor), false, sink)
    }

    fn query_page(
        &self,
        context: BrowserContext,
        lookup: BrowserLookup,
        directory: bool,
        sink: &mut dyn FnMut(BrowserMatches) -> LocalResult<()>,
    ) -> LocalResult<()> {
        let (_, frame) = context.credential_context().map_err(policy)?;
        let _lease = self.context_gate.read().expect("lock poisoned");
        self.unlocked_account_key(None)?;
        let scope = self.browser_scope()?;
        let page = {
            let mut cache = self.ready_index(&scope)?;
            match lookup {
                BrowserLookup::Index(cursor) => {
                    cache.query_index(scope, &frame, cursor, directory)?
                }
                BrowserLookup::Rows {
                    scope: expected,
                    ids,
                } if expected == scope => cache.rows(scope, &frame, ids)?,
                BrowserLookup::Rows { .. } => {
                    return Err(LocalError::InvalidArgument(
                        "browser selection changed".into(),
                    ))
                }
            }
        };
        sink(page)
    }

    /// A query may outrun the worker after a commit. Inspect the same kernel
    /// signal under the publication lock and wait for the worker in that case.
    pub(super) fn ready_index(
        &self,
        scope: &BrowserScope,
    ) -> LocalResult<tokio::sync::MutexGuard<'_, MatcherCache>> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let mut ready = {
                let mut cache = self.login_matchers.blocking_lock();
                if let Some(signal) = cache.watch.take() {
                    if !signal.changed().map_err(policy)? {
                        if let Some(error) = cache.build_error.take() {
                            return Err(error);
                        }
                        if !cache
                            .scope
                            .as_ref()
                            .is_some_and(|(bound, _, _)| bound == scope)
                        {
                            return Err(LocalError::InvalidArgument(
                                "browser selection changed".into(),
                            ));
                        }
                        cache.watch = Some(signal);
                        return Ok(cache);
                    }
                    cache.build_error = None;
                }
                if let Some(error) = cache.build_error.take() {
                    return Err(error);
                }
                let worker = self.login_worker.lock().expect("login worker");
                let worker = worker.as_ref().ok_or(LocalError::Locked)?;
                let mut ready = worker.ready.clone();
                ready.borrow_and_update();
                worker.wake.notify_waiters();
                ready
            };
            self.runtime.block_on(async {
                tokio::time::timeout_at(deadline, ready.changed())
                    .await
                    .map_err(|_| LocalError::DeadlineExceeded)?
                    .map_err(policy)
            })?;
        }
    }
}
