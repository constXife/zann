//! Apply one bounded journal batch and advance the initial scan by one page.
use super::*;
use std::collections::BTreeSet;

impl MatcherCache {
    pub(super) async fn update(
        &mut self,
        mut page: BrowserLoginPage<'_>,
        scope: &BrowserScope,
        generation: &AtomicU64,
    ) -> LocalResult<()> {
        self.bind(scope, &page);
        if self.checkpoint != page.revision.seq {
            self.revision = Default::default();
            self.refresh(&mut page).await?;
        }
        self.pending_changes = self.checkpoint != page.revision.seq;
        if !self.pending_changes {
            if let cache::Coverage::Building { through } = self.coverage {
                let (rows, next) = browser_read(page.scan(through)).await?;
                for row in &rows {
                    if generation.load(Ordering::SeqCst) != scope.generation {
                        return Ok(());
                    }
                    self.index_row(&page, row)?;
                }
                self.coverage = cache::Coverage::after_page(through, &rows, next);
            }
        }
        browser_read(page.finish()).await?;
        Ok(())
    }

    async fn refresh(&mut self, page: &mut BrowserLoginPage<'_>) -> LocalResult<()> {
        let changes = browser_read(page.changes(self.checkpoint)).await?;
        let mut checkpoint = self.checkpoint;
        let mut changed = BTreeSet::new();
        for (seq, id) in changes {
            if seq != checkpoint + 1 {
                return Err(LocalError::InvalidArgument(
                    "browser change sequence gap".into(),
                ));
            }
            checkpoint = seq;
            changed.insert(id);
        }
        if changed.is_empty() {
            return Err(LocalError::InvalidArgument(
                "missing browser changes".into(),
            ));
        }
        let ids: Vec<_> = changed.iter().copied().collect();
        for row in browser_read(page.select(&ids)).await? {
            changed.remove(&row.id);
            self.index_row(page, &row)?;
        }
        for id in changed {
            self.remove(id);
        }
        self.checkpoint = checkpoint;
        Ok(())
    }
}
