use super::*;
use zann_autofill::{authorize_fill, FillContext, LoginMatcher, SiteUrl, UserGesture};
use zann_db::services::BrowserLoginPage;

mod cache;
mod query;
mod update;
mod worker;
pub(super) use cache::MatcherCache;
pub(super) use worker::LoginWorker;

pub(super) fn policy(source: impl std::error::Error + Send + Sync + 'static) -> LocalError {
    LocalError::BrowserPolicy(Box::new(source))
}

fn public_username(payload: &EncryptedPayload) -> Option<&str> {
    payload
        .fields
        .get("username")
        .filter(|f| {
            f.kind == zann_core::FieldKind::Text
                && f.meta.as_ref().is_none_or(|m| m.masked != Some(true))
        })
        .map(|f| f.value.as_str())
}

async fn browser_read<T, E: std::error::Error + Send + Sync + 'static>(
    future: impl std::future::Future<Output = Result<T, E>>,
) -> LocalResult<T> {
    tokio::time::timeout(std::time::Duration::from_secs(2), future)
        .await
        .map_err(|_| LocalError::DeadlineExceeded)?
        .map_err(policy)
}

impl LocalVault {
    pub(super) fn browser_block_on<T, E, F>(&self, future: F) -> LocalResult<T>
    where
        F: std::future::Future<Output = Result<T, E>>,
        E: std::error::Error + Send + Sync + 'static,
    {
        self.runtime.block_on(browser_read(future))
    }

    pub(super) fn browser_scope(&self) -> LocalResult<BrowserScope> {
        Ok(self.selection_scope(self.storage_id()?, self.vault_id()?))
    }

    fn selection_scope(&self, storage: Uuid, vault: Uuid) -> BrowserScope {
        BrowserScope {
            storage_id: storage.to_string(),
            vault_id: vault.to_string(),
            generation: self.context_generation.load(Ordering::SeqCst),
        }
    }

    pub fn browser_fill(
        &self,
        context: BrowserContext,
        item_id: String,
        sink: &mut dyn FnMut(&EncryptedPayload) -> LocalResult<()>,
    ) -> LocalResult<()> {
        let (top, frame): (SiteUrl, SiteUrl) = context.checked().map_err(policy)?;
        let id = Uuid::parse_str(&item_id).map_err(policy)?;
        let _lease = self.context_gate.read().expect("lock poisoned");
        let key = self.account_key()?;
        let database = self.pool.lock().expect("database").clone();
        let service = LocalServices::new(database.pool(), &key);
        let (matcher, payload) = {
            let mut cache = self.login_matchers.blocking_lock();
            let _entered = self.runtime.enter();
            let snapshot = self.browser_block_on(
                database.browser_login_snapshot(self.storage_id()?, self.vault_id()?),
            )?;
            let mut page = service.browser_login_page(snapshot).map_err(policy)?;
            let rows = self.browser_block_on(page.select(&[id]))?;
            let row = rows
                .first()
                .ok_or_else(|| LocalError::InvalidArgument("browser item unavailable".into()))?;
            let payload = cache.open(&page, row)?;
            let matcher = cache.fill_matcher(row, &payload)?;
            self.browser_block_on(page.finish())?;
            (matcher, payload)
        };
        authorize_fill(
            &matcher,
            &FillContext {
                top_level: &top,
                frame: &frame,
                gesture: UserGesture::Explicit,
            },
        )
        .map_err(policy)?;
        sink(&payload)
    }
}

impl LocalVault {
    pub fn browser_site_icons(
        &self,
        scope: BrowserScope,
        captures: std::collections::BTreeMap<String, Option<String>>,
        sink: &mut dyn FnMut(std::collections::BTreeMap<String, String>) -> LocalResult<()>,
    ) -> LocalResult<()> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let _lease = self.context_gate.read().expect("lock poisoned");
        let key = self.account_key()?;
        let storage = self.storage_id()?;
        let vault = self.vault_id()?;
        self.check_context_generation(scope.generation)?;
        if self.browser_scope()? != scope {
            return Err(LocalError::InvalidArgument(
                "browser selection changed".into(),
            ));
        }
        let mut decoded = std::collections::BTreeMap::new();
        for (host, capture) in captures {
            let pixels = capture
                .map(|encoded| STANDARD.decode(encoded))
                .transpose()
                .map_err(policy)?;
            decoded.insert(host, pixels);
        }
        let pool = self.pool();
        let service = LocalServices::new(&pool, key.as_ref());
        let icons = self.runtime.block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                service.browser_site_icons(storage, vault, decoded),
            )
            .await
            .map_err(|_| LocalError::DeadlineExceeded)?
            .map_err(LocalError::BrowserPolicy)
        })?;
        sink(
            icons
                .into_iter()
                .map(|(host, pixels)| (host, STANDARD.encode(pixels)))
                .collect(),
        )
    }
}
