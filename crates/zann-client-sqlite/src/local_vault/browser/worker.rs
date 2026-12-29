//! One session worker owns all index changes. No key or cache guard is held
//! while sleeping on the OS notification.
use super::*;
use std::sync::Weak;
use tokio::sync::{watch, Notify};
use zann_db::SqliteChangeWatch;

pub(in crate::local_vault) struct LoginWorker {
    task: tokio::task::JoinHandle<()>,
    pub(in crate::local_vault) ready: watch::Receiver<()>,
    pub(super) wake: Arc<Notify>,
}

impl LocalVault {
    pub(in crate::local_vault) fn cancel_login_worker(&self) {
        if let Some(worker) = self.login_worker.lock().expect("login worker").take() {
            worker.task.abort();
        }
    }

    /// Called under the context write lease after publishing a new selection.
    pub(in crate::local_vault) fn activate_selection(&self) {
        self.advance_context();
        self.start_login_worker();
    }

    pub(in crate::local_vault) fn start_login_worker(&self) {
        let Some(storage) = *self.storage_id.lock().expect("storage") else {
            return;
        };
        let Some(vault) = *self.vault_id.lock().expect("vault") else {
            return;
        };
        let Some(key) = self
            .account_keys
            .lock()
            .expect("account keys")
            .get(&storage.to_string())
            .map(Arc::downgrade)
        else {
            return;
        };
        let (progress, ready) = watch::channel(());
        let wake = Arc::new(Notify::new());
        let worker = Worker {
            progress,
            wake: wake.clone(),
            scope: self.selection_scope(storage, vault),
            storage,
            vault,
            generation: self.context_generation.clone(),
            database: self.pool.lock().expect("database").clone(),
            key,
            cache: self.login_matchers.clone(),
        };
        let task = self.runtime.spawn(worker.run());
        *self.login_worker.lock().expect("login worker") = Some(LoginWorker { task, ready, wake });
    }
}

struct Worker {
    progress: watch::Sender<()>,
    wake: Arc<Notify>,
    scope: BrowserScope,
    storage: Uuid,
    vault: Uuid,
    generation: Arc<AtomicU64>,
    database: zann_db::ExistingSqliteDatabase,
    key: Weak<SecretKey>,
    cache: Arc<tokio::sync::Mutex<MatcherCache>>,
}

impl Worker {
    fn active(&self) -> bool {
        self.generation.load(Ordering::SeqCst) == self.scope.generation
    }

    async fn run(self) {
        while self.active() {
            let mut cache = self.cache.lock().await;
            if !self.active() {
                return;
            }
            cache.watch = None;
            cache.build_error = None;
            let armed = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                SqliteChangeWatch::arm(&self.database),
            )
            .await
            .map_err(|_| LocalError::DeadlineExceeded)
            .and_then(|result| result.map_err(unlock::keyring_error));
            let signal = match armed {
                Ok(signal) => Arc::new(signal),
                Err(error) => {
                    let wake = self.wake.notified();
                    self.fail(&mut cache, error);
                    drop(cache);
                    wake.await;
                    continue;
                }
            };
            drop(cache);
            let result = self.catch_up().await;
            let mut cache = self.cache.lock().await;
            if !self.active() {
                return;
            }
            // Register before publishing so a query that consumes the kernel
            // signal cannot race the transition to sleep.
            let wake = self.wake.notified();
            match signal.changed() {
                Ok(true) => continue,
                Err(error) => {
                    self.fail(&mut cache, policy(error));
                    drop(cache);
                    wake.await;
                    continue;
                }
                Ok(false) => (),
            }
            cache.watch = Some(signal.clone());
            match result {
                Ok(()) => {
                    self.progress.send_replace(());
                }
                Err(error) => self.fail(&mut cache, error),
            }
            drop(cache);
            tokio::select! {
                _ = wake => (),
                result = signal.wait() => {
                    if let Err(error) = result {
                        let mut cache = self.cache.lock().await;
                        if !self.active() { return; }
                        cache.watch = None;
                        self.fail(&mut cache, policy(error));
                        let retry = self.wake.notified();
                        drop(cache);
                        retry.await;
                    }
                }
            }
        }
    }

    fn fail(&self, cache: &mut MatcherCache, error: LocalError) {
        cache.revision = Default::default();
        cache.build_error = Some(error);
        self.progress.send_replace(());
    }

    async fn catch_up(&self) -> LocalResult<()> {
        loop {
            let mut cache = self.cache.lock().await;
            if !self.active() {
                return Ok(());
            }
            let snapshot = browser_read(
                self.database
                    .browser_login_snapshot(self.storage, self.vault),
            )
            .await?;
            if !self.active() {
                return Ok(());
            }
            let key = self.key.upgrade().ok_or(LocalError::Locked)?;
            let service = LocalServices::new(self.database.pool(), &key);
            let page = service.browser_login_page(snapshot).map_err(policy)?;
            cache.update(page, &self.scope, &self.generation).await?;
            if !cache.pending_changes && !matches!(cache.coverage, cache::Coverage::Building { .. })
            {
                return Ok(());
            }
        }
    }
}
