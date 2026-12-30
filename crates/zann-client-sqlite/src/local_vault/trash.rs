use super::*;

fn target(row: TrashTarget) -> LocalResult<(Uuid, chrono::DateTime<chrono::Utc>)> {
    let invalid = || LocalError::InvalidArgument("invalid trash target".into());
    Ok((
        row.id.parse().map_err(|_| invalid())?,
        row.revision.parse().map_err(|_| invalid())?,
    ))
}

impl LocalVault {
    fn trash_scope(&self, storage: &str, vault: &str) -> LocalResult<(Uuid, Uuid)> {
        let ids = (self.storage_id()?, self.vault_id()?);
        if ids.0.to_string() != storage || ids.1.to_string() != vault {
            return Err(LocalError::InvalidArgument("vault changed".into()));
        }
        Ok(ids)
    }

    pub(super) fn prepare_empty_trash(
        &self,
        storage: String,
        vault: String,
    ) -> LocalResult<Vec<TrashTarget>> {
        let _lease = self.context_gate.read().expect("lock poisoned");
        let _key = self.account_key()?;
        let (storage, vault) = self.trash_scope(&storage, &vault)?;
        let rows = self
            .runtime
            .block_on(LocalItemRepo::new(&self.pool()).trash_targets(storage, vault))
            .map_err(|e| LocalError::Service(e.to_string()))?;
        Ok(rows
            .into_iter()
            .map(|(id, stamp)| TrashTarget {
                id: id.to_string(),
                revision: stamp.to_rfc3339(),
            })
            .collect())
    }

    pub(super) fn apply_trash(
        &self,
        storage: String,
        vault: String,
        action: TrashAction,
    ) -> LocalResult<()> {
        let _lease = self.context_gate.read().expect("lock poisoned");
        let key = self.account_key()?;
        let (storage, vault) = self.trash_scope(&storage, &vault)?;
        let pool = self.pool();
        let restore = matches!(action, TrashAction::Restore(_));
        match action {
            TrashAction::Purge(rows) => {
                let targets = rows
                    .into_iter()
                    .map(target)
                    .collect::<LocalResult<Vec<_>>>()?;
                self.runtime
                    .block_on(LocalItemRepo::new(&pool).purge_confirmed(storage, vault, &targets))
                    .map_err(|e| LocalError::Service(e.to_string()))
            }
            TrashAction::Move(row) | TrashAction::Restore(row) => {
                let (id, stamp) = target(row)?;
                self.runtime_block_on(LocalServices::new(&pool, key.as_ref()).change_trash(
                    storage,
                    id,
                    Some((vault, stamp)),
                    restore,
                ))
            }
        }
    }
}
