use crate::{CoreFacade, CoreResult};
use zann_client::app::local::{LocalVaultService, TrashAction, TrashTarget};

#[derive(uniffi::Record)]
pub struct TrashTargetFfi {
    pub id: String,
    pub revision: String,
}

impl From<TrashTargetFfi> for TrashTarget {
    fn from(row: TrashTargetFfi) -> Self {
        Self {
            id: row.id,
            revision: row.revision,
        }
    }
}

#[derive(uniffi::Enum)]
pub enum TrashActionFfi {
    Move { items: Vec<TrashTargetFfi> },
    Restore { items: Vec<TrashTargetFfi> },
    Purge { items: Vec<TrashTargetFfi> },
}

#[uniffi::export]
impl CoreFacade {
    pub fn trash_targets(&self, storage: String, vault: String) -> CoreResult<Vec<TrashTargetFfi>> {
        Ok(self
            .inner
            .trash_targets(storage, vault)?
            .into_iter()
            .map(|target| TrashTargetFfi {
                id: target.id,
                revision: target.revision,
            })
            .collect())
    }
    pub fn change_trash(
        &self,
        storage: String,
        vault: String,
        action: TrashActionFfi,
    ) -> CoreResult<()> {
        let action = match action {
            TrashActionFfi::Move { items } => {
                TrashAction::Move(items.into_iter().map(Into::into).collect())
            }
            TrashActionFfi::Restore { items } => {
                TrashAction::Restore(items.into_iter().map(Into::into).collect())
            }
            TrashActionFfi::Purge { items } => {
                TrashAction::Purge(items.into_iter().map(Into::into).collect())
            }
        };
        Ok(self.inner.change_trash(storage, vault, action)?)
    }
}
