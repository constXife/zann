//! Confirm immutable, vault-scoped targets. The local port validates revisions
//! and commits the whole operation atomically.
use super::{batch::Rows, *};
use zann_client::app::local::{TrashAction, TrashTarget};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Move,
    Restore,
    Purge,
    Empty,
}
impl Kind {
    pub fn key(self) -> &'static str {
        match self {
            Self::Move => "items.moveToTrash",
            Self::Restore => "items.restore",
            Self::Purge => "items.deleteForever",
            Self::Empty => "items.emptyTrash",
        }
    }
    pub fn permanent(self) -> bool {
        matches!(self, Self::Purge | Self::Empty)
    }
}

pub(super) struct Prompt {
    pub kind: Kind,
    pub text: String,
    storage: String,
    vault: String,
    rows: Rows,
}
#[derive(Default)]
pub(super) struct Trash {
    pub prompt: Option<Prompt>,
    pub pending: Option<u64>,
}
impl Trash {
    pub fn active(&self) -> bool {
        self.prompt.is_some() || self.pending.is_some()
    }
}
impl State {
    pub(super) fn in_trash(&self) -> bool {
        self.filter().category().is_some_and(|c| c.is_trash())
    }
    pub(super) fn can_change_trash(&self) -> bool {
        self.can_focus_search()
            && !self.progress.running
            && !self.progress.refreshing
            && !self.searching
            && !self.busy
            && !self.batch.loading()
            && self.list_error.is_none()
            && self.selected_storage_id().is_some()
            && self.selected_vault_id.is_some()
    }
    pub(super) fn update_trash(&mut self, msg: Message, session: &Session) -> Outcome {
        match msg {
            Message::Trash(kind, row)
                if self.can_change_trash() && (kind == Kind::Move) != self.in_trash() =>
            {
                self.error = None;
                if kind == Kind::Empty {
                    let (Some(storage), Some(vault)) = (
                        self.workspace.storage_id.clone(),
                        self.selected_vault_id.clone(),
                    ) else {
                        return Outcome::None;
                    };
                    let facade = session.facade();
                    let request = crate::backend::next_view_request();
                    self.trash.pending = Some(request);
                    return Outcome::Task(cosmic::task::future(async move {
                        let result = off_thread(move || {
                            facade
                                .trash_targets(storage, vault)
                                .map(|targets| {
                                    targets.into_iter().map(|r| (r.id, r.revision)).collect()
                                })
                                .map_err(|e| e.to_string())
                        })
                        .await;
                        Message::EmptyReady(request, result)
                    }));
                }
                let mut rows = self.selected_rows();
                if let Some((id, revision)) = row {
                    if !self
                        .visible_rows()
                        .any(|r| r.summary.id == id && r.summary.revision == revision)
                    {
                        return Outcome::None;
                    }
                    if !rows.contains_key(&id) {
                        rows = Rows::from([(id, revision)]);
                    }
                }
                return self.prepare_trash(kind, rows, session);
            }
            Message::EmptyReady(id, result) if self.trash.pending == Some(id) => {
                self.trash.pending = None;
                match result {
                    Ok(rows) if !rows.is_empty() => {
                        return self.prepare_trash(Kind::Empty, rows, session)
                    }
                    Ok(_) => self.error = Some(t("items.emptyTrashAlready")),
                    Err(e) => self.error = Some(e),
                }
            }
            Message::CancelTrash if self.trash.prompt.is_some() => self.trash.prompt = None,
            Message::ConfirmTrash => {
                if let Some(prompt) = self.trash.prompt.take() {
                    return self.apply_trash(prompt, session);
                }
            }
            Message::TrashDone(id, result) if self.trash.pending == Some(id) => {
                self.trash.pending = None;
                self.clear_selection();
                self.saved_outside = None;
                self.error = result.as_ref().err().cloned();
                let change = if result.is_ok() {
                    self.local_change(session)
                } else {
                    self.arm_auto_sync(session)
                };
                return Outcome::Task(Task::batch([
                    self.request_search(Duration::ZERO),
                    self.load_vaults(session),
                    change,
                ]));
            }
            _ => return Outcome::None,
        }
        Outcome::Task(self.arm_auto_sync(session))
    }

    fn prepare_trash(&mut self, kind: Kind, rows: Rows, session: &Session) -> Outcome {
        if rows.is_empty() {
            return Outcome::None;
        }
        let Some(vault) = self
            .vaults
            .iter()
            .find(|v| Some(&v.id) == self.selected_vault_id.as_ref())
        else {
            return Outcome::None;
        };
        let Some(storage) = self.workspace.storage_id.clone() else {
            return Outcome::None;
        };
        let shared = vault.kind == zann_core::VaultKind::Shared;
        let mut text = String::new();
        let confirm = kind.permanent() || (kind == Kind::Move && (rows.len() > 1 || shared));
        if confirm {
            if rows.len() == 1 && kind != Kind::Empty {
                if let Some(item) = self.items.iter().find(|r| rows.contains_key(&r.summary.id)) {
                    text.push_str(&item.summary.title);
                    text.push_str("\n\n");
                }
            }
            let selected = if rows.len() > 1 && kind != Kind::Empty {
                "Selected"
            } else {
                ""
            };
            let suffix = if shared { "SharedConfirm" } else { "Confirm" };
            text.push_str(&t_args(
                &format!("{}{selected}{suffix}", kind.key()),
                &[("count", &rows.len().to_string()), ("vault", &vault.name)],
            ));
        }
        let prompt = Prompt {
            kind,
            text,
            storage,
            vault: vault.id.clone(),
            rows,
        };
        if confirm {
            self.trash.prompt = Some(prompt);
            self.reset_input();
            Outcome::None
        } else {
            self.apply_trash(prompt, session)
        }
    }

    fn apply_trash(&mut self, prompt: Prompt, session: &Session) -> Outcome {
        let request = crate::backend::next_view_request();
        self.trash.pending = Some(request);
        let facade = session.facade();
        Outcome::Task(cosmic::task::future(async move {
            let result = off_thread(move || {
                let rows = prompt
                    .rows
                    .into_iter()
                    .map(|(id, revision)| TrashTarget { id, revision })
                    .collect();
                let action = match prompt.kind {
                    Kind::Move => TrashAction::Move(rows),
                    Kind::Restore => TrashAction::Restore(rows),
                    Kind::Purge | Kind::Empty => TrashAction::Purge(rows),
                };
                facade
                    .change_trash(prompt.storage, prompt.vault, action)
                    .map_err(|e| e.to_string())
            })
            .await;
            Message::TrashDone(request, result)
        }))
    }
}
