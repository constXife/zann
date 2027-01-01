//! Native server/vault navigation, independent of network synchronization.
use zann_client::app::local::StorageSummary;
use zann_ui_core::sync_status::storage_context_label;

use super::*;

pub(super) struct Workspace {
    pub storages: Vec<StorageSummary>,
    pub storage_id: Option<String>,
    pub request: u64,
}

impl Workspace {
    pub fn new() -> Self {
        Self {
            storages: Vec::new(),
            storage_id: None,
            request: crate::backend::next_view_request(),
        }
    }
}

impl State {
    pub fn context_request_id(&self) -> u64 {
        self.workspace.request
    }
    pub fn selected_storage_id(&self) -> Option<&str> {
        self.workspace.storage_id.as_deref()
    }
    pub fn offers_vault_picker(&self) -> bool {
        self.vaults.len() > 1
    }

    pub fn load_vaults(&mut self, session: &Session) -> Task<Message> {
        // A read must not supersede the completion of an admitted core write.
        // That completion already includes the fresh context projection.
        if self.switching_context {
            return Task::none();
        }
        self.workspace.request = crate::backend::next_view_request();
        let request = self.workspace.request;
        let facade = session.facade();
        cosmic::task::future(async move {
            Message::VaultsLoaded {
                request,
                result: off_thread(move || local::vault_context(&facade)).await,
            }
        })
    }

    pub(super) fn apply_context(&mut self, context: local::VaultContext) {
        if self.workspace.storage_id != context.current_storage_id
            || self.selected_vault_id != context.current_vault_id
        {
            self.trash = Default::default();
            self.clear_selection();
        }
        self.workspace.storages = context.storages;
        self.workspace.storage_id = context.current_storage_id;
        self.vaults = context.vaults;
        self.selected_vault_id = context.current_vault_id;
        self.bind_sync_context();
        self.rebuild_nav();
    }

    pub(super) fn update_context(&mut self, message: Message, session: &Session) -> Outcome {
        let target = match message {
            Message::VaultsLoaded { request, result } => {
                if request != self.workspace.request || self.switching_context {
                    return Outcome::None;
                }
                match result {
                    Ok(context) => {
                        self.apply_context(context);
                        return Outcome::Task(Task::batch([
                            self.load_selected_sync_state(session),
                            self.arm_auto_sync(session),
                        ]));
                    }
                    Err(error) => self.error = Some(error),
                }
                return Outcome::None;
            }
            Message::ContextSwitched { request, change } => {
                if request != self.workspace.request || !self.switching_context {
                    return Outcome::None;
                }
                self.switching_context = false;
                self.busy = false;
                let changed = self.workspace.storage_id != change.storage_id
                    || self.selected_vault_id != change.vault_id;
                self.workspace.storage_id = change.storage_id;
                self.selected_vault_id = change.vault_id;
                match change.result {
                    Ok((context, page)) => {
                        self.apply_context(context);
                        match page {
                            Ok(page) => {
                                if self.awaiting_first_sync()
                                    && !self.progress.running
                                    && self.progress.failure.is_none()
                                {
                                    self.progress.awaiting_first = false;
                                }
                                self.replace_page(page);
                            }
                            Err(error) => {
                                self.clear_context_items();
                                self.list_error = Some(error);
                            }
                        }
                    }
                    Err(error) => {
                        if changed {
                            self.clear_context_items();
                            self.vaults.clear();
                            self.nav.clear();
                        }
                        self.error = Some(error);
                    }
                }
                return Outcome::Task(Task::batch([
                    self.load_selected_sync_state(session),
                    self.arm_auto_sync(session),
                ]));
            }
            Message::SelectStorage(index) => {
                let Some(storage) = self.workspace.storages.get(index) else {
                    return Outcome::None;
                };
                if self.selected_storage_id() == Some(storage.id.as_str()) && self.error.is_none() {
                    return Outcome::None;
                }
                local::ContextTarget::Storage(storage.id.clone())
            }
            Message::SelectVault(index) => {
                let Some(vault) = self.vaults.get(index) else {
                    return Outcome::None;
                };
                if self.selected_vault_id.as_deref() == Some(vault.id.as_str())
                    && self.error.is_none()
                {
                    return Outcome::None;
                }
                local::ContextTarget::Vault(vault.id.clone())
            }
            _ => unreachable!("only navigation messages reach this handler"),
        };
        // Network sync never enters this admission condition. Only another
        // local context change or an open draft/history owns navigation.
        if !self.can_focus_search() {
            return Outcome::None;
        }
        self.workspace.request = crate::backend::next_view_request();
        let request = self.workspace.request;
        self.list_generation = self.list_generation.wrapping_add(1);
        self.searching = false;
        self.saved_outside = None;
        self.clear_selection();
        self.sync.showing_details = false;
        self.switching_context = true;
        self.busy = true;
        self.error = None;
        let facade = session.facade();
        let selection = facade.clone();
        Outcome::Task(cosmic::task::future(async move {
            let change = off_thread(move || Ok(local::switch_context(&facade, target))).await;
            match change {
                Ok(change) => Message::ContextSwitched { request, change },
                Err(error) => Message::ContextSwitched {
                    request,
                    change: local::ContextChange {
                        storage_id: selection.current_storage_id(),
                        vault_id: selection.current_vault_id(),
                        result: Err(error),
                    },
                },
            }
        }))
    }

    fn clear_context_items(&mut self) {
        self.items.clear();
        self.next_cursor = None;
        self.total = 0;
        self.counts = ItemCounts::default();
        self.results = search::Results::default();
        self.query.clear();
        self.applied_query.clear();
        self.dates = Default::default();
        self.applied_dates = None;
        self.saved_outside = None;
        self.clear_selection();
    }

    pub fn nav_header(&self) -> Element<'_, Message> {
        let spacing = theme::spacing();
        let selected_storage = self
            .workspace
            .storages
            .iter()
            .position(|s| Some(s.id.as_str()) == self.selected_storage_id());
        let selected_vault = self
            .selected_vault_id
            .as_deref()
            .and_then(|id| self.vaults.iter().position(|v| v.id == id));
        let single_vault = !self.offers_vault_picker();
        let vault_title = selected_vault
            .and_then(|i| self.vaults.get(i))
            .map(|vault| {
                let kind = if vault.kind == zann_core::VaultKind::Shared {
                    t("nav.shared")
                } else {
                    t("nav.personal")
                };
                if vault.name == kind {
                    kind
                } else {
                    vault.name.clone()
                }
            });

        let server: Element<'_, Message> = if self.workspace.storages.len() > 1 {
            let labels: Vec<_> = self
                .workspace
                .storages
                .iter()
                .map(|s| {
                    storage_context_label(
                        &s.name,
                        s.server_url.as_deref(),
                        s.account_name.as_deref(),
                    )
                })
                .collect();
            widget::dropdown(labels, selected_storage, Message::SelectStorage)
                .width(Length::Fill)
                .into()
        } else if let Some(storage) = selected_storage.and_then(|i| self.workspace.storages.get(i))
        {
            let primary = if single_vault {
                vault_title.unwrap_or_else(|| {
                    storage_context_label(&storage.name, storage.server_url.as_deref(), None)
                })
            } else {
                storage_context_label(&storage.name, storage.server_url.as_deref(), None)
            };
            let secondary = storage
                .account_name
                .as_deref()
                .map(str::to_owned)
                .or_else(|| {
                    single_vault
                        .then_some(storage.server_url.as_deref())
                        .flatten()
                        .map(|url| storage_context_label(&storage.name, Some(url), None))
                });
            let mut lines = widget::column::with_capacity(2)
                .push(widget::text::heading(primary))
                .spacing(2);
            if let Some(sub) = secondary {
                lines = lines.push(widget::text::caption(sub).class(crate::brand::muted()));
            }
            let badge = widget::container(crate::brand::mark(18))
                .width(Length::Fixed(32.0))
                .height(Length::Fixed(32.0))
                .align_x(Alignment::Center)
                .align_y(Alignment::Center)
                .class(theme::Container::custom(crate::brand::surface));
            let content = widget::row::with_capacity(2)
                .push(badge)
                .push(lines)
                .spacing(spacing.space_xs)
                .align_y(Alignment::Center);
            let button = widget::button::custom(content)
                .class(crate::brand::row(false))
                .padding([6, 8])
                .width(Length::Fill)
                .on_press(Message::SyncIndicatorPressed);
            if self.sync_indicator().is_none() {
                self.wrap_sync_popover(button.into(), false)
            } else {
                button.into()
            }
        } else {
            widget::text::body(t("nav.serverAccount")).into()
        };

        let mut row = widget::row::with_capacity(2)
            .push(widget::container(server).width(Length::Fill))
            .align_y(Alignment::Center);
        if let Some(indicator) = self.sync_indicator() {
            row = row.push(indicator);
        }

        let mut column = widget::column::with_capacity(2)
            .push(row)
            .spacing(spacing.space_xxs)
            .padding(spacing.space_s)
            .width(Length::Fill);
        if self.offers_vault_picker() {
            column = column.push(self.vault_picker(selected_vault));
        }
        column.into()
    }

    fn vault_picker(&self, selected: Option<usize>) -> Element<'_, Message> {
        use cosmic::widget::menu::{self, Tree};
        let active = selected
            .and_then(|i| self.vaults.get(i))
            .or_else(|| self.vaults.first());
        let root_content = if let Some(vault) = active {
            widget::row::with_capacity(4)
                .spacing(8)
                .align_y(Alignment::Center)
                .width(Length::Fill)
                .push(
                    widget::icon::from_name(vault_icon(vault.kind))
                        .size(16)
                        .icon(),
                )
                .push(widget::text::body(vault_display_name(vault)).width(Length::Fill))
                .push(
                    widget::text::caption(vault.item_count.to_string())
                        .class(crate::brand::muted()),
                )
                .push(widget::icon::from_name("pan-down-symbolic").size(14).icon())
        } else {
            widget::row::with_capacity(1)
                .push(widget::text::body(t("nav.personal")).width(Length::Fill))
        };
        let root: Element<'_, Message> = widget::button::custom(root_content)
            .class(crate::brand::row(false))
            .padding([6, 8])
            .width(Length::Fill)
            .into();
        let items = self
            .vaults
            .iter()
            .enumerate()
            .map(|(index, vault)| {
                let is_selected = selected == Some(index);
                let check: Element<'static, Message> = if is_selected {
                    widget::icon::from_name("object-select-symbolic")
                        .size(14)
                        .icon()
                        .into()
                } else {
                    widget::Space::new().width(Length::Fixed(14.0)).into()
                };
                let row = widget::row::with_capacity(4)
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .width(Length::Fill)
                    .push(
                        widget::icon::from_name(vault_icon(vault.kind))
                            .size(16)
                            .icon(),
                    )
                    .push(widget::text::body(vault_display_name(vault)).width(Length::Fill))
                    .push(
                        widget::text::caption(vault.item_count.to_string())
                            .class(crate::brand::muted()),
                    )
                    .push(check);
                let button: Element<'static, Message> = menu::menu_button(vec![row.into()])
                    .on_press(Message::SelectVault(index))
                    .into();
                Tree::new(button)
            })
            .collect();
        menu::bar(vec![Tree::with_children(root, items)])
            .item_width(menu::ItemWidth::Uniform(248))
            .item_height(menu::ItemHeight::Dynamic(36))
            .into()
    }
}

fn vault_icon(kind: zann_core::VaultKind) -> &'static str {
    if kind == zann_core::VaultKind::Shared {
        "system-users-symbolic"
    } else {
        "changes-prevent-symbolic"
    }
}

fn vault_display_name(vault: &VaultSummary) -> String {
    if vault.name.trim().is_empty() {
        if vault.kind == zann_core::VaultKind::Shared {
            t("nav.shared")
        } else {
            t("nav.personal")
        }
    } else {
        vault.name.clone()
    }
}
