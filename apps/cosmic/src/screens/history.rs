//! Item history browser for the COSMIC detail column.

use cosmic::iced::{Alignment, Length};
use cosmic::{theme, widget, Element};
use zann_client::app::local::{ItemDetail, ItemHistoryDetail, ItemHistorySummary};

use super::detail::{self, Detail};
use crate::i18n::{format_timestamp, t};

#[cfg(test)]
mod tests;

pub struct State {
    item_id: String,
    title: String,
    path: String,
    entries: Vec<ItemHistorySummary>,
    selected_entry: Option<String>,
    version_request: u64,
    pub(super) detail: Option<Detail>,
    loading: bool,
    version_loading: bool,
    restoring: bool,
    confirming_restore: bool,
    error: Option<String>,
}

#[derive(Clone, Debug)]
pub enum Message {
    EntriesLoaded(Result<Vec<ItemHistorySummary>, String>),
    EntriesRefreshed(Result<Vec<ItemHistorySummary>, String>),
    Select(String),
    VersionLoaded {
        version: i64,
        request: u64,
        result: Result<ItemHistoryDetail, String>,
    },
    Detail(detail::Message),
    AskRestore,
    CancelRestore,
    ConfirmRestore,
    Restored(Result<Detail, String>),
    Close,
}

pub enum Outcome {
    None,
    LoadVersion {
        entry_id: String,
        version: i64,
        request: u64,
    },
    Restore {
        entry_id: String,
        checksum: String,
    },
    Restored(Detail),
    Copy(String),
    Close,
}

impl State {
    pub fn new(detail: &Detail) -> Self {
        Self {
            item_id: detail.id.clone(),
            title: detail.title.clone(),
            path: detail.path.clone(),
            entries: Vec::new(),
            selected_entry: None,
            version_request: crate::backend::next_view_request(),
            detail: None,
            loading: true,
            version_loading: false,
            restoring: false,
            confirming_restore: false,
            error: None,
        }
    }

    pub fn is_loading(&self) -> bool {
        self.loading
    }

    pub fn is_restoring(&self) -> bool {
        self.restoring
    }

    pub fn item_id(&self) -> &str {
        &self.item_id
    }

    pub fn parse_detail(&self, history: ItemHistoryDetail) -> Result<Detail, String> {
        let type_id = zann_ui_core::item_detail::payload_type_id(&history.payload_json)
            .map_err(|error| error.to_string())?;
        Detail::parse(ItemDetail {
            id: self.item_id.clone(),
            title: self.title.clone(),
            path: self.path.clone(),
            type_id,
            payload_json: history.payload_json,
        })
    }

    pub fn hide_revealed(&mut self) {
        if let Some(detail) = self.detail.as_mut() {
            for field in &mut detail.fields {
                field.revealed = false;
            }
        }
    }

    pub fn has_totp(&self) -> bool {
        self.detail.as_ref().is_some_and(Detail::has_totp)
    }

    pub fn update(&mut self, message: Message) -> Outcome {
        match message {
            Message::EntriesRefreshed(Ok(entries)) => {
                if self.restoring {
                    return Outcome::None;
                }
                let selected = self.selected_entry.clone();
                let unchanged = selected.as_ref().is_some_and(|id| {
                    let old = self.entries.iter().find(|entry| &entry.id == id);
                    let new = entries.iter().find(|entry| &entry.id == id);
                    matches!((old, new), (Some(old), Some(new)) if old.checksum == new.checksum)
                });
                self.entries = entries;
                // Metadata-only updates keep the selected preview and masking.
                // A different payload must discard the stale preview first.
                if !unchanged {
                    self.selected_entry = None;
                    self.detail = None;
                    self.version_loading = false;
                    self.confirming_restore = false;
                    if let Some(entry_id) = selected
                        .filter(|id| self.entries.iter().any(|entry| &entry.id == id))
                        .or_else(|| self.entries.first().map(|entry| entry.id.clone()))
                    {
                        return self.select(entry_id);
                    }
                }
            }
            Message::EntriesRefreshed(Err(error)) => self.error = Some(error),
            Message::EntriesLoaded(Ok(entries)) => {
                self.loading = false;
                self.entries = entries;
                self.error = None;
                if let Some(entry_id) = self.entries.first().map(|entry| entry.id.clone()) {
                    return self.select(entry_id);
                }
            }
            Message::EntriesLoaded(Err(error)) => {
                self.loading = false;
                self.error = Some(error);
            }
            Message::Select(entry_id) => return self.select(entry_id),
            Message::VersionLoaded {
                version,
                request,
                result,
            } => {
                if self.version_request != request || self.selected_entry.is_none() {
                    return Outcome::None;
                }
                self.version_loading = false;
                match result.and_then(|history| {
                    if !self.entries.iter().any(|entry| {
                        Some(&entry.id) == self.selected_entry.as_ref()
                            && entry.version == version
                            && entry.checksum == history.checksum
                    }) {
                        return Err(t("errors.history_changed"));
                    }
                    self.parse_detail(history)
                }) {
                    Ok(detail) => {
                        self.detail = Some(detail);
                        self.error = None;
                    }
                    Err(error) => self.error = Some(error),
                }
            }
            Message::Detail(detail::Message::OpenWebsite(_)) => {} // Dispatched by the workspace.
            Message::Detail(detail::Message::Copy { value, .. }) => {
                return Outcome::Copy(value);
            }
            Message::Detail(message @ detail::Message::ToggleReveal(_)) => {
                if let Some(detail) = self.detail.as_mut() {
                    detail.update(message);
                }
            }
            Message::AskRestore => {
                if self.selected_entry.is_some() && !self.restoring {
                    self.confirming_restore = true;
                }
            }
            Message::CancelRestore => self.confirming_restore = false,
            Message::ConfirmRestore => {
                let Some(id) = self.selected_entry.as_ref() else {
                    return Outcome::None;
                };
                let Some(entry) = self.entries.iter().find(|entry| &entry.id == id) else {
                    return Outcome::None;
                };
                if self.restoring || !self.confirming_restore || self.detail.is_none() {
                    return Outcome::None;
                }
                self.confirming_restore = false;
                self.restoring = true;
                self.error = None;
                return Outcome::Restore {
                    entry_id: entry.id.clone(),
                    checksum: entry.checksum.clone(),
                };
            }
            Message::Restored(Ok(detail)) => return Outcome::Restored(detail),
            Message::Restored(Err(error)) => {
                self.restoring = false;
                self.error = Some(error);
            }
            Message::Close if self.restoring => {}
            Message::Close => return Outcome::Close,
        }
        Outcome::None
    }

    fn select(&mut self, id: String) -> Outcome {
        if self.loading || self.restoring || self.selected_entry.as_ref() == Some(&id) {
            return Outcome::None;
        }
        let Some(entry) = self.entries.iter().find(|entry| entry.id == id) else {
            return Outcome::None;
        };
        self.selected_entry = Some(id.clone());
        self.version_request = crate::backend::next_view_request();
        self.detail = None;
        self.version_loading = true;
        self.confirming_restore = false;
        self.error = None;
        Outcome::LoadVersion {
            entry_id: id,
            version: entry.version,
            request: self.version_request,
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        self.preview(false, false)
    }

    pub(super) fn preview(&self, wide: bool, held: bool) -> Element<'_, Message> {
        let spacing = theme::spacing();
        let display_title = zann_ui_core::item::display_item_title(&self.title);
        let title_widget: Element<'_, Message> = if display_title != self.title {
            widget::tooltip(
                widget::text::caption(display_title),
                widget::text::body(self.title.clone()),
                widget::tooltip::Position::Bottom,
            )
            .into()
        } else {
            widget::text::caption(display_title).into()
        };
        let header = widget::row::with_capacity(2)
            .push(
                widget::column::with_capacity(2)
                    .push(widget::text::title4(t("items.historyTimeTravelTitle")))
                    .push(title_widget)
                    .width(Length::Fill),
            )
            .push(widget::button::standard(t("common.close")).on_press(Message::Close))
            .spacing(spacing.space_s)
            .align_y(Alignment::Center);

        let mut page = widget::column::with_capacity(3)
            .push(header)
            .spacing(spacing.space_s)
            .padding(spacing.space_s)
            .height(Length::Fill);

        if self.loading {
            return page
                .push(super::centered(widget::text::body(t(
                    "items.previousPasswordsLoading",
                ))))
                .into();
        }

        if self.entries.is_empty() {
            page = page.push(super::centered(widget::text::body(t("items.historyEmpty"))));
        } else {
            let mut versions = widget::list_column();
            for entry in &self.entries {
                versions = versions.add(
                    widget::list::button(history_row(entry))
                        .selected(self.selected_entry.as_ref() == Some(&entry.id))
                        .on_press(Message::Select(entry.id.clone())),
                );
            }

            let version_detail: Element<'_, Message> = if self.version_loading {
                super::centered(widget::text::body(t("items.historyVersionLoading")))
            } else if let (Some(detail), Some(entry)) = (
                self.detail.as_ref(),
                self.entries
                    .iter()
                    .find(|entry| Some(&entry.id) == self.selected_entry.as_ref()),
            ) {
                let mut content = widget::column::with_capacity(4)
                    .push(widget::text::heading(format!(
                        "{} v{}",
                        t("items.historyVersionTitle"),
                        entry.version
                    )))
                    .push(detail.preview(wide, held).map(Message::Detail))
                    .spacing(spacing.space_s);

                if self.confirming_restore {
                    content = content
                        .push(widget::text::body(t("items.restorePreviousMessage")))
                        .push(
                            widget::row::with_capacity(2)
                                .push(
                                    widget::button::standard(t("common.cancel"))
                                        .on_press(Message::CancelRestore),
                                )
                                .push(
                                    widget::button::suggested(t("items.restorePreviousConfirm"))
                                        .on_press(Message::ConfirmRestore),
                                )
                                .spacing(spacing.space_s),
                        );
                } else {
                    let mut restore = widget::button::standard(if self.restoring {
                        t("common.loading")
                    } else {
                        t("items.historyRestore")
                    });
                    if !self.restoring {
                        restore = restore.on_press(Message::AskRestore);
                    }
                    content = content.push(restore);
                }
                widget::scrollable(content).height(Length::Fill).into()
            } else {
                super::centered(widget::text::body(t("items.historyVersionMissing")))
            };

            page = page.push(
                widget::row::with_capacity(3)
                    .push(
                        widget::scrollable(versions.into_element())
                            .width(Length::Fixed(230.0))
                            .height(Length::Fill),
                    )
                    .push(widget::divider::vertical::default())
                    .push(
                        widget::container(version_detail)
                            .padding([0, spacing.space_s])
                            .width(Length::Fill)
                            .height(Length::Fill),
                    )
                    .height(Length::Fill),
            );
        }

        if let Some(error) = self.error.as_ref() {
            page = page.push(widget::text::caption(error.clone()));
        }
        page.into()
    }
}

fn history_row(entry: &ItemHistorySummary) -> Element<'_, Message> {
    let spacing = theme::spacing();
    let author = zann_ui_core::item_detail::history_author(
        entry.changed_by_name.as_deref(),
        &entry.changed_by_email,
    );
    let change = t(zann_ui_core::item_detail::history_change_label(
        entry.change_type,
    ));
    let status = if entry.pending {
        format!(" · {}", t("items.historyLocalVersion"))
    } else {
        String::new()
    };
    widget::column::with_capacity(3)
        .push(widget::text::body(format!(
            "v{} · {change}{status}",
            entry.version
        )))
        .push(widget::text::caption(format_timestamp(&entry.created_at)))
        .push(widget::text::caption(author.to_string()))
        .spacing(spacing.space_xxxs)
        .into()
}
