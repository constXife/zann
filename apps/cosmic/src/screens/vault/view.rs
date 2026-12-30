pub(super) const ROW_HEIGHT: f32 = 64.0;
use super::*;
use crate::brand;
mod actions;
mod inspector;
use cosmic::iced::advanced::text::{Ellipsize, EllipsizeHeightLimit, Wrapping};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListEmptyState {
    Loading,
    FirstSync,
    NoSearchResults,
    EmptyCategory,
    Failed,
}

impl State {
    pub fn empty_state(&self) -> Option<ListEmptyState> {
        if !self.visible().is_empty() {
            None
        } else if self.awaiting_first_sync() {
            Some(ListEmptyState::FirstSync)
        } else if self.searching || self.busy {
            Some(ListEmptyState::Loading)
        } else if self.list_error.is_some() {
            Some(ListEmptyState::Failed)
        } else if self.category_needs_prefetch() {
            Some(ListEmptyState::Loading)
        } else if !self.query.trim().is_empty() || self.dates.range().is_some() {
            Some(ListEmptyState::NoSearchResults)
        } else {
            Some(ListEmptyState::EmptyCategory)
        }
    }

    pub(super) fn displayed_error(&self) -> Option<&String> {
        self.list_error.as_ref().or(self.error.as_ref())
    }

    pub fn empty_create_action(&self) -> Option<zann_ui_core::categories::CategoryCreateAction> {
        let selected = self.selected_category()?;
        category_views(&self.counts, self.vault_scope()?)
            .into_iter()
            .find(|view| view.id == selected)?
            .create_action
    }

    pub fn view(&self) -> Element<'_, Message> {
        widget::row::with_capacity(3)
            .push(widget::container(self.list_view()).width(Length::Fixed(self.list_width())))
            .push(self.handle_view())
            .push(widget::container(self.detail_view()).width(Length::Fill))
            .height(Length::Fill)
            .into()
    }

    fn handle_view(&self) -> Element<'_, Message> {
        widget::divider::vertical::default()
            .apply(widget::container)
            .width(Length::Fixed(layout::HANDLE))
            .height(Length::Fill)
            .align_x(Alignment::Center)
            .apply(widget::mouse_area)
            .interaction(mouse::Interaction::ResizingHorizontally)
            .on_press(Message::ResizeStart)
            .into()
    }

    fn other_matches(&self) -> usize {
        filtered_indices(
            &self.items,
            &ItemFilter {
                query: self.filter().query,
                ..Default::default()
            },
        )
        .len()
    }

    fn list_view(&self) -> Element<'_, Message> {
        let spacing = theme::spacing();
        let visible: Vec<_> = self.visible_rows().collect();
        let search = widget::text_input::search_input(t("items.searchPlaceholder"), &self.query)
            .id(self.search_id.clone())
            .on_focus(Message::SearchFocus(true))
            .on_unfocus(Message::SearchFocus(false))
            .on_submit(|_| Message::OpenResult)
            .on_input(Message::QueryInput)
            .on_clear(Message::ClearQuery)
            .width(Length::Fill);

        let search = widget::row::with_capacity(2)
            .push(search)
            .push(
                widget::button::icon(widget::icon::from_name("view-filter-symbolic"))
                    .tooltip(t("nav.folders"))
                    .selected(self.results.filters_open || self.results.folder != FolderFilter::Any)
                    .on_press_maybe(self.can_focus_search().then_some(Message::ToggleFilters)),
            )
            .spacing(spacing.space_xs)
            .align_y(Alignment::Center);
        let mut create = widget::button::icon(widget::icon::from_name("list-add-symbolic"))
            .class(theme::Button::Suggested)
            .tooltip(format!("{} · Ctrl+N", t("common.create")));
        if self.can_create() {
            create = create.on_press(Message::OpenCreate);
        }
        let mut toolbar = widget::row::with_capacity(2)
            .push(
                widget::container(widget::text::title4(self.selected_category_label()))
                    .width(Length::Fill),
            )
            .spacing(spacing.space_s)
            .align_y(Alignment::Center)
            .height(Length::Fixed(36.0))
            .width(Length::Fill);
        if self.in_trash() {
            toolbar = toolbar.push(
                widget::button::text(t("items.emptyTrash")).on_press_maybe(
                    self.can_change_trash()
                        .then_some(Message::Trash(TrashKind::Empty, None)),
                ),
            );
        } else if self.can_create() {
            toolbar = toolbar.push(create).push(self.create_types());
        }

        let list: Element<'_, Message> = if let Some(state) = self.empty_state() {
            let mut content = widget::column::with_capacity(2).spacing(spacing.space_s);
            match state {
                ListEmptyState::FirstSync => {
                    content = content.push(widget::text::title4(t("sync.firstSyncTitle")));
                    if let Some(error) = &self.progress.failure {
                        content = content.push(widget::text::body(error.clone())).push(
                            widget::button::standard(t("common.retry")).on_press_maybe(
                                (!self.progress.running).then_some(Message::SyncNow),
                            ),
                        );
                    } else {
                        content = content
                            .push(widget::progress_bar::indeterminate_circular().size(24.0))
                            .push(widget::text::body(t("sync.firstSyncBody")));
                    }
                }
                ListEmptyState::Loading => {
                    content = content
                        .push(widget::progress_bar::indeterminate_circular().size(24.0))
                        .push(widget::text::body(t("common.loading")))
                }
                ListEmptyState::NoSearchResults => {
                    let count = self.other_matches();
                    content = content.push(widget::text::body(t(if count > 0 {
                        "items.noFilteredResults"
                    } else {
                        "items.noSearchResults"
                    })));
                    if count > 0 {
                        let label = if self.next_cursor.is_some() {
                            t("items.allMatches")
                        } else {
                            format!("{} ({count})", t("nav.allItems"))
                        };
                        content = content
                            .push(widget::button::suggested(label).on_press(Message::AllMatches));
                    }
                    content = content.push(
                        widget::button::standard(t("items.clearSearch"))
                            .on_press(Message::ClearFilters),
                    );
                }
                ListEmptyState::EmptyCategory => {
                    content = content.push(widget::text::body(t("workspace.emptyBody")));
                    if self.results.folder != FolderFilter::Any && self.other_matches() > 0 {
                        content = content.push(
                            widget::button::standard(t("nav.allItems"))
                                .on_press(Message::AllMatches),
                        );
                    }
                    if let Some(action) = self.empty_create_action() {
                        let button = widget::button::suggested(t(&action.label_key))
                            .on_press_maybe(self.can_create().then_some(Message::OpenCreate));
                        content = content.push(button);
                    }
                }
                ListEmptyState::Failed => {} // The existing error row carries the failure.
            }
            widget::container(content)
                .width(Length::Fill)
                .padding(spacing.space_m)
                .into()
        } else {
            let selected = self.selected_item_id();
            let mut column = widget::column::with_capacity(visible.len());
            let muted = brand::muted();
            for (index, row) in visible.iter().enumerate() {
                let id = &row.summary.id;
                let active = self.results.cursor.map_or_else(
                    || selected == Some(id.as_str()) || self.batch.rows.contains_key(id),
                    |cursor| cursor == index,
                );
                column = column.push(widget::context_menu(
                    widget::button::custom(item_row(row, active, muted))
                        .id(row.button_id.clone())
                        .class(brand::row(active))
                        .padding([8, 12])
                        .height(Length::Fixed(ROW_HEIGHT))
                        .width(Length::Fill)
                        .on_press_maybe(
                            self.can_focus_search().then(|| Message::Select(id.clone())),
                        ),
                    self.row_menu(&row.summary),
                ));
            }
            column.into()
        };

        let list_status = if visible.is_empty() && !self.searching && !self.busy {
            String::new()
        } else if self.searching || self.busy {
            t("common.loading")
        } else if self.items.len() >= ITEM_CACHE_LIMIT && self.next_cursor.is_some() {
            t_args(
                "items.memoryWindow",
                &[
                    ("loaded", &self.items.len().to_string()),
                    ("total", &self.total.to_string()),
                ],
            )
        } else if self.next_cursor.is_some() {
            t_args(
                "items.loadedCount",
                &[
                    ("loaded", &self.items.len().to_string()),
                    ("total", &self.total.to_string()),
                    ("shown", &visible.len().to_string()),
                ],
            )
        } else {
            String::new()
        };
        let footer = widget::row::with_capacity(1)
            .push(widget::text::caption(list_status))
            .spacing(spacing.space_xs)
            .align_y(Alignment::Center);

        let mut content = widget::column::with_capacity(6)
            .push(search)
            .push(self.dates.view());
        if self.results.filters_open {
            let labels: Vec<_> = self
                .results
                .folders
                .iter()
                .map(|folder| match folder {
                    FolderFilter::Any => t("items.allFolders"),
                    FolderFilter::WithoutFolder => t("nav.noFolder"),
                    FolderFilter::Path(path) => path.clone(),
                })
                .collect();
            let current = self
                .results
                .folders
                .iter()
                .position(|f| f == &self.results.folder);
            content = content
                .push(widget::dropdown(labels, current, Message::ChooseFolder).width(Length::Fill));
        } else if self.results.folder != FolderFilter::Any {
            let label = match &self.results.folder {
                FolderFilter::Path(path) => path.clone(),
                _ => t("nav.noFolder"),
            };
            content = content.push(
                widget::button::text(label)
                    .leading_icon(widget::icon::from_name("folder-symbolic"))
                    .trailing_icon(widget::icon::from_name("window-close-symbolic"))
                    .on_press(Message::ChooseFolder(0)),
            );
        }
        content = content.push(toolbar).push(
            widget::scrollable(list)
                .id("vault-results")
                .height(Length::Fill)
                .on_scroll(|viewport| {
                    let offset = viewport.absolute_offset().y;
                    let bounds = viewport.bounds();
                    let content = viewport.content_bounds();
                    Message::ListScrolled {
                        remaining: (content.height - offset - bounds.height).max(0.0),
                        viewport_height: bounds.height,
                    }
                }),
        );

        if let Some(error) = self.displayed_error() {
            content = content.push(
                widget::row::with_capacity(2)
                    .push(widget::text::caption(error.clone()).width(Length::Fill))
                    .push(
                        widget::button::icon(widget::icon::from_name("edit-copy-symbolic"))
                            .tooltip(t("common.copy"))
                            .on_press(Message::CopyError),
                    )
                    .spacing(spacing.space_xs)
                    .align_y(Alignment::Center),
            );
        }

        // Keep loading/status feedback from resizing the list viewport.
        content
            .push(widget::container(footer).height(Length::Fixed(24.0)))
            .spacing(spacing.space_s)
            .padding(spacing.space_s)
            .into()
    }
}

pub(super) fn vault_label(vault: &VaultSummary) -> String {
    let kind = if vault.kind == zann_core::VaultKind::Shared {
        t("nav.shared")
    } else {
        t("nav.personal")
    };
    if vault.name == kind {
        format!("{kind} ({})", vault.item_count)
    } else {
        format!("{kind} · {} ({})", vault.name, vault.item_count)
    }
}

fn item_row(
    row: &ItemSummaryView,
    active: bool,
    muted: cosmic::iced::Color,
) -> Element<'_, Message> {
    let item = &row.summary;
    let mut title = widget::text::heading(zann_ui_core::item::display_item_title(&item.title))
        .wrapping(Wrapping::None)
        .ellipsize(Ellipsize::End(EllipsizeHeightLimit::Lines(1)))
        .width(Length::Fill);
    if active {
        title = title.class(brand::accent());
    }
    let mut text = widget::column::with_capacity(2).spacing(3).push(title);
    let subtitle = item.subtitle.as_ref().map(|subtitle| subtitle.as_str());
    if let Some(caption) = item
        .search_match
        .as_ref()
        .and_then(crate::i18n::search_caption)
        .or_else(|| zann_ui_core::item_caption(subtitle, &item.path))
    {
        text = text.push(
            widget::text::caption(caption)
                .class(muted)
                .wrapping(Wrapping::None)
                .ellipsize(Ellipsize::End(EllipsizeHeightLimit::Lines(1)))
                .width(Length::Fill),
        );
    }
    let icon: Element<'_, Message> = match (&row.raster, item.card_network) {
        (None, Some(network)) => crate::screens::card_network::mark(network, 28.0),
        (None, _) if item.type_id == "login" && !item.title.trim().is_empty() => {
            let initial = item
                .title
                .trim_start()
                .chars()
                .take(1)
                .flat_map(char::to_uppercase)
                .take(1)
                .collect::<String>();
            widget::container(widget::text::heading(initial))
                .width(28)
                .height(28)
                .align_x(Alignment::Center)
                .align_y(Alignment::Center)
                .class(theme::Container::custom(brand::surface))
                .into()
        }
        (raster, _) => item_icon(&item.type_id, raster.as_ref(), 28).into(),
    };
    widget::row::with_capacity(2)
        .height(Length::Fill)
        .push(icon)
        .push(text.width(Length::Fill))
        .spacing(12)
        .align_y(Alignment::Center)
        .into()
}

fn item_icon(
    type_id: &str,
    raster: Option<&widget::icon::Handle>,
    size: u16,
) -> widget::icon::Icon {
    if let Some(icon) = raster {
        return icon.clone().icon().size(size);
    }

    let name = match type_id {
        "login" => "dialog-password-symbolic",
        "note" => "text-x-generic-symbolic",
        "card" => "payment-card-symbolic",
        "identity" => "contact-new-symbolic",
        "api" => "network-server-symbolic",
        _ => "view-list-symbolic",
    };
    widget::icon::from_name(name).size(size).icon()
}
