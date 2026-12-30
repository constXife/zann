use super::*;
use crate::i18n::type_label;

impl State {
    /// The detail column remains present with no selection so choosing an item
    /// never changes the list's geometry.
    pub(super) fn detail_view(&self) -> Element<'_, Message> {
        if let Some(panel) = self.selection_panel() {
            return panel;
        }
        let spacing = theme::spacing();
        let wide = self.content_width
            - self.list_width()
            - layout::HANDLE
            - 2.0 * f32::from(spacing.space_m)
            >= 420.;
        let body: Element<'_, Message> = match (
            self.editor.as_ref(),
            self.history.as_ref(),
            self.detail.as_ref(),
        ) {
            (Some(editor), _, _) => widget::container(editor.view().map(Message::Editor))
                .height(Length::Fill)
                .padding(spacing.space_s)
                .into(),
            (None, Some(history), _) => history.preview(wide, self.held).map(Message::History),
            (None, None, Some(detail)) => {
                let raster = self
                    .items
                    .iter()
                    .find(|row| row.summary.id == detail.id)
                    .and_then(|row| row.raster.as_ref());
                let folder = zann_ui_core::folder_of(&detail.path)
                    .map(str::to_owned)
                    .unwrap_or_else(|| t("nav.noFolder"));
                let header = widget::row::with_capacity(3)
                    .push(widget::icon::from_name("folder-symbolic").size(16).icon())
                    .push(
                        widget::text::caption(folder)
                            .class(brand::muted())
                            .width(Length::Fill),
                    )
                    .push_maybe((!self.in_trash()).then(|| {
                        widget::button::icon(widget::icon::from_name("edit-symbolic"))
                            .tooltip(format!("{} · Ctrl+E", t("common.edit")))
                            .on_press_maybe(self.can_edit().then_some(Message::OpenEdit))
                    }))
                    .push_maybe(self.detail_ready().then(|| self.action_buttons()))
                    .spacing(spacing.space_xs)
                    .align_y(Alignment::Center);
                let display_title = zann_ui_core::item::display_item_title(&detail.title);
                let title_widget: Element<'_, Message> = if display_title != detail.title {
                    widget::tooltip(
                        widget::text::title3(display_title),
                        widget::text::body(detail.title.clone()),
                        widget::tooltip::Position::Bottom,
                    )
                    .into()
                } else {
                    widget::text::title3(display_title).into()
                };
                let heading = widget::row::with_capacity(2)
                    .push(item_icon(&detail.type_id, raster, 40))
                    .push(
                        widget::column::with_capacity(2)
                            .push(title_widget)
                            .push(widget::text::caption(type_label(&detail.type_id)).class(
                                if detail.type_id == "card" && !theme::is_high_contrast() {
                                    cosmic::iced::Color::WHITE
                                } else {
                                    brand::muted()
                                },
                            ))
                            .spacing(3)
                            .width(Length::Fill),
                    )
                    .spacing(spacing.space_m)
                    .align_y(Alignment::Center);
                let heading: Element<'_, Message> =
                    if detail.type_id == "card" && !theme::is_high_contrast() {
                        let strings = widget::svg(widget::svg::Handle::from_memory(
                            include_bytes!("../../../../../../assets/icons/keyhole/strings.svg")
                                .as_slice(),
                        ))
                        .width(132)
                        .height(64);
                        widget::container(
                            widget::row::with_capacity(2)
                                .push(heading.width(Length::Fill))
                                .push(strings)
                                .align_y(Alignment::Center),
                        )
                        .width(Length::Fill)
                        .padding(16)
                        .class(theme::Container::custom(brand::card))
                        .into()
                    } else {
                        heading.into()
                    };
                let mut footer = widget::row::with_capacity(2).align_y(Alignment::Center);
                let feedback = if detail.copied_field().is_some() {
                    if self.clipboard_seconds == 0 {
                        t("common.copied")
                    } else {
                        t_args(
                            "items.copiedClears",
                            &[("seconds", &self.clipboard_seconds.to_string())],
                        )
                    }
                } else if self.selection.just_saved {
                    t("items.historyLocalVersion")
                } else {
                    String::new()
                };
                footer = footer
                    .push(
                        widget::text::caption(feedback)
                            .width(Length::Fill)
                            .class(brand::accent()),
                    )
                    .push_maybe((!self.in_trash()).then(|| {
                        widget::button::text(t("items.historyOpen"))
                            .leading_icon(widget::icon::from_name("document-open-recent-symbolic"))
                            .on_press_maybe(self.can_edit().then_some(Message::OpenHistory))
                    }));
                let body = widget::column::with_capacity(3)
                    .push(heading)
                    .push(
                        detail
                            .rows(self.detail_ready(), wide, self.held)
                            .map(Message::Detail),
                    )
                    .push(footer)
                    .spacing(spacing.space_m)
                    .width(Length::Fill);
                widget::column::with_capacity(2)
                    .push(header)
                    .push(widget::scrollable(body).height(Length::Fill))
                    .spacing(spacing.space_m)
                    .padding(spacing.space_m)
                    .width(Length::Fill)
                    .max_width(crate::screens::DETAIL_CONTENT_MAX)
                    .into()
            }
            (None, None, None) => {
                let mut placeholder = widget::column::with_capacity(2).spacing(spacing.space_s);
                if self.saved_outside.is_some() {
                    placeholder = placeholder
                        .push(widget::text::heading(t("items.savedOutside")))
                        .push(
                            widget::button::suggested(t("items.showSaved"))
                                .on_press(Message::ShowSaved),
                        );
                } else if let Some(error) = &self.selection.error {
                    placeholder = placeholder.push(widget::text::body(error.clone()));
                    if let Some(id) = self.selected_item_id() {
                        placeholder = placeholder.push(
                            widget::button::standard(t("common.retry"))
                                .on_press(Message::Select(id.to_owned())),
                        );
                    }
                } else if self.selection.loading() {
                    if self.selection.show_loading {
                        placeholder = placeholder.push(widget::text::body(t("common.loading")));
                    }
                } else {
                    placeholder = placeholder.push(widget::text::body(t("items.detailsHint")));
                }
                crate::screens::centered(placeholder)
            }
        };

        body
    }
}
