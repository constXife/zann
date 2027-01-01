use super::*;
use crate::i18n::type_label;
use cosmic::widget::menu::{self, Tree};
use zann_ui_core::item_editor::editable_field_schemas;

fn entry(label: String, message: Message) -> Tree<Message> {
    let button: Element<'static, Message> =
        menu::menu_button(vec![widget::text::body(label).into()])
            .on_press(message)
            .into();
    Tree::new(button)
}

fn danger_entry(label: String, message: Message) -> Tree<Message> {
    let button: Element<'static, Message> =
        menu::menu_button(vec![widget::text::body(label).into()])
            .class(brand::danger())
            .on_press(message)
            .into();
    Tree::new(button)
}

fn actions(deleted: bool) -> &'static [TrashKind] {
    if deleted {
        &[TrashKind::Restore, TrashKind::Purge]
    } else {
        &[TrashKind::Move]
    }
}

impl State {
    pub(super) fn create_types(&self) -> Element<'static, Message> {
        let items = editable_field_schemas()
            .map(|(kind, _)| entry(type_label(kind), Message::CreateType(kind.clone())))
            .collect::<Vec<_>>();
        let root: Element<'static, Message> =
            widget::button::icon(widget::icon::from_name("pan-down-symbolic"))
                .tooltip(t("create.itemType"))
                .into();
        menu::bar(vec![Tree::with_children(root, items)])
            .item_width(menu::ItemWidth::Uniform(260))
            .item_height(menu::ItemHeight::Dynamic(36))
            .into()
    }

    pub(super) fn card_menu(&self) -> Option<Element<'static, Message>> {
        if self.in_trash() || !self.detail_ready() {
            return None;
        }
        let mut items = Vec::with_capacity(2);
        if self.can_edit() {
            items.push(entry(t("items.historyOpen"), Message::OpenHistory));
        }
        if self.can_change_trash() {
            items.push(danger_entry(
                t(TrashKind::Move.key()),
                Message::Trash(TrashKind::Move, None),
            ));
        }
        if items.is_empty() {
            return None;
        }
        let root: Element<'static, Message> =
            widget::button::icon(widget::icon::from_name("view-more-horizontal-symbolic")).into();
        Some(
            menu::bar(vec![Tree::with_children(root, items)])
                .item_width(menu::ItemWidth::Uniform(200))
                .item_height(menu::ItemHeight::Dynamic(36))
                .into(),
        )
    }

    pub(super) fn row_menu(&self, row: &ItemSummary) -> Option<Vec<Tree<Message>>> {
        if !self.can_focus_search() {
            return None;
        }
        let mut menu = vec![entry(t("items.selectAll"), Message::SelectAll)];
        if self.can_change_trash() {
            for kind in actions(row.deleted) {
                let message = Message::Trash(*kind, Some((row.id.clone(), row.revision.clone())));
                menu.push(if *kind == TrashKind::Restore {
                    entry(t(kind.key()), message)
                } else {
                    danger_entry(t(kind.key()), message)
                });
            }
        }
        Some(menu)
    }
    pub(super) fn action_buttons(&self) -> Element<'static, Message> {
        let mut buttons = widget::row::with_capacity(2).spacing(6);
        for kind in actions(self.in_trash()) {
            let action = self
                .can_change_trash()
                .then_some(Message::Trash(*kind, None));
            let label = t(kind.key());
            buttons = if kind.permanent() {
                buttons.push(widget::button::destructive(label).on_press_maybe(action))
            } else if *kind == TrashKind::Restore {
                buttons.push(widget::button::suggested(label).on_press_maybe(action))
            } else if !self.batch.rows.is_empty() {
                buttons.push(
                    widget::button::standard(label)
                        .leading_icon(widget::icon::from_name("edit-delete-symbolic"))
                        .class(brand::danger())
                        .on_press_maybe(action),
                )
            } else {
                buttons.push(
                    widget::button::icon(widget::icon::from_name("edit-delete-symbolic"))
                        .class(brand::danger())
                        .tooltip(format!("{label} · Del"))
                        .on_press_maybe(action),
                )
            };
        }
        buttons.into()
    }

    pub(super) fn selection_panel(&self) -> Option<Element<'_, Message>> {
        if self.batch.loading() || self.trash.pending.is_some() {
            let mut column = widget::column::with_capacity(2)
                .align_x(Alignment::Center)
                .spacing(12)
                .push(widget::progress_bar::indeterminate_circular().size(32.));
            if self.batch.loading() {
                column = column.push(
                    widget::button::text(t("common.cancel")).on_press(Message::ClearSelection),
                );
            }
            return Some(crate::screens::centered(column));
        }
        if let Some(prompt) = &self.trash.prompt {
            return Some(crate::screens::centered(brand::confirm_danger_card(
                t(prompt.kind.key()),
                prompt.text.clone(),
                t("common.cancel"),
                t(prompt.kind.key()),
                Message::CancelTrash,
                Message::ConfirmTrash,
            )));
        }
        let mut content = widget::column::with_capacity(3)
            .spacing(16)
            .max_width(480)
            .padding(20);
        if !self.batch.rows.is_empty() {
            content = content
                .push(widget::text::title4(t_args(
                    "items.selectionCount",
                    &[("count", &self.batch.rows.len().to_string())],
                )))
                .push(self.action_buttons())
                .push(widget::button::text(t("common.cancel")).on_press(Message::ClearSelection));
        } else {
            return None;
        }
        Some(crate::screens::centered(content))
    }
}
