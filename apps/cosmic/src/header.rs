//! The header bar's app menu.
use super::*;
use zann_cosmic::screens::detail::CopyTarget;

impl App {
    pub(super) fn header_status(&self) -> Vec<Element<'_, Message>> {
        let mut end = Vec::new();
        if matches!(
            self.shell,
            Shell::Ready {
                screen: Screen::Connect { .. },
                ..
            }
        ) {
            end.push(self.keyboard_status.view());
        }
        if matches!(
            self.shell,
            Shell::Ready {
                screen: Screen::Vault(_) | Screen::Settings { .. },
                ..
            }
        ) {
            end.push(
                widget::button::icon(widget::icon::from_name("system-lock-screen-symbolic"))
                    .tooltip(format!("{} · Ctrl+L", t("common.lock")))
                    .on_press(Message::Lock)
                    .into(),
            );
        }
        end
    }

    /// App-level actions live beside the nav toggle instead of taking room
    /// from the item list. The menu stays the same shape while commands that
    /// do not apply to the current screen become disabled.
    pub(super) fn header_menu(&self) -> Vec<Element<'_, Message>> {
        if matches!(self.shell, Shell::Blocked(_)) {
            return Vec::new();
        }

        let command = |label: &str, icon: &str, action: Action| {
            let button = if self.command_enabled(action) {
                menu::Item::Button
            } else {
                menu::Item::ButtonDisabled
            };
            button(
                t(label),
                Some(widget::icon::from_name(icon).handle()),
                action,
            )
        };
        let items = menu::items(
            key_binds(),
            vec![
                command("common.create", "list-add-symbolic", Action::Create),
                command("common.edit", "edit-symbolic", Action::Edit),
                command("common.save", "document-save-symbolic", Action::Save),
                command(
                    "items.copyUsername",
                    "edit-copy-symbolic",
                    Action::Copy(CopyTarget::Username),
                ),
                command(
                    "items.copyPassword",
                    "edit-copy-symbolic",
                    Action::Copy(CopyTarget::Password),
                ),
                command(
                    "items.copyCode",
                    "edit-copy-symbolic",
                    Action::Copy(CopyTarget::Code),
                ),
                menu::Item::Divider,
                command(
                    "items.searchPlaceholder",
                    "system-search-symbolic",
                    Action::Search,
                ),
                command(
                    "settings.accounts.syncNow",
                    "view-refresh-symbolic",
                    Action::Sync,
                ),
                menu::Item::Divider,
                command("common.lock", "system-lock-screen-symbolic", Action::Lock),
                command(
                    "common.settings",
                    "preferences-system-symbolic",
                    Action::Settings,
                ),
                menu::Item::Divider,
                menu::Item::Button(
                    t("common.quit"),
                    Some(widget::icon::from_name("application-exit-symbolic").handle()),
                    Action::Quit,
                ),
            ],
        );
        let root = widget::button::icon(widget::icon::from_name("open-menu-symbolic"))
            .class(cosmic::theme::Button::MenuRoot)
            .apply(Element::from)
            .apply(widget::RcElementWrapper::new);

        vec![menu::bar(vec![menu::Tree::with_children(root, items)])
            .item_width(menu::ItemWidth::Uniform(340))
            .item_height(menu::ItemHeight::Dynamic(36))
            .into()]
    }
}
