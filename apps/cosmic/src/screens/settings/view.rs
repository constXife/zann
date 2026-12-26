use super::*;
use crate::i18n::{minutes_label, seconds_label};

impl State {
    pub fn view(&self) -> Element<'_, Message> {
        let spacing = theme::spacing();
        let mut sections =
            widget::column::with_capacity(SettingsSection::ALL.len()).spacing(spacing.space_xxs);
        for section in SettingsSection::ALL {
            sections = sections.push(
                widget::button::custom(
                    widget::row::with_capacity(2)
                        .push(
                            widget::icon::from_name(section_icon(*section))
                                .size(16)
                                .icon(),
                        )
                        .push(widget::text::body(t(section.label_key())))
                        .spacing(spacing.space_xs)
                        .align_y(Alignment::Center),
                )
                .class(if *section == self.section {
                    theme::Button::Suggested
                } else {
                    theme::Button::Text
                })
                .width(Length::Fill)
                .on_press(Message::Select(*section)),
            );
        }

        let body = match self.section {
            SettingsSection::General => self.general(),
            SettingsSection::Security => self.security(),
            SettingsSection::Accounts => self.accounts(),
            SettingsSection::Backups => self.backups(),
            SettingsSection::About => self.about(),
        };
        let mut close = widget::button::standard(t("wizard.back"));
        if !self.busy && !self.syncing {
            close = close.on_press(Message::Close);
        }
        let header = widget::row::with_capacity(2)
            .push(widget::text::title3(t("settings.title")).width(Length::Fill))
            .push(close)
            .align_y(Alignment::Center);
        let columns = widget::row::with_capacity(3)
            .push(widget::container(sections).width(Length::Fixed(180.0)))
            .push(widget::divider::vertical::default())
            .push(
                widget::scrollable(widget::container(body).width(Length::Fill).max_width(960.0))
                    .width(Length::Fill)
                    .height(Length::Fill),
            )
            .spacing(spacing.space_s)
            .height(Length::Fill);

        let mut root = widget::column::with_capacity(3).push(header).push(columns);
        if let Some(error) = self.error.as_ref() {
            root = root.push(widget::text::caption(error.clone()));
        }
        root.spacing(spacing.space_s)
            .padding(spacing.space_s)
            .into()
    }

    fn general(&self) -> Element<'_, Message> {
        let mut languages = Vec::with_capacity(LANGUAGES.len() + 1);
        languages.push(t("settings.general.languageSystem"));
        languages.extend(LANGUAGES.iter().map(|(_, name)| (*name).to_string()));
        let selected = self.preferences.language.as_deref().map_or(0, |chosen| {
            LANGUAGES
                .iter()
                .position(|(tag, _)| *tag == chosen)
                .map_or(0, |index| index + 1)
        });
        let appearance = widget::settings::section()
            .title(t("settings.general.appearance"))
            .add(
                widget::settings::item::builder(t("settings.general.language")).control(
                    widget::dropdown(languages, Some(selected), |index| {
                        Message::Set(Change::Language(
                            index.checked_sub(1).map(|index| LANGUAGES[index].0),
                        ))
                    }),
                ),
            );
        let behavior = widget::settings::section()
            .title(t("settings.general.behavior"))
            .add(
                widget::settings::item::builder(t("settings.general.closeToTray"))
                    .description(t("settings.general.closeToTrayHelp"))
                    .toggler(self.close_to_tray, |value| {
                        Message::Set(Change::CloseToTray(value))
                    }),
            );
        widget::settings::view_column(vec![appearance.into(), behavior.into()]).into()
    }

    fn security(&self) -> Element<'_, Message> {
        let preferences = &self.preferences;
        let auto_lock = widget::settings::section()
            .title(t("settings.autolock"))
            .add(
                widget::settings::item::builder(t("settings.autolockAfter")).control(
                    minutes_choice(AUTO_LOCK_MINUTES, preferences.auto_lock_minutes, |value| {
                        Message::Set(Change::AutoLockMinutes(value))
                    }),
                ),
            )
            .add(
                widget::settings::item::builder(t("settings.lockOnFocusLoss"))
                    .toggler(preferences.lock_on_focus_loss, |value| {
                        Message::Set(Change::LockOnFocusLoss(value))
                    }),
            );
        let clipboard = widget::settings::section()
            .title(t("settings.clipboard"))
            .add(
                widget::settings::item::builder(t("settings.clipboardAfter")).control(
                    seconds_choice(
                        CLIPBOARD_SECONDS,
                        preferences.clipboard_clear_seconds,
                        |value| Message::Set(Change::ClipboardSeconds(value)),
                    ),
                ),
            )
            .add(
                widget::settings::item::builder(t("settings.clipboardOnLock"))
                    .toggler(preferences.clipboard_clear_on_lock, |value| {
                        Message::Set(Change::ClipboardOnLock(value))
                    }),
            )
            .add(
                widget::settings::item::builder(t("settings.clipboardOnExit"))
                    .toggler(preferences.clipboard_clear_on_exit, |value| {
                        Message::Set(Change::ClipboardOnExit(value))
                    }),
            )
            .add(
                widget::settings::item::builder(t("settings.clipboardIfUnchanged"))
                    .toggler(preferences.clipboard_clear_if_unchanged, |value| {
                        Message::Set(Change::ClipboardIfUnchanged(value))
                    }),
            );
        let reveal = widget::settings::section().title(t("settings.reveal")).add(
            widget::settings::item::builder(t("settings.revealAfter")).control(seconds_choice(
                REVEAL_SECONDS,
                preferences.auto_hide_reveal_seconds,
                |value| Message::Set(Change::AutoHideRevealSeconds(value)),
            )),
        );

        let mut sections: Vec<Element<'_, Message>> = vec![
            auto_lock.into(),
            clipboard.into(),
            reveal.into(),
            self.password.view().map(Message::Password),
            self.export.security_view().map(Message::ExportStepUp),
        ];
        if let Some(unlock) = self.unlock_section() {
            sections.push(unlock);
        }
        sections.push(self.browser_section());
        sections.push(self.account_keys_view());
        widget::settings::view_column(sections).into()
    }

    fn about(&self) -> Element<'_, Message> {
        let logs = self.data_root.join("logs");
        let app = widget::settings::section()
            .title("zann")
            .add(
                widget::settings::item::builder(t("settings.about.version"))
                    .control(widget::text::monotext(env!("CARGO_PKG_VERSION"))),
            )
            .add(
                widget::settings::item::builder(t("settings.about.openDataFolder"))
                    .description(self.data_root.display().to_string())
                    .control(
                        widget::button::standard(t("common.open"))
                            .on_press(Message::Open(self.data_root.display().to_string())),
                    ),
            )
            .add(
                widget::settings::item::builder(t("settings.about.viewLogs")).control(
                    widget::button::standard(t("common.open"))
                        .on_press(Message::Open(logs.display().to_string())),
                ),
            );
        let links = widget::settings::section()
            .title(t("settings.about.links"))
            .add(
                widget::settings::item::builder(t("settings.about.documentation")).control(
                    widget::button::standard(t("common.open"))
                        .on_press(Message::Open(DOCS_URL.into())),
                ),
            )
            .add(
                widget::settings::item::builder(t("settings.about.sourceCode")).control(
                    widget::button::standard(t("common.open"))
                        .on_press(Message::Open(SOURCE_URL.into())),
                ),
            );
        widget::settings::view_column(vec![app.into(), links.into()]).into()
    }
}

fn section_icon(section: SettingsSection) -> &'static str {
    match section {
        SettingsSection::General => "preferences-system-symbolic",
        SettingsSection::Security => "channel-secure-symbolic",
        SettingsSection::Accounts => "system-users-symbolic",
        SettingsSection::Backups => "document-save-symbolic",
        SettingsSection::About => "help-about-symbolic",
    }
}

fn minutes_choice(
    options: &'static [u32],
    selected: u32,
    on_select: fn(u32) -> Message,
) -> Element<'static, Message> {
    let labels = options.iter().copied().map(minutes_label).collect();
    choice(options, labels, selected, on_select)
}

fn seconds_choice(
    options: &'static [u32],
    selected: u32,
    on_select: fn(u32) -> Message,
) -> Element<'static, Message> {
    let labels = options.iter().copied().map(seconds_label).collect();
    choice(options, labels, selected, on_select)
}

fn choice(
    options: &'static [u32],
    labels: Vec<String>,
    selected: u32,
    on_select: fn(u32) -> Message,
) -> Element<'static, Message> {
    let index = options.iter().position(|value| *value == selected);
    widget::dropdown(labels, index, move |index| on_select(options[index])).into()
}
