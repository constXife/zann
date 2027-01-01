//! OS keyboard state only. No key text is inspected or retained.
mod wayland;

use crate::i18n::t;
use cosmic::iced::{futures::SinkExt, stream, Alignment, Length, Subscription};
use cosmic::{widget, Element};

#[derive(Default)]
pub struct Status {
    layout: Option<Result<String, String>>,
    caps_lock: bool,
}

impl Status {
    pub fn layout_changed(&mut self, layout: Result<String, String>) {
        self.layout = Some(layout);
    }
    pub fn modifiers_changed(&mut self, modifiers: cosmic::iced::keyboard::Modifiers) {
        self.caps_lock = modifiers.contains(cosmic::iced::keyboard::Modifiers::CAPS_LOCK);
    }
    pub fn unfocused(&mut self) {
        self.caps_lock = false;
    }

    /// Compact inline indicator for placing right inside a password field well.
    /// Returns `None` when English is active and Caps Lock is off.
    pub fn inline_view<Message: 'static>(&self) -> Option<Element<'_, Message>> {
        let layout_full = match &self.layout {
            Some(Ok(name)) => visible_layout(name),
            _ => None,
        };
        if layout_full.is_none() && !self.caps_lock {
            return None;
        }
        let mut row = widget::row::with_capacity(2)
            .spacing(4)
            .align_y(Alignment::Center);
        if let Some(full_name) = layout_full {
            let code = short_layout_code(full_name);
            let pill = widget::container(
                widget::row::with_capacity(2)
                    .push(
                        widget::icon::from_name("input-keyboard-symbolic")
                            .size(12)
                            .icon(),
                    )
                    .push(widget::text::caption(code).class(crate::brand::muted()))
                    .spacing(3)
                    .align_y(Alignment::Center),
            )
            .padding([2, 5])
            .class(cosmic::theme::Container::custom(|theme| {
                let ct = theme.cosmic();
                let mut bg: cosmic::iced::Color = ct.on_bg_color().into();
                bg.a = 0.08;
                widget::container::Style {
                    background: Some(cosmic::iced::Background::Color(bg)),
                    border: cosmic::iced::Border {
                        radius: ct.radius_xs().into(),
                        ..Default::default()
                    },
                    ..Default::default()
                }
            }));
            row = row.push(crate::brand::tooltip(pill, full_name.to_owned()));
        }
        if self.caps_lock {
            let amber: cosmic::iced::Color =
                cosmic::theme::active().cosmic().warning_color().into();
            let caps = widget::container(widget::text::caption("⇪").class(amber))
                .padding([2, 5])
                .class(cosmic::theme::Container::custom(|theme| {
                    let ct = theme.cosmic();
                    let mut bg: cosmic::iced::Color = ct.warning_color().into();
                    bg.a = 0.16;
                    widget::container::Style {
                        background: Some(cosmic::iced::Background::Color(bg)),
                        border: cosmic::iced::Border {
                            radius: ct.radius_xs().into(),
                            ..Default::default()
                        },
                        ..Default::default()
                    }
                }));
            row = row.push(crate::brand::tooltip(caps, t("keyboard.capsLock")));
        }
        Some(row.into())
    }

    /// A reserved header slot avoids resizing the form as keyboard state changes.
    pub fn view<Message: 'static>(&self) -> Element<'_, Message> {
        let layout = match &self.layout {
            Some(Ok(name)) => visible_layout(name).unwrap_or_default().to_string(),
            Some(Err(_)) => t("keyboard.unavailable"),
            None => String::new(),
        };
        let mut row = widget::row::with_capacity(3)
            .spacing(8)
            .align_y(Alignment::Center);
        if !layout.is_empty() {
            row = row
                .push(
                    widget::icon::from_name("input-keyboard-symbolic")
                        .size(14)
                        .icon(),
                )
                .push(widget::text::caption(layout));
        }
        if self.caps_lock {
            row = row.push(widget::text::caption(t("keyboard.capsLock")));
        }
        let slot = widget::container(row)
            .width(Length::Fixed(240.0))
            .height(Length::Fixed(24.0))
            .align_x(Alignment::End)
            .align_y(Alignment::Center)
            .padding([0, 8, 0, 0]);
        if let Some(Err(error)) = &self.layout {
            crate::brand::tooltip(slot, error.clone())
        } else {
            slot.into()
        }
    }
}

fn visible_layout(name: &str) -> Option<&str> {
    // XKB supplies canonical layout names, including variants such as English (US).
    (!(name == "English" || name.starts_with("English ("))).then_some(name)
}

fn short_layout_code(name: &str) -> String {
    let base = name.split('(').next().unwrap_or(name).trim();
    match base {
        "Russian" => "RU".to_owned(),
        "Georgian" => "KA".to_owned(),
        "Ukrainian" => "UK".to_owned(),
        "Belarusian" => "BE".to_owned(),
        "German" => "DE".to_owned(),
        "French" => "FR".to_owned(),
        "Spanish" => "ES".to_owned(),
        "Italian" => "IT".to_owned(),
        "Portuguese" => "PT".to_owned(),
        "Polish" => "PL".to_owned(),
        "Turkish" => "TR".to_owned(),
        "Japanese" => "JA".to_owned(),
        "Korean" => "KO".to_owned(),
        "Chinese" => "ZH".to_owned(),
        "Arabic" => "AR".to_owned(),
        "Hebrew" => "HE".to_owned(),
        "Armenian" => "HY".to_owned(),
        "Greek" => "EL".to_owned(),
        "Czech" => "CS".to_owned(),
        "Dutch" => "NL".to_owned(),
        "Swedish" => "SV".to_owned(),
        "Norwegian" => "NO".to_owned(),
        "Finnish" => "FI".to_owned(),
        _ => base
            .chars()
            .filter(|ch| ch.is_alphabetic())
            .take(2)
            .flat_map(char::to_uppercase)
            .collect(),
    }
}

pub fn subscription() -> Subscription<Result<String, String>> {
    Subscription::run(|| {
        stream::channel(1, async |mut output| {
            let (sender, mut receiver) = tokio::sync::watch::channel(None);
            std::thread::spawn(move || {
                if let Err(error) = wayland::observe(&sender) {
                    sender.send_replace(Some(Err(format!("keyboard layout monitor: {error}"))));
                }
            });
            while receiver.changed().await.is_ok() {
                let latest = receiver.borrow_and_update().clone();
                if let Some(value) = latest {
                    if output.send(value).await.is_err() {
                        return;
                    }
                }
            }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn english_variants_are_hidden_and_other_layouts_are_preserved() {
        for name in ["English", "English (US)", "English (UK, Dvorak)"] {
            assert_eq!(visible_layout(name), None);
        }
        for name in ["Russian", "French (Canada)", "Georgian"] {
            assert_eq!(visible_layout(name), Some(name));
        }
    }
    #[test]
    fn caps_uses_authoritative_modifiers_including_on_focus_entry() {
        use cosmic::iced::keyboard::Modifiers;
        let mut status = Status::default();
        status.modifiers_changed(Modifiers::CAPS_LOCK | Modifiers::SHIFT);
        assert!(status.caps_lock);
        status.modifiers_changed(Modifiers::SHIFT);
        assert!(!status.caps_lock);
        status.modifiers_changed(Modifiers::CAPS_LOCK);
        status.unfocused();
        assert!(!status.caps_lock);
    }

    #[test]
    fn inline_indicator_uses_compact_layout_codes_and_hides_english() {
        assert_eq!(short_layout_code("Russian"), "RU");
        assert_eq!(short_layout_code("Georgian (QWERTY)"), "KA");
        assert_eq!(short_layout_code("French (Canada)"), "FR");
        let mut status = Status::default();
        assert!(status.inline_view::<()>().is_none());
        status.layout_changed(Ok("English (US)".into()));
        assert!(status.inline_view::<()>().is_none());
        status.layout_changed(Ok("Russian".into()));
        assert!(status.inline_view::<()>().is_some());
    }
}
