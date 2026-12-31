//! Native controls for the ordered website pairs in the shared draft.
use super::fields::{
    menu_check_entry, menu_danger_entry, menu_entry, menu_trigger_label, password_input,
    FIELD_HEIGHT, LABEL_WIDTH,
};
use super::{multiline_content, Message, State};
use crate::i18n::t;
use cosmic::iced::{Alignment, Length};
use cosmic::widget::menu::{self, Tree};
use cosmic::{theme, widget, Element};
use zann_ui_core::item_editor::{
    website_autofill_blocked_http, DraftError, MatchMode, MatchRules, Website,
};

fn rule_picker(slot: usize, active: MatchMode, pattern: String) -> Element<'static, Message> {
    let items = MatchMode::ALL
        .iter()
        .map(|&mode| {
            menu_check_entry(
                t(mode.translation_key()),
                mode == active,
                Message::SetRules(slot, MatchRules::with_mode(mode, pattern.clone())),
            )
        })
        .collect();
    let root: Element<'static, Message> = widget::button::custom(
        widget::row::with_capacity(2)
            .push(widget::text::caption(t(active.translation_key())).class(crate::brand::muted()))
            .push(widget::icon::from_name("pan-down-symbolic").size(12).icon())
            .spacing(4)
            .align_y(Alignment::Center),
    )
    .class(crate::brand::row(false))
    .padding([3, 6])
    .into();
    menu::bar(vec![Tree::with_children(root, items)])
        .item_width(menu::ItemWidth::Uniform(270))
        .item_height(menu::ItemHeight::Dynamic(34))
        .into()
}

fn website_overflow_menu(slot: usize) -> Element<'static, Message> {
    let items = vec![menu_danger_entry(
        t("autofill.removeWebsite"),
        Message::RemoveWebsite(slot),
    )];
    let root: Element<'static, Message> =
        widget::button::icon(widget::icon::from_name("view-more-horizontal-symbolic"))
            .class(crate::brand::row(false))
            .into();
    menu::bar(vec![Tree::with_children(root, items)])
        .item_width(menu::ItemWidth::Uniform(200))
        .item_height(menu::ItemHeight::Dynamic(34))
        .into()
}

impl State {
    pub(super) fn website_edit(&mut self, result: Result<(), DraftError>) {
        self.error = result.err().map(|error| t(error.translation_key()));
        if self.revealed.len() != self.draft.fields.len() {
            self.generator_field = None;
            self.revealed = vec![false; self.draft.fields.len()];
            self.multiline = self
                .draft
                .fields
                .iter()
                .map(|field| multiline_content(&self.draft.type_id, field))
                .collect();
        }
    }

    /// Renders all websites as one compact grouped block inside the main card:
    /// `Website` label on the first row, unified URL + quiet inline rule well
    /// matching the width/height of other fields, and `⋯` in the trailing slot.
    pub(super) fn websites_section<'a>(
        &'a self,
        sites: Vec<Website<'a>>,
        wide: bool,
    ) -> Element<'a, Message> {
        let spacing = theme::spacing();
        let warn_color: cosmic::iced::Color = theme::active().cosmic().warning_color().into();
        let mut block = widget::column::with_capacity(sites.len() + 1)
            .spacing(spacing.space_xxs)
            .width(Length::Fill);

        if !wide {
            block = block.push(
                widget::text::caption(t("autofill.addWebsite")).class(crate::brand::field_label()),
            );
        }

        for (slot, site) in sites.into_iter().enumerate() {
            let index = site.url_index;
            let masked = self.draft.fields[index].masked_for(&self.draft.type_id);
            let editing_this = self.focused_website == Some(slot);
            let rules_picker =
                rule_picker(slot, site.rules.mode(), site.rules.pattern().to_string());
            let overflow = website_overflow_menu(slot);
            let http_blocked = site.rules.mode() != MatchMode::Never
                && website_autofill_blocked_http(&site.url.value);

            let mut site_col = widget::column::with_capacity(3)
                .spacing(spacing.space_xxs)
                .width(Length::Fill);

            if wide {
                let label_slot: Element<'_, Message> = if slot == 0 {
                    widget::text::caption(t("autofill.addWebsite"))
                        .class(crate::brand::field_label())
                        .width(Length::Fixed(LABEL_WIDTH))
                        .into()
                } else {
                    widget::Space::new()
                        .width(Length::Fixed(LABEL_WIDTH))
                        .into()
                };

                let url_inner: Element<'_, Message> = if masked {
                    password_input(
                        "https://example.com".to_owned(),
                        &site.url.value,
                        self.revealed[index],
                        Message::ToggleReveal(index),
                        move |value| Message::FieldValue(index, value),
                    )
                } else if !editing_this
                    && zann_ui_core::field_format::split_url_parts(&site.url.value).is_some()
                {
                    widget::mouse_area(
                        widget::button::custom(crate::brand::url_text_single_line(&site.url.value))
                            .class(crate::brand::row(false))
                            .padding([4, 6])
                            .width(Length::Fill)
                            .on_press(Message::FocusWebsite(Some(slot))),
                    )
                    .interaction(cosmic::iced::mouse::Interaction::Text)
                    .into()
                } else {
                    let mut input =
                        widget::text_input::text_input("https://example.com", &site.url.value)
                            .style(crate::brand::frameless_input())
                            .padding([4, 6])
                            .on_input(move |value| Message::FieldValue(index, value))
                            .on_unfocus(Message::FocusWebsite(None))
                            .width(Length::Fill);
                    if editing_this {
                        input = input.id(self.website_focus_id.clone());
                    }
                    input.into()
                };

                let field_box: Element<'_, Message> = if masked {
                    widget::row::with_capacity(2)
                        .push(url_inner)
                        .push(rules_picker)
                        .spacing(spacing.space_xxs)
                        .align_y(Alignment::Center)
                        .width(Length::Fill)
                        .into()
                } else {
                    widget::container(
                        widget::row::with_capacity(2)
                            .push(url_inner)
                            .push(rules_picker)
                            .spacing(spacing.space_xxs)
                            .align_y(Alignment::Center)
                            .width(Length::Fill),
                    )
                    .padding([0, 2])
                    .height(Length::Fixed(FIELD_HEIGHT))
                    .align_y(Alignment::Center)
                    .width(Length::Fill)
                    .class(theme::Container::custom(crate::brand::field_well(
                        editing_this,
                    )))
                    .into()
                };

                site_col = site_col.push(
                    widget::row::with_capacity(3)
                        .push(label_slot)
                        .push(field_box)
                        .push(overflow)
                        .spacing(spacing.space_xs)
                        .align_y(Alignment::Center)
                        .width(Length::Fill),
                );
            } else {
                let input: Element<'_, Message> = if masked {
                    password_input(
                        "https://example.com".to_owned(),
                        &site.url.value,
                        self.revealed[index],
                        Message::ToggleReveal(index),
                        move |value| Message::FieldValue(index, value),
                    )
                } else if !editing_this
                    && zann_ui_core::field_format::split_url_parts(&site.url.value).is_some()
                {
                    widget::mouse_area(
                        widget::button::custom(crate::brand::url_text_single_line(&site.url.value))
                            .class(crate::brand::url_well())
                            .padding([7, 8])
                            .width(Length::Fill)
                            .on_press(Message::FocusWebsite(Some(slot))),
                    )
                    .interaction(cosmic::iced::mouse::Interaction::Text)
                    .into()
                } else {
                    let mut input =
                        widget::text_input::text_input("https://example.com", &site.url.value)
                            .style(crate::brand::inline_input())
                            .padding([7, 8])
                            .on_input(move |value| Message::FieldValue(index, value))
                            .on_unfocus(Message::FocusWebsite(None))
                            .width(Length::Fill);
                    if editing_this {
                        input = input.id(self.website_focus_id.clone());
                    }
                    input.into()
                };
                site_col = site_col.push(input).push(
                    widget::row::with_capacity(3)
                        .push(widget::Space::new().width(Length::Fill))
                        .push(rules_picker)
                        .push(overflow)
                        .spacing(spacing.space_xxs)
                        .align_y(Alignment::Center)
                        .width(Length::Fill),
                );
            }

            let details_indent = if wide { LABEL_WIDTH + 8.0 } else { 0.0 };
            if http_blocked {
                site_col = site_col.push(
                    widget::container(
                        widget::row::with_capacity(2)
                            .spacing(6)
                            .align_y(Alignment::Center)
                            .push(
                                widget::icon::from_name("dialog-warning-symbolic")
                                    .size(14)
                                    .icon(),
                            )
                            .push(
                                widget::text::caption(t("autofill.httpUnavailable"))
                                    .class(warn_color),
                            ),
                    )
                    .padding(cosmic::iced::Padding::ZERO.left(details_indent))
                    .width(Length::Fill),
                );
            }
            if site.rules.mode() == MatchMode::Regex {
                site_col = site_col.push(
                    widget::container(
                        widget::text_input::text_input(
                            t("autofill.pattern"),
                            site.rules.pattern().to_string(),
                        )
                        .style(crate::brand::inline_input())
                        .padding([7, 8])
                        .on_input(move |pattern| {
                            Message::SetRules(slot, MatchRules::Regex { pattern })
                        }),
                    )
                    .padding(cosmic::iced::Padding::ZERO.left(details_indent))
                    .width(Length::Fill),
                );
            }

            block = block.push(site_col);
        }

        widget::container(block)
            .padding([8, 16])
            .width(Length::Fill)
            .into()
    }

    pub(super) fn website_add_menu(&self) -> Element<'_, Message> {
        let items = vec![
            menu_entry(
                t("autofill.addWebsite"),
                Message::AddWebsite(MatchMode::Host),
            ),
            menu_entry(
                t("autofill.addSsoPortal"),
                Message::AddWebsite(MatchMode::Sso),
            ),
        ];
        let root = menu_trigger_label(format!("+ {}", t("autofill.addWebsiteMenu")));
        menu::bar(vec![Tree::with_children(root, items)])
            .item_width(menu::ItemWidth::Uniform(200))
            .item_height(menu::ItemHeight::Dynamic(34))
            .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn website_controls_pair_urls_with_rules_and_redact_patterns() {
        let mut state = State::create("login").unwrap();
        state.update(Message::Name("site".into()));
        state.update(Message::FieldValue(2, "https://auth.example.net".into()));
        state.update(Message::AddWebsite(MatchMode::Sso));
        assert_eq!(
            state.draft.login_websites().unwrap()[1].rules,
            MatchRules::Sso
        );
        let index = state.draft.login_websites().unwrap()[1].url_index;
        state.update(Message::FieldValue(index, "https://example.com".into()));
        let invalid = Message::SetRules(
            1,
            MatchRules::Regex {
                pattern: "(private-sentinel".into(),
            },
        );
        assert!(!format!("{invalid:?}").contains("private-sentinel"));
        state.update(invalid);
        assert!(state.save_request().is_err());
        state.update(Message::SetRules(1, MatchRules::Never));
        assert!(state.save_request().is_ok());
        state.update(Message::RemoveWebsite(0));
        assert_eq!(
            state.draft.login_websites().unwrap()[0].rules,
            MatchRules::Never
        );
        assert_eq!(state.draft.fields.len(), state.revealed.len());
        assert_eq!(state.draft.fields.len(), state.multiline.len());
    }
}
