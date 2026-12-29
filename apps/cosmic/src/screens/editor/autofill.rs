//! Native controls for the ordered website pairs in the shared draft.
use super::{multiline_content, Message, State};
use crate::i18n::t;
use cosmic::{iced::Length, theme, widget, Element};
use zann_ui_core::item_editor::{DraftError, MatchMode, MatchRules, Website};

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

    pub(super) fn websites_view<'a>(&'a self, sites: Vec<Website<'a>>) -> Element<'a, Message> {
        let spacing = theme::spacing();
        let mut controls =
            widget::column::with_capacity(sites.len() * 4 + 1).spacing(spacing.space_s);
        for (slot, site) in sites.into_iter().enumerate() {
            let index = site.url_index;
            let input: Element<'_, Message> =
                if self.draft.fields[index].masked_for(&self.draft.type_id) {
                    widget::text_input::secure_input(
                        t("fields.url"),
                        &site.url.value,
                        Some(Message::ToggleReveal(index)),
                        !self.revealed[index],
                    )
                    .on_input(move |value| Message::FieldValue(index, value))
                    .width(Length::Fill)
                    .into()
                } else {
                    widget::text_input::text_input(t("fields.url"), &site.url.value)
                        .on_input(move |value| Message::FieldValue(index, value))
                        .width(Length::Fill)
                        .into()
                };
            let modes = MatchMode::ALL;
            let labels: Vec<_> = modes.iter().map(|mode| t(mode.translation_key())).collect();
            let selected = modes.iter().position(|mode| *mode == site.rules.mode());
            let pattern = site.rules.pattern().to_string();
            controls = controls
                .push(widget::divider::horizontal::default())
                .push(
                    widget::row::with_capacity(2)
                        .push(input)
                        .push(
                            widget::button::icon(widget::icon::from_name("edit-delete-symbolic"))
                                .tooltip(t("autofill.removeWebsite"))
                                .on_press(Message::RemoveWebsite(slot)),
                        )
                        .spacing(spacing.space_xs),
                )
                .push(widget::text::caption(t("fields.match_rules")))
                .push(widget::dropdown(labels, selected, move |index| {
                    Message::SetRules(slot, MatchRules::with_mode(modes[index], pattern.clone()))
                }));
            if site.rules.mode() == MatchMode::Regex {
                controls = controls.push(
                    widget::text_input::text_input(
                        t("autofill.pattern"),
                        site.rules.pattern().to_string(),
                    )
                    .on_input(move |pattern| {
                        Message::SetRules(slot, MatchRules::Regex { pattern })
                    }),
                );
            }
        }
        let add = widget::button::standard(t("autofill.addWebsite"))
            .on_press(Message::AddWebsite(MatchMode::Host));
        let sso = widget::button::standard(t("autofill.addSsoPortal"))
            .on_press(Message::AddWebsite(MatchMode::Sso));
        controls.push(add).push(sso).into()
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
