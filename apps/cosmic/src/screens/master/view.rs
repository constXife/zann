use super::*;
use crate::brand;
use crate::i18n::t;
use crate::keyboard_status;
use crate::screens::centered;
use cosmic::iced::{Alignment, Length};
use cosmic::{theme, widget, Element};

const FORM_WIDTH: f32 = 340.0;
const UNLOCK_FIELD_HEIGHT: f32 = 40.0;

impl State {
    pub fn view(&self) -> Element<'_, Message> {
        self.view_inner(None)
    }

    pub fn view_with_keyboard<'a>(
        &'a self,
        keyboard: &'a keyboard_status::Status,
    ) -> Element<'a, Message> {
        self.view_inner(Some(keyboard))
    }

    fn view_inner<'a>(
        &'a self,
        keyboard: Option<&'a keyboard_status::Status>,
    ) -> Element<'a, Message> {
        let spacing = theme::spacing();
        let show_key_badge = self.mode == Mode::Unlock
            && self.is_hardware_key_source()
            && matches!(self.activity, Activity::WaitingKey | Activity::KeyFailed);

        let mut form = widget::column::with_capacity(10)
            .push(brand::welcome_mark_with_key(show_key_badge))
            .push(
                widget::text::title3(t(self.mode.title_key()))
                    .width(Length::Fill)
                    .align_x(Alignment::Center),
            )
            .spacing(spacing.space_s)
            .align_x(Alignment::Center)
            .width(Length::Fixed(FORM_WIDTH));

        if let Some(notice) = self.notice.as_ref() {
            form = form.push(
                widget::text::body(notice.clone())
                    .width(Length::Fill)
                    .align_x(Alignment::Center),
            );
        }

        match self.activity {
            Activity::WaitingKey => {
                let prompt = if self.is_hardware_key_source() {
                    t("unlock.touchSecurityKey")
                } else {
                    t("unlock.unlocking")
                };
                form = form
                    .push(
                        widget::text::body(prompt)
                            .class(brand::muted())
                            .width(Length::Fill)
                            .align_x(Alignment::Center),
                    )
                    .push(widget::Space::new().height(4))
                    .push(
                        widget::button::standard(t("unlock.usePasswordInstead"))
                            .on_press(Message::SwitchToPassword),
                    );
            }
            Activity::KeyFailed => {
                form = form
                    .push(
                        widget::text::body(t("unlock.securityKeyNoResponse"))
                            .class(brand::muted())
                            .width(Length::Fill)
                            .align_x(Alignment::Center),
                    )
                    .push(widget::Space::new().height(4))
                    .push(
                        widget::row::with_capacity(2)
                            .spacing(spacing.space_xs)
                            .align_y(Alignment::Center)
                            .push(
                                widget::button::suggested(t("unlock.hardwareKeyRetry"))
                                    .on_press(Message::UseRemembered),
                            )
                            .push(
                                widget::button::standard(t("unlock.usePasswordInstead"))
                                    .on_press(Message::SwitchToPassword),
                            ),
                    );
            }
            Activity::Password | Activity::CheckingPassword => {
                form = self.push_password_form(form, keyboard);
            }
        }

        let recovery_enabled = self.activity != Activity::CheckingPassword;
        let recovery = widget::button::custom(
            widget::text::caption(t("recovery.title")).class(brand::field_label()),
        )
        .class(brand::row(false))
        .padding([6, 10])
        .on_press_maybe(recovery_enabled.then_some(Message::Recovery));

        form = form.push(widget::Space::new().height(12)).push(recovery);
        centered(form)
    }

    fn push_password_form<'a>(
        &'a self,
        mut form: widget::Column<'a, Message, cosmic::Theme, cosmic::Renderer>,
        keyboard: Option<&'a keyboard_status::Status>,
    ) -> widget::Column<'a, Message, cosmic::Theme, cosmic::Renderer> {
        let spacing = theme::spacing();
        form = form.push(
            widget::text::caption(t(self.mode.help_key()))
                .class(brand::muted())
                .width(Length::Fill)
                .align_x(Alignment::Center),
        );
        if let Some(label) = &self.account_label {
            form = form.push(
                widget::text::caption(label.clone())
                    .class(brand::field_label())
                    .width(Length::Fill)
                    .align_x(Alignment::Center),
            );
        }

        let password_well = self.password_well(
            t(self.mode.placeholder_key()),
            &self.password,
            self.password_id.clone(),
            self.password_focused,
            Message::PasswordInput,
            Message::PasswordSubmitted,
            Message::PasswordFocused,
            keyboard,
        );

        if self.creating() {
            form = form.push(password_well);
            form = form.push(self.password_well(
                t(self.mode.confirmation_key()),
                &self.confirmation,
                self.confirmation_id.clone(),
                self.confirmation_focused,
                Message::ConfirmationInput,
                Message::Submit,
                Message::ConfirmationFocused,
                None,
            ));
            if self.passwords_mismatch() {
                form = form.push(
                    widget::text::caption(t("wizard.passwordMismatch"))
                        .width(Length::Fill)
                        .align_x(Alignment::Center),
                );
            }
            let feedback = zann_ui_core::password::password_feedback(&self.password);
            if let Some(key) = feedback.strength_key {
                form = form.push(
                    widget::text::caption(t(key))
                        .class(brand::muted())
                        .width(Length::Fill)
                        .align_x(Alignment::Center),
                );
            }
            if let Some(key) = feedback.validation_key {
                form = form.push(
                    widget::text::caption(t(key))
                        .class(brand::muted())
                        .width(Length::Fill)
                        .align_x(Alignment::Center),
                );
            }
            let submit = widget::button::suggested(t(if self.is_checking_password() {
                "unlock.unlocking"
            } else {
                "wizard.create"
            }))
            .on_press_maybe(self.can_submit().then_some(Message::Submit));
            form = form.push(submit);
        } else {
            let submit_arrow = widget::button::icon(widget::icon::from_name("go-next-symbolic"))
                .class(theme::Button::Suggested)
                .padding(10)
                .tooltip(t("common.unlock"))
                .on_press_maybe(self.can_submit().then_some(Message::Submit));
            form = form.push(
                widget::row::with_capacity(2)
                    .push(password_well)
                    .push(submit_arrow)
                    .spacing(spacing.space_xs)
                    .align_y(Alignment::Center)
                    .width(Length::Fill),
            );
        }

        if self.sync_after.is_some() {
            form = form.push(
                widget::text::caption(t("wizard.syncAfterUnlock"))
                    .class(brand::field_label())
                    .width(Length::Fill)
                    .align_x(Alignment::Center),
            );
        }

        if let Some(error) = self.error.as_ref() {
            let danger: cosmic::iced::Color = theme::active().cosmic().destructive_color().into();
            form = form.push(
                widget::text::caption(error.clone())
                    .class(danger)
                    .width(Length::Fill)
                    .align_x(Alignment::Center),
            );
        }

        if self.passkey_repair && !self.is_checking_password() {
            form = form.push(
                widget::button::suggested(t("accountPasskey.useEncryptionPassword"))
                    .on_press(Message::UseEncryptionPassword),
            );
        }

        if self.can_use_remembered() && !self.is_checking_password() {
            let label = if self.is_hardware_key_source() {
                t("unlock.useSecurityKey")
            } else {
                t("unlock.savedUnlock")
            };
            let content: Element<'a, Message> = if self.is_hardware_key_source() {
                widget::row::with_capacity(2)
                    .push(widget::icon::icon(brand::key_icon()).size(14))
                    .push(widget::text::body(label).class(brand::muted()))
                    .spacing(6)
                    .align_y(Alignment::Center)
                    .into()
            } else {
                widget::text::body(label).class(brand::muted()).into()
            };
            form = form.push(
                widget::button::custom(content)
                    .class(brand::row(false))
                    .padding([6, 12])
                    .on_press(Message::UseRemembered),
            );
        }

        form
    }

    #[allow(clippy::too_many_arguments)]
    fn password_well<'a>(
        &'a self,
        placeholder: String,
        value: &'a str,
        id: cosmic::iced::widget::Id,
        focused: bool,
        on_input: fn(String) -> Message,
        on_submit: Message,
        on_focus: fn(bool) -> Message,
        keyboard: Option<&'a keyboard_status::Status>,
    ) -> Element<'a, Message> {
        let mut input = widget::text_input::text_input(placeholder, value)
            .id(id)
            .style(brand::frameless_input())
            .padding([6, 8])
            .on_input(on_input)
            .on_submit(move |_| on_submit.clone())
            .on_focus(on_focus(true))
            .on_unfocus(on_focus(false))
            .width(Length::Fill);
        if self.hidden {
            input = input.password();
        }
        let eye = widget::button::custom(
            widget::icon::from_name(if self.hidden {
                "document-properties-symbolic"
            } else {
                "image-red-eye-symbolic"
            })
            .size(16)
            .icon(),
        )
        .class(theme::Button::Icon)
        .padding(4)
        .on_press(Message::ToggleVisibility);

        let mut row = widget::row::with_capacity(3)
            .push(input)
            .spacing(4)
            .align_y(Alignment::Center)
            .width(Length::Fill);
        if let Some(inline_kb) = keyboard.and_then(keyboard_status::Status::inline_view) {
            row = row.push(inline_kb);
        }
        row = row.push(eye);

        widget::container(row)
            .padding([0, 4])
            .height(Length::Fixed(UNLOCK_FIELD_HEIGHT))
            .align_y(Alignment::Center)
            .width(Length::Fill)
            .class(theme::Container::custom(brand::bg_field_well(focused)))
            .into()
    }
}
