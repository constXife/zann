//! Item detail: turning a decrypted payload into fields the detail column can show.
//!
//! Owned by [`super::vault`], which wraps these messages in its own.

use crate::brand;
use cosmic::iced::{Alignment, Length};
use cosmic::{theme, widget, Element};
use zann_client::app::local::ItemDetail;
use zann_ui_core::field_format::{
    copy_value, format_for_display, validate_field, FieldFormat, FieldWarning,
};
use zann_ui_core::{generate_totp, project_item_fields, TotpParams, MASKED_VALUE};

use crate::i18n::{field_label, seconds_label, t};

#[derive(Clone)]
pub enum Message {
    ToggleReveal(usize),
    Copy { index: usize, value: String },
}

#[derive(Clone)]
pub struct Field {
    pub key: String,
    pub label: String,
    pub value: String,
    pub masked: bool,
    pub multiline: bool,
    pub format: FieldFormat,
    pub revealed: bool,
    /// Set for `otp` fields: the parameters the code is generated from.
    pub totp: Option<TotpParams>,
}

#[derive(Clone)]
pub struct Detail {
    pub id: String,
    pub title: String,
    pub path: String,
    pub type_id: String,
    pub fields: Vec<Field>,
    payload_json: String,
    copied_field: Option<usize>,
}

impl std::fmt::Debug for Message {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ToggleReveal(index) => {
                formatter.debug_tuple("ToggleReveal").field(index).finish()
            }
            Self::Copy { index, .. } => formatter
                .debug_struct("Copy")
                .field("index", index)
                .field("value", &"<redacted>")
                .finish(),
        }
    }
}
impl std::fmt::Debug for Field {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Field(<redacted>)")
    }
}
impl std::fmt::Debug for Detail {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Detail(<redacted>)")
    }
}

impl Detail {
    pub fn parse(detail: ItemDetail) -> Result<Self, String> {
        let payload_json = detail.payload_json.clone();
        let fields =
            Self::fields(project_item_fields(&payload_json).map_err(|err| err.to_string())?);

        Ok(Self {
            id: detail.id,
            title: detail.title,
            path: detail.path,
            type_id: detail.type_id,
            fields,
            payload_json,
            copied_field: None,
        })
    }

    pub fn from_item(item: zann_core::ItemDetail) -> Result<Self, String> {
        // The editor still consumes the canonical JSON draft API. Card fields
        // are projected directly from the typed payload, without reparsing it.
        let payload_json = serde_json::to_string(&item.payload).map_err(|err| err.to_string())?;
        Ok(Self {
            id: item.id.to_string(),
            title: item.name,
            path: item.path,
            type_id: item.type_id,
            payload_json,
            copied_field: None,
            fields: Self::fields(zann_ui_core::item_detail::project_payload_fields(
                item.payload,
            )),
        })
    }

    fn fields(fields: Vec<zann_ui_core::ItemDetailField>) -> Vec<Field> {
        fields
            .into_iter()
            .map(|field| Field {
                label: match field.sign_in_label {
                    Some(mode) => format!("{} · {}", field_label(&field.label_key), t(mode)),
                    None => field_label(&field.label_key),
                },
                key: field.key,
                value: field.value,
                masked: field.masked,
                multiline: field.multiline,
                format: field.format,
                totp: field.totp,
                revealed: false,
            })
            .collect()
    }

    pub fn payload_json(&self) -> &str {
        &self.payload_json
    }

    pub fn has_totp(&self) -> bool {
        self.fields.iter().any(|field| field.totp.is_some())
    }

    pub fn has_revealed(&self) -> bool {
        self.fields
            .iter()
            .any(|field| field.masked && field.revealed)
    }

    pub fn hide_revealed(&mut self) {
        for field in &mut self.fields {
            field.revealed = false;
        }
    }

    pub fn reset_interactions(&mut self) {
        self.hide_revealed();
        self.clear_copy_feedback();
    }

    pub fn update(&mut self, message: Message) {
        match message {
            Message::ToggleReveal(index) => {
                if let Some(field) = self.fields.get_mut(index) {
                    if field.masked {
                        field.revealed = !field.revealed;
                    }
                }
            }
            // The shell owns the clipboard; vault forwards the value upwards.
            // Keeping the index here lets the view acknowledge the exact block
            // without changing its text or geometry.
            Message::Copy { index, .. } => self.mark_copied(index),
        }
    }

    pub(super) fn mark_copied(&mut self, index: usize) {
        self.copied_field = Some(index);
    }

    pub fn copied_field(&self) -> Option<usize> {
        self.copied_field
    }

    pub fn clear_copy_feedback(&mut self) {
        self.copied_field = None;
    }

    pub fn view(&self) -> Element<'_, Message> {
        widget::column::with_capacity(2)
            .push(widget::text::caption(self.path.clone()).class(brand::muted()))
            .push(self.view_with_interactions(true))
            .spacing(theme::spacing().space_s)
            .into()
    }

    pub fn view_with_interactions(&self, active: bool) -> Element<'_, Message> {
        let spacing = theme::spacing();
        let mut column = widget::column::with_capacity(self.fields.len())
            .spacing(spacing.space_s)
            .width(Length::Fill)
            .max_width(super::DETAIL_CONTENT_MAX);
        let mut group = widget::column::with_capacity(self.fields.len() * 2);
        let mut grouped = false;
        if self.fields.is_empty() {
            column = column.push(widget::text::body(t("items.noFields")));
        }

        let today = jiff::Zoned::now();
        let now_year_month = (
            i32::from(today.year()),
            u32::try_from(today.month()).expect("positive calendar month"),
        );

        // Preserve the shared field order, with a separate panel for each live code.
        for (index, field) in self.fields.iter().enumerate() {
            let copied = self.copied_field == Some(index);
            if let Some(params) = &field.totp {
                if grouped {
                    column = column.push(panel(group));
                    group = widget::column::with_capacity(self.fields.len() * 2);
                    grouped = false;
                }
                column = column.push(panel(totp_view(
                    index,
                    &field.label,
                    params,
                    copied,
                    active,
                )));
                continue;
            }
            if grouped {
                group = group.push(widget::divider::horizontal::default());
            }
            group = group.push(field_view(index, field, active, copied, now_year_month));
            grouped = true;
        }
        if grouped {
            column = column.push(panel(group));
        }
        column.into()
    }

    pub fn has_target(&self, target: CopyTarget) -> bool {
        self.target_field(target).is_some()
    }

    fn target_field(&self, target: CopyTarget) -> Option<(usize, &Field)> {
        self.fields
            .iter()
            .enumerate()
            .find(|(_, field)| match target {
                CopyTarget::Username => field.key == "username" && field.totp.is_none(),
                CopyTarget::Password => field.key == "password" && field.totp.is_none(),
                CopyTarget::Code => field.totp.is_some(),
            })
    }

    pub fn shortcut(&self, target: CopyTarget) -> Option<Message> {
        let (index, field) = self.target_field(target)?;
        let value = if let Some(params) = &field.totp {
            generate_totp(params).ok()?.code
        } else {
            field.value.clone()
        };
        Some(Message::Copy { index, value })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyTarget {
    Username,
    Password,
    Code,
}

fn panel<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    widget::container(content)
        .width(Length::Fill)
        .class(theme::Container::custom(brand::surface))
        .padding(1)
        .into()
}

fn copy_icon(copied: bool) -> widget::icon::Icon {
    widget::icon::from_name(if copied {
        "object-select-symbolic"
    } else {
        "edit-copy-symbolic"
    })
    .size(16)
    .icon()
}

impl Field {
    /// Masked fields stay hidden until explicitly revealed via the eye button.
    pub fn display_value(&self) -> String {
        if self.masked && !self.revealed {
            MASKED_VALUE.to_string()
        } else {
            format_for_display(self.format, &self.value).into_owned()
        }
    }
}

fn field_view(
    index: usize,
    field: &Field,
    active: bool,
    copied: bool,
    now_year_month: (i32, u32),
) -> Element<'_, Message> {
    if field.format == FieldFormat::CardNetwork && !field.masked {
        return widget::container(
            widget::column::with_capacity(2)
                .push(widget::text::caption(field.label.clone()).class(brand::muted()))
                .push(super::card_network::shown(&field.value))
                .spacing(3),
        )
        .width(Length::Fill)
        .padding([12, 16])
        .into();
    }
    let shown = if !active && field.masked {
        MASKED_VALUE.to_string()
    } else {
        field.display_value()
    };
    let value = if field.masked && active && field.revealed {
        widget::text::monotext(shown)
    } else {
        widget::text::body(shown)
    };
    let mut rows = widget::column::with_capacity(3)
        .push(widget::text::caption(field.label.clone()).class(brand::muted()))
        .push(value)
        .width(Length::Fill)
        .spacing(3);
    if field.format == FieldFormat::CardExpiry
        && validate_field(field.format, &field.value, now_year_month)
            == Some(FieldWarning::CardExpiryExpired)
    {
        rows = rows.push(widget::text::caption(t(
            FieldWarning::CardExpiryExpired.translation_key()
        )));
    }
    let content = widget::row::with_capacity(2)
        .push(rows)
        .push(copy_icon(copied))
        .spacing(8)
        .align_y(Alignment::Center);
    let copy = widget::button::custom(content)
        .class(brand::row(copied))
        .padding([12, 16])
        .width(Length::Fill)
        .on_press_maybe(active.then(|| Message::Copy {
            index,
            value: copy_value(field.format, &field.value).into_owned(),
        }));
    let mut controls = widget::row::with_capacity(2)
        .push(copy)
        .align_y(Alignment::Center);
    if field.masked {
        let shown = active && field.revealed;
        controls = controls.push(
            widget::container(
                widget::button::icon(widget::icon::from_name(if shown {
                    "image-red-eye-symbolic"
                } else {
                    "document-properties-symbolic"
                }))
                .tooltip(t(if shown {
                    "items.hideValue"
                } else {
                    "items.revealValue"
                }))
                .on_press_maybe(active.then_some(Message::ToggleReveal(index))),
            )
            .padding([0, 6]),
        );
    }
    controls.into()
}

fn totp_view<'a>(
    index: usize,
    label: &str,
    params: &TotpParams,
    copied: bool,
    active: bool,
) -> Element<'a, Message> {
    if !active {
        return widget::container(widget::text::body(MASKED_VALUE))
            .padding(16)
            .into();
    }
    let code = match generate_totp(params) {
        Ok(code) => code,
        Err(err) => {
            return widget::container(widget::text::caption(err.to_string()))
                .padding(12)
                .into()
        }
    };
    let split = code.code.len() / 2;
    let digits = format!("{} {}", &code.code[..split], &code.code[split..]);
    let time = widget::progress_bar::determinate_circular(
        code.remaining_seconds as f32 / code.period as f32,
    )
    .size(36.0)
    .bar_height(3.0);
    let content = widget::row::with_capacity(4)
        .push(time)
        .push(
            widget::column::with_capacity(2)
                .push(widget::text::caption(label.to_owned()).class(brand::muted()))
                .push(
                    widget::text::monotext(digits)
                        .size(22)
                        .class(brand::accent()),
                )
                .spacing(3)
                .width(Length::Fill),
        )
        .push(widget::text::caption(seconds_label(code.remaining_seconds)))
        .push(copy_icon(copied))
        .spacing(12)
        .align_y(Alignment::Center);
    widget::button::custom(content)
        .class(brand::row(copied))
        .padding([12, 16])
        .width(Length::Fill)
        .on_press(Message::Copy {
            index,
            value: code.code,
        })
        .into()
}
