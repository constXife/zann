//! Semantic field formatting, input hints, and pure soft validation over UniFFI.

use zann_ui_core::field_format::{
    card_network, copy_value, format_for_display, parse_scanned_card as parse_scanned_card_core,
    validate_field, CardNetwork, FieldFormat, InputHint, ScannedCard,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum FieldFormatFfi {
    Text,
    Password,
    Token,
    OpaqueSecret,
    CardNumber,
    CardExpiry,
    CardCvv,
    CardPin,
    Email,
    Phone,
    Url,
    Totp,
    Multiline,
}

impl From<FieldFormat> for FieldFormatFfi {
    fn from(format: FieldFormat) -> Self {
        match format {
            FieldFormat::Text => Self::Text,
            FieldFormat::Password => Self::Password,
            FieldFormat::Token => Self::Token,
            FieldFormat::OpaqueSecret => Self::OpaqueSecret,
            FieldFormat::CardNumber => Self::CardNumber,
            FieldFormat::CardExpiry => Self::CardExpiry,
            FieldFormat::CardCvv => Self::CardCvv,
            FieldFormat::CardPin => Self::CardPin,
            FieldFormat::Email => Self::Email,
            FieldFormat::Phone => Self::Phone,
            FieldFormat::Url => Self::Url,
            FieldFormat::Totp => Self::Totp,
            FieldFormat::Multiline => Self::Multiline,
        }
    }
}

impl From<FieldFormatFfi> for FieldFormat {
    fn from(format: FieldFormatFfi) -> Self {
        match format {
            FieldFormatFfi::Text => Self::Text,
            FieldFormatFfi::Password => Self::Password,
            FieldFormatFfi::Token => Self::Token,
            FieldFormatFfi::OpaqueSecret => Self::OpaqueSecret,
            FieldFormatFfi::CardNumber => Self::CardNumber,
            FieldFormatFfi::CardExpiry => Self::CardExpiry,
            FieldFormatFfi::CardCvv => Self::CardCvv,
            FieldFormatFfi::CardPin => Self::CardPin,
            FieldFormatFfi::Email => Self::Email,
            FieldFormatFfi::Phone => Self::Phone,
            FieldFormatFfi::Url => Self::Url,
            FieldFormatFfi::Totp => Self::Totp,
            FieldFormatFfi::Multiline => Self::Multiline,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum InputHintFfi {
    Default,
    Numeric,
    Email,
    Phone,
    Url,
}

impl From<InputHint> for InputHintFfi {
    fn from(hint: InputHint) -> Self {
        match hint {
            InputHint::Default => Self::Default,
            InputHint::Numeric => Self::Numeric,
            InputHint::Email => Self::Email,
            InputHint::Phone => Self::Phone,
            InputHint::Url => Self::Url,
        }
    }
}

/// Format a revealed field value for display without storing a duplicate copy.
#[uniffi::export]
pub fn format_field_display(format: FieldFormatFfi, value: String) -> String {
    format_for_display(format.into(), &value).into_owned()
}

/// Return the canonical clipboard string for a field value.
#[uniffi::export]
pub fn format_field_copy(format: FieldFormatFfi, value: String) -> String {
    copy_value(format.into(), &value).into_owned()
}

/// A payment network whose mark clients show next to a card number.
#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum CardNetworkFfi {
    Visa,
    Mastercard,
}

impl From<CardNetwork> for CardNetworkFfi {
    fn from(network: CardNetwork) -> Self {
        match network {
            CardNetwork::Visa => Self::Visa,
            CardNetwork::Mastercard => Self::Mastercard,
        }
    }
}

/// The network of a card number field; `None` for other formats and for
/// networks without a mark. Never leaves the device.
#[uniffi::export]
pub fn field_card_network(format: FieldFormatFfi, value: String) -> Option<CardNetworkFfi> {
    matches!(format, FieldFormatFfi::CardNumber)
        .then(|| card_network(&value).map(Into::into))
        .flatten()
}

#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct ScannedCardFfi {
    pub number: Option<String>,
    pub expiry: Option<String>,
    pub cardholder: Option<String>,
    pub cvv: Option<String>,
}

impl std::fmt::Debug for ScannedCardFfi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ScannedCardFfi(<redacted>)")
    }
}

impl From<ScannedCard> for ScannedCardFfi {
    fn from(card: ScannedCard) -> Self {
        Self {
            number: card.number,
            expiry: card.expiry,
            cardholder: card.cardholder,
            cvv: card.cvv,
        }
    }
}

/// Parses recognized on-device OCR text lines into candidate card fields.
#[uniffi::export]
pub fn parse_scanned_card(lines: Vec<String>) -> ScannedCardFfi {
    parse_scanned_card_core(&lines).into()
}

/// Pure soft validation returning an i18n warning key when applicable.
/// `now_year` and `now_month` (`1..=12`) are passed explicitly for determinism.
#[uniffi::export]
pub fn validate_field_value(
    format: FieldFormatFfi,
    value: String,
    now_year: i32,
    now_month: u32,
) -> Option<String> {
    validate_field(format.into(), &value, (now_year, now_month))
        .map(|warning| warning.translation_key().to_string())
}
