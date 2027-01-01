//! Semantic field formatting, input hints, and pure soft validation over UniFFI.

use zann_ui_core::field_format::{
    copy_value, format_for_display, parse_scanned_card as parse_scanned_card_core, validate_field,
    CardNetwork, FieldFormat, InputHint, ScannedCard,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum FieldFormatFfi {
    Text,
    Password,
    Token,
    OpaqueSecret,
    CardNumber,
    CardNetwork,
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
            FieldFormat::CardNetwork => Self::CardNetwork,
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
            FieldFormatFfi::CardNetwork => Self::CardNetwork,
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

/// A payment network a card's owner can mark it with.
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

impl From<CardNetworkFfi> for CardNetwork {
    fn from(network: CardNetworkFfi) -> Self {
        match network {
            CardNetworkFfi::Visa => Self::Visa,
            CardNetworkFfi::Mastercard => Self::Mastercard,
        }
    }
}

/// Every network a card can be marked with, in the order pickers list them.
#[uniffi::export]
pub fn card_networks() -> Vec<CardNetworkFfi> {
    CardNetwork::ALL.into_iter().map(Into::into).collect()
}

/// The network a `card_network` field value names; `None` when unset.
#[uniffi::export]
pub fn card_network_from_value(value: String) -> Option<CardNetworkFfi> {
    CardNetwork::from_stored(&value).map(Into::into)
}

/// The value a `card_network` field stores for `network`.
#[uniffi::export]
pub fn card_network_value(network: CardNetworkFfi) -> String {
    CardNetwork::from(network).as_str().to_owned()
}

/// The network's own name, the same in every language.
#[uniffi::export]
pub fn card_network_name(network: CardNetworkFfi) -> String {
    CardNetwork::from(network).name().to_owned()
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

/// Display split of an HTTP(S) URL so non-Rust shells highlight the host and
/// warn on plain `http://` using the exact same rules as `zann-ui-core`.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct UrlPartsFfi {
    pub scheme: String,
    pub is_http: bool,
    pub host_and_port: String,
    pub tail: String,
}

impl std::fmt::Debug for UrlPartsFfi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UrlPartsFfi(<redacted>)")
    }
}

/// Splits an HTTP(S) URL into scheme, host(+non-default port), and trailing path.
#[uniffi::export]
pub fn split_url_parts(url: String) -> Option<UrlPartsFfi> {
    let parts = zann_ui_core::field_format::split_url_parts(&url)?;
    Some(UrlPartsFfi {
        scheme: parts.scheme.to_owned(),
        is_http: parts.is_http,
        host_and_port: parts.host_and_port.to_owned(),
        tail: parts.tail.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_url_parts_projects_scheme_host_and_redacts_debug() {
        let https = split_url_parts("https://ibank.bog.ge:443/login".into()).unwrap();
        assert_eq!(https.scheme, "https://");
        assert!(!https.is_http);
        assert_eq!(https.host_and_port, "ibank.bog.ge");
        assert_eq!(https.tail, ":443/login");
        assert!(!format!("{https:?}").contains("ibank.bog.ge"));

        let http = split_url_parts("http://internal.local:8080/app".into()).unwrap();
        assert_eq!(http.scheme, "http://");
        assert!(http.is_http);
        assert_eq!(http.host_and_port, "internal.local:8080");
        assert_eq!(http.tail, "/app");

        assert!(split_url_parts("not-a-url".into()).is_none());
    }
}
