//! Semantic field formatting, input hints, generator eligibility, and pure
//! soft validation shared by all clients.
//!
//! Secrets are never duplicated into separate display/copy fields: callers
//! keep the canonical value and call [`format_for_display`] or [`copy_value`]
//! on demand.

use std::borrow::Cow;

mod scan;
pub use scan::{parse_scanned_card, ScannedCard};

use zann_core::secrets::FieldKind;
pub use zann_core::FieldFormat;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputHint {
    Default,
    Numeric,
    Email,
    Phone,
    Url,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldWarning {
    CardNumberInvalid,
    CardNumberLuhn,
    CardExpiryFormat,
    CardExpiryExpired,
    CardCvvInvalid,
    CardPinInvalid,
}

impl FieldWarning {
    #[must_use]
    pub const fn translation_key(self) -> &'static str {
        match self {
            Self::CardNumberInvalid => "warnings.card_number_invalid",
            Self::CardNumberLuhn => "warnings.card_number_luhn",
            Self::CardExpiryFormat => "warnings.card_expiry_format",
            Self::CardExpiryExpired => "warnings.card_expiry_expired",
            Self::CardCvvInvalid => "warnings.card_cvv_invalid",
            Self::CardPinInvalid => "warnings.card_pin_invalid",
        }
    }
}

/// Resolves the semantic format for a field in `type_id`, falling back to the
/// wire `FieldKind` for custom or unknown fields.
#[must_use]
pub fn format_for(type_id: &str, key: &str, kind: FieldKind) -> FieldFormat {
    zann_core::item_types().field(type_id, key).map_or_else(
        || FieldFormat::from_field_kind(kind),
        zann_core::ItemFieldDefinition::effective_format,
    )
}

/// Only passwords and tokens should offer the secret generator.
#[must_use]
pub const fn can_generate(format: FieldFormat) -> bool {
    matches!(format, FieldFormat::Password | FieldFormat::Token)
}

#[must_use]
pub const fn input_hint(format: FieldFormat) -> InputHint {
    match format {
        FieldFormat::CardNumber
        | FieldFormat::CardExpiry
        | FieldFormat::CardCvv
        | FieldFormat::CardPin => InputHint::Numeric,
        FieldFormat::Email => InputHint::Email,
        FieldFormat::Phone => InputHint::Phone,
        FieldFormat::Url => InputHint::Url,
        FieldFormat::Text
        | FieldFormat::CardNetwork
        | FieldFormat::Password
        | FieldFormat::Token
        | FieldFormat::OpaqueSecret
        | FieldFormat::Totp
        | FieldFormat::Multiline => InputHint::Default,
    }
}

#[must_use]
pub const fn placeholder_key(format: FieldFormat) -> Option<&'static str> {
    match format {
        FieldFormat::CardNumber => Some("placeholders.card_number"),
        FieldFormat::CardExpiry => Some("placeholders.card_expiry"),
        FieldFormat::CardCvv => Some("placeholders.card_cvv"),
        FieldFormat::CardPin => Some("placeholders.card_pin"),
        _ => None,
    }
}

pub use zann_core::CardNetwork;

/// Suggests the network from the leading digits of a card number, for the
/// draft to fill in. Pure prefix check; never leaves the client.
#[must_use]
pub fn card_network(value: &str) -> Option<CardNetwork> {
    let digits = strip_card_separators(value)?;
    let prefix = |len: usize| digits.get(..len).and_then(|p| p.parse::<u32>().ok());
    if digits.starts_with('4') {
        Some(CardNetwork::Visa)
    } else if prefix(2).is_some_and(|p| (51..=55).contains(&p))
        || prefix(4).is_some_and(|p| (2221..=2720).contains(&p))
    {
        Some(CardNetwork::Mastercard)
    } else {
        None
    }
}

/// Applies lightweight live formatting as the user types without breaking
/// backspace or destroying non-standard values.
#[must_use]
pub fn format_live_input(format: FieldFormat, previous: &str, next: &str) -> String {
    match format {
        FieldFormat::CardNumber => {
            if next.is_empty() {
                return String::new();
            }
            let Some(digits) = strip_card_separators(next) else {
                return next.to_string();
            };
            format_card_number_display(&digits).into_owned()
        }
        FieldFormat::CardExpiry => {
            let deleting = next.len() < previous.len();
            if next.contains('/') || next.contains('-') {
                return next.to_string();
            }
            if next.bytes().all(|b| b.is_ascii_digit()) {
                if next.len() == 2 && !deleting {
                    return format!("{next}/");
                }
                if next.len() > 2 && next.len() <= 4 {
                    return format!("{}/{}", &next[..2], &next[2..]);
                }
            }
            next.to_string()
        }
        _ => next.to_string(),
    }
}

/// Formats a revealed value on demand without duplicating it in state.
#[must_use]
pub fn format_for_display(format: FieldFormat, value: &str) -> Cow<'_, str> {
    match format {
        FieldFormat::CardNumber => format_card_number_display(value),
        FieldFormat::CardNetwork => CardNetwork::from_stored(value)
            .map_or(Cow::Borrowed(value), |n| Cow::Borrowed(n.name())),
        FieldFormat::CardExpiry => parse_card_expiry(value)
            .map_or(Cow::Borrowed(value), |(y, m)| {
                Cow::Owned(format!("{m:02}/{:02}", y.rem_euclid(100)))
            }),
        _ => Cow::Borrowed(value),
    }
}

/// Returns the canonical clipboard string for a field value.
/// For card numbers, strips spaces and dashes so payment forms never truncate.
#[must_use]
pub fn copy_value(format: FieldFormat, value: &str) -> Cow<'_, str> {
    match format {
        FieldFormat::CardNumber => strip_card_separators(value)
            .map(Cow::Owned)
            .unwrap_or(Cow::Borrowed(value)),
        FieldFormat::CardExpiry => parse_card_expiry(value)
            .map_or(Cow::Borrowed(value), |(y, m)| {
                Cow::Owned(format!("{m:02}/{:02}", y.rem_euclid(100)))
            }),
        _ => Cow::Borrowed(value),
    }
}

/// Normalizes a field value before saving into the canonical payload.
/// Unrecognized inputs are preserved without data loss.
#[must_use]
pub fn normalize_for_storage(format: FieldFormat, value: &str) -> String {
    match format {
        FieldFormat::CardNumber => {
            strip_card_separators(value).unwrap_or_else(|| value.trim().to_string())
        }
        FieldFormat::CardExpiry => parse_card_expiry(value)
            .map(|(y, m)| format!("{m:02}/{:02}", y.rem_euclid(100)))
            .unwrap_or_else(|| value.trim().to_string()),
        FieldFormat::CardCvv | FieldFormat::CardPin => value.trim().to_string(),
        _ => value.to_string(),
    }
}

/// Pure soft validation. Empty values never warn; warnings never block saving.
/// `now_year_month` is `(year, month)` with `month` in `1..=12`.
#[must_use]
pub fn validate_field(
    format: FieldFormat,
    value: &str,
    now_year_month: (i32, u32),
) -> Option<FieldWarning> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    match format {
        FieldFormat::CardNumber => {
            let Some(digits) = strip_card_separators(trimmed) else {
                return Some(FieldWarning::CardNumberInvalid);
            };
            if !(12..=19).contains(&digits.len()) {
                return Some(FieldWarning::CardNumberInvalid);
            }
            if !luhn_valid(&digits) {
                return Some(FieldWarning::CardNumberLuhn);
            }
            None
        }
        FieldFormat::CardExpiry => {
            let Some((year, month)) = parse_card_expiry(trimmed) else {
                return Some(FieldWarning::CardExpiryFormat);
            };
            if (year, month) < now_year_month {
                return Some(FieldWarning::CardExpiryExpired);
            }
            None
        }
        FieldFormat::CardCvv => {
            if (3..=4).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                Some(FieldWarning::CardCvvInvalid)
            }
        }
        FieldFormat::CardPin => {
            if (4..=12).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                Some(FieldWarning::CardPinInvalid)
            }
        }
        _ => None,
    }
}

/// Strips spaces and dashes if the remaining characters are all ASCII digits.
fn strip_card_separators(value: &str) -> Option<String> {
    let mut digits = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        } else if ch == ' ' || ch == '-' {
            continue;
        } else {
            return None;
        }
    }
    (!digits.is_empty()).then_some(digits)
}

fn format_card_number_display(value: &str) -> Cow<'_, str> {
    let Some(digits) = strip_card_separators(value) else {
        return Cow::Borrowed(value);
    };
    if digits.len() < 4 {
        return Cow::Borrowed(value);
    }
    // Amex 15-digit cards group as 4-6-5.
    let is_amex = digits.len() == 15 && (digits.starts_with("34") || digits.starts_with("37"));
    let mut out = String::with_capacity(digits.len() + 4);
    if is_amex {
        out.push_str(&digits[..4]);
        out.push(' ');
        out.push_str(&digits[4..10]);
        out.push(' ');
        out.push_str(&digits[10..]);
    } else {
        for (idx, ch) in digits.chars().enumerate() {
            if idx > 0 && idx % 4 == 0 {
                out.push(' ');
            }
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

/// Parses `MM/YY`, `M/YY`, `MM/YYYY`, `MMYY`, or ISO `YYYY-MM` into `(year, month)`.
fn parse_card_expiry(value: &str) -> Option<(i32, u32)> {
    let trimmed = value.trim();
    if let Some((left, right)) = trimmed.split_once('/') {
        let month: u32 = left.trim().parse().ok()?;
        let raw_year = right.trim();
        let year = parse_year(raw_year)?;
        return (1..=12).contains(&month).then_some((year, month));
    }
    if let Some((left, right)) = trimmed.split_once('-') {
        let left = left.trim();
        let right = right.trim();
        if left.len() == 4 && left.bytes().all(|b| b.is_ascii_digit()) {
            let year: i32 = left.parse().ok()?;
            let month: u32 = right.parse().ok()?;
            return (1..=12).contains(&month).then_some((year, month));
        }
    }
    if trimmed.len() == 4 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let month: u32 = trimmed[..2].parse().ok()?;
        let year = parse_year(&trimmed[2..])?;
        return (1..=12).contains(&month).then_some((year, month));
    }
    None
}

fn parse_year(raw: &str) -> Option<i32> {
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match raw.len() {
        2 => raw.parse::<i32>().ok().map(|yy| 2000 + yy),
        4 => raw.parse::<i32>().ok(),
        _ => None,
    }
}

fn luhn_valid(digits: &str) -> bool {
    let mut sum = 0u32;
    for (idx, byte) in digits.bytes().rev().enumerate() {
        let mut digit = u32::from(byte - b'0');
        if idx % 2 == 1 {
            digit *= 2;
            if digit > 9 {
                digit -= 9;
            }
        }
        sum += digit;
    }
    sum.is_multiple_of(10)
}

/// Visual segments of an HTTP(S) URL so clients can emphasize the host
/// (and non-standard port) while muting the scheme and trailing path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlParts<'a> {
    pub scheme: &'a str,
    pub is_http: bool,
    pub host_and_port: &'a str,
    pub tail: &'a str,
}

pub fn split_url_parts(url: &str) -> Option<UrlParts<'_>> {
    let trimmed = url.trim();
    let (scheme, rest, is_http) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (&trimmed[..8], rest, false)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        (&trimmed[..7], rest, true)
    } else {
        return None;
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return None;
    }
    let default_port = if is_http { ":80" } else { ":443" };
    let host_end = authority
        .strip_suffix(default_port)
        .map_or(authority.len(), str::len);
    Some(UrlParts {
        scheme,
        is_http,
        host_and_port: &rest[..host_end],
        tail: &rest[host_end..],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generator_is_only_enabled_for_passwords_and_tokens() {
        assert!(can_generate(format_for(
            "login",
            "password",
            FieldKind::Password
        )));
        assert!(can_generate(format_for(
            "api",
            "token",
            FieldKind::Password
        )));
        assert!(can_generate(format_for(
            "custom",
            "my_secret",
            FieldKind::Password
        )));
        assert!(!can_generate(format_for(
            "card",
            "number",
            FieldKind::Password
        )));
        assert!(!can_generate(format_for(
            "card",
            "cvv",
            FieldKind::Password
        )));
        assert!(!can_generate(format_for(
            "card",
            "pin",
            FieldKind::Password
        )));
        assert!(!can_generate(format_for(
            "ssh_key",
            "private_key",
            FieldKind::Password
        )));
    }

    #[test]
    fn card_number_formats_for_display_and_strips_separators_on_copy_and_save() {
        assert_eq!(
            format_for_display(FieldFormat::CardNumber, "4242424242424242"),
            "4242 4242 4242 4242"
        );
        assert_eq!(
            format_for_display(FieldFormat::CardNumber, "378282246310005"),
            "3782 822463 10005"
        );
        assert_eq!(
            copy_value(FieldFormat::CardNumber, "4242 4242-4242 4242"),
            "4242424242424242"
        );
        assert_eq!(
            normalize_for_storage(FieldFormat::CardNumber, " 4242 4242 4242 4242 "),
            "4242424242424242"
        );
        // Unrecognized non-digit text is preserved without data loss.
        assert_eq!(
            format_for_display(FieldFormat::CardNumber, "CORP-ABC-123"),
            "CORP-ABC-123"
        );
    }

    #[test]
    fn card_validation_is_pure_and_deterministic() {
        let now = (2026, 12);
        assert_eq!(validate_field(FieldFormat::CardNumber, "", now), None);
        assert_eq!(
            validate_field(FieldFormat::CardNumber, "4242 4242 4242 4242", now),
            None
        );
        assert_eq!(
            validate_field(FieldFormat::CardNumber, "4242 4242 4242 4241", now),
            Some(FieldWarning::CardNumberLuhn)
        );
        assert_eq!(
            validate_field(FieldFormat::CardNumber, "1234", now),
            Some(FieldWarning::CardNumberInvalid)
        );

        assert_eq!(validate_field(FieldFormat::CardExpiry, "12/26", now), None);
        assert_eq!(
            validate_field(FieldFormat::CardExpiry, "2028-05", now),
            None
        );
        assert_eq!(
            validate_field(FieldFormat::CardExpiry, "11/26", now),
            Some(FieldWarning::CardExpiryExpired)
        );
        assert_eq!(
            validate_field(FieldFormat::CardExpiry, "13/28", now),
            Some(FieldWarning::CardExpiryFormat)
        );

        assert_eq!(validate_field(FieldFormat::CardCvv, "123", now), None);
        assert_eq!(validate_field(FieldFormat::CardCvv, "1234", now), None);
        assert_eq!(
            validate_field(FieldFormat::CardCvv, "12", now),
            Some(FieldWarning::CardCvvInvalid)
        );

        assert_eq!(validate_field(FieldFormat::CardPin, "0000", now), None);
        assert_eq!(
            validate_field(FieldFormat::CardPin, "12", now),
            Some(FieldWarning::CardPinInvalid)
        );
    }

    #[test]
    fn card_network_and_live_formatting_work_for_common_networks() {
        assert_eq!(card_network("4242"), Some(CardNetwork::Visa));
        assert_eq!(card_network("5200 1234"), Some(CardNetwork::Mastercard));
        assert_eq!(card_network("22210000"), Some(CardNetwork::Mastercard));
        // Mir, Amex and UnionPay prefixes are not mistaken for marked networks.
        assert_eq!(card_network("2202 2000"), None);
        assert_eq!(card_network("3782 822463"), None);
        assert_eq!(card_network("6200"), None);
        assert_eq!(card_network("222"), None);
        assert_eq!(card_network(""), None);
        assert_eq!(card_network("abc"), None);

        assert_eq!(
            format_live_input(FieldFormat::CardNumber, "4242", "42424"),
            "4242 4"
        );
        assert_eq!(format_live_input(FieldFormat::CardExpiry, "0", "05"), "05/");
        // Backspace over the trailing slash does not re-insert it.
        assert_eq!(
            format_live_input(FieldFormat::CardExpiry, "05/", "05"),
            "05"
        );
        assert_eq!(
            format_live_input(FieldFormat::CardExpiry, "", "0528"),
            "05/28"
        );
    }

    #[test]
    fn expiry_normalizes_common_inputs_to_mm_yy() {
        assert_eq!(
            normalize_for_storage(FieldFormat::CardExpiry, "0528"),
            "05/28"
        );
        assert_eq!(
            normalize_for_storage(FieldFormat::CardExpiry, "5/28"),
            "05/28"
        );
        assert_eq!(
            normalize_for_storage(FieldFormat::CardExpiry, "05/2028"),
            "05/28"
        );
        assert_eq!(
            normalize_for_storage(FieldFormat::CardExpiry, "2028-05"),
            "05/28"
        );
        assert_eq!(
            format_for_display(FieldFormat::CardExpiry, "2028-05"),
            "05/28"
        );
    }
}
