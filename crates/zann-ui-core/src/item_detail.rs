//! Toolkit-neutral projection of decrypted item fields. Translation and
//! temporary reveal/copy state belong to the consuming shell.

use std::fmt;

use zann_core::secrets::{EncryptedPayload, FieldKind, PayloadError};

use crate::{FieldFormat, TotpParams};

/// What every client shows in place of a masked value. A fixed width gives
/// away nothing about the secret's length and fits the narrowest column.
pub const MASKED_VALUE: &str = "••••••••";

/// A field ready for display, before translation or temporary reveal state.
/// Values and TOTP secrets remain local to the client.
#[derive(Clone)]
pub struct ItemDetailField {
    pub key: String,
    /// The key the row is labelled by (`Catalogue::field_label`): the field's
    /// own key, or `otp` for a field shown as its one-time code, since the
    /// row shows the code and never the secret its key names.
    pub label_key: String,
    pub value: String,
    pub masked: bool,
    pub multiline: bool,
    pub format: FieldFormat,
    pub totp: Option<TotpParams>,
    /// An explicitly typed, unmasked HTTP(S) website without embedded credentials.
    /// Opening it is a separate, user-invoked platform action.
    pub website_url: Option<String>,
}

impl fmt::Debug for ItemDetailField {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ItemDetailField(<redacted>)")
    }
}

/// Parse the canonical payload schema and project fields in reading order.
/// Explicit metadata overrides the field-kind masking and multiline policy.
pub fn project_item_fields(payload_json: &str) -> Result<Vec<ItemDetailField>, PayloadError> {
    let payload = EncryptedPayload::from_bytes(payload_json.as_bytes())?;
    Ok(project_payload_fields(payload))
}

pub fn history_change_label(change: zann_core::ChangeType) -> &'static str {
    use zann_core::ChangeType;
    match change {
        ChangeType::Create => "items.historyChangeCreate",
        ChangeType::Update => "items.historyChangeUpdate",
        ChangeType::Delete => "items.historyChangeDelete",
        ChangeType::Restore => "items.historyChangeRestore",
    }
}

pub fn history_author<'a>(name: Option<&'a str>, email: &'a str) -> &'a str {
    name.filter(|name| !name.trim().is_empty()).unwrap_or(email)
}

/// Historical payloads carry their own type, which can differ from the live card.
pub fn project_history_payload(
    payload_json: &str,
) -> Result<(String, Vec<ItemDetailField>), PayloadError> {
    let payload = EncryptedPayload::from_bytes(payload_json.as_bytes())?;
    Ok((payload.type_id.clone(), project_payload_fields(payload)))
}

/// Consumes a decrypted payload, transferring field values to presentation.
/// No serialization or duplicate full payload is needed by native clients.
pub fn project_payload_fields(mut payload: EncryptedPayload) -> Vec<ItemDetailField> {
    let registry = zann_core::item_types();
    let type_id = payload.type_id.clone();
    let mut fields: Vec<_> = std::mem::take(&mut payload.fields)
        .into_iter()
        .filter(|(key, _)| zann_core::item_policy::ceremony_field_visible(&type_id, key))
        .map(|(key, mut field)| {
            let meta = field.meta.as_ref();
            let schema_field = registry.field(&type_id, &key);
            let is_otp = matches!(field.kind, FieldKind::Otp);
            let schema_masked =
                schema_field.is_some_and(zann_core::ItemFieldDefinition::effective_masked);
            let masked = meta
                .and_then(|meta| meta.masked)
                .unwrap_or(schema_masked || matches!(field.kind, FieldKind::Password) || is_otp);
            let totp = is_otp.then(|| totp_params(&field.value, &payload));
            let website_url = if field.kind == FieldKind::Url && !masked {
                website_url(&field.value)
            } else {
                None
            };
            let label_key = if is_otp {
                "otp".to_string()
            } else if let Some(schema_field) = schema_field {
                schema_field.detail_label_key().to_string()
            } else {
                key.clone()
            };
            let format = crate::field_format::format_for(&type_id, &key, field.kind);
            ItemDetailField {
                label_key,
                key,
                value: std::mem::take(&mut field.value),
                masked,
                multiline: meta
                    .and_then(|meta| meta.multiline)
                    .unwrap_or(matches!(field.kind, FieldKind::Note)),
                format,
                totp,
                website_url,
            }
        })
        .collect();

    fields.sort_by(|left, right| registry.compare_field_keys(&type_id, &left.key, &right.key));
    fields
}

fn website_url(value: &str) -> Option<String> {
    let value = value.trim();
    let (scheme, _) = value.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let url = url::Url::parse(value).ok()?;
    if !url.has_host() || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    Some(url.into())
}

/// A bare secret takes parameters from payload.extra's canonical otp_* keys;
/// parameters present in an otpauth URI override those payload parameters.
fn totp_params(value: &str, payload: &EncryptedPayload) -> TotpParams {
    let extra = |key: &str| {
        payload
            .extra
            .as_ref()
            .and_then(|extra| extra.get(key))
            .cloned()
    };
    let mut params = TotpParams {
        secret: value.to_string(),
        algorithm: extra("otp_algorithm"),
        digits: extra("otp_digits").and_then(|digits| digits.parse().ok()),
        period: extra("otp_period").and_then(|period| period.parse().ok()),
    };

    if let Some(query) = value
        .strip_prefix("otpauth://")
        .and_then(|rest| rest.split_once('?'))
        .map(|(_, query)| query)
    {
        for (key, raw) in query.split('&').filter_map(|pair| pair.split_once('=')) {
            match key {
                "secret" => params.secret = raw.to_string(),
                "algorithm" => params.algorithm = Some(raw.to_string()),
                "digits" => params.digits = raw.parse().ok().or(params.digits),
                "period" => params.period = raw.parse().ok().or(params.period),
                _ => {}
            }
        }
    }

    params
}

/// The same TOTP interpretation as the detail view, without projecting or
/// cloning unrelated secret fields for a browser fill.
pub fn payload_totp_params(payload: &EncryptedPayload, key: &str) -> Option<TotpParams> {
    let field = payload.fields.get(key)?;
    (field.kind == FieldKind::Otp).then(|| totp_params(&field.value, payload))
}

pub(crate) fn compare_field_keys(type_id: &str, left: &str, right: &str) -> std::cmp::Ordering {
    zann_core::item_types().compare_field_keys(type_id, left, right)
}

/// Project the type from the validated payload, including for historical items.
pub fn payload_type_id(payload_json: &str) -> Result<String, PayloadError> {
    Ok(EncryptedPayload::from_bytes(payload_json.as_bytes())?
        .type_id
        .clone())
}
