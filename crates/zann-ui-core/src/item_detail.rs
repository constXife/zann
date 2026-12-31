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
    pub sign_in_label: Option<&'static str>,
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
        ChangeType::Delete | ChangeType::Purge => "items.historyChangeDelete",
        ChangeType::Restore => "items.historyChangeRestore",
    }
}

pub fn history_author<'a>(name: Option<&'a str>, email: &'a str) -> &'a str {
    name.filter(|name| !name.trim().is_empty()).unwrap_or(email)
}

pub struct ItemPresentation {
    pub type_id: String,
    pub custom_icon: Option<zann_core::ItemIcon>,
    pub fields: Vec<ItemDetailField>,
}

pub fn project_payload(payload: EncryptedPayload) -> ItemPresentation {
    ItemPresentation {
        type_id: payload.type_id.clone(),
        custom_icon: zann_core::ItemIcon::from_payload(&payload),
        fields: project_payload_fields(payload),
    }
}

/// Historical payloads carry their own type and icon, which can differ from the live card.
pub fn project_history_payload(payload_json: &str) -> Result<ItemPresentation, PayloadError> {
    EncryptedPayload::from_bytes(payload_json.as_bytes()).map(project_payload)
}

/// Consumes a decrypted payload, transferring field values to presentation.
/// No serialization or duplicate full payload is needed by native clients.
pub fn project_payload_fields(mut payload: EncryptedPayload) -> Vec<ItemDetailField> {
    let registry = zann_core::item_types();
    let type_id = payload.type_id.as_str();
    let sign_in = login_labels(&payload);
    let mut fields: Vec<_> = std::mem::take(&mut payload.fields)
        .into_iter()
        .filter(|(key, _)| zann_core::item_policy::ceremony_field_visible(&payload.type_id, key))
        .filter_map(|(key, mut field)| {
            let label =
                zann_core::item_policy::field_label_key(&payload.type_id, field.kind, &key)?;
            let meta = field.meta.as_ref();
            let is_otp = matches!(field.kind, FieldKind::Otp);
            let masked = zann_core::item_policy::field_masked(type_id, &key, &field);
            let totp = is_otp.then(|| totp_params(&field.value, &payload));
            let website_url = if field.kind == FieldKind::Url && !masked {
                website_url(&field.value)
            } else {
                None
            };
            let format = crate::field_format::format_for(type_id, &key, field.kind);
            Some(ItemDetailField {
                label_key: label.to_owned(),
                sign_in_label: sign_in.get(&key).copied(),
                key,
                value: std::mem::take(&mut field.value),
                masked,
                multiline: meta
                    .and_then(|meta| meta.multiline)
                    .unwrap_or(matches!(field.kind, FieldKind::Note)),
                format,
                totp,
                website_url,
            })
        })
        .collect();

    fields.sort_by(|left, right| registry.compare_field_keys(type_id, &left.key, &right.key));
    fields
}

/// A portal is explicitly marked SSO. Never-fill alone says nothing about
/// how a user signs in. A blocked origin also overrides sibling password rows.
fn login_labels(payload: &EncryptedPayload) -> std::collections::BTreeMap<String, &'static str> {
    use zann_autofill::{login_websites, website_keys, MatchRules, SiteUrl};
    let mut labels = std::collections::BTreeMap::new();
    if payload.type_id != "login" {
        return labels;
    }
    let Ok(sites) = login_websites(payload.fields.iter().map(|(k, v)| (k.as_str(), v))) else {
        return labels;
    };
    let origins: Vec<_> = sites
        .iter()
        .map(|site| SiteUrl::parse(&site.url.value).map(|url| url.origin()))
        .collect();
    let blocked: std::collections::HashSet<_> = sites
        .iter()
        .zip(&origins)
        .filter(|(site, _)| site.rules.blocks_origin())
        .filter_map(|(_, origin)| origin.as_ref().ok())
        .collect();
    for (index, site) in sites.iter().enumerate() {
        let Ok(origin) = &origins[index] else {
            continue;
        };
        let label = if site.rules == MatchRules::Sso {
            Some("autofill.viaSso")
        } else if blocked.contains(origin) {
            Some("autofill.noFill")
        } else {
            None
        };
        if let Some(label) = label {
            labels.insert(website_keys(index).0, label);
        }
    }
    labels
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
