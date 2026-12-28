//! Ordered, bounded pairs inside the encrypted login field map. An arbitrary
//! URL-valued custom field is never an autofill grant.
use crate::{website_field, AutofillError, MatchRules, WebsiteField, MAX_WEBSITES};
use zann_core::secrets::{FieldKind, FieldValue};

pub struct Website<'a> {
    pub url: &'a FieldValue,
    pub url_index: usize,
    pub rules_index: Option<usize>,
    pub rules: MatchRules,
}

/// Indices refer to the input order, so editors can update a pair without
/// reconstructing its metadata or relying on map iteration order.
pub fn login_websites<'a>(
    fields: impl IntoIterator<Item = (&'a str, &'a FieldValue)>,
) -> Result<Vec<Website<'a>>, AutofillError> {
    let mut slots = [(None, None); MAX_WEBSITES];
    let mut count = 0;
    for (position, (key, field)) in fields.into_iter().enumerate() {
        let Some(kind) = website_field(key) else {
            continue;
        };
        let (slot, is_url) = match kind {
            WebsiteField::Url(n) => (n, true),
            WebsiteField::Rules(n) => (n, false),
            WebsiteField::Invalid => return Err(AutofillError::Websites),
        };
        let (url, rules) = slots.get_mut(slot).ok_or(AutofillError::Websites)?;
        let entry = if is_url { url } else { rules };
        if entry.replace((position, field)).is_some() {
            return Err(AutofillError::Websites);
        }
        count = count.max(slot + 1);
    }
    slots
        .into_iter()
        .take(count)
        .enumerate()
        .map(|(slot, (url, rules))| {
            let (url_index, url) = url.ok_or(AutofillError::Websites)?;
            if url.kind != FieldKind::Url || (slot > 0 && rules.is_none()) {
                return Err(AutofillError::Websites);
            }
            Ok(Website {
                url,
                url_index,
                rules_index: rules.map(|(i, _)| i),
                rules: MatchRules::from_field(rules.map(|(_, field)| field))?,
            })
        })
        .collect()
}
