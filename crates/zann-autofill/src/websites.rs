//! Ordered, bounded pairs inside the encrypted login field map. An arbitrary
//! URL-valued custom field is never an autofill grant.
use crate::{website_field, AutofillError, MatchRules, WebsiteField};
use std::collections::BTreeMap;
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
    // Never size an allocation from a field suffix supplied by an import.
    let mut slots = BTreeMap::new();
    for (position, (key, field)) in fields.into_iter().enumerate() {
        let Some(kind) = website_field(key) else {
            continue;
        };
        let (slot, is_url) = match kind {
            WebsiteField::Url(n) => (n, true),
            WebsiteField::Rules(n) => (n, false),
            WebsiteField::Invalid => return Err(AutofillError::Websites),
        };
        let (url, rules) = slots.entry(slot).or_insert((None, None));
        let entry = if is_url { url } else { rules };
        if entry.replace((position, field)).is_some() {
            return Err(AutofillError::Websites);
        }
    }
    let sites = slots
        .into_iter()
        .enumerate()
        .map(|(expected, (slot, (url, rules)))| {
            if slot != expected {
                return Err(AutofillError::Websites);
            }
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
        .collect::<Result<Vec<_>, _>>()?;
    crate::check_regex_budget(sites.iter().map(|site| site.rules.mode()))?;
    Ok(sites)
}

/// A browser may only append one new, canonical origin. Never widen or
/// overwrite an existing explicit restriction, even on a different path.
pub fn link_origin(
    payload: &mut zann_core::EncryptedPayload,
    origin: &crate::SiteUrl,
    rules: MatchRules,
) -> Result<(), AutofillError> {
    use crate::{website_keys, SiteUrl};
    if payload.type_id != "login"
        || !origin.https()
        || !matches!(rules, MatchRules::Host | MatchRules::Sso)
    {
        return Err(AutofillError::Login);
    }
    let sites = login_websites(payload.fields.iter().map(|(k, v)| (k.as_str(), v)))?;
    // Only the untouched, optional URL in an empty login can be populated.
    if let [site] = sites.as_slice() {
        if site.url.value.is_empty() && site.rules_index.is_none() && site.url.meta.is_none() {
            payload
                .fields
                .get_mut("url")
                .expect("primary website")
                .value = origin.origin_url();
            payload
                .fields
                .insert(crate::MATCH_RULES_KEY.into(), rules.field());
            return Ok(());
        }
    }
    for site in &sites {
        if SiteUrl::parse(&site.url.value)?.same_origin(origin) {
            return Err(AutofillError::DuplicateOrigin);
        }
        site.rules.validate()?;
    }
    let (url, rule) = website_keys(sites.len());
    payload.fields.insert(
        url,
        FieldValue {
            kind: FieldKind::Url,
            value: origin.origin_url(),
            meta: None,
        },
    );
    payload.fields.insert(rule, rules.field());
    Ok(())
}
