use regex::Regex;
use zann_core::secrets::{EncryptedPayload, FieldKind};

use crate::{data, login_websites, AutofillError, MatchRules, SiteUrl};

/// Presentation priority among already admitted matches. Never grants access.
#[derive(
    Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Deserialize, serde::Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MatchQuality {
    Exact,
    Origin,
    Domain,
    Equivalent,
    Pattern,
}

/// Compile once per candidate, then evaluate bounded browser-supplied URLs.
/// Carries no password, TOTP, master key or payload reference.
pub struct LoginMatcher(Vec<SiteMatcher>);

struct SiteMatcher {
    site: SiteUrl,
    rules: MatchRules,
    regex: Option<Regex>,
}

impl LoginMatcher {
    pub fn new(site: SiteUrl, rules: MatchRules) -> Result<Self, AutofillError> {
        Ok(Self(vec![SiteMatcher::new(site, rules)?]))
    }

    pub fn from_payload(payload: &EncryptedPayload) -> Result<Self, AutofillError> {
        if payload.type_id != "login" {
            return Err(AutofillError::Login);
        }
        let sites = login_websites(payload.fields.iter().map(|(k, v)| (k.as_str(), v)))?;
        if sites.is_empty() {
            return Err(AutofillError::Login);
        }
        sites
            .into_iter()
            .map(|site| SiteMatcher::new(SiteUrl::parse(&site.url.value)?, site.rules))
            .collect::<Result<_, _>>()
            .map(Self)
    }

    pub fn matches(&self, target: &SiteUrl) -> bool {
        self.best_match(target).is_some()
    }

    pub fn match_quality(&self, target: &SiteUrl) -> Option<MatchQuality> {
        self.best_match(target).map(|(quality, _)| quality)
    }

    /// A saved origin owns its scope. A broad sibling rule cannot override
    /// Never or an exact path restriction. Ties retain the first saved site.
    pub fn best_match(&self, target: &SiteUrl) -> Option<(MatchQuality, &str)> {
        let mut explicit = false;
        for entry in &self.0 {
            if entry.site.same_origin(target) {
                if entry.rules == MatchRules::Never {
                    return None;
                }
                explicit = true;
            }
        }
        self.0
            .iter()
            .filter(|entry| !explicit || entry.site.same_origin(target))
            .filter_map(|entry| Some((entry.match_quality(target)?, entry.site.host())))
            .min_by_key(|(quality, _)| *quality)
    }

    /// The primary website supplies the vault list icon.
    pub fn login_site(payload: &EncryptedPayload) -> Result<SiteUrl, AutofillError> {
        if payload.type_id != "login" {
            return Err(AutofillError::Login);
        }
        let field = payload.fields.get("url").ok_or(AutofillError::Login)?;
        if field.kind != FieldKind::Url {
            return Err(AutofillError::Login);
        }
        SiteUrl::parse(&field.value)
    }
}

impl SiteMatcher {
    fn new(site: SiteUrl, rules: MatchRules) -> Result<Self, AutofillError> {
        let regex = rules.compile_regex()?;
        Ok(Self { site, rules, regex })
    }

    fn matches(&self, target: &SiteUrl) -> bool {
        if !self.site.same_transport(target) {
            return false;
        }
        match &self.rules {
            MatchRules::Never => false,
            MatchRules::Exact => self.site == *target,
            MatchRules::Host => self.site.same_origin(target),
            MatchRules::Regex { .. } => self
                .regex
                .as_ref()
                .is_some_and(|r| r.is_match(target.as_str())),
            MatchRules::RegistrableDomain => {
                match (self.site.registrable_domain(), target.registrable_domain()) {
                    (Some(a), Some(b)) => a == b || data::equivalent(a, b),
                    // An explicit origin identity is safe for IPs and localhost;
                    // bare public suffixes must never match as credential sites.
                    (None, None) => data::local_host(&self.site) && self.site.same_origin(target),
                    _ => false,
                }
            }
        }
    }

    fn match_quality(&self, target: &SiteUrl) -> Option<MatchQuality> {
        if !self.matches(target) {
            return None;
        }
        Some(if self.site == *target {
            MatchQuality::Exact
        } else if self.site.same_origin(target) {
            MatchQuality::Origin
        } else {
            match (self.site.registrable_domain(), target.registrable_domain()) {
                (Some(a), Some(b)) if a == b => MatchQuality::Domain,
                (Some(a), Some(b)) if data::equivalent(a, b) => MatchQuality::Equivalent,
                _ => MatchQuality::Pattern,
            }
        })
    }
}
