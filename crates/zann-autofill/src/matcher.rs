mod index;
pub use index::LoginIndex;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use url::Origin;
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
#[derive(Default)]
pub struct LoginMatcher {
    blocked: HashSet<Origin>,
    restricted: HashSet<Origin>,
    hosts: HashSet<Origin>,
    exact: HashSet<SiteUrl>,
    domains: HashMap<Origin, DomainMatch>,
    patterns: Vec<(usize, SiteUrl, Regex)>,
}

struct DomainMatch {
    quality: MatchQuality,
    order: usize,
    host: String,
}

impl LoginMatcher {
    pub fn new(site: SiteUrl, rules: MatchRules) -> Result<Self, AutofillError> {
        Self::compile([(site, rules)])
    }

    fn compile(
        sites: impl IntoIterator<Item = (SiteUrl, MatchRules)>,
    ) -> Result<Self, AutofillError> {
        let mut index = Self::default();
        for (order, (url, rules)) in sites.into_iter().enumerate() {
            let origin = url.origin();
            match rules {
                MatchRules::Never | MatchRules::Sso => {
                    index.blocked.insert(origin);
                }
                MatchRules::Regex { pattern } => {
                    index.restricted.insert(origin);
                    let regex = crate::rules::compile_regex(&pattern)?;
                    index.patterns.push((order, url, regex));
                }
                MatchRules::Exact => {
                    index.restricted.insert(origin);
                    index.exact.insert(url);
                }
                MatchRules::Host | MatchRules::RegistrableDomain => {
                    if rules == MatchRules::RegistrableDomain {
                        if let Some(domain) = url.registrable_domain() {
                            index.add_domain(&url, domain, MatchQuality::Domain, order);
                            for alias in data::equivalents(domain) {
                                index.add_domain(&url, alias, MatchQuality::Equivalent, order);
                            }
                        } else if !data::local_host(&url) {
                            // A bare public suffix must never grant even its own origin.
                            index.restricted.insert(origin);
                            continue;
                        }
                    }
                    index.hosts.insert(origin);
                    index.exact.insert(url);
                }
            }
        }
        Ok(index)
    }

    fn add_domain(&mut self, site: &SiteUrl, domain: &str, quality: MatchQuality, order: usize) {
        let key = site.domain_origin(domain);
        if self
            .domains
            .get(&key)
            .is_some_and(|current| current.quality <= quality)
        {
            return;
        }
        self.domains.insert(
            key,
            DomainMatch {
                quality,
                order,
                host: site.host().to_owned(),
            },
        );
    }

    pub fn from_payload(payload: &EncryptedPayload) -> Result<Self, AutofillError> {
        LoginSites::from_payload(payload)?.into_matcher()
    }

    /// Charge both engine budgets per retained regex, independent of pattern length.
    pub fn regex_cache_weight(&self) -> usize {
        self.patterns.len() * 2 * crate::rules::REGEX_ENGINE_BYTES
    }

    pub fn matches(&self, target: &SiteUrl) -> bool {
        self.best_match(target).is_some()
    }

    pub fn match_quality(&self, target: &SiteUrl) -> Option<MatchQuality> {
        self.best_match(target).map(|(quality, _)| quality)
    }

    /// A saved origin owns its scope. A broad sibling rule cannot override
    /// SSO, Never or an exact path restriction. Ties retain the first saved site.
    pub fn best_match<'a>(&'a self, target: &'a SiteUrl) -> Option<(MatchQuality, &'a str)> {
        let origin = target.origin();
        if self.blocked.contains(&origin) {
            return None;
        }
        if self.exact.contains(target) {
            return Some((MatchQuality::Exact, target.host()));
        }
        let host = self.hosts.contains(&origin);
        let explicit = host || self.restricted.contains(&origin);
        let mut best = if explicit || self.domains.is_empty() {
            None
        } else {
            target
                .registrable_domain()
                .and_then(|domain| self.domains.get(&target.domain_origin(domain)))
                .map(|m| (m.quality, m.order, m.host.as_str()))
        };
        for (order, saved, regex) in &self.patterns {
            if !saved.same_transport(target)
                || (explicit && !saved.same_origin(target))
                || !regex.is_match(target.as_str())
            {
                continue;
            }
            let quality = if saved == target {
                MatchQuality::Exact
            } else if explicit {
                MatchQuality::Origin
            } else {
                match (saved.registrable_domain(), target.registrable_domain()) {
                    (Some(a), Some(b)) if a == b => MatchQuality::Domain,
                    (Some(a), Some(b)) if data::equivalents(a).any(|alias| alias == b) => {
                        MatchQuality::Equivalent
                    }
                    _ => MatchQuality::Pattern,
                }
            };
            if best.is_none_or(|(q, i, _)| (quality, *order) < (q, i)) {
                best = Some((quality, *order, saved.host()));
            }
        }
        if host && best.is_none() {
            return Some((MatchQuality::Origin, target.host()));
        }
        best.map(|(quality, _, host)| (quality, host))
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

/// Only validated website rules. Retain these for regex logins so a bounded
/// compiled-engine cache can evict them without reopening the encrypted item.
pub struct LoginSites(Vec<(SiteUrl, MatchRules)>);

impl LoginSites {
    pub fn from_payload(payload: &EncryptedPayload) -> Result<Self, AutofillError> {
        if payload.type_id != "login" {
            return Err(AutofillError::Login);
        }
        let sites = login_websites(payload.fields.iter().map(|(k, v)| (k.as_str(), v)))?;
        if sites.is_empty() {
            return Err(AutofillError::Login);
        }
        Ok(Self(
            sites
                .into_iter()
                .map(|site| Ok((SiteUrl::parse(&site.url.value)?, site.rules)))
                .collect::<Result<_, AutofillError>>()?,
        ))
    }

    pub fn compile(&self) -> Result<LoginMatcher, AutofillError> {
        LoginMatcher::compile(self.0.iter().cloned())
    }

    pub fn has_patterns(&self) -> bool {
        self.0
            .iter()
            .any(|(_, rule)| matches!(rule, MatchRules::Regex { .. }))
    }

    pub fn into_matcher(self) -> Result<LoginMatcher, AutofillError> {
        LoginMatcher::compile(self.0)
    }
}
