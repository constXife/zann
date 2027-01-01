use zann_ui_core::item_editor::{
    website_autofill_blocked_http as core_website_autofill_blocked_http, MatchMode, MatchRules,
};

use super::ItemDraftFfi;
use crate::CoreResult;

/// True when the URL parses as plain HTTP, which autofill policy refuses.
#[uniffi::export]
pub fn website_autofill_blocked_http(url: String) -> bool {
    core_website_autofill_blocked_http(&url)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum MatchModeFfi {
    RegistrableDomain,
    Host,
    Exact,
    Regex,
    Sso,
    Never,
}

impl From<MatchMode> for MatchModeFfi {
    fn from(value: MatchMode) -> Self {
        match value {
            MatchMode::RegistrableDomain => Self::RegistrableDomain,
            MatchMode::Host => Self::Host,
            MatchMode::Exact => Self::Exact,
            MatchMode::Regex => Self::Regex,
            MatchMode::Sso => Self::Sso,
            MatchMode::Never => Self::Never,
        }
    }
}

impl From<MatchModeFfi> for MatchMode {
    fn from(value: MatchModeFfi) -> Self {
        match value {
            MatchModeFfi::RegistrableDomain => Self::RegistrableDomain,
            MatchModeFfi::Host => Self::Host,
            MatchModeFfi::Exact => Self::Exact,
            MatchModeFfi::Regex => Self::Regex,
            MatchModeFfi::Sso => Self::Sso,
            MatchModeFfi::Never => Self::Never,
        }
    }
}

#[derive(uniffi::Record)]
pub struct MatchModeOptionFfi {
    pub mode: MatchModeFfi,
    pub label: String,
}

#[uniffi::export]
pub fn login_match_modes() -> Vec<MatchModeOptionFfi> {
    MatchMode::ALL
        .into_iter()
        .map(|mode| MatchModeOptionFfi {
            mode: mode.into(),
            label: mode.translation_key().into(),
        })
        .collect()
}

#[derive(Clone, uniffi::Record)]
pub struct LoginWebsiteFfi {
    pub url_index: u64,
    pub rules_index: Option<u64>,
    pub mode: MatchModeFfi,
    pub pattern: String,
    pub http_autofill_blocked: bool,
}

impl std::fmt::Debug for LoginWebsiteFfi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginWebsiteFfi(<redacted>)")
    }
}

#[uniffi::export]
impl ItemDraftFfi {
    pub fn login_websites(&self) -> CoreResult<Option<Vec<LoginWebsiteFfi>>> {
        let draft = self.0.lock().expect("lock poisoned");
        if draft.type_id != "login" {
            return Ok(None);
        }
        let websites = draft.login_websites()?;
        Ok(Some(
            websites
                .into_iter()
                .map(|site| LoginWebsiteFfi {
                    url_index: site.url_index as u64,
                    rules_index: site.rules_index.map(|i| i as u64),
                    mode: site.rules.mode().into(),
                    pattern: site.rules.pattern().into(),
                    http_autofill_blocked: site.rules.mode() != MatchMode::Never
                        && core_website_autofill_blocked_http(&site.url.value),
                })
                .collect(),
        ))
    }

    pub fn add_website(&self, mode: MatchModeFfi) -> CoreResult<()> {
        Ok(self
            .0
            .lock()
            .expect("lock poisoned")
            .add_website(mode.into())?)
    }

    pub fn remove_website(&self, slot: u32) -> CoreResult<()> {
        Ok(self
            .0
            .lock()
            .expect("lock poisoned")
            .remove_website(slot as usize)?)
    }

    pub fn set_login_match_rules(
        &self,
        slot: u32,
        mode: MatchModeFfi,
        pattern: String,
    ) -> CoreResult<()> {
        Ok(self
            .0
            .lock()
            .expect("lock poisoned")
            .set_login_match_rules(slot as usize, MatchRules::with_mode(mode.into(), pattern))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_websites_project_http_autofill_block_state() {
        assert!(website_autofill_blocked_http("http://example.com".into()));
        assert!(!website_autofill_blocked_http("https://example.com".into()));

        let draft = ItemDraftFfi::create("login".into()).unwrap();
        let sites = draft.login_websites().unwrap().unwrap();
        let url_index = sites[0].url_index;
        draft
            .set_field_value(url_index, "http://legacy.internal/login".into())
            .unwrap();

        let sites = draft.login_websites().unwrap().unwrap();
        assert!(sites[0].http_autofill_blocked);

        draft
            .set_login_match_rules(0, MatchModeFfi::Never, String::new())
            .unwrap();
        let sites = draft.login_websites().unwrap().unwrap();
        assert!(!sites[0].http_autofill_blocked);

        draft
            .set_login_match_rules(0, MatchModeFfi::Host, String::new())
            .unwrap();
        draft
            .set_field_value(url_index, "https://legacy.internal/login".into())
            .unwrap();
        let sites = draft.login_websites().unwrap().unwrap();
        assert!(!sites[0].http_autofill_blocked);
    }
}
