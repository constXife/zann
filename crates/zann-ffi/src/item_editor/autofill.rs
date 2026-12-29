use zann_ui_core::item_editor::{MatchMode, MatchRules, MAX_WEBSITES};

use super::ItemDraftFfi;
use crate::CoreResult;

#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum MatchModeFfi {
    RegistrableDomain,
    Host,
    Exact,
    Regex,
    Never,
}

impl From<MatchMode> for MatchModeFfi {
    fn from(value: MatchMode) -> Self {
        match value {
            MatchMode::RegistrableDomain => Self::RegistrableDomain,
            MatchMode::Host => Self::Host,
            MatchMode::Exact => Self::Exact,
            MatchMode::Regex => Self::Regex,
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
}

impl std::fmt::Debug for LoginWebsiteFfi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginWebsiteFfi(<redacted>)")
    }
}

#[derive(uniffi::Record)]
pub struct LoginWebsitesFfi {
    pub sites: Vec<LoginWebsiteFfi>,
    pub can_add: bool,
}

#[uniffi::export]
impl ItemDraftFfi {
    pub fn login_websites(&self) -> CoreResult<Option<LoginWebsitesFfi>> {
        let draft = self.0.lock().expect("lock poisoned");
        if draft.type_id != "login" {
            return Ok(None);
        }
        let websites = draft.login_websites()?;
        Ok(Some(LoginWebsitesFfi {
            can_add: websites.len() < MAX_WEBSITES,
            sites: websites
                .into_iter()
                .map(|site| LoginWebsiteFfi {
                    url_index: site.url_index as u64,
                    rules_index: site.rules_index.map(|i| i as u64),
                    mode: site.rules.mode().into(),
                    pattern: site.rules.pattern().into(),
                })
                .collect(),
        }))
    }

    pub fn add_website(&self) -> CoreResult<()> {
        Ok(self.0.lock().expect("lock poisoned").add_website()?)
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
