//! Shared edits on complete website pairs. Field metadata stays with its URL.
use super::{DraftError, DraftField, FieldKind, FieldValue, ItemDraft};
use zann_autofill::{login_websites, website_keys, AutofillError, SiteUrl};
pub use zann_autofill::{MatchMode, MatchRules, Website, MATCH_RULES_KEY, MAX_WEBSITES};

impl ItemDraft {
    pub fn login_websites(&self) -> Result<Vec<Website<'_>>, DraftError> {
        if self.type_id != "login" {
            return Err(DraftError::Type);
        }
        login_websites(self.fields.iter().map(|f| (f.key.trim(), &f.value)))
            .map_err(DraftError::Autofill)
    }

    pub fn add_website(&mut self) -> Result<(), DraftError> {
        let slot = self.login_websites()?.len();
        if slot >= MAX_WEBSITES {
            return Err(DraftError::Autofill(AutofillError::Websites));
        }
        let (key, rules_key) = website_keys(slot);
        self.fields.push(DraftField {
            key,
            value: FieldValue {
                kind: FieldKind::Url,
                value: String::new(),
                meta: None,
            },
        });
        if slot > 0 {
            self.fields.push(DraftField {
                key: rules_key,
                value: MatchRules::default().field(),
            });
        }
        Ok(())
    }

    pub fn remove_website(&mut self, slot: usize) -> Result<(), DraftError> {
        let pairs: Vec<_> = self
            .login_websites()?
            .iter()
            .map(|site| (site.url_index, site.rules_index))
            .collect();
        let &(url, rules) = pairs.get(slot).ok_or(DraftError::FieldKey)?;
        for (next, &(url, rules)) in pairs.iter().enumerate().skip(slot + 1) {
            let (url_key, rules_key) = website_keys(next - 1);
            self.fields[url].key = url_key;
            if let Some(index) = rules {
                self.fields[index].key = rules_key;
            }
        }
        let mut index = 0;
        self.fields.retain(|_| {
            let keep = index != url && Some(index) != rules;
            index += 1;
            keep
        });
        Ok(())
    }

    /// Accept incomplete regex syntax during typing, but keep the field readable.
    pub fn set_login_match_rules(
        &mut self,
        slot: usize,
        rules: MatchRules,
    ) -> Result<(), DraftError> {
        let sites = self.login_websites()?;
        let site = sites.get(slot).ok_or(DraftError::FieldKey)?;
        let value = rules.field();
        MatchRules::from_field(Some(&value)).map_err(DraftError::Autofill)?;
        if let Some(index) = site.rules_index {
            self.fields[index].value.value = value.value.clone();
        } else {
            self.fields.push(DraftField {
                key: website_keys(slot).1,
                value,
            });
        }
        Ok(())
    }

    pub(super) fn validate_websites(&self, saving: bool) -> Result<(), DraftError> {
        if self.type_id == "login" {
            let sites = self.login_websites()?;
            for site in &sites {
                site.rules.validate().map_err(DraftError::Autofill)?;
                // The login template has one optional, initially empty URL.
                if saving && (sites.len() > 1 || !site.url.value.is_empty()) {
                    SiteUrl::parse(&site.url.value).map_err(DraftError::Autofill)?;
                }
            }
        }
        Ok(())
    }
}
