//! Privileged popup-only website edits. No password crosses the browser port.
use super::{browser::policy, *};
use zann_autofill::{link_origin, AutofillError, MatchRules};

impl LocalVault {
    pub(super) fn browser_find_logins(
        &self,
        context: BrowserContext,
        search: String,
        sink: &mut dyn FnMut(LinkTargets) -> LocalResult<()>,
    ) -> LocalResult<()> {
        let (_, frame) = context.credential_context().map_err(policy)?;
        let invalid = || LocalError::InvalidArgument("invalid login search".into());
        if search.len() > zann_db::services::MAX_ITEM_PATH_LEN
            || search.chars().any(char::is_control)
        {
            return Err(invalid());
        }
        let query = zann_core::vault_search::VaultQuery::new(&search, Default::default())
            .ok_or_else(invalid)?;
        let _lease = self.context_gate.read().expect("lock poisoned");
        self.account_key()?;
        let scope = self.browser_scope()?;
        let pool = self.pool();
        let rows = self.browser_block_on(LocalItemRepo::new(&pool).browser_link_targets(
            self.storage_id()?,
            self.vault_id()?,
            &query,
        ))?;
        let limit = BROWSER_PAGE_LIMIT as usize;
        sink(LinkTargets {
            scope,
            origin: frame.origin_url(),
            more: rows.len() > limit,
            choices: rows
                .into_iter()
                .take(limit)
                .map(|(id, path, version, checksum)| LinkTarget {
                    id: id.to_string(),
                    path,
                    version,
                    checksum,
                })
                .collect(),
        })
    }

    pub(super) fn browser_link_website(
        &self,
        context: BrowserContext,
        scope: BrowserScope,
        target: LinkTarget,
        mode: WebsiteSignIn,
        sink: &mut dyn FnMut(LinkOutcome) -> LocalResult<()>,
    ) -> LocalResult<()> {
        let (_, frame) = context.credential_context().map_err(policy)?;
        let _lease = self.context_gate.read().expect("lock poisoned");
        let key = self.account_key()?;
        let stale = || LocalError::InvalidArgument("website link selection changed".into());
        self.check_context_generation(scope.generation)?;
        if self.browser_scope()? != scope {
            return Err(stale());
        }
        let storage = self.storage_id()?;
        let vault = self.vault_id()?;
        let id = Uuid::parse_str(&target.id).map_err(policy)?;
        let pool = self.pool();
        let item = self
            .browser_block_on(LocalItemRepo::new(&pool).get_by_id_bounded(storage, id))?
            .filter(|row| {
                row.vault_id == vault
                    && row.type_id == "login"
                    && row.deleted_at.is_none()
                    && row.version == target.version
                    && row.checksum == target.checksum
                    && row.path == target.path
            })
            .ok_or_else(stale)?;
        let service = LocalServices::new(&pool, key.as_ref());
        let mut payload = self.browser_block_on(service.decrypt_payload_for_item(
            storage,
            vault,
            id,
            &item.payload_enc,
        ))?;
        let rules = match mode {
            WebsiteSignIn::Password => MatchRules::Host,
            WebsiteSignIn::Sso => MatchRules::Sso,
        };
        match link_origin(&mut payload, &frame, rules) {
            Ok(()) => {}
            Err(AutofillError::DuplicateOrigin) => return sink(LinkOutcome::AlreadyListed),
            Err(error) => return Err(policy(error)),
        }
        let outcome = self.browser_block_on(async {
            match service.update_login_payload(item, payload).await {
                Ok(()) => Ok(LinkOutcome::Linked),
                Err(error) if error.kind == "payload_too_large" => Ok(LinkOutcome::ItemTooLarge),
                Err(error) => Err(error),
            }
        })?;
        sink(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn website_at_item_byte_limit_leaves_login_and_history_untouched() -> LocalResult<()> {
        let (_dir, vault, _, _) = context_tests::fixture();
        let mut payload = serde_json::json!({
            "v": 1, "typeId": "login", "fields": {
                "url": {"kind": "url", "value": "https://auth.example.org/"},
                "notes": {"kind": "note", "value": ""}
            }
        });
        let available = zann_db::services::MAX_ITEM_PAYLOAD_BYTES - payload.to_string().len();
        payload["fields"]["notes"]["value"] = "x".repeat(available).into();
        let item = vault.item_create(ItemCreate {
            path: "Work".into(),
            title: "Work".into(),
            type_id: "login".into(),
            payload_json: payload.to_string(),
        })?;
        let context = BrowserContext {
            top_level_url: "https://portal.example.org/".into(),
            frame_url: "https://portal.example.org/".into(),
        };
        for mode in [WebsiteSignIn::Password, WebsiteSignIn::Sso] {
            let mut review = None;
            vault.browser_find_logins(context.clone(), "Work".into(), &mut |targets| {
                review = Some(targets);
                Ok(())
            })?;
            let mut review = review.expect("review delivered");
            let mut result = None;
            vault.browser_link_website(
                context.clone(),
                review.scope,
                review.choices.pop().expect("matching login"),
                mode,
                &mut |outcome| {
                    result = Some(outcome);
                    Ok(())
                },
            )?;
            assert!(matches!(result, Some(LinkOutcome::ItemTooLarge)));
        }
        assert_eq!(vault.item_history_list(item.id.clone(), 10)?.len(), 1);
        let stored = vault.item_get(item.id)?;
        assert!(!stored.payload_json.contains("portal.example.org"));
        assert_eq!(
            stored.payload_json.len(),
            zann_db::services::MAX_ITEM_PAYLOAD_BYTES
        );
        Ok(())
    }
}
