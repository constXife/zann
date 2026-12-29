use super::*;
use crate::local_vault::context_tests::fixture;
use serde_json::json;
use zann_autofill::MatchRules;

fn context(host: &str) -> BrowserContext {
    let url = format!("https://{host}.example.org/login");
    BrowserContext {
        top_level_url: url.clone(),
        frame_url: url,
    }
}

fn fields(host: &str, rule: MatchRules, masked: bool) -> String {
    json!({"v": 1, "typeId": "login", "fields": {
        "url": {"kind": "url", "value": format!("https://{host}.example.org/")},
        "match_rules": rule.field(),
        "username": {"kind": "text", "value": "fixture", "meta": {"masked": masked}}
    }})
    .to_string()
}

fn create(core: &LocalVault, host: &str, rule: MatchRules, masked: bool) -> LocalResult<Uuid> {
    let item = core.item_create(ItemCreate {
        path: host.into(),
        title: host.into(),
        type_id: "login".into(),
        payload_json: fields(host, rule, masked),
    })?;
    Ok(Uuid::parse_str(&item.id).expect("fixture id"))
}

fn query(core: &LocalVault, host: &str) -> LocalResult<Vec<BrowserMatch>> {
    let mut results = Vec::new();
    let mut cursor = None;
    loop {
        core.browser_query(context(host), cursor.take(), &mut |page| {
            assert!(core.login_matchers.try_lock().is_ok());
            results.extend(page.items);
            cursor = page.next_cursor;
            Ok(())
        })?;
        if cursor.is_none() {
            return Ok(results);
        }
    }
}

fn opens(core: &LocalVault) -> usize {
    core.login_matchers.blocking_lock().opens
}

#[test]
fn warm_search_skips_nonmatches_and_reuses_regex_across_fill_and_edits() -> LocalResult<()> {
    let (_dir, core, _, _) = fixture();
    let id = create(
        &core,
        "work",
        MatchRules::Regex {
            pattern: r"https://work\.example\.org/login".into(),
        },
        false,
    )?;
    let other = create(&core, "other", MatchRules::Host, true)?;
    assert_eq!(
        query(&core, "work")?[0].username.as_deref(),
        Some("fixture")
    );
    assert_eq!(opens(&core), 2);
    let original = {
        let cache = core.login_matchers.blocking_lock();
        Arc::downgrade(cache.entries[&id].matcher.as_ref().expect("regex"))
    };
    assert!(query(&core, "unknown")?.is_empty());
    assert!(query(&core, "other")?[0].username.is_none());
    assert_eq!(opens(&core), 2);
    assert_eq!(query(&core, "work")?.len(), 1);
    assert_eq!(opens(&core), 2);
    core.browser_fill(context("work"), id.to_string(), &mut |_| {
        assert!(core.login_matchers.try_lock().is_ok());
        Ok(())
    })?;
    assert_eq!(opens(&core), 3);
    core.item_update(
        other.to_string(),
        ItemUpdate {
            title: "other".into(),
            path: "other".into(),
            type_id: "login".into(),
            payload_json: fields("new", MatchRules::Host, false),
        },
    )?;
    assert_eq!(query(&core, "new")?.len(), 1);
    assert!(query(&core, "other")?.is_empty());
    assert_eq!(opens(&core), 4);
    assert!(original.upgrade().is_some());
    core.lock()?;
    assert!(original.upgrade().is_none());
    assert!(query(&core, "work").is_err());
    Ok(())
}

#[test]
fn ciphertext_change_with_unchanged_metadata_cannot_reuse_a_cached_grant() -> LocalResult<()> {
    let (_dir, core, storage, _) = fixture();
    let id = create(&core, "work", MatchRules::Host, true)?;
    assert_eq!(query(&core, "work")?.len(), 1);
    let pool = core.pool();
    let repo = LocalItemRepo::new(&pool);
    let mut row = core
        .runtime
        .block_on(repo.get_by_id(storage, id))
        .expect("read")
        .expect("login");
    let key = core.account_key()?;
    let service = LocalServices::new(&pool, &key);
    let vault = core
        .runtime
        .block_on(LocalVaultRepo::new(&pool).get_by_id(storage, row.vault_id))
        .expect("read")
        .expect("vault");
    let vault_key = service.decrypt_vault_key(&vault).expect("open vault");
    row.payload_enc = vault_crypto::encrypt_payload_bytes(
        &vault_key,
        vault.id,
        id,
        fields("work", MatchRules::Sso, true).as_bytes(),
    )
    .expect("seal");
    core.runtime
        .block_on(repo.update(&row))
        .expect("external update");
    assert!(core
        .browser_fill(context("work"), id.to_string(), &mut |_| panic!(
            "unexpected release"
        ))
        .is_err());
    assert!(query(&core, "work")?.is_empty());
    assert_eq!(opens(&core), 3);
    row.payload_enc[0] ^= 1;
    core.runtime.block_on(repo.update(&row)).expect("corrupt");
    assert!(query(&core, "work").is_err());
    assert!(!core
        .login_matchers
        .blocking_lock()
        .entries
        .contains_key(&id));
    Ok(())
}

#[test]
fn cursor_pages_prune_deleted_rows_and_never_cross_storage_or_selection() -> LocalResult<()> {
    let (_dir, core, storage, second) = fixture();
    let count = BROWSER_PAGE_LIMIT as usize + 2;
    let mut ids = Vec::new();
    for n in 0..count {
        ids.push(create(&core, &format!("site{n}"), MatchRules::Host, true)?);
    }
    ids.sort();
    assert!(query(&core, "unknown")?.is_empty());
    assert!(query(&core, "unknown")?.is_empty());
    assert_eq!(opens(&core), count);
    let pool = core.pool();
    let repo = LocalItemRepo::new(&pool);
    for id in [ids[0], ids[count - 1]] {
        core.runtime
            .block_on(repo.delete_by_id(storage, id))
            .expect("delete");
    }
    assert!(query(&core, "unknown")?.is_empty());
    assert_eq!(opens(&core), count);
    assert_eq!(core.login_matchers.blocking_lock().entries.len(), count - 2);
    let previous = {
        let cache = core.login_matchers.blocking_lock();
        Arc::downgrade(
            cache.entries[&ids[1]]
                .matcher
                .as_ref()
                .expect("old selection"),
        )
    };
    core.set_current_vault(core.vault_id()?.to_string())?;
    core.wait_for_login_warmup()?;
    assert!(previous.upgrade().is_none());
    assert!(query(&core, "unknown")?.is_empty());
    assert_eq!(opens(&core), count - 2);
    core.set_current_storage(second.to_string())?;
    core.wait_for_login_warmup()?;
    assert!(core.login_matchers.blocking_lock().entries.is_empty());
    assert!(query(&core, "unknown")?.is_empty());
    assert_eq!(opens(&core), 0);
    Ok(())
}

#[test]
fn a_replaced_vault_key_requires_a_fresh_authenticated_open() -> LocalResult<()> {
    let (_dir, core, storage, _) = fixture();
    create(&core, "work", MatchRules::Host, true)?;
    assert_eq!(query(&core, "work")?.len(), 1);
    let vault = core.vault_id()?;
    let key = core.account_key()?;
    let wrapped =
        vault_crypto::encrypt_vault_key(&key, vault, &SecretKey::generate()).expect("wrap new key");
    core.runtime
        .block_on(LocalVaultRepo::new(&core.pool()).update_key(
            storage,
            vault,
            &wrapped,
            KeyWrapType::Master,
        ))
        .expect("replace key");
    assert!(query(&core, "work").is_err());
    assert!(core.login_matchers.blocking_lock().entries.is_empty());
    Ok(())
}

#[test]
fn regexes_are_charged_before_eviction_and_hot_entries_survive() -> LocalResult<()> {
    let (_dir, core, _, _) = fixture();
    let mut ids = Vec::new();
    for n in 0..5 {
        let mut payload = json!({"v": 1, "typeId": "login", "fields": {}});
        for i in 0..16 {
            let (url, rule) = zann_autofill::website_keys(i);
            payload["fields"][url] =
                json!({"kind":"url","value":format!("https://work{n}.example.org/{i}")});
            payload["fields"][rule] = json!(MatchRules::Regex {
                pattern: format!("https://work{n}[.]example[.]org/(login|{i})")
            }
            .field());
        }
        let item = core.item_create(ItemCreate {
            path: format!("site{n}"),
            title: format!("site{n}"),
            type_id: "login".into(),
            payload_json: payload.to_string(),
        })?;
        ids.push(Uuid::parse_str(&item.id).expect("id"));
    }
    assert_eq!(query(&core, "work0")?.len(), 1);
    {
        let mut cache = core.login_matchers.blocking_lock();
        for i in [0, 1, 2, 3, 0, 4] {
            cache.matcher(ids[i])?;
        }
        assert_eq!(cache.weight, MAX_WEIGHT);
        assert_eq!(cache.entries.len(), 5);
        assert_eq!(cache.recency.len(), 4);
        assert!(cache.entries[&ids[0]].matcher.is_some());
        assert!(cache.entries[&ids[1]].matcher.is_none());
    }
    assert_eq!(query(&core, "work1")?[0].item_id, ids[1].to_string());
    assert_eq!(opens(&core), 5);
    Ok(())
}

mod reverse;
mod warmup;

mod memory;
