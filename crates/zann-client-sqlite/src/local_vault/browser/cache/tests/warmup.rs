use super::*;
use std::time::{Duration, Instant};

#[test]
fn unlock_builds_every_page_before_the_first_request() -> LocalResult<()> {
    let dir = tempfile::tempdir().expect("fixture directory");
    let path = dir
        .path()
        .canonicalize()
        .expect("fixture path")
        .join("local.sqlite");
    let core = open_vault(format!("sqlite://{}", path.display()))?;
    let password = Uuid::now_v7().to_string();
    core.seed_offline_fixture(password.clone())?;
    let count = BROWSER_PAGE_LIMIT as usize * 2 + 1;
    for n in 0..count {
        create(&core, &format!("site{n}"), MatchRules::Host, true)?;
    }
    core.lock()?;
    core.unlock(password)?;
    core.wait_for_login_warmup()?;
    let cache = core.login_matchers.blocking_lock();
    assert!(matches!(cache.coverage, Coverage::Complete));
    assert!(cache.build_error.is_none());
    assert_eq!(cache.entries.len(), count);
    assert_eq!(cache.opens, count);
    drop(cache);
    core.browser_query(context("site0"), None, &mut |page| {
        assert_eq!(page.items.len(), 1);
        assert!(page.next_cursor.is_none());
        Ok(())
    })?;
    assert_eq!(opens(&core), count);
    Ok(())
}

#[test]
fn lock_aborts_blocked_worker_before_it_takes_an_account_key() -> LocalResult<()> {
    let (_dir, core, _, _) = fixture();
    let key = core.account_key()?;
    let pool = core.pool();
    let _entered = core.runtime.enter();
    let _connections = core.runtime.block_on(async {
        let mut connections = Vec::new();
        for _ in 0..5 {
            connections.push(pool.acquire().await.expect("connection"));
        }
        connections
    });
    {
        let _context = core.context_gate.write().expect("context lock");
        core.activate_selection();
    }
    let until = Instant::now() + Duration::from_secs(1);
    while core.login_matchers.try_lock().is_ok() && Instant::now() < until {
        std::thread::yield_now();
    }
    assert!(core.login_matchers.try_lock().is_err());
    assert_eq!(Arc::strong_count(&key), 2);
    let start = Instant::now();
    core.lock()?;
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(Arc::strong_count(&key), 1);
    assert!(core.login_worker.lock().expect("task lock").is_none());
    assert!(core.login_matchers.blocking_lock().scope.is_none());
    Ok(())
}

#[test]
fn switching_during_build_replaces_the_worker_and_its_entire_selection() -> LocalResult<()> {
    let (_dir, core, first, second) = fixture();
    for n in 0..BROWSER_PAGE_LIMIT * 3 {
        create(&core, &format!("site{n}"), MatchRules::Host, true)?;
    }
    core.set_current_storage(first.to_string())?;
    core.set_current_storage(second.to_string())?;
    core.wait_for_login_warmup()?;
    let cache = core.login_matchers.blocking_lock();
    assert!(cache.scope.as_ref().expect("new selection").0 == core.browser_scope()?);
    assert!(cache.entries.is_empty());
    assert!(matches!(cache.coverage, Coverage::Empty));
    drop(cache);
    assert!(query(&core, "site0")?.is_empty());
    core.set_current_storage(first.to_string())?;
    core.wait_for_login_warmup()?;
    assert_eq!(opens(&core), BROWSER_PAGE_LIMIT as usize * 3);
    assert_eq!(query(&core, "site0")?.len(), 1);
    Ok(())
}

#[test]
fn immediate_search_waits_for_one_complete_pass_and_keeps_every_match() -> LocalResult<()> {
    let (_dir, core, _, _) = fixture();
    let mut expected = Vec::new();
    let count = BROWSER_PAGE_LIMIT as usize * 4 + 3;
    for n in 0..count {
        let item = core.item_create(ItemCreate {
            path: format!("site{n}"),
            title: format!("site{n}"),
            type_id: "login".into(),
            payload_json: fields(
                if n % 2 == 0 { "work" } else { "other" },
                MatchRules::Host,
                true,
            ),
        })?;
        if n % 2 == 0 {
            expected.push(item.id);
        }
    }
    expected.sort();
    core.set_current_vault(core.vault_id()?.to_string())?;
    let mut cursor = None;
    let mut actual = Vec::new();
    loop {
        core.browser_query(context("work"), cursor.take(), &mut |page| {
            actual.extend(page.items.into_iter().map(|item| item.item_id));
            cursor = page.next_cursor;
            Ok(())
        })?;
        if cursor.is_none() {
            break;
        }
    }
    core.wait_for_login_warmup()?;
    assert_eq!(actual, expected);
    assert_eq!(opens(&core), count);
    Ok(())
}

#[test]
fn a_failed_background_open_keeps_its_source_and_cannot_publish_partial_results() -> LocalResult<()>
{
    let (_dir, core, storage, _) = fixture();
    create(&core, "work", MatchRules::Host, true)?;
    let id = create(&core, "other", MatchRules::Host, true)?;
    let pool = core.pool();
    let repo = LocalItemRepo::new(&pool);
    let mut row = core
        .runtime
        .block_on(repo.get_by_id(storage, id))
        .expect("read")
        .expect("login");
    row.payload_enc[0] ^= 1;
    core.runtime.block_on(repo.update(&row)).expect("corrupt");
    core.set_current_vault(core.vault_id()?.to_string())?;
    assert!(core.wait_for_login_warmup().is_err());
    assert!(core.login_matchers.blocking_lock().build_error.is_some());
    let error = core
        .browser_query(context("work"), None, &mut |_| panic!("partial results"))
        .expect_err("bad ciphertext");
    assert!(std::error::Error::source(&error).is_some());
    row.payload_enc[0] ^= 1;
    core.runtime.block_on(repo.update(&row)).expect("restore");
    assert_eq!(query(&core, "work")?.len(), 1);
    Ok(())
}

#[test]
fn one_idle_worker_applies_successive_edits_without_search_and_stops_on_lock() -> LocalResult<()> {
    let (_dir, core, _, _) = fixture();
    let key = core.account_key()?;
    let progress = || {
        core.login_worker
            .lock()
            .expect("worker")
            .as_ref()
            .expect("running")
            .ready
            .clone()
    };
    let mut original = progress();
    let mut revision = core.wait_for_login_revision(0)?;
    let id = create(&core, "before", MatchRules::Host, false)?;
    revision = core.wait_for_login_revision(revision + 1)?;
    for host in ["first", "second", "third"] {
        core.item_update(
            id.to_string(),
            ItemUpdate {
                path: "before".into(),
                title: host.into(),
                type_id: "login".into(),
                payload_json: fields(host, MatchRules::Host, false),
            },
        )?;
        revision = core.wait_for_login_revision(revision + 1)?;
        assert!(original.same_channel(&progress()));
        assert_eq!(Arc::strong_count(&key), 2);
        let cache = core.login_matchers.blocking_lock();
        let (_, frame) = context(host).checked().map_err(policy)?;
        assert_eq!(cache.index.candidates(&frame, None, 2), [id]);
    }
    assert_eq!(opens(&core), 4);
    original.borrow_and_update();
    core.lock()?;
    core.runtime.block_on(async {
        assert!(
            tokio::time::timeout(Duration::from_secs(1), original.changed())
                .await
                .expect("worker shutdown")
                .is_err()
        );
    });
    assert!(core.login_matchers.blocking_lock().entries.is_empty());
    Ok(())
}
