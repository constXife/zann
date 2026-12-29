use super::*;

fn search(core: &LocalVault, host: &str) -> LocalResult<(usize, Vec<String>)> {
    let mut pages = 0;
    let mut ids = Vec::new();
    let mut cursor = None;
    loop {
        core.browser_query(context(host), cursor.take(), &mut |page| {
            pages += 1;
            assert!(pages <= 5, "cursor did not advance");
            ids.extend(page.items.into_iter().map(|item| item.item_id));
            cursor = page.next_cursor;
            Ok(())
        })?;
        if cursor.is_none() {
            return Ok((pages, ids));
        }
    }
}

#[test]
fn worker_drains_multiple_batches_before_publishing_search_results() -> LocalResult<()> {
    let (_dir, core, _, _) = fixture();
    let count = BROWSER_PAGE_LIMIT as usize + 1;
    for n in 0..count {
        create(&core, &format!("site{n}"), MatchRules::Host, true)?;
    }
    let (pages, hits) = search(&core, "site0")?;
    assert_eq!(pages, 1);
    assert_eq!(hits.len(), 1);
    assert_eq!(search(&core, "site0")?, (1, hits));
    assert_eq!(search(&core, "unknown")?, (1, vec![]));
    assert_eq!(opens(&core), count);

    // Ensure these commits reach the worker as a single multi-page backlog.
    let guard = core.login_matchers.blocking_lock();
    for n in 0..count - 1 {
        create(&core, &format!("added{n}"), MatchRules::Host, true)?;
    }
    let id = create(&core, "last", MatchRules::Host, true)?;
    drop(guard);
    core.wait_for_login_revision((count * 2) as i64)?;
    assert_eq!(search(&core, "last")?, (1, vec![id.to_string()]));
    assert_eq!(opens(&core), count * 2);
    Ok(())
}

#[test]
fn interleaved_cold_cursors_and_warm_pagination_keep_order_without_duplicates() -> LocalResult<()> {
    let (_dir, core, _, _) = fixture();
    let mut expected = Vec::new();
    for n in 0..BROWSER_PAGE_LIMIT + 2 {
        let item = core.item_create(ItemCreate {
            path: format!("login{n}"),
            title: format!("login{n}"),
            type_id: "login".into(),
            payload_json: fields("work", MatchRules::RegistrableDomain, true),
        })?;
        expected.push(item.id);
    }
    expected.sort();
    let mut cursor = None;
    let mut results = Vec::new();
    core.browser_query(context("work"), None, &mut |page| {
        results.extend(page.items.into_iter().map(|item| item.item_id));
        cursor = page.next_cursor;
        Ok(())
    })?;
    assert!(cursor.is_some());
    assert_eq!(search(&core, "another")?, (2, expected.clone()));
    core.browser_query(context("work"), cursor, &mut |page| {
        results.extend(page.items.into_iter().map(|item| item.item_id));
        assert!(page.next_cursor.is_none());
        Ok(())
    })?;
    assert_eq!(results, expected);
    assert_eq!(search(&core, "work")?, (2, expected));
    Ok(())
}

#[test]
fn independent_vault_readers_see_the_same_edit_once_each() -> LocalResult<()> {
    let dir = tempfile::tempdir().expect("fixture directory");
    let path = dir
        .path()
        .canonicalize()
        .expect("fixture root")
        .join("local.sqlite");
    let url = format!("sqlite://{}", path.display());
    let first = open_vault(url.clone())?;
    let password = Uuid::now_v7().to_string();
    first.seed_offline_fixture(password.clone())?;
    let id = create(&first, "before", MatchRules::Host, true)?;
    let second = open_vault(url)?;
    second.unlock(password)?;
    for reader in [&first, &second] {
        assert_eq!(search(reader, "before")?, (1, vec![id.to_string()]));
    }
    first.item_update(
        id.to_string(),
        ItemUpdate {
            path: "before".into(),
            title: "after".into(),
            type_id: "login".into(),
            payload_json: fields("after", MatchRules::Host, true),
        },
    )?;
    for reader in [&second, &first] {
        assert_eq!(search(reader, "after")?, (1, vec![id.to_string()]));
        assert_eq!(search(reader, "before")?, (1, vec![]));
        assert_eq!(opens(reader), 2);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn warm_lookup_still_checks_database_identity_before_delivery() -> LocalResult<()> {
    let (dir, core, _, _) = fixture();
    create(&core, "work", MatchRules::Host, true)?;
    assert_eq!(search(&core, "work")?.1.len(), 1);
    // The pool still points at the original inode. A different file at its
    // path must invalidate even a fully cached match.
    let path = &core.database_path;
    let original = dir.path().join("original.sqlite");
    std::fs::rename(path, &original).expect("move fixture");
    std::fs::copy(&original, path).expect("replace fixture inode");
    let result = core.browser_query(context("work"), None, &mut |_| panic!("stale delivery"));
    std::fs::rename(&original, path).expect("restore fixture");
    assert!(matches!(result, Err(LocalError::Unlock { .. })));
    assert_eq!(search(&core, "work")?.1.len(), 1);
    Ok(())
}
