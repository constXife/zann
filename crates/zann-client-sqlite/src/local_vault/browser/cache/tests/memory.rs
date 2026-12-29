use super::*;

#[test]
fn warm_hits_and_misses_work_with_both_sqlite_pools_exhausted() -> LocalResult<()> {
    let (_dir, core, _, _) = fixture();
    create(&core, "work", MatchRules::Host, false)?;
    assert_eq!(query(&core, "work")?.len(), 1);
    let pool = core.pool();
    let probe = core.identity_probe.lock().expect("identity").pool().clone();
    let _entered = core.runtime.enter();
    let _held = core.runtime.block_on(async {
        let mut held = vec![probe.acquire().await.expect("probe")];
        for _ in 0..5 {
            held.push(pool.acquire().await.expect("connection"));
        }
        held
    });
    for _ in 0..3 {
        assert_eq!(
            query(&core, "work")?[0].username.as_deref(),
            Some("fixture")
        );
        assert!(query(&core, "absent")?.is_empty());
    }
    assert_eq!(opens(&core), 1);
    Ok(())
}

#[test]
fn another_process_renames_and_deletes_before_the_next_lookup() -> LocalResult<()> {
    const CHILD: &str = "ZANN_BROWSER_INDEX_TEST_DIR";
    if let Some(path) = std::env::var_os(CHILD) {
        // A separate writer with its own SQLite connections and no account key.
        let id = |name| Uuid::parse_str(&std::env::var(name).expect("fixture id")).expect("id");
        let storage = id("TEST_STORAGE_ID");
        let rt = Runtime::new().expect("runtime");
        rt.block_on(async {
            let db = zann_db::open_existing_sqlite(Path::new(&path))
                .await
                .expect("open fixture");
            let repo = LocalItemRepo::new(db.pool());
            let mut row = repo
                .get_by_id(storage, id("TEST_RENAME_ID"))
                .await
                .expect("read")
                .expect("item");
            row.name = "renamed".to_owned();
            repo.update(&row).await.expect("rename");
            repo.delete_by_id(storage, id("TEST_DELETE_ID"))
                .await
                .expect("delete");
            db.pool().close().await;
        });
        return Ok(());
    }
    let (_dir, core, storage, _) = fixture();
    let rename = create(&core, "work", MatchRules::Host, false)?;
    let delete = create(&core, "old", MatchRules::Host, false)?;
    assert_eq!(query(&core, "old")?.len(), 1);
    let before = core.wait_for_login_revision(2)?;
    let status = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", std::thread::current().name().expect("test name")])
        .env(CHILD, &core.database_path)
        .env("TEST_STORAGE_ID", storage.to_string())
        .env("TEST_RENAME_ID", rename.to_string())
        .env("TEST_DELETE_ID", delete.to_string())
        .status()
        .expect("run writer");
    assert!(status.success());
    core.wait_for_login_revision(before + 2)?;
    assert_eq!(query(&core, "work")?[0].title, "renamed");
    assert!(query(&core, "old")?.is_empty());
    assert_eq!(opens(&core), 2);
    Ok(())
}

#[test]
fn fill_uses_live_fields_before_any_index_refresh() -> LocalResult<()> {
    let (_dir, core, _, _) = fixture();
    let id = create(&core, "work", MatchRules::Host, false)?;
    assert_eq!(
        query(&core, "work")?[0].username.as_deref(),
        Some("fixture")
    );
    core.item_update(
        id.to_string(),
        ItemUpdate {
            path: "work".into(),
            title: "work".into(),
            type_id: "login".into(),
            payload_json: fields("work", MatchRules::Host, false).replace("fixture", "changed"),
        },
    )?;
    let mut delivered = false;
    core.browser_fill(context("work"), id.to_string(), &mut |payload| {
        delivered = public_username(payload) == Some("changed");
        Ok(())
    })?;
    assert!(delivered);
    assert_eq!(
        query(&core, "work")?[0].username.as_deref(),
        Some("changed")
    );
    Ok(())
}
