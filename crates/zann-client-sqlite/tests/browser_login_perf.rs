use std::time::Instant;
use zann_client::app::local::*;
use zann_client_sqlite::local_vault::{open_vault, LocalVault};

fn login(host: usize) -> String {
    format!(
        r#"{{"v":1,"typeId":"login","fields":{{"url":{{"kind":"url","value":"https://site{host}.example.org/"}},"username":{{"kind":"text","value":"fixture"}}}}}}"#
    )
}

fn query(vault: &LocalVault, host: usize, expected: usize) -> LocalResult<(u128, usize)> {
    let url = format!("https://site{host}.example.org/login");
    let ctx = BrowserContext {
        top_level_url: url.clone(),
        frame_url: url,
    };
    let start = Instant::now();
    let mut count = 0;
    let mut calls = 0;
    let mut cursor = None;
    loop {
        vault.browser_query(ctx.clone(), cursor.take(), &mut |page| {
            count += page.items.len();
            calls += 1;
            cursor = page.next_cursor;
            Ok(())
        })?;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(count, expected);
    Ok((start.elapsed().as_micros(), calls))
}

// Always start from a completed search, then let both implementations idle
// for the same interval. A cold scan just before a sample skews small timings.
fn measure_repeats(vault: &LocalVault, size: usize) -> LocalResult<()> {
    let mut idle = [0; 7];
    let mut repeat = [0; 7];
    let mut sustained = Vec::new();
    query(vault, 0, 1)?;
    for i in 0..7 {
        std::thread::sleep(std::time::Duration::from_millis(500));
        for n in 0..64 {
            let (elapsed, pages) = query(vault, 0, 1)?;
            assert_eq!(pages, 1);
            match n {
                0 => idle[i] = elapsed,
                1 => repeat[i] = elapsed,
                32.. => sustained.push(elapsed),
                _ => (),
            }
        }
    }
    idle.sort();
    repeat.sort();
    sustained.sort();
    let mid = sustained.len() / 2;
    println!(
        "size={size} median_us indexed_after_idle={} repeat_after_idle={} sustained={}",
        idle[3],
        repeat[3],
        (sustained[mid - 1] + sustained[mid]) / 2
    );
    Ok(())
}

#[test]
#[ignore = "manual LocalVault timing on synthetic encrypted logins"]
fn browser_login_search_medians() -> LocalResult<()> {
    let dir = tempfile::tempdir().expect("fixture directory");
    let path = dir
        .path()
        .canonicalize()
        .expect("directory")
        .join("bench.db");
    let vault = open_vault(format!("sqlite://{}", path.display()))?;
    let password = uuid::Uuid::now_v7().to_string();
    vault.seed_offline_fixture(password.clone())?;
    let mut prev = 0;
    for size in [512, 4096] {
        let mut last = String::new();
        for i in prev..size {
            last = vault
                .item_create(ItemCreate {
                    path: format!("example-{i}"),
                    title: format!("example-{i}"),
                    type_id: "login".into(),
                    payload_json: login(i),
                })?
                .id;
        }
        prev = size;
        let mut immediate = [0; 7];
        let mut delayed = [0; 7];
        let mut unlock = [0; 14];
        let mut pages = [0; 7];
        let mut warm = [0; 7];
        let mut miss = [0; 7];
        let mut edit = [0; 7];
        let mut calls = 0;
        let mut fill = [0; 7];
        let mut publish = [0; 7];
        let mut refreshed = [0; 7];
        for i in 0..7 {
            for delay in 0..2 {
                vault.lock()?;
                let credential = password.clone();
                let start = Instant::now();
                vault.unlock(credential)?;
                unlock[2 * i + delay] = start.elapsed().as_micros();
                if delay == 0 {
                    immediate[i] = query(&vault, 0, 1)?.0;
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    (delayed[i], pages[i]) = query(&vault, 0, 1)?;
                }
            }
            (warm[i], calls) = query(&vault, 0, 1)?;
            miss[i] = query(&vault, 99999, 0)?.0;
            let host = 100000 + size + i;
            let update = |host| {
                vault.item_update(
                    last.clone(),
                    ItemUpdate {
                        path: format!("example-{}", size - 1),
                        title: format!("example-{}", size - 1),
                        type_id: "login".into(),
                        payload_json: login(host),
                    },
                )
            };
            update(host)?;
            edit[i] = query(&vault, host, 1)?.0;
            let url = format!("https://site{host}.example.org/login");
            let context = BrowserContext {
                top_level_url: url.clone(),
                frame_url: url,
            };
            let mut delivered = false;
            let start = Instant::now();
            vault.browser_fill(context, last.clone(), &mut |_| {
                delivered = true;
                Ok(())
            })?;
            fill[i] = start.elapsed().as_micros();
            assert!(delivered);

            // A separate edit, with no query to help the worker. Observe
            // publication of the next journal revision after item_update returns.
            let before = vault.wait_for_login_revision(0)?;
            let next = host + 10000;
            update(next)?;
            let start = Instant::now();
            vault.wait_for_login_revision(before + 1)?;
            publish[i] = start.elapsed().as_micros();
            refreshed[i] = query(&vault, next, 1)?.0;
        }

        measure_repeats(&vault, size)?;

        // Keep the paired search timings unchanged, then run the builder alone.
        let mut build = [0; 7];
        let mut ready = [0; 7];
        let mut on_ready = [0; 7];
        for i in 0..7 {
            vault.lock()?;
            let credential = password.clone();
            let start = Instant::now();
            vault.unlock(credential)?;
            let unlocked = Instant::now();
            vault.wait_for_login_warmup()?;
            let finished = Instant::now();
            build[i] = finished.duration_since(unlocked).as_micros();
            ready[i] = finished.duration_since(start).as_micros();
            let (elapsed, requests) = query(&vault, 0, 1)?;
            assert_eq!(requests, 1, "expected a complete index after warmup");
            on_ready[i] = elapsed;
        }
        build.sort();
        ready.sort();
        on_ready.sort();
        unlock.sort();
        immediate.sort();
        delayed.sort();
        pages.sort();
        warm.sort();
        miss.sort();
        edit.sort();
        fill.sort();
        publish.sort();
        refreshed.sort();
        println!(
            "size={size} median_us edit_return_to_ready={} after_background_edit={}",
            publish[3], refreshed[3]
        );
        println!(
            "size={size} median_us background={} unlock_to_ready={} first_on_ready={}",
            build[3], ready[3], on_ready[3]
        );
        println!(
            "size={size} warm_pages={calls} delayed_pages={} median_us unlock={} immediate={} delayed={} second_after_delayed={} miss={} after_one_edit={} fill={}",
            pages[3], (unlock[6]+unlock[7])/2, immediate[3], delayed[3], warm[3], miss[3], edit[3], fill[3]
        );
    }
    vault.lock()?;
    Ok(())
}
