mod support;
use support::*;
use zann_client::browser_ipc::{Reply, Request, MATCH_KEY_LIMIT};

#[test]
fn directory_cursors_and_ranked_pages_recheck_selection_and_match() {
    let fixture = Fixture::new();
    let url = "https://example.com";
    let mut ids = std::collections::BTreeSet::new();
    for n in 0..MATCH_KEY_LIMIT + 1 {
        ids.insert(fixture.login(&format!("item-{n}"), url));
    }
    let daemon = fixture.daemon();
    let mut client = Client::connect(&fixture, &daemon, 11);
    client.pair(&daemon);
    let first = client.send(query(url));
    let Reply::Matches { page } = &first else {
        panic!()
    };
    assert!(page.items.is_empty());
    assert_eq!(page.keys.len(), MATCH_KEY_LIMIT);
    let token = page.next_cursor.clone().unwrap();
    assert_eq!(token.len(), 64);
    assert!(!ids.contains(&token));
    for (id, _) in &page.keys {
        assert!(ids.remove(id));
    }
    let scope = page.scope.clone();
    let next = client.send(Request::Query {
        context: context(url),
        cursor: Some(token),
    });
    let Reply::Matches { page: last } = &next else {
        panic!()
    };
    assert!(last.next_cursor.is_none() && last.items.is_empty());
    assert_eq!(last.keys.len(), 1);
    assert!(ids.remove(&last.keys[0].0) && ids.is_empty());
    let ordered = vec![last.keys[0].0.clone(), page.keys[0].0.clone()];
    let rows = || Request::LoginPage {
        context: context(url),
        scope: scope.clone(),
        ids: ordered.clone(),
    };
    let reply = client.send(rows());
    let Reply::Matches { page } = &reply else {
        panic!()
    };
    assert_eq!(
        page.items
            .iter()
            .map(|item| item.item_id.clone())
            .collect::<Vec<_>>(),
        ordered
    );
    fixture.vault.lock().unwrap();
    fixture.vault.unlock("fixture-password".into()).unwrap();
    assert!(matches!(client.send(rows()), Reply::Error { .. }));
}

#[test]
fn knowing_a_login_id_cannot_release_labels_for_another_site() {
    let fixture = Fixture::new();
    let id = fixture.login("example", "https://example.com");
    let daemon = fixture.daemon();
    let mut client = Client::connect(&fixture, &daemon, 11);
    client.pair(&daemon);
    let reply = client.send(query("https://another.test"));
    let Reply::Matches { page } = &reply else {
        panic!()
    };
    assert!(matches!(
        client.send(Request::LoginPage {
            context: context("https://another.test"),
            scope: page.scope.clone(),
            ids: vec![id]
        }),
        Reply::Error { .. }
    ));
}

#[test]
fn revision_survives_reconnect_and_observers_close_on_change_lock_and_revoke() {
    use std::io::Read;
    let fixture = Fixture::new();
    let url = "https://example.com";
    fixture.login("first", url);
    let daemon = fixture.daemon();
    let mut client = Client::connect(&fixture, &daemon, 11);
    client.pair(&daemon);
    for event in ["change", "lock", "revoke"] {
        let Reply::Matches { ref page } = client.send(query(url)) else {
            panic!()
        };
        let check = |watch| Request::LoginRevision {
            revision: page.revision.clone(),
            watch,
        };
        let mut observer = Client::connect(&fixture, &daemon, 11);
        assert!(matches!(
            observer.send(check(true)),
            Reply::LoginRevision { current: true }
        ));
        drop(client);
        client = Client::connect(&fixture, &daemon, 11);
        assert!(matches!(
            client.send(check(false)),
            Reply::LoginRevision { current: true }
        ));
        match event {
            "change" => {
                fixture.login("second", url);
            }
            "lock" => {
                fixture.vault.lock().unwrap();
            }
            "revoke" => daemon
                .control()
                .revoke(&hex::encode(client.key.public_key()))
                .unwrap(),
            _ => unreachable!(),
        }
        assert_eq!(observer.socket.read(&mut [0; 1]).unwrap(), 0);
        if event == "lock" {
            assert!(matches!(
                client.send(check(false)),
                Reply::Error {
                    code: zann_client::browser_ipc::ErrorCode::Locked
                }
            ));
            fixture.vault.unlock("fixture-password".into()).unwrap();
        }
        if event != "revoke" {
            assert!(matches!(
                client.send(check(false)),
                Reply::LoginRevision { current: false }
            ));
        }
    }
}

#[test]
fn subscriptions_reserve_rpc_capacity_and_reject_further_input() {
    use std::io::{Read, Write};
    use zann_client::browser_ipc::ErrorCode;

    let fixture = Fixture::new();
    let url = "https://example.com";
    fixture.login("first", url);
    let daemon = fixture.daemon();
    let mut client = Client::connect(&fixture, &daemon, 11);
    client.pair(&daemon);
    let Reply::Matches { ref page } = client.send(query(url)) else {
        panic!()
    };
    let subscribe = || Request::LoginRevision {
        revision: page.revision.clone(),
        watch: true,
    };
    let mut subscriptions = Vec::new();
    for _ in 0..8 {
        let mut observer = Client::connect(&fixture, &daemon, 11);
        assert!(matches!(
            observer.send(subscribe()),
            Reply::LoginRevision { current: true }
        ));
        subscriptions.push(observer);
    }
    assert!(matches!(
        client.send(subscribe()),
        Reply::Error {
            code: ErrorCode::Limit
        }
    ));
    assert!(matches!(client.send(query(url)), Reply::Matches { .. }));

    let mut terminal = subscriptions.pop().unwrap();
    terminal.socket.write_all(&[1]).unwrap();
    assert_eq!(terminal.socket.read(&mut [0; 1]).unwrap(), 0);
    assert!(matches!(
        client.send(subscribe()),
        Reply::LoginRevision { current: true }
    ));
}
