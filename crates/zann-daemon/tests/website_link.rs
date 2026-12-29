mod support;
use support::*;
use zann_client::browser_ipc::{ErrorCode, LinkOutcome, Reply, Request, WebsiteSignIn};

const URL: &str = "https://portal.example.com:8443/login?private=1#section";

fn find() -> Request {
    Request::FindLogins {
        context: context(URL),
        search: "раб".into(),
        gesture: true,
    }
}

fn review(client: &mut Client) -> String {
    let reply = client.send(find());
    let encoded = serde_json::to_string(&reply).unwrap();
    for private in [
        "sentinel",
        "alice",
        "auth.example",
        "private",
        "item_id",
        "checksum",
    ] {
        assert!(!encoded.contains(private));
    }
    let Reply::LinkChoices {
        choices,
        origin,
        more,
    } = &reply
    else {
        panic!("missing link choices")
    };
    assert!(!more);
    assert_eq!(origin, "https://portal.example.com:8443/");
    assert_eq!(choices.len(), 1);
    assert_eq!(choices[0].path, "Работа");
    choices[0].ticket.clone()
}

fn link(ticket: String, mode: WebsiteSignIn) -> Request {
    Request::LinkWebsite {
        ticket,
        mode,
        gesture: true,
        context: context(URL),
    }
}

fn refused(reply: Reply) {
    assert!(matches!(
        reply,
        Reply::Error {
            code: ErrorCode::Refused
        }
    ));
}

#[test]
fn explicit_link_preserves_password_history_and_origin_and_never_overrides_sso() {
    for mode in [WebsiteSignIn::Password, WebsiteSignIn::Sso] {
        let fixture = Fixture::new();
        let id = fixture.login("Работа", "https://auth.example.com");
        fixture.login("Other", "https://elsewhere.example.com");
        let daemon = fixture.daemon();
        let mut client = Client::connect(&fixture, &daemon, 11);
        assert!(matches!(
            client.send(find()),
            Reply::Error {
                code: ErrorCode::Unpaired
            }
        ));
        client.pair(&daemon);
        let before = fixture
            .vault
            .item_history_list(id.clone(), 10)
            .unwrap()
            .len();
        let ticket = review(&mut client);
        assert!(matches!(
            client.send(link(ticket.clone(), mode)),
            Reply::WebsiteLinked {
                outcome: LinkOutcome::Linked
            }
        ));
        refused(client.send(link(ticket, mode)));
        let ticket = review(&mut client);
        assert!(matches!(
            client.send(link(ticket, WebsiteSignIn::Password)),
            Reply::WebsiteLinked {
                outcome: LinkOutcome::AlreadyListed
            }
        ));
        assert_eq!(
            fixture
                .vault
                .item_history_list(id.clone(), 10)
                .unwrap()
                .len(),
            before + 1
        );
        let stored = fixture.vault.item_get(id.clone()).unwrap();
        assert!(!stored.payload_json.contains("private"));
        let fields = zann_ui_core::project_item_fields(&stored.payload_json).unwrap();
        let sites: Vec<_> = fields.iter().filter(|f| f.website_url.is_some()).collect();
        assert_eq!(sites.len(), 2);
        assert_eq!(sites[0].sign_in_label, Some("autofill.byPassword"));
        assert_eq!(sites[1].value, "https://portal.example.com:8443/");
        let password = matches!(mode, WebsiteSignIn::Password);
        assert_eq!(
            sites[1].sign_in_label,
            Some(if password {
                "autofill.byPassword"
            } else {
                "autofill.viaSso"
            })
        );
        assert!(
            matches!(&client.send(query(URL)), Reply::Matches { page } if page.items.len() == usize::from(password))
        );
        assert!(
            matches!(&client.send(query("https://portal.example.com")), Reply::Matches { page } if page.items.is_empty())
        );
        let reply = client.send(Request::Fill {
            context: context(URL),
            item_id: id,
            gesture: true,
            include_totp: true,
        });
        if password {
            assert!(
                matches!(&reply, Reply::Filled { value, totp: Some(_) } if value == "password-sentinel")
            );
        } else {
            refused(reply);
        }
    }
}

#[test]
fn link_review_requires_a_gesture_same_channel_context_and_current_selection() {
    let fixture = Fixture::new();
    let id = fixture.login("Работа", "https://auth.example.com");
    let daemon = fixture.daemon();
    let mut client = Client::connect(&fixture, &daemon, 13);
    client.pair(&daemon);
    let mut no_gesture = find();
    if let Request::FindLogins { gesture, .. } = &mut no_gesture {
        *gesture = false;
    }
    refused(client.send(no_gesture));
    let ticket = review(&mut client);
    let mut other = Client::connect(&fixture, &daemon, 13);
    refused(other.send(link(ticket.clone(), WebsiteSignIn::Password)));
    let mut different = link(ticket, WebsiteSignIn::Password);
    if let Request::LinkWebsite { context, .. } = &mut different {
        context.frame_url.push('x');
    }
    refused(client.send(different));
    let mut no_gesture = link(review(&mut client), WebsiteSignIn::Sso);
    if let Request::LinkWebsite { gesture, .. } = &mut no_gesture {
        *gesture = false;
    }
    refused(client.send(no_gesture));
    let Reply::Matches { page } = &client.send(query(URL)) else {
        panic!("query failed")
    };
    let ticket = review(&mut client);
    fixture
        .vault
        .set_current_vault(page.scope.vault_id.clone())
        .unwrap();
    refused(client.send(link(ticket, WebsiteSignIn::Password)));
    assert!(!fixture
        .vault
        .item_get(id)
        .unwrap()
        .payload_json
        .contains("portal"));
}

#[test]
fn edit_during_review_is_not_overwritten() {
    let fixture = Fixture::new();
    let id = fixture.login("Работа", "https://auth.example.com");
    let daemon = fixture.daemon();
    let mut client = Client::connect(&fixture, &daemon, 16);
    client.pair(&daemon);
    let ticket = review(&mut client);
    let item = fixture.vault.item_get(id.clone()).unwrap();
    fixture
        .vault
        .item_update(
            id.clone(),
            zann_client::app::local::ItemUpdate {
                path: item.path,
                title: item.title,
                type_id: item.type_id,
                payload_json: item.payload_json.replace("alice", "changed"),
            },
        )
        .unwrap();
    refused(client.send(link(ticket, WebsiteSignIn::Password)));
    let stored = fixture.vault.item_get(id).unwrap();
    assert!(stored.payload_json.contains("changed"));
    assert!(!stored.payload_json.contains("portal"));
}
