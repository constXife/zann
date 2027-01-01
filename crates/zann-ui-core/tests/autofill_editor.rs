use zann_ui_core::item_editor::{DraftError, ItemDraft, MatchMode, MatchRules, MATCH_RULES_KEY};

#[test]
fn login_editor_preserves_rules_and_other_payload_data_across_reopen() {
    let json = r#"{"v":1,"typeId":"login","fields":{"url":{"kind":"url","value":"https://example.com"},"password":{"kind":"password","value":"private-sentinel"},"match_rules":{"kind":"text","value":"{\"mode\":\"host\"}","meta":{"readonly":false}}},"extra":{"issuer":"import"}}"#;
    let mut draft = ItemDraft::edit("work/site".into(), json).unwrap();
    assert_eq!(draft.login_websites().unwrap()[0].rules, MatchRules::Host);
    draft
        .fields
        .iter_mut()
        .find(|f| f.key == "password")
        .unwrap()
        .value
        .value = "new-private-sentinel".into();
    let saved = draft.save().unwrap();
    let value: serde_json::Value = serde_json::from_str(&saved.payload_json).unwrap();
    assert_eq!(value["extra"]["issuer"], "import");
    assert_eq!(value["fields"][MATCH_RULES_KEY]["meta"]["readonly"], false);
    let mut reopened = ItemDraft::edit(saved.path, &saved.payload_json).unwrap();
    assert_eq!(
        reopened.login_websites().unwrap()[0].rules,
        MatchRules::Host
    );
    reopened
        .set_login_match_rules(0, MatchRules::Never)
        .unwrap();
    let saved = reopened.save().unwrap();
    let value: serde_json::Value = serde_json::from_str(&saved.payload_json).unwrap();
    assert_eq!(value["fields"]["password"]["value"], "new-private-sentinel");
    assert_eq!(
        reopened
            .fields
            .iter()
            .filter(|f| f.key == MATCH_RULES_KEY)
            .count(),
        1
    );
    assert!(!format!("{reopened:?}").contains("private-sentinel"));
}

#[test]
fn absent_rules_are_not_written_until_edited_and_invalid_rules_cannot_save() {
    let mut draft = ItemDraft::create("login").unwrap();
    draft.path = "site".into();
    assert_eq!(draft.login_websites().unwrap()[0].rules, MatchRules::Host);
    let saved: serde_json::Value =
        serde_json::from_str(&draft.save().unwrap().payload_json).unwrap();
    assert!(saved["fields"].get(MATCH_RULES_KEY).is_none());
    draft
        .set_login_match_rules(
            0,
            MatchRules::Regex {
                pattern: "(private-sentinel".into(),
            },
        )
        .unwrap();
    let error = draft.save().unwrap_err();
    assert!(matches!(error, DraftError::Autofill(_)));
    assert_eq!(error.translation_key(), "errors.match_rules_invalid");
    assert!(!format!("{error:?} {error}").contains("private-sentinel"));
    draft
        .set_login_match_rules(
            0,
            MatchRules::Regex {
                pattern: r"https://example\.com/.*".into(),
            },
        )
        .unwrap();
    let saved = draft.save().unwrap();
    assert_eq!(
        ItemDraft::edit(saved.path, &saved.payload_json)
            .unwrap()
            .login_websites()
            .unwrap()[0]
            .rules,
        draft.login_websites().unwrap()[0].rules
    );
    let mut note = ItemDraft::create("note").unwrap();
    assert!(matches!(note.login_websites(), Err(DraftError::Type)));
    assert!(matches!(
        note.set_login_match_rules(0, MatchRules::Host),
        Err(DraftError::Type)
    ));
}

#[test]
fn sites_reopen_in_order_and_removing_a_pair_keeps_the_others_intact() {
    let mut draft = ItemDraft::create("login").unwrap();
    draft.path = "Work".into();
    draft.fields[2].value.value = "https://auth.example.org/".into();
    for (slot, url, rules) in [
        (1, "https://git.example.org/", MatchRules::Never),
        (2, "https://lab.example.net/login", MatchRules::Exact),
    ] {
        draft.add_website(MatchMode::Host).unwrap();
        assert!(draft.save().is_err());
        let index = draft.login_websites().unwrap()[slot].url_index;
        draft.fields[index].value.value = url.into();
        draft.set_login_match_rules(slot, rules).unwrap();
    }
    let saved = draft.save().unwrap();
    let fields = zann_ui_core::project_item_fields(&saved.payload_json).unwrap();
    assert_eq!(fields.len(), 5);
    assert_eq!(
        fields
            .iter()
            .filter_map(|f| f.website_url.as_deref())
            .collect::<Vec<_>>(),
        [
            "https://auth.example.org/",
            "https://git.example.org/",
            "https://lab.example.net/login"
        ]
    );
    let mut edit = ItemDraft::edit(saved.path, &saved.payload_json).unwrap();
    edit.remove_website(1).unwrap();
    edit.remove_website(0).unwrap();
    let saved = edit.save().unwrap();
    let reopened = ItemDraft::edit(saved.path, &saved.payload_json).unwrap();
    let sites = reopened.login_websites().unwrap();
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].url.value, "https://lab.example.net/login");
    assert_eq!(sites[0].rules, MatchRules::Exact);
    edit.remove_website(0).unwrap();
    assert!(edit.login_websites().unwrap().is_empty());
    assert!(edit.save().is_ok());
    edit.add_website(MatchMode::Host).unwrap();
    assert_eq!(edit.login_websites().unwrap()[0].rules, MatchRules::Host);
}

#[test]
fn many_websites_keep_numeric_order_through_reopen_and_delete() {
    let mut draft = ItemDraft::create("login").unwrap();
    draft.path = "Work".into();
    for slot in 0..99 {
        if slot != 0 {
            draft.add_website(MatchMode::Host).unwrap();
        }
        let index = draft.login_websites().unwrap()[slot].url_index;
        draft.fields[index].value.value = format!("https://site{slot}.example.org/");
    }
    for slot in 99..=100 {
        draft.add_website(MatchMode::Sso).unwrap();
        let index = draft.login_websites().unwrap()[slot].url_index;
        draft.fields[index].value.value = format!("https://site{slot}.example.org/");
    }
    draft.set_login_match_rules(9, MatchRules::Never).unwrap();
    draft.set_login_match_rules(100, MatchRules::Host).unwrap();
    let saved = draft.save().unwrap();
    let fields = zann_ui_core::project_item_fields(&saved.payload_json).unwrap();
    for (slot, field) in fields
        .iter()
        .filter(|field| field.website_url.is_some())
        .enumerate()
    {
        assert_eq!(field.label_key, "url");
        assert_eq!(field.value, format!("https://site{slot}.example.org/"));
    }
    let mut edit = ItemDraft::edit(saved.path, &saved.payload_json).unwrap();
    assert_eq!(edit.login_websites().unwrap().len(), 101);
    edit.remove_website(4).unwrap();
    let sites = edit.login_websites().unwrap();
    assert_eq!(sites[98].rules, MatchRules::Sso);
    assert_eq!(sites[99].rules, MatchRules::Host);
    assert_eq!(sites[99].url.value, "https://site100.example.org/");
    assert_eq!(sites[8].rules, MatchRules::Never);
    assert_eq!(sites[8].url.value, "https://site9.example.org/");
    assert!(edit.save().is_ok());
}

#[test]
fn card_distinguishes_disabled_fill_from_sso_and_password_after_reopen() {
    let mut draft = ItemDraft::create("login").unwrap();
    draft.path = "Work".into();
    for (i, (url, rule)) in [
        ("https://auth.example.org/", MatchRules::Host),
        ("https://portal.example.org/", MatchRules::Sso),
        ("https://blocked.example.org/", MatchRules::Never),
        ("https://portal.example.org/other", MatchRules::Exact),
    ]
    .into_iter()
    .enumerate()
    {
        if i > 0 {
            draft.add_website(MatchMode::Host).unwrap();
        }
        let index = draft.login_websites().unwrap()[i].url_index;
        draft.fields[index].value.value = url.into();
        draft.set_login_match_rules(i, rule).unwrap();
    }
    let saved = draft.save().unwrap();
    let fields = zann_ui_core::project_item_fields(&saved.payload_json).unwrap();
    let sites: Vec<_> = fields.iter().filter(|f| f.website_url.is_some()).collect();
    assert_eq!(sites[0].sign_in_label, None);
    let labels: Vec<_> = fields.iter().filter_map(|f| f.sign_in_label).collect();
    assert_eq!(
        labels,
        ["autofill.viaSso", "autofill.noFill", "autofill.noFill"]
    );
}

#[test]
fn regex_budget_allows_replacement_and_rejects_an_extra_pattern_without_mutation() {
    let mut draft = ItemDraft::create("login").unwrap();
    draft.path = "Work".into();
    let pattern = || MatchRules::Regex {
        pattern: "https://example[.]com/.*".into(),
    };
    for slot in 0..17 {
        if slot > 0 {
            draft.add_website(MatchMode::Host).unwrap();
        }
        let index = draft.login_websites().unwrap()[slot].url_index;
        draft.fields[index].value.value = format!("https://site{slot}.example.com/");
        if slot < 16 {
            draft.set_login_match_rules(slot, pattern()).unwrap();
        }
    }
    let snapshot = |draft: &ItemDraft| {
        zann_core::EncryptedPayload::from_bytes(draft.payload_json().unwrap().as_bytes()).unwrap()
    };
    let original = snapshot(&draft);
    for error in [
        draft.add_website(MatchMode::Regex).unwrap_err(),
        draft.set_login_match_rules(16, pattern()).unwrap_err(),
    ] {
        assert_eq!(error.translation_key(), "errors.regex_budget");
    }
    assert_eq!(snapshot(&draft), original);
    draft.set_login_match_rules(0, pattern()).unwrap();
    draft.set_login_match_rules(0, MatchRules::Host).unwrap();
    draft.set_login_match_rules(16, pattern()).unwrap();
    assert!(draft.save().is_ok());
}

#[test]
fn icon_address_tracks_the_first_visible_website_without_private_url_parts() {
    let mut draft = ItemDraft::create("login").unwrap();
    assert_eq!(draft.icon_website(), None);
    let index = draft.login_websites().unwrap()[0].url_index;
    draft.fields[index].value.value = "https://accounts.example.org/a?q=private#hidden".into();
    assert_eq!(
        draft.icon_website().as_deref(),
        Some("https://accounts.example.org/")
    );
    draft.fields[index].value.value = "https://user@example.org/".into();
    assert_eq!(draft.icon_website(), None);
    let masked = r#"{"v":1,"typeId":"login","fields":{"url":{"kind":"url","value":"https://hidden.example.org/","meta":{"masked":true}}}}"#;
    let draft = ItemDraft::edit("login".into(), masked).unwrap();
    assert_eq!(draft.icon_website(), None);
}
