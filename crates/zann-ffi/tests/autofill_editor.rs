use zann_ffi::{CoreError, DraftErrorKindFfi, ItemDetail, ItemDraftFfi, MatchModeFfi};

#[test]
fn typed_match_rules_cross_ffi_and_survive_edit_without_losing_fields() {
    let draft = ItemDraftFfi::create("login".into()).unwrap();
    draft.set_path("site".into());
    draft.set_field_value(1, "private-sentinel".into()).unwrap();
    assert_eq!(
        draft.login_websites().unwrap().unwrap()[0].mode,
        MatchModeFfi::Host
    );
    draft
        .set_field_value(2, "https://auth.example.org".into())
        .unwrap();
    draft.add_website(MatchModeFfi::Host).unwrap();
    let second = draft.login_websites().unwrap().unwrap()[1].url_index;
    draft
        .set_field_value(second, "https://example.com".into())
        .unwrap();
    for mode in [
        MatchModeFfi::RegistrableDomain,
        MatchModeFfi::Host,
        MatchModeFfi::Exact,
        MatchModeFfi::Sso,
        MatchModeFfi::Never,
        MatchModeFfi::Regex,
    ] {
        draft
            .set_login_match_rules(1, mode, r"https://example\.com/.*".into())
            .unwrap();
        let request = draft.update_request().unwrap();
        let payload: serde_json::Value = serde_json::from_str(&request.payload_json).unwrap();
        assert_eq!(payload["fields"]["password"]["value"], "private-sentinel");
        let edited = ItemDraftFfi::edit(ItemDetail {
            id: "item".into(),
            title: request.title,
            path: request.path,
            type_id: request.type_id,
            payload_json: request.payload_json,
        })
        .unwrap();
        let sites = edited.login_websites().unwrap().unwrap();
        assert_eq!(sites[0].mode, MatchModeFfi::Host);
        assert_eq!(sites[1].mode, mode);
        edited.remove_website(0).unwrap();
        assert_eq!(edited.login_websites().unwrap().unwrap()[0].mode, mode);
    }
    draft
        .set_login_match_rules(1, MatchModeFfi::Regex, "(private-sentinel".into())
        .unwrap();
    let error = draft.update_request().unwrap_err();
    assert!(
        matches!(&error, CoreError::Draft { kind: DraftErrorKindFfi::Autofill, translation_key, .. } if translation_key == "errors.match_rules_invalid")
    );
    assert!(!format!("{error:?} {error}").contains("private-sentinel"));
}

#[test]
fn many_password_sites_and_portals_are_editable_together() {
    let draft = ItemDraftFfi::create("login".into()).unwrap();
    draft.set_path("Work".into());
    for index in 0..100 {
        if index > 0 {
            draft.add_website(MatchModeFfi::Host).unwrap();
        }
        let site = draft.login_websites().unwrap().unwrap().pop().unwrap();
        draft
            .set_field_value(site.url_index, format!("https://site{index}.example.org"))
            .unwrap();
    }
    assert_eq!(draft.login_websites().unwrap().unwrap().len(), 100);
    draft.add_website(MatchModeFfi::Sso).unwrap();
    let site = draft.login_websites().unwrap().unwrap().pop().unwrap();
    assert_eq!(site.mode, MatchModeFfi::Sso);
    draft
        .set_field_value(site.url_index, "https://portal.example.org".into())
        .unwrap();
    assert!(draft.update_request().is_ok());
    draft.remove_website(0).unwrap();
    assert_eq!(draft.login_websites().unwrap().unwrap().len(), 100);
}
