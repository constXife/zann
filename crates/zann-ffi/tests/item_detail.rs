mod support;

use zann_ffi::{generate_totp, CoreError, ItemCreate, SessionOperationFfi};

#[test]
fn one_read_projects_canonical_fields_without_exporting_payload_json() {
    let root = tempfile::tempdir().expect("tempdir");
    let core = support::open(&root.path().join("local.sqlite"));
    core.seed_offline_fixture("adapter-test-password".into())
        .expect("initialize");
    let payload = r#"{"v":1,"typeId":"login","fields":{
        "notes":{"kind":"note","value":"line"},
        "totp_secret":{"kind":"otp","value":"JBSWY3DPEHPK3PXP"},
        "password":{"kind":"password","value":"hunter2"},
        "username":{"kind":"text","value":"alice"},
        "url":{"kind":"url","value":"https://example.com/"}}}"#;
    let item = core
        .item_create(ItemCreate {
            path: "Example".into(),
            title: "Example".into(),
            type_id: "login".into(),
            payload_json: payload.into(),
        })
        .expect("create");
    let operation = SessionOperationFfi::new(10_000).expect("operation");
    let detail = core
        .item_detail(item.id.clone(), operation.clone())
        .expect("detail");
    assert_eq!(detail.id, item.id);
    assert_eq!(detail.title, "Example");
    assert_eq!(detail.path, "Example");
    assert_eq!(detail.type_id, "login");
    let fields = detail.fields;
    assert_eq!(
        fields.iter().map(|f| f.key.as_str()).collect::<Vec<_>>(),
        ["username", "password", "url", "totp_secret", "notes"]
    );
    assert!(!fields[0].masked);
    assert_eq!(fields[1].value, "hunter2");
    assert!(fields[1].masked);
    assert!(fields[1].website_url.is_none());
    assert_eq!(
        fields[2].website_url.as_deref(),
        Some("https://example.com/")
    );
    assert!(fields[4].multiline);
    assert!(!format!("{fields:?}").contains("hunter2"));
    let totp = fields[3].totp.clone().expect("totp");
    assert!(!format!("{totp:?}").contains("JBSWY3DPEHPK3PXP"));
    let code = generate_totp(totp).expect("code");
    assert_eq!(code.code.len(), 6);
    assert_eq!(code.period, 30);
    assert!(matches!(
        core.item_detail(item.id.clone(), operation),
        Err(CoreError::InvalidArgument(_))
    ));
    let operation = SessionOperationFfi::new(10_000).expect("operation");
    operation.cancel();
    assert!(matches!(
        core.item_detail(item.id.clone(), operation),
        Err(CoreError::Cancelled)
    ));
    core.lock().expect("lock");
    assert!(matches!(
        core.item_detail(item.id, SessionOperationFfi::new(10_000).unwrap()),
        Err(CoreError::Locked)
    ));
}

#[test]
fn passkeys_project_public_fields_and_do_not_offer_a_raw_key_editor() {
    let root = tempfile::tempdir().expect("tempdir");
    let core = support::open(&root.path().join("local.sqlite"));
    core.seed_offline_fixture("adapter-test-password".into())
        .expect("initialize");
    let payload = r#"{"v":1,"typeId":"passkey","fields":{
        "rp_id":{"kind":"text","value":"example.com"},
        "user_name":{"kind":"text","value":"alice"},
        "private_key":{"kind":"text","value":"sentinel-private-key","meta":{"masked":false,"copyable":true}},
        "credential_id":{"kind":"text","value":"sentinel-credential-id"},
        "user_handle":{"kind":"text","value":"sentinel-user-handle"}}}"#;
    let item = core
        .item_create(ItemCreate {
            path: "Example passkey".into(),
            title: "Example passkey".into(),
            type_id: "passkey".into(),
            payload_json: payload.into(),
        })
        .expect("create personal item");
    let detail = core
        .item_detail(item.id.clone(), SessionOperationFfi::new(10_000).unwrap())
        .unwrap();
    assert_eq!(detail.type_id, "passkey");
    assert_eq!(detail.fields.len(), 2);
    assert!(detail
        .fields
        .iter()
        .all(|field| !field.value.contains("sentinel")));
    let entries = core.item_history_list(item.id.clone(), 20).unwrap();
    let snapshot = core
        .item_history_get(item.id.clone(), entries[0].id.clone())
        .unwrap();
    assert_eq!(snapshot.type_id, detail.type_id);
    assert_eq!(snapshot.fields.len(), 2);
    assert!(snapshot
        .fields
        .iter()
        .all(|field| matches!(field.key.as_str(), "rp_id" | "user_name")));
    assert!(matches!(
        zann_ffi::ItemDraftFfi::edit(item),
        Err(CoreError::Draft {
            kind: zann_ffi::DraftErrorKindFfi::CeremonyManaged,
            ..
        })
    ));
}
