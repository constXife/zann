use zann_autofill::*;
use zann_core::secrets::{EncryptedPayload, FieldKind, FieldValue};

fn field(value: &str) -> FieldValue {
    FieldValue {
        kind: FieldKind::Text,
        value: value.into(),
        meta: None,
    }
}
fn payload() -> EncryptedPayload {
    let mut payload = EncryptedPayload::new("login");
    payload.fields.insert(
        "url".into(),
        FieldValue {
            kind: FieldKind::Url,
            value: "https://example.com/login".into(),
            meta: None,
        },
    );
    payload
}

#[test]
fn absent_rules_alone_get_the_documented_default_and_strict_rules_roundtrip() {
    assert_eq!(MatchRules::from_field(None).unwrap(), MatchRules::Host);
    for rules in [
        MatchRules::RegistrableDomain,
        MatchRules::Host,
        MatchRules::Exact,
        MatchRules::Sso,
        MatchRules::Never,
        MatchRules::Regex {
            pattern: "https://example.com/.*".into(),
        },
    ] {
        assert_eq!(MatchRules::from_field(Some(&rules.field())).unwrap(), rules);
    }
    for json in [
        "",
        "null",
        "[]",
        "{}",
        r#"{"mode":"future"}"#,
        r#"{"mode":"host","extra":1}"#,
        r#"{"mode":"host","pattern":"ignored"}"#,
        r#"{"mode":"host","pattern":null}"#,
        r#"{"mode":"host","mode":"registrable-domain"}"#,
        r#"{"mode":"regex"}"#,
        r#"{"mode":"regex","pattern":"a","pattern":"b"}"#,
    ] {
        assert!(
            MatchRules::from_field(Some(&field(json))).is_err(),
            "{json}"
        );
    }
    assert!(MatchRules::from_field(Some(&field(&" ".repeat(4097)))).is_err());
    let mut wrong_kind = MatchRules::Host.field();
    wrong_kind.kind = FieldKind::Password;
    assert!(MatchRules::from_field(Some(&wrong_kind)).is_err());
}

#[test]
fn payload_rules_fail_closed_and_only_logins_with_typed_urls_are_candidates() {
    let mut payload = payload();
    let target = SiteUrl::parse("https://drone.p.example.com").unwrap();
    payload.fields.get_mut("url").unwrap().value = "https://keycloak.p.example.com/login".into();
    let matcher = LoginMatcher::from_payload(&payload).unwrap();
    assert!(matcher.matches(&SiteUrl::parse("https://keycloak.p.example.com/realm").unwrap()));
    assert!(!matcher.matches(&target));
    payload.fields.insert(
        MATCH_RULES_KEY.into(),
        MatchRules::RegistrableDomain.field(),
    );
    assert!(LoginMatcher::from_payload(&payload)
        .unwrap()
        .matches(&target));
    payload
        .fields
        .insert(MATCH_RULES_KEY.into(), MatchRules::Never.field());
    assert!(!LoginMatcher::from_payload(&payload)
        .unwrap()
        .matches(&target));
    payload
        .fields
        .insert(MATCH_RULES_KEY.into(), field("malformed-sentinel"));
    assert!(LoginMatcher::from_payload(&payload).is_err());
    payload.fields.remove(MATCH_RULES_KEY);
    payload.fields.get_mut("url").unwrap().kind = FieldKind::Text;
    assert!(LoginMatcher::from_payload(&payload).is_err());
    payload.fields.get_mut("url").unwrap().kind = FieldKind::Url;
    payload.type_id = "api".into();
    assert!(LoginMatcher::from_payload(&payload).is_err());
}

#[test]
fn admission_requires_gesture_secure_same_origin_frame_and_match() {
    let matcher = LoginMatcher::from_payload(&payload()).unwrap();
    let top = SiteUrl::parse("https://example.com").unwrap();
    let frame = SiteUrl::parse("https://example.com/form").unwrap();
    let mut context = FillContext {
        top_level: &top,
        frame: &frame,
        gesture: UserGesture::Absent,
    };
    assert_eq!(authorize_fill(&matcher, &context), Err(FillDenied::Gesture));
    context.gesture = UserGesture::Explicit;
    assert_eq!(authorize_fill(&matcher, &context), Ok(()));
    for url in [
        "https://login.example.com/form",
        "https://example.com:8443",
        "http://example.com",
        "https://evil.org",
    ] {
        let foreign = SiteUrl::parse(url).unwrap();
        assert_eq!(
            authorize_fill(
                &matcher,
                &FillContext {
                    frame: &foreign,
                    ..context
                }
            ),
            Err(FillDenied::CrossOriginFrame)
        );
    }
    let foreign = SiteUrl::parse("https://evil.org").unwrap();
    assert_eq!(
        authorize_fill(
            &matcher,
            &FillContext {
                top_level: &foreign,
                frame: &foreign,
                ..context
            }
        ),
        Err(FillDenied::NoMatch)
    );
    let insecure = SiteUrl::parse("http://example.com").unwrap();
    let insecure_matcher = LoginMatcher::new(insecure.clone(), MatchRules::Host).unwrap();
    assert_eq!(
        authorize_fill(
            &insecure_matcher,
            &FillContext {
                top_level: &insecure,
                frame: &insecure,
                ..context
            }
        ),
        Err(FillDenied::InsecureTransport)
    );
}

#[test]
fn explicit_origins_own_their_scope_and_only_the_best_host_is_reported() {
    let mut p = payload();
    p.fields.insert(
        MATCH_RULES_KEY.into(),
        MatchRules::RegistrableDomain.field(),
    );
    for (slot, url, rule) in [
        (1, "https://jira.example.com/login", MatchRules::Exact),
        (2, "https://git.example.com/", MatchRules::Never),
        (3, "https://other.net/", MatchRules::Host),
        (4, "https://portal.example.com/", MatchRules::Sso),
    ] {
        let (key, rules) = website_keys(slot);
        p.fields.insert(
            key,
            FieldValue {
                kind: FieldKind::Url,
                value: url.into(),
                meta: None,
            },
        );
        p.fields.insert(rules, rule.field());
    }
    let matcher = LoginMatcher::from_payload(&p).unwrap();
    for (url, expected) in [
        (
            "https://jira.example.com/login",
            Some((MatchQuality::Exact, "jira.example.com")),
        ),
        ("https://jira.example.com/other", None),
        ("https://git.example.com/form", None),
        ("https://portal.example.com/auth", None),
        (
            "https://other.net/form",
            Some((MatchQuality::Origin, "other.net")),
        ),
        ("https://other.net:8443/", None),
        (
            "https://docs.example.com/",
            Some((MatchQuality::Domain, "example.com")),
        ),
    ] {
        let frame = SiteUrl::parse(url).unwrap();
        assert_eq!(matcher.best_match(&frame), expected);
        assert_eq!(
            authorize_fill(
                &matcher,
                &FillContext {
                    top_level: &frame,
                    frame: &frame,
                    gesture: UserGesture::Explicit,
                }
            )
            .is_ok(),
            expected.is_some()
        );
    }
}

#[test]
fn malformed_extra_sites_reject_the_entire_set_and_custom_links_never_grant_access() {
    let mut p = payload();
    let link = FieldValue {
        kind: FieldKind::Url,
        value: "https://example.net".into(),
        meta: None,
    };
    p.fields.insert("support".into(), link.clone());
    assert!(!LoginMatcher::from_payload(&p)
        .unwrap()
        .matches(&SiteUrl::parse(&link.value).unwrap()));
    for slot in [1, 2, usize::MAX - 1] {
        let mut candidate = p.clone();
        let (key, rules) = website_keys(slot);
        candidate.fields.insert(key, link.clone());
        assert!(LoginMatcher::from_payload(&candidate).is_err());
        candidate.fields.insert(rules.clone(), field("{}"));
        assert!(LoginMatcher::from_payload(&candidate).is_err());
        candidate.fields.insert(rules, MatchRules::Host.field());
        assert_eq!(LoginMatcher::from_payload(&candidate).is_ok(), slot == 1);
    }
}

#[test]
fn never_vetoes_same_origin_duplicates_and_regex_cannot_override_an_explicit_site() {
    let mut p = payload();
    p.fields.insert(
        MATCH_RULES_KEY.into(),
        MatchRules::Regex {
            pattern: r"https://.*\.example\.net/.*".into(),
        }
        .field(),
    );
    for (slot, rule) in [(1, MatchRules::Host), (2, MatchRules::Never)] {
        let (key, rules) = website_keys(slot);
        p.fields.insert(
            key,
            FieldValue {
                kind: FieldKind::Url,
                value: "https://git.example.net:443".into(),
                meta: None,
            },
        );
        p.fields.insert(rules, rule.field());
    }
    let matcher = LoginMatcher::from_payload(&p).unwrap();
    assert!(!matcher.matches(&SiteUrl::parse("https://git.example.net/login").unwrap()));
    assert!(matcher.matches(&SiteUrl::parse("https://ci.example.net/login").unwrap()));
    for key in ["autofill_url_02", "autofill_rules_1", "autofill_rules_+2"] {
        let mut malformed = p.clone();
        malformed
            .fields
            .insert(key.into(), MatchRules::Host.field());
        assert!(LoginMatcher::from_payload(&malformed).is_err());
    }
}

#[test]
fn browser_links_only_new_secure_origins_with_a_bounded_explicit_mode() {
    let mut p = EncryptedPayload::new("login");
    let target = SiteUrl::parse("https://portal.example.net:443/sso?query=1").unwrap();
    for mode in [
        MatchRules::Never,
        MatchRules::RegistrableDomain,
        MatchRules::Exact,
    ] {
        assert!(link_origin(&mut p, &target, mode).is_err());
    }
    assert!(link_origin(
        &mut p,
        &SiteUrl::parse("http://portal.example.net").unwrap(),
        MatchRules::Host
    )
    .is_err());
    assert!(p.fields.is_empty());
    link_origin(&mut p, &target, MatchRules::Sso).unwrap();
    assert_eq!(p.fields["url"].value, "https://portal.example.net/");
    assert!(!LoginMatcher::from_payload(&p).unwrap().matches(&target));
    assert!(matches!(
        link_origin(
            &mut p,
            &SiteUrl::parse("https://portal.example.net/other").unwrap(),
            MatchRules::Host
        ),
        Err(AutofillError::DuplicateOrigin)
    ));
    for slot in 1..=100 {
        let site = SiteUrl::parse(&format!("https://site{slot}.example.net")).unwrap();
        link_origin(&mut p, &site, MatchRules::Host).unwrap();
    }
    let portal = SiteUrl::parse("https://extra.example.net").unwrap();
    link_origin(&mut p, &portal, MatchRules::Sso).unwrap();
    let matcher = LoginMatcher::from_payload(&p).unwrap();
    assert!(!matcher.matches(&portal));
    assert!(matcher.matches(&SiteUrl::parse("https://site1.example.net/").unwrap()));

    let last = SiteUrl::parse("https://site100.example.net:443/other").unwrap();
    assert_eq!(
        matcher.best_match(&last),
        Some((MatchQuality::Origin, "site100.example.net"))
    );
}

#[test]
fn large_portal_list_vetoes_broad_rules() {
    let mut p = payload();
    p.fields.insert(
        MATCH_RULES_KEY.into(),
        MatchRules::RegistrableDomain.field(),
    );
    for slot in 1..=100 {
        let site = SiteUrl::parse(&format!("https://app{slot}.example.com/sso")).unwrap();
        link_origin(&mut p, &site, MatchRules::Sso).unwrap();
    }
    let matcher = LoginMatcher::from_payload(&p).unwrap();
    for slot in [1, 16, 17, 100] {
        assert!(!matcher.matches(
            &SiteUrl::parse(&format!("https://app{slot}.example.com:443/other")).unwrap()
        ));
    }
    assert!(matcher.matches(&SiteUrl::parse("https://app101.example.com/").unwrap()));
    assert!(matcher.matches(&SiteUrl::parse("https://example.com/").unwrap()));
}

#[test]
fn browser_uses_an_empty_template_but_never_repairs_an_invalid_pair() {
    let mut p = payload();
    p.fields.get_mut("url").unwrap().value.clear();
    let site = SiteUrl::parse("https://example.org/login").unwrap();
    link_origin(&mut p, &site, MatchRules::Host).unwrap();
    assert!(LoginMatcher::from_payload(&p).unwrap().matches(&site));
    p.fields
        .insert(website_keys(1).1, MatchRules::Never.field());
    let before = p.clone();
    assert!(link_origin(&mut p, &site, MatchRules::Sso).is_err());
    assert_eq!(p, before);
}
