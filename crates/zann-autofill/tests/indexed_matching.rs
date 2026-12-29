use zann_autofill::{
    link_origin, website_keys, AutofillError, LoginMatcher, MatchQuality, MatchRules, SiteUrl,
};
use zann_core::secrets::{EncryptedPayload, FieldKind, FieldValue};

fn insert(p: &mut EncryptedPayload, slot: usize, address: &str, mode: MatchRules) {
    let (url, rule) = website_keys(slot);
    p.fields.insert(
        url,
        FieldValue {
            kind: FieldKind::Url,
            value: address.into(),
            meta: None,
        },
    );
    p.fields.insert(rule, mode.field());
}

fn regex(pattern: &str) -> MatchRules {
    MatchRules::Regex {
        pattern: pattern.into(),
    }
}

#[test]
fn only_regex_rules_spend_the_budget_and_excess_is_rejected_before_compilation() {
    let mut p = EncryptedPayload::new("login");
    for slot in 0..16 {
        insert(
            &mut p,
            slot,
            &format!("https://r{slot}.test/"),
            regex(&format!("https://r{slot}[.]test/.*")),
        );
    }
    let host = SiteUrl::parse("https://extra.example.org").unwrap();
    link_origin(&mut p, &host, MatchRules::Host).unwrap();
    insert(&mut p, 17, "https://exact.test/login", MatchRules::Exact);
    insert(
        &mut p,
        18,
        "https://example.net/",
        MatchRules::RegistrableDomain,
    );
    let matcher = LoginMatcher::from_payload(&p).unwrap();
    for target in [
        &host,
        &SiteUrl::parse("https://r15.test/login").unwrap(),
        &SiteUrl::parse("https://app.example.net").unwrap(),
    ] {
        assert!(matcher.matches(target));
    }
    insert(&mut p, 19, "https://another.test/", regex("("));
    assert!(matches!(
        LoginMatcher::from_payload(&p),
        Err(AutofillError::RegexBudget)
    ));
    let before = p.clone();
    assert!(matches!(
        link_origin(&mut p, &host, MatchRules::Sso),
        Err(AutofillError::RegexBudget)
    ));
    assert_eq!(p, before);
}

#[test]
fn indexed_paths_preserve_query_scope_vetoes_and_quality_for_shared_origins() {
    let mut p = EncryptedPayload::new("login");
    for slot in 0..100 {
        insert(
            &mut p,
            slot,
            &format!("https://app.example.net/login?id={slot}"),
            MatchRules::Exact,
        );
    }
    insert(
        &mut p,
        100,
        "https://auth.example.net",
        MatchRules::RegistrableDomain,
    );
    insert(
        &mut p,
        101,
        "https://blocked.example.net/path",
        MatchRules::Sso,
    );
    insert(
        &mut p,
        102,
        "https://blocked.example.net/",
        MatchRules::Host,
    );
    insert(
        &mut p,
        103,
        "https://app.example.net/authorize",
        regex("https://app[.]example[.]net/authorize"),
    );
    let matcher = LoginMatcher::from_payload(&p).unwrap();
    for (url, quality) in [
        (
            "https://APP.example.net:443/login?id=99#section",
            Some(MatchQuality::Exact),
        ),
        ("https://app.example.net/login?id=100", None),
        (
            "https://app.example.net/authorize",
            Some(MatchQuality::Exact),
        ),
        ("https://blocked.example.net/", None),
        ("https://another.example.net/", Some(MatchQuality::Domain)),
        ("https://another.example.net:8443/", None),
        ("http://another.example.net/", None),
    ] {
        assert_eq!(
            matcher.match_quality(&SiteUrl::parse(url).unwrap()),
            quality
        );
    }
}

#[test]
fn domain_and_pattern_ties_follow_saved_order_across_indexes() {
    for (first, second) in [(0, 1), (1, 0)] {
        let mut p = EncryptedPayload::new("login");
        insert(
            &mut p,
            first,
            "https://one.example.com/",
            regex("https://.*[.]example[.]com/.*"),
        );
        insert(
            &mut p,
            second,
            "https://two.example.com/",
            MatchRules::RegistrableDomain,
        );
        insert(
            &mut p,
            2,
            "https://three.example.com/",
            MatchRules::RegistrableDomain,
        );
        let matcher = LoginMatcher::from_payload(&p).unwrap();
        let target = SiteUrl::parse("https://other.example.com/").unwrap();
        let winner = if first == 0 {
            "one.example.com"
        } else {
            "two.example.com"
        };
        assert_eq!(
            matcher.best_match(&target),
            Some((MatchQuality::Domain, winner))
        );
        let explicit = SiteUrl::parse("https://three.example.com/other").unwrap();
        assert_eq!(
            matcher.best_match(&explicit),
            Some((MatchQuality::Origin, "three.example.com"))
        );
    }
}

#[test]
fn reverse_index_unions_sources_and_replaces_all_links_for_one_login() {
    let mut index = zann_autofill::LoginIndex::default();
    let target = SiteUrl::parse("https://app.example.net/login").unwrap();
    for (id, mode) in [
        (5, MatchRules::Sso),
        (4, MatchRules::Never),
        (3, MatchRules::RegistrableDomain),
        (2, MatchRules::Exact),
        (1, MatchRules::Host),
    ] {
        index.replace(id, &LoginMatcher::new(target.clone(), mode).unwrap());
    }
    assert_eq!(index.candidates(&target, None, 2), [1, 2]);
    assert_eq!(index.candidates(&target, Some(2), 2), [3]);
    let other = SiteUrl::parse("https://app.example.net/other").unwrap();
    assert_eq!(index.candidates(&other, None, 10), [1, 3]);
    let sibling = SiteUrl::parse("https://other.example.net").unwrap();
    assert_eq!(index.candidates(&sibling, None, 10), [3]);
    index.replace(
        3,
        &LoginMatcher::new(target.clone(), MatchRules::Sso).unwrap(),
    );
    index.remove(1);
    assert!(index.candidates(&sibling, None, 10).is_empty());
    assert_eq!(index.candidates(&target, None, 10), [2]);
}
