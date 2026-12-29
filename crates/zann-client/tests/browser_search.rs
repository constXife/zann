#![cfg(feature = "browser-ipc")]
use zann_client::browser_ipc::{
    BrowserContext, BrowserMatch, BrowserScope, BrowserUsage, LoginSearch, MatchPage, Request,
    SearchError, MATCH_KEY_LIMIT, SEARCH_MAX_MATCHES,
};

fn context() -> BrowserContext {
    BrowserContext {
        top_level_url: "https://example.test/login".into(),
        frame_url: "https://example.test/login".into(),
    }
}
fn scope() -> BrowserScope {
    BrowserScope {
        storage_id: "storage".into(),
        vault_id: "vault".into(),
        generation: 1,
    }
}
fn item(id: usize) -> BrowserMatch {
    BrowserMatch {
        item_id: id.to_string(),
        title: format!("Login {id}"),
        username: None,
        saved_host: "example.com".into(),
        match_quality: zann_autofill::MatchQuality::Origin,
    }
}
fn page(items: Vec<BrowserMatch>, cursor: Option<usize>) -> MatchPage {
    MatchPage {
        revision: "01".repeat(16),
        keys: vec![],
        items,
        scope: scope(),
        next_cursor: cursor.map(|n| format!("{n:064x}")),
    }
}

fn index(range: std::ops::Range<usize>, cursor: Option<usize>) -> MatchPage {
    MatchPage {
        keys: range
            .map(|id| (id.to_string(), zann_autofill::MatchQuality::Origin))
            .collect(),
        ..page(vec![], cursor)
    }
}
fn server() -> String {
    "21".repeat(32)
}
fn usage() -> BrowserUsage {
    BrowserUsage::from_json("null").unwrap()
}

#[test]
fn rank_over_empty_and_nonempty_index_pages_then_publish_one_stable_prefix_at_a_time() {
    let mut search = LoginSearch::new(context()).unwrap();
    let mut history = usage();
    history.record_success(&server(), &scope(), "63").unwrap();
    let mut last = index(32..64, None);
    last.keys[30].1 = zann_autofill::MatchQuality::Exact;
    for (n, response) in [index(0..32, Some(1)), index(0..0, Some(2)), last]
        .into_iter()
        .enumerate()
    {
        let Request::Query {
            context: actual,
            cursor,
        } = search.request(0.).unwrap()
        else {
            panic!()
        };
        assert!(actual == context());
        assert_eq!(cursor, (n > 0).then(|| format!("{n:064x}")));
        assert!(search
            .accept_page(response, 0., &history, &server())
            .unwrap()
            .is_none());
    }
    for expected in [
        vec![62, 63].into_iter().chain(0..30).collect::<Vec<_>>(),
        (30..62).collect(),
    ] {
        let Request::LoginPage {
            ids,
            scope: selected,
            ..
        } = search.request(1.).unwrap()
        else {
            panic!()
        };
        assert!(selected == scope());
        assert_eq!(
            ids,
            expected.iter().map(ToString::to_string).collect::<Vec<_>>()
        );
        let batch = page(
            expected
                .into_iter()
                .map(|i| {
                    let mut row = item(i);
                    if i == 62 {
                        row.match_quality = zann_autofill::MatchQuality::Exact;
                    }
                    row
                })
                .collect(),
            None,
        );
        let result = search
            .accept_page(batch, 1., &history, &server())
            .unwrap()
            .unwrap();
        assert_eq!(result.total, 64);
        assert_eq!(result.items.len(), 32);
        history.record_success(&server(), &scope(), "61").unwrap();
    }
    let positions = search.ranked_positions(&history, &server()).unwrap();
    // Exact match stays ahead of the newly used last row, then the previous MRU.
    assert_eq!(&positions[..3], &[0, 63, 1]);
    let cleared = search.ranked_positions(&usage(), &server()).unwrap();
    assert_eq!(&cleared[..3], &[0, 2, 3]);
    assert_eq!(cleared[63], 1);
    assert!(search.request(2.).is_err());
}

#[test]
fn direct_page_reranks_cached_rows_by_stable_delivery_offset() {
    let mut history = usage();
    history.record_success(&server(), &scope(), "2").unwrap();
    let mut search = LoginSearch::new(context()).unwrap();
    search.request(0.).unwrap();
    let result = search
        .accept_page(
            page((0..3).map(item).collect(), None),
            1.,
            &history,
            &server(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(result.items[0].item_id, "2");
    history.record_success(&server(), &scope(), "1").unwrap();
    assert_eq!(
        search.ranked_positions(&history, &server()).unwrap(),
        [2, 0, 1]
    );
    assert_eq!(
        search.ranked_positions(&usage(), &server()).unwrap(),
        [1, 2, 0]
    );
}

#[test]
fn changed_scope_duplicate_keys_cursor_loops_and_wrong_rows_poison_search() {
    for change in 0..7 {
        let mut search = LoginSearch::new(context()).unwrap();
        search.request(0.).unwrap();
        search
            .accept_page(index(0..1, Some(1)), 0., &usage(), &server())
            .unwrap();
        search.request(0.).unwrap();
        let mut response = index(1..2, None);
        let mut expected = SearchError::Protocol;
        match change {
            0 => {
                response.scope.generation += 1;
                expected = SearchError::SelectionChanged;
            }
            1 => response = index(0..1, None),
            2 => response = index(1..2, Some(1)),
            _ => {
                search
                    .accept_page(response, 0., &usage(), &server())
                    .unwrap();
                search.request(0.).unwrap();
                response = page(vec![item(0), item(1)], None);
                match change {
                    3 => response.items.swap(0, 1),
                    4 => response.items[0].match_quality = zann_autofill::MatchQuality::Exact,
                    5 => {
                        response.items.pop();
                    }
                    _ => {
                        response.scope.generation += 1;
                        expected = SearchError::SelectionChanged;
                    }
                }
            }
        }
        assert_eq!(
            search.accept_page(response, 0., &usage(), &server()).err(),
            Some(expected)
        );
        assert!(search.request(0.).is_err());
    }
}

#[test]
fn deadlines_invalid_clocks_and_cardinality_are_enforced() {
    for elapsed in [30_000.0, f64::INFINITY, f64::NAN, -1.0] {
        let mut search = LoginSearch::new(context()).unwrap();
        search.request(0.).unwrap();
        assert!(search
            .accept_page(page(vec![], None), elapsed, &usage(), &server())
            .is_err());
        assert!(search.request(0.).is_err());
    }
    for invalid in [
        page((0..33).map(item).collect(), None),
        index(0..MATCH_KEY_LIMIT + 1, None),
    ] {
        let mut search = LoginSearch::new(context()).unwrap();
        search.request(0.).unwrap();
        assert_eq!(
            search.accept_page(invalid, 0., &usage(), &server()).err(),
            Some(SearchError::Protocol)
        );
    }
    let mut search = LoginSearch::new(context()).unwrap();
    for n in (0..SEARCH_MAX_MATCHES).step_by(MATCH_KEY_LIMIT) {
        search.request(0.).unwrap();
        search
            .accept_page(
                index(n..n + MATCH_KEY_LIMIT, Some(n)),
                0.,
                &usage(),
                &server(),
            )
            .unwrap();
    }
    search.request(0.).unwrap();
    assert_eq!(
        search
            .accept_page(
                index(SEARCH_MAX_MATCHES..SEARCH_MAX_MATCHES + 1, None),
                0.,
                &usage(),
                &server()
            )
            .err(),
        Some(SearchError::Limit)
    );
    let mut search = LoginSearch::new(context()).unwrap();
    for n in 1..=4096 {
        search.request(0.).unwrap();
        let err = search
            .accept_page(index(0..0, Some(n)), 0., &usage(), &server())
            .err();
        assert_eq!(err, (n == 4096).then_some(SearchError::Limit));
    }
}

#[test]
fn pages_cannot_mix_independent_index_revisions() {
    let mut search = LoginSearch::new(context()).unwrap();
    search.request(0.).unwrap();
    search
        .accept_page(index(0..34, None), 1., &usage(), &server())
        .unwrap();
    search.request(2.).unwrap();
    let mut rows = page((0..32).map(item).collect(), None);
    rows.revision = "02".repeat(16);
    assert!(matches!(
        search.accept_page(rows, 3., &usage(), &server()),
        Err(SearchError::SelectionChanged)
    ));
}
