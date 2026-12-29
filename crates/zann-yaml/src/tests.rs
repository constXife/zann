use std::collections::HashMap;

use super::from_str;

#[test]
fn rejects_duplicate_keys_including_quoted_equivalents() {
    let error =
        from_str::<HashMap<String, u32>>("policy: 1\n'policy': 2").expect_err("duplicate policy");
    assert_eq!(error.category, "duplicate YAML key");
    assert!(error.to_string().contains("line 2, column"));
}

#[test]
fn accepts_aliases_but_rejects_mapping_merges() {
    type Rules = HashMap<String, HashMap<String, String>>;
    let rules = from_str::<Rules>("first: &base {action: read}\nsecond: *base").expect("alias");
    assert_eq!(rules["first"], rules["second"]);
    let error =
        from_str::<Rules>("first: &base {action: read}\nsecond: {<<: *base}").expect_err("merge");
    assert_eq!(error.category, "YAML merge key not allowed");
}

#[test]
fn rejects_additional_documents_even_when_empty() {
    for input in ["a: 1\n---\na: 2", "a: 1\n---\n", "---\nnull\n---\na: 1"] {
        assert!(from_str::<Option<HashMap<String, u32>>>(input).is_err());
    }
}

#[test]
fn diagnostics_do_not_expose_keys_values_or_adjacent_lines() {
    for input in [
        "private_marker: 1\nprivate_marker: 2",
        "key: private_marker",
        "private_marker: 1\nkey: [",
    ] {
        let error = from_str::<HashMap<String, u32>>(input).expect_err("invalid input");
        assert!(!error.to_string().contains("private_marker"));
        assert!(!format!("{error:?}").contains("private_marker"));
        assert!(std::error::Error::source(&error).is_none());
    }
}
