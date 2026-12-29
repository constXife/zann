//! Every item type the canonical registry knows must sit in exactly one item
//! category, every non-internal field must have an i18n label in EN and RU,
//! and every subtitle key must be marked exposable.

use std::collections::BTreeSet;

use serde_json::Value;
use zann_core::{item_types, FieldSection};
use zann_ui_core::categories::schema;
use zann_ui_core::i18n::{Catalogue, EN, RU};
use zann_ui_core::item_editor::{field_schemas, FieldKind, ItemDraft};
use zann_ui_core::project_item_fields;

fn catalogue_types(catalogue: &str) -> BTreeSet<String> {
    let catalogue: Value = serde_json::from_str(catalogue).expect("catalogue parses");
    catalogue["types"]
        .as_object()
        .expect("catalogue has types")
        .keys()
        .cloned()
        .collect()
}

#[test]
fn every_schema_names_the_same_item_types() {
    let registry = item_types();
    let templates: BTreeSet<String> = field_schemas().keys().cloned().collect();
    let registry_types: BTreeSet<String> = registry.types().keys().cloned().collect();
    let profiles: BTreeSet<String> = registry
        .security_profiles()
        .profiles()
        .keys()
        .cloned()
        .collect();
    let categorized: BTreeSet<String> = schema()
        .categories
        .iter()
        .filter_map(|category| category.filter.as_ref()?.type_ids.clone())
        .flatten()
        .collect();

    assert!(templates.contains("secret"), "server-provisioned type");
    assert_eq!(
        registry_types, templates,
        "item_types.json vs field_schemas"
    );
    assert_eq!(
        profiles, registry_types,
        "derived security profiles vs item_types.json"
    );
    assert_eq!(
        categorized, registry_types,
        "ui_categories.json vs item_types.json"
    );
    assert_eq!(catalogue_types(EN), registry_types, "i18n/en.json types");
    assert_eq!(catalogue_types(RU), registry_types, "i18n/ru.json types");
}

#[test]
fn every_item_type_sits_in_exactly_one_category() {
    for type_id in field_schemas().keys() {
        let owners: Vec<&str> = schema()
            .categories
            .iter()
            .filter(|category| {
                category
                    .filter
                    .as_ref()
                    .and_then(|filter| filter.type_ids.as_ref())
                    .is_some_and(|type_ids| type_ids.contains(type_id))
            })
            .map(|category| category.id.as_str())
            .collect();
        assert_eq!(owners.len(), 1, "{type_id} is listed by {owners:?}");
    }
}

#[test]
fn every_registry_field_has_unique_keys_valid_labels_and_exposable_subtitles() {
    let en = Catalogue::new("en");
    let ru = Catalogue::new("ru");

    for (type_id, definition) in item_types().types() {
        let mut seen = BTreeSet::new();
        for field in &definition.fields {
            assert!(
                seen.insert(field.key.as_str()),
                "{type_id} has duplicate field key {}",
                field.key
            );
            if field.section != FieldSection::Internal {
                let label = field
                    .label
                    .as_deref()
                    .unwrap_or_else(|| panic!("{type_id}.{} is missing label", field.key));
                assert!(
                    label.starts_with("fields."),
                    "{type_id}.{} label must start with fields.: {label}",
                    field.key
                );
                assert!(en.has(label), "missing EN translation for {label}");
                assert!(ru.has(label), "missing RU translation for {label}");
            }
        }
        for subtitle_key in &definition.subtitle {
            let field = definition.field(subtitle_key).unwrap_or_else(|| {
                panic!("{type_id} subtitle key {subtitle_key} is not a declared field")
            });
            assert!(
                field.exposable,
                "{type_id}.{subtitle_key} is in subtitle but not exposable"
            );
            assert!(
                !field.effective_masked(),
                "{type_id}.{subtitle_key} is in subtitle but masked"
            );
        }
    }
}

#[test]
fn every_field_warning_and_placeholder_has_en_and_ru_translations() {
    use zann_ui_core::field_format::{placeholder_key, FieldFormat, FieldWarning};

    let en = Catalogue::new("en");
    let ru = Catalogue::new("ru");

    for warning in [
        FieldWarning::CardNumberInvalid,
        FieldWarning::CardNumberLuhn,
        FieldWarning::CardExpiryFormat,
        FieldWarning::CardExpiryExpired,
        FieldWarning::CardCvvInvalid,
        FieldWarning::CardPinInvalid,
    ] {
        let key = warning.translation_key();
        assert!(en.has(key), "missing EN warning translation for {key}");
        assert!(ru.has(key), "missing RU warning translation for {key}");
    }

    for format in [
        FieldFormat::CardNumber,
        FieldFormat::CardExpiry,
        FieldFormat::CardCvv,
        FieldFormat::CardPin,
    ] {
        let key = placeholder_key(format).expect("card placeholder key");
        assert!(en.has(key), "missing EN placeholder translation for {key}");
        assert!(ru.has(key), "missing RU placeholder translation for {key}");
    }
}

/// `zann-server provision` writes a `secret` item as exactly a password-kind
/// `value` and a text-kind `policy`; the template and the detail view follow it.
#[test]
fn secret_template_matches_the_provisioned_payload() {
    let draft = ItemDraft::create("secret").expect("secret template");
    let fields: Vec<(&str, FieldKind)> = draft
        .fields
        .iter()
        .map(|field| (field.key.as_str(), field.value.kind))
        .collect();
    assert_eq!(
        fields,
        [("value", FieldKind::Password), ("policy", FieldKind::Text)]
    );

    let provisioned = r#"{"v":1,"typeId":"secret","fields":{
        "policy":{"kind":"text","value":"default"},
        "value":{"kind":"password","value":"provisioned-sentinel"}}}"#;
    let projected = project_item_fields(provisioned).expect("project secret");
    let shown: Vec<(&str, bool)> = projected
        .iter()
        .map(|field| (field.key.as_str(), field.masked))
        .collect();
    assert_eq!(shown, [("value", true), ("policy", false)]);
}
