//! Toolkit-neutral item draft policy. Payloads use the canonical domain schema;
//! field templates come from `zann_core::item_types()` (`schemas/item_types.json`).
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;
pub use zann_core::secrets::FieldKind;
use zann_core::secrets::{EncryptedPayload, FieldValue, PayloadError};
pub use zann_core::ItemIcon;

mod autofill;
pub use autofill::{
    website_autofill_blocked_http, MatchMode, MatchRules, Website, MATCH_RULES_KEY,
};

pub struct FieldDefinition {
    pub key: String,
    pub kind: FieldKind,
    pub label: String,
}
pub struct FieldSchema {
    pub main: Vec<FieldDefinition>,
    pub advanced: Vec<FieldDefinition>,
}
pub fn field_schemas() -> &'static BTreeMap<String, FieldSchema> {
    static SCHEMAS: OnceLock<BTreeMap<String, FieldSchema>> = OnceLock::new();
    SCHEMAS.get_or_init(|| {
        zann_core::item_types()
            .types()
            .iter()
            .map(|(type_id, definition)| {
                let map_field = |field: &zann_core::ItemFieldDefinition| FieldDefinition {
                    key: field.key.clone(),
                    kind: field.field_kind(),
                    label: field
                        .label
                        .clone()
                        .unwrap_or_else(|| format!("fields.{}", field.key)),
                };
                (
                    type_id.clone(),
                    FieldSchema {
                        main: definition.main_fields().map(map_field).collect(),
                        advanced: definition.advanced_fields().map(map_field).collect(),
                    },
                )
            })
            .collect()
    })
}

/// Templates for ordinary item editing; credentials use their ceremony owner.
pub fn editable_field_schemas() -> impl Iterator<Item = (&'static String, &'static FieldSchema)> {
    field_schemas()
        .iter()
        .filter(|(kind, _)| !zann_core::item_policy::ceremony_managed(kind))
}

#[derive(Clone)]
pub struct DraftField {
    pub key: String,
    pub value: FieldValue,
}
impl DraftField {
    pub fn blank() -> Self {
        Self {
            key: String::new(),
            value: FieldValue {
                kind: FieldKind::Text,
                value: String::new(),
                meta: None,
            },
        }
    }
    pub fn multiline(&self) -> bool {
        self.value
            .meta
            .as_ref()
            .and_then(|meta| meta.multiline)
            .unwrap_or(self.value.kind == FieldKind::Note)
    }
    pub fn masked_for(&self, type_id: &str) -> bool {
        zann_core::item_policy::field_masked(type_id, &self.key, &self.value)
    }

    pub fn format_for(&self, type_id: &str) -> crate::FieldFormat {
        crate::field_format::format_for(type_id, &self.key, self.value.kind)
    }

    pub fn can_generate_for(&self, type_id: &str) -> bool {
        crate::field_format::can_generate(self.format_for(type_id))
    }

    pub fn input_hint_for(&self, type_id: &str) -> crate::InputHint {
        crate::field_format::input_hint(self.format_for(type_id))
    }

    pub fn placeholder_key_for(&self, type_id: &str) -> Option<&'static str> {
        crate::field_format::placeholder_key(self.format_for(type_id)).or_else(|| {
            (type_id == "card" && self.key == "cardholder").then_some("placeholders.cardholder")
        })
    }
}
impl std::fmt::Debug for DraftField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DraftField(<redacted>)")
    }
}

pub struct ItemDraft {
    pub path: String,
    pub type_id: String,
    pub fields: Vec<DraftField>,
    payload: EncryptedPayload,
}
impl std::fmt::Debug for ItemDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemDraft(<redacted>)")
    }
}
/// What saving a draft writes: the trimmed path, the title taken from its
/// last non-empty segment, the type and the validated canonical payload.
pub struct ItemSave {
    pub title: String,
    pub path: String,
    pub type_id: String,
    pub payload_json: String,
}
impl std::fmt::Debug for ItemSave {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemSave(<redacted>)")
    }
}
#[derive(Debug, thiserror::Error)]
pub enum DraftError {
    #[error("passkeys are managed by registration and import ceremonies")]
    CeremonyManaged,
    #[error("invalid login match rules: {0}")]
    Autofill(#[source] zann_autofill::AutofillError),
    #[error("invalid item payload: {0}")]
    Payload(#[source] PayloadError),
    #[error("item path is required")]
    Path,
    #[error("item name must be non-empty and contain no slash")]
    Name,
    #[error("item type is required")]
    Type,
    #[error("at least one field is required")]
    Fields,
    #[error("field key is invalid")]
    FieldKey,
    #[error("field keys must be unique")]
    DuplicateKey,
    #[error("unknown item type has no creation template")]
    UnknownType,
}
impl DraftError {
    pub fn translation_key(&self) -> &'static str {
        match self {
            Self::CeremonyManaged => "errors.passkey_managed",
            Self::Autofill(zann_autofill::AutofillError::RegexBudget) => "errors.regex_budget",
            Self::Autofill(_) => "errors.match_rules_invalid",
            Self::Path => "errors.path_invalid",
            Self::Name => "errors.item_name_invalid",
            Self::Fields => "errors.fields_required",
            Self::FieldKey => "errors.field_key_invalid",
            Self::DuplicateKey => "errors.field_key_duplicate",
            Self::Type | Self::UnknownType | Self::Payload(_) => "errors.invalid_payload",
        }
    }
}
fn template_fields(type_id: &str) -> Result<Vec<DraftField>, DraftError> {
    let schema = field_schemas()
        .get(type_id)
        .ok_or(DraftError::UnknownType)?;
    let fields: Vec<_> = schema
        .main
        .iter()
        .map(|field| DraftField {
            key: field.key.clone(),
            value: FieldValue {
                kind: field.kind,
                value: String::new(),
                meta: None,
            },
        })
        .collect();
    Ok(if fields.is_empty() {
        vec![DraftField::blank()]
    } else {
        fields
    })
}
impl ItemDraft {
    /// Only expose the origin of an unmasked website from the current draft.
    /// Paths, query parameters, credentials and fragments never seed a lookup.
    pub fn icon_website(&self) -> Option<String> {
        let origin = |field: &DraftField| {
            if field.value.kind != FieldKind::Url || field.masked_for(&self.type_id) {
                return None;
            }
            zann_autofill::SiteUrl::parse(field.value.value.trim())
                .ok()
                .map(|site| site.origin_url())
        };
        if self.type_id == "login" {
            return self
                .login_websites()
                .ok()?
                .iter()
                .find_map(|site| origin(&self.fields[site.url_index]));
        }
        self.fields.iter().find_map(origin)
    }

    pub fn custom_icon(&self) -> Option<ItemIcon> {
        ItemIcon::from_payload(&self.payload)
    }

    pub fn set_custom_icon(&mut self, icon: Option<ItemIcon>) {
        ItemIcon::replace(&mut self.payload, icon);
    }

    /// The editable name, separate from the folder containing the item.
    pub fn name(&self) -> &str {
        self.path
            .rsplit('/')
            .find(|segment| !segment.trim().is_empty())
            .unwrap_or(&self.path)
            .trim()
    }

    pub fn folder(&self) -> Option<&str> {
        crate::folder_of(
            self.path
                .trim()
                .trim_end_matches(|c: char| c == '/' || c.is_whitespace()),
        )
    }

    /// Applies the two location inputs atomically; a name cannot move an item
    /// into another folder or disappear into the folder's final segment.
    pub fn set_location(&mut self, name: &str, folder: &str) -> Result<(), DraftError> {
        let name = name.trim();
        if name.is_empty() || name.contains('/') {
            return Err(DraftError::Name);
        }
        let folder = folder.trim().trim_end_matches('/');
        self.path = if folder.is_empty() {
            name.to_string()
        } else {
            format!("{folder}/{name}")
        };
        Ok(())
    }

    pub fn create(type_id: &str) -> Result<Self, DraftError> {
        crate::item_policy::ensure_editable(type_id)?;
        Ok(Self {
            path: String::new(),
            type_id: type_id.into(),
            fields: template_fields(type_id)?,
            payload: EncryptedPayload::new(type_id),
        })
    }
    pub fn edit(path: String, payload_json: &str) -> Result<Self, DraftError> {
        let payload =
            EncryptedPayload::from_bytes(payload_json.as_bytes()).map_err(DraftError::Payload)?;
        crate::item_policy::ensure_editable(&payload.type_id)?;
        let mut fields: Vec<_> = payload
            .fields
            .iter()
            .map(|(key, value)| DraftField {
                key: key.clone(),
                value: value.clone(),
            })
            .collect();
        fields.sort_by(|a, b| {
            crate::item_detail::compare_field_keys(&payload.type_id, &a.key, &b.key)
        });
        let draft = Self {
            path,
            type_id: payload.type_id.clone(),
            fields,
            payload,
        };
        draft.validate_websites(false)?;
        Ok(draft)
    }
    /// Changing an untouched template may replace its empty fields. Populated
    /// drafts retain every value; unknown existing types may still be edited.
    pub fn set_type(&mut self, type_id: String) -> Result<bool, DraftError> {
        crate::item_policy::ensure_editable(&self.type_id)?;
        crate::item_policy::ensure_editable(&type_id)?;
        let replace = self
            .fields
            .iter()
            .all(|field| field.key.trim().is_empty() || field.value.value.is_empty());
        if self.type_id == type_id {
            return Ok(false);
        }
        let fields = if replace {
            Some(template_fields(&type_id)?)
        } else {
            None
        };
        self.type_id = type_id;
        if let Some(fields) = fields {
            self.fields = fields;
        }
        Ok(replace)
    }
    /// Sets the value of the field at `index`; `false` when there is none.
    /// A new card number also refills the card's network, unless its owner
    /// chose one the old number did not suggest.
    pub fn set_field_value(&mut self, index: usize, value: String) -> bool {
        let type_id = self.type_id.as_str();
        let Some(field) = self.fields.get_mut(index) else {
            return false;
        };
        let old = std::mem::replace(&mut field.value.value, value);
        if field.format_for(type_id) != crate::FieldFormat::CardNumber {
            return true;
        }
        let (suggested, new) = (
            crate::field_format::card_network(&old),
            crate::field_format::card_network(&field.value.value),
        );
        if let Some(network) = self
            .fields
            .iter_mut()
            .find(|field| field.format_for(type_id) == crate::FieldFormat::CardNetwork)
        {
            let chosen = network.value.value.trim();
            if chosen.is_empty()
                || suggested.is_some_and(|s| {
                    crate::field_format::CardNetwork::from_stored(chosen) == Some(s)
                })
            {
                network.value.value = new.map_or_else(String::new, |n| n.as_str().to_owned());
            }
        }
        true
    }
    pub fn save(&self) -> Result<ItemSave, DraftError> {
        let payload_json = self.payload_json()?;
        let path = self.path.trim();
        Ok(ItemSave {
            title: self.name().to_string(),
            path: path.to_string(),
            type_id: self.type_id.clone(),
            payload_json,
        })
    }
    pub fn payload_json(&self) -> Result<String, DraftError> {
        crate::item_policy::ensure_editable(&self.type_id)?;
        crate::item_policy::ensure_editable(&self.payload.type_id)?;
        if self.path.trim().is_empty() {
            return Err(DraftError::Path);
        }
        if self.type_id.trim().is_empty() {
            return Err(DraftError::Type);
        }
        if self.fields.is_empty() {
            return Err(DraftError::Fields);
        }
        let mut seen = HashSet::new();
        let mut fields = HashMap::new();
        for field in &self.fields {
            let key = field.key.trim();
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            {
                return Err(DraftError::FieldKey);
            }
            if !seen.insert(key) {
                return Err(DraftError::DuplicateKey);
            }
            let format = crate::field_format::format_for(&self.type_id, key, field.value.kind);
            let mut value = field.value.clone();
            value.value = crate::field_format::normalize_for_storage(format, &value.value);
            fields.insert(key.into(), value);
        }
        self.validate_websites(true)?;
        let mut payload = self.payload.clone();
        payload.type_id = self.type_id.clone();
        payload.fields = fields;
        let bytes = payload.to_bytes().map_err(DraftError::Payload)?;
        Ok(String::from_utf8(bytes).expect("JSON serialization produces UTF-8"))
    }
}
