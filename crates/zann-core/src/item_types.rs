//! Canonical registry of item types, field templates, display order,
//! list-subtitle keys, and derived security profiles (`schemas/item_types.json`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use zann_crypto::secrets::FieldKind;

use crate::security_profile::{SecurityProfile, SecurityProfileRegistry, UiProfile};

pub const EMBEDDED_ITEM_TYPES_JSON: &str = include_str!("../../../schemas/item_types.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum SchemaFieldKind {
    Text,
    Secret,
    Url,
    Otp,
    Note,
}

impl SchemaFieldKind {
    #[must_use]
    pub const fn to_field_kind(self) -> FieldKind {
        match self {
            Self::Text => FieldKind::Text,
            Self::Secret => FieldKind::Password,
            Self::Url => FieldKind::Url,
            Self::Otp => FieldKind::Otp,
            Self::Note => FieldKind::Note,
        }
    }

    #[must_use]
    pub const fn is_secret(self) -> bool {
        matches!(self, Self::Secret | Self::Otp)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FieldFormat {
    Text,
    Password,
    Token,
    OpaqueSecret,
    CardNumber,
    /// The card's payment network, as `CardNetwork::as_str` stores it.
    CardNetwork,
    CardExpiry,
    CardCvv,
    CardPin,
    Email,
    Phone,
    Url,
    Totp,
    Multiline,
}

impl FieldFormat {
    #[must_use]
    pub const fn from_schema_kind(kind: SchemaFieldKind) -> Self {
        match kind {
            SchemaFieldKind::Text => Self::Text,
            SchemaFieldKind::Secret => Self::Password,
            SchemaFieldKind::Url => Self::Url,
            SchemaFieldKind::Otp => Self::Totp,
            SchemaFieldKind::Note => Self::Multiline,
        }
    }

    #[must_use]
    pub const fn from_field_kind(kind: FieldKind) -> Self {
        match kind {
            FieldKind::Text => Self::Text,
            FieldKind::Password => Self::Password,
            FieldKind::Url => Self::Url,
            FieldKind::Otp => Self::Totp,
            FieldKind::Note => Self::Multiline,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum FieldSection {
    Main,
    Advanced,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ItemFieldDefinition {
    pub key: String,
    pub kind: SchemaFieldKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<FieldFormat>,
    pub section: FieldSection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default)]
    pub exposable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copyable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revealable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub never_log: Option<bool>,
}

impl ItemFieldDefinition {
    #[must_use]
    pub const fn field_kind(&self) -> FieldKind {
        self.kind.to_field_kind()
    }

    #[must_use]
    pub fn effective_format(&self) -> FieldFormat {
        self.format
            .unwrap_or_else(|| FieldFormat::from_schema_kind(self.kind))
    }

    #[must_use]
    pub fn effective_masked(&self) -> bool {
        self.masked.unwrap_or_else(|| self.kind.is_secret())
    }

    #[must_use]
    pub fn effective_copyable(&self) -> bool {
        self.copyable
            .unwrap_or(self.section != FieldSection::Internal)
    }

    #[must_use]
    pub fn effective_revealable(&self) -> bool {
        self.revealable.unwrap_or_else(|| self.effective_masked())
    }

    #[must_use]
    pub fn effective_never_log(&self) -> bool {
        self.never_log.unwrap_or_else(|| {
            self.effective_masked() || matches!(self.kind, SchemaFieldKind::Note)
        })
    }

    /// Key passed to `Catalogue::field_label` (which looks up `fields.<key>`).
    #[must_use]
    pub fn detail_label_key(&self) -> &str {
        self.label
            .as_deref()
            .and_then(|label| label.strip_prefix("fields."))
            .unwrap_or(&self.key)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ItemTypeDefinition {
    #[serde(default)]
    pub subtitle: Vec<String>,
    #[serde(default)]
    pub copyable_all: bool,
    #[serde(default)]
    pub fields: Vec<ItemFieldDefinition>,
}

impl ItemTypeDefinition {
    #[must_use]
    pub fn field(&self, key: &str) -> Option<&ItemFieldDefinition> {
        self.fields.iter().find(|field| field.key == key)
    }

    #[must_use]
    pub fn field_rank(&self, key: &str) -> usize {
        self.fields
            .iter()
            .position(|field| field.key == key)
            .unwrap_or(self.fields.len())
    }

    pub fn main_fields(&self) -> impl Iterator<Item = &ItemFieldDefinition> {
        self.fields
            .iter()
            .filter(|field| field.section == FieldSection::Main)
    }

    pub fn advanced_fields(&self) -> impl Iterator<Item = &ItemFieldDefinition> {
        self.fields
            .iter()
            .filter(|field| field.section == FieldSection::Advanced)
    }

    #[must_use]
    pub fn to_security_profile(&self, version: u32) -> SecurityProfile {
        let mut masked_by_default = Vec::new();
        let mut copyable = Vec::new();
        let mut revealable = Vec::new();
        let mut never_log_fields = Vec::new();
        let mut exposable_public_attrs = Vec::new();

        if self.copyable_all {
            copyable.push("@all".to_string());
        }

        for field in &self.fields {
            if field.effective_masked() {
                masked_by_default.push(field.key.clone());
            }
            if !self.copyable_all && field.effective_copyable() {
                copyable.push(field.key.clone());
            }
            if field.effective_revealable() {
                revealable.push(field.key.clone());
            }
            if field.effective_never_log() {
                never_log_fields.push(field.key.clone());
            }
            if field.exposable {
                exposable_public_attrs.push(field.key.clone());
            }
        }

        SecurityProfile {
            version,
            ui: UiProfile {
                masked_by_default,
                copyable,
                revealable,
            },
            never_log_fields,
            exposable_public_attrs,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ItemTypesFile {
    pub schema_version: u32,
    pub types: BTreeMap<String, ItemTypeDefinition>,
}

#[derive(Debug, Clone)]
pub struct ItemTypeRegistry {
    schema_version: u32,
    types: BTreeMap<String, ItemTypeDefinition>,
}

impl ItemTypeRegistry {
    pub fn from_json(contents: &str) -> Result<Self, serde_json::Error> {
        let file: ItemTypesFile = serde_json::from_str(contents)?;
        Ok(Self {
            schema_version: file.schema_version,
            types: file.types,
        })
    }

    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    #[must_use]
    pub fn get(&self, type_id: &str) -> Option<&ItemTypeDefinition> {
        self.types.get(type_id)
    }

    #[must_use]
    pub fn types(&self) -> &BTreeMap<String, ItemTypeDefinition> {
        &self.types
    }

    #[must_use]
    pub fn field(&self, type_id: &str, key: &str) -> Option<&ItemFieldDefinition> {
        self.types.get(type_id)?.field(key)
    }

    #[must_use]
    pub fn compare_field_keys(&self, type_id: &str, left: &str, right: &str) -> Ordering {
        if let Some(definition) = self.types.get(type_id) {
            let rank = |key: &str| match (type_id, crate::item_policy::website_field(key)) {
                ("login", Some(crate::item_policy::WebsiteField::Url(index))) => {
                    (definition.field_rank("url"), index)
                }
                _ => (definition.field_rank(key), 0),
            };
            rank(left).cmp(&rank(right)).then_with(|| left.cmp(right))
        } else {
            left.cmp(right)
        }
    }

    #[must_use]
    pub fn security_profiles(&self) -> SecurityProfileRegistry {
        let profiles: HashMap<String, SecurityProfile> = self
            .types
            .iter()
            .map(|(type_id, def)| {
                (
                    type_id.clone(),
                    def.to_security_profile(self.schema_version),
                )
            })
            .collect();
        SecurityProfileRegistry::from_profiles(profiles)
    }
}

/// The embedded canonical item-type registry (`schemas/item_types.json`).
#[must_use]
pub fn item_types() -> &'static ItemTypeRegistry {
    static REGISTRY: OnceLock<ItemTypeRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        ItemTypeRegistry::from_json(EMBEDDED_ITEM_TYPES_JSON)
            .expect("embedded schemas/item_types.json must validate")
    })
}
