use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use zann_core::secrets::{FieldKind, FieldValue};

use crate::AutofillError;

const MAX_RULE_BYTES: usize = 4096;
pub(crate) const REGEX_ENGINE_BYTES: usize = 256 * 1024;
const LOGIN_REGEX_BYTES: usize = 4 * 1024 * 1024;

/// Reserve the full per-expression allowance in each of two independent
/// budgets (compiled size and DFA cache) before compiling any pattern.
/// Short source text alone cannot predict the cost of a compiled expression.
pub fn check_regex_budget(modes: impl IntoIterator<Item = MatchMode>) -> Result<(), AutofillError> {
    let mut remaining = LOGIN_REGEX_BYTES;
    for mode in modes {
        if mode == MatchMode::Regex {
            remaining = remaining
                .checked_sub(REGEX_ENGINE_BYTES)
                .ok_or(AutofillError::RegexBudget)?;
        }
    }
    Ok(())
}

/// These modes are the sole catalogue used by presentation adapters.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MatchMode {
    RegistrableDomain,
    Host,
    Exact,
    Regex,
    Sso,
    Never,
}

impl MatchMode {
    pub const ALL: [Self; 6] = [
        Self::Host,
        Self::RegistrableDomain,
        Self::Exact,
        Self::Regex,
        Self::Sso,
        Self::Never,
    ];

    pub fn translation_key(self) -> &'static str {
        match self {
            Self::RegistrableDomain => "autofill.registrableDomain",
            Self::Host => "autofill.host",
            Self::Exact => "autofill.exact",
            Self::Regex => "autofill.regex",
            Self::Sso => "autofill.sso",
            Self::Never => "autofill.never",
        }
    }
}

#[derive(Clone, Default, Eq, PartialEq, Serialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum MatchRules {
    #[default]
    Host,
    RegistrableDomain,
    Exact,
    Regex {
        pattern: String,
    },
    Sso,
    Never,
}

// Serde's internally tagged unit variants ignore unknown fields even with
// deny_unknown_fields. A strict struct also rejects duplicate keys and lets us
// forbid pattern on modes for which it has no meaning.
impl<'de> Deserialize<'de> for MatchRules {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        fn present_pattern<'de, D: serde::Deserializer<'de>>(
            decoder: D,
        ) -> Result<Option<String>, D::Error> {
            String::deserialize(decoder).map(Some)
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            mode: MatchMode,
            #[serde(default, deserialize_with = "present_pattern")]
            pattern: Option<String>,
        }
        let wire = Wire::deserialize(decoder)?;
        match (wire.mode, wire.pattern) {
            (MatchMode::Regex, Some(pattern)) => Ok(Self::Regex { pattern }),
            (MatchMode::Regex, None) => Err(serde::de::Error::missing_field("pattern")),
            (_, Some(_)) => Err(serde::de::Error::custom("pattern requires regex mode")),
            (mode, None) => Ok(Self::with_mode(mode, String::new())),
        }
    }
}

impl std::fmt::Debug for MatchRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("MatchRules").field(&self.mode()).finish()
    }
}

impl MatchRules {
    /// Absence alone means the same-origin default for existing logins.
    /// Malformed, empty or future rules never downgrade to that default.
    pub fn from_field(field: Option<&FieldValue>) -> Result<Self, AutofillError> {
        let Some(field) = field else {
            return Ok(Self::default());
        };
        if field.kind != FieldKind::Text || field.value.len() > MAX_RULE_BYTES {
            return Err(AutofillError::RulesField);
        }
        serde_json::from_str(&field.value).map_err(AutofillError::Rules)
    }

    pub fn field(&self) -> FieldValue {
        FieldValue {
            kind: FieldKind::Text,
            value: serde_json::to_string(self).expect("MatchRules serializes"),
            meta: None,
        }
    }

    pub fn mode(&self) -> MatchMode {
        match self {
            Self::RegistrableDomain => MatchMode::RegistrableDomain,
            Self::Host => MatchMode::Host,
            Self::Exact => MatchMode::Exact,
            Self::Regex { .. } => MatchMode::Regex,
            Self::Sso => MatchMode::Sso,
            Self::Never => MatchMode::Never,
        }
    }

    pub fn blocks_origin(&self) -> bool {
        matches!(self, Self::Sso | Self::Never)
    }

    pub fn pattern(&self) -> &str {
        match self {
            Self::Regex { pattern } => pattern,
            _ => "",
        }
    }

    pub fn with_mode(mode: MatchMode, pattern: String) -> Self {
        match mode {
            MatchMode::RegistrableDomain => Self::RegistrableDomain,
            MatchMode::Host => Self::Host,
            MatchMode::Exact => Self::Exact,
            MatchMode::Regex => Self::Regex { pattern },
            MatchMode::Sso => Self::Sso,
            MatchMode::Never => Self::Never,
        }
    }

    pub fn validate(&self) -> Result<(), AutofillError> {
        if let Self::Regex { pattern } = self {
            compile_regex(pattern)?;
        }
        Ok(())
    }
}

pub(crate) fn compile_regex(pattern: &str) -> Result<Regex, AutofillError> {
    if pattern.is_empty() || pattern.len() > 2048 {
        return Err(AutofillError::RegexSize);
    }
    let compile = |source: &str| {
        RegexBuilder::new(source)
            .size_limit(REGEX_ENGINE_BYTES)
            .dfa_size_limit(REGEX_ENGINE_BYTES)
            .nest_limit(32)
            .build()
            .map_err(AutofillError::Regex)
    };
    // Validate standalone syntax first: unmatched parentheses must not
    // escape the wrapper and turn the anchors into a different alternation.
    compile(pattern)?;
    compile(&format!(r"\A(?:{pattern})\z"))
}
