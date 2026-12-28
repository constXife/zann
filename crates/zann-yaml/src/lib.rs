//! Shared YAML decoding for configuration, policies and delivery profiles.
//! Callers own the schema, file access and domain-specific validation.
#![forbid(unsafe_code)]

use std::fmt;

use serde::Deserialize;
use serde_saphyr::{DuplicateKeyPolicy, Error, MergeKeyPolicy};

/// Parser messages, keys and snippets can contain secrets. Only retain the
/// error category and source coordinates across the configuration boundary.
#[derive(Debug)]
pub struct ParseError {
    category: &'static str,
    position: Option<(u64, u64)>,
}

impl ParseError {
    fn from_parser(error: Error) -> Self {
        let category = match error.original_error() {
            Error::DuplicateMappingKey { .. } => "duplicate YAML key",
            Error::MergeKeyNotAllowed { .. } => "YAML merge key not allowed",
            Error::MultipleDocuments { .. } => "multiple YAML documents",
            Error::SerdeUnknownField { .. } => "unknown YAML field",
            Error::SerdeUnknownVariant { .. } => "unknown YAML variant",
            Error::SerdeMissingField { .. } => "missing YAML field",
            Error::Budget { .. }
            | Error::AliasExpansionLimitExceeded { .. }
            | Error::AliasReplayLimitExceeded { .. }
            | Error::AliasReplayStackDepthExceeded { .. } => "YAML limit exceeded",
            Error::InvalidScalar { .. }
            | Error::SerdeInvalidValue { .. }
            | Error::SerdeInvalidType { .. }
            | Error::NullIntoString { .. } => "invalid YAML value",
            _ => "invalid YAML",
        };
        Self {
            category,
            position: error.location().map(|loc| (loc.line(), loc.column())),
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.category)?;
        if let Some((line, column)) = self.position {
            write!(f, " at line {line}, column {column}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ParseError {}

/// Decode one document without implicit merges or duplicate key overrides.
pub fn from_str<'de, T: Deserialize<'de>>(source: &'de str) -> Result<T, ParseError> {
    let options = serde_saphyr::options! {
        duplicate_keys: DuplicateKeyPolicy::Error,
        merge_keys: MergeKeyPolicy::Error,
        skip_null_documents: false,
        with_snippet: false,
    };
    serde_saphyr::from_str_with_options(source, options).map_err(ParseError::from_parser)
}

#[cfg(test)]
mod tests;
