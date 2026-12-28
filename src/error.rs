//! Structured, stable error codes for skill manifest and package validation.
//!
//! Every failure is represented by an [`Error`] carrying an [`ErrorCode`] and a
//! short, bounded message. Messages never contain raw file contents and are
//! truncated so that attacker-controlled input cannot inflate diagnostics.

use std::fmt;

/// Maximum number of characters of untrusted data echoed in an error message.
const MAX_MESSAGE_CHARS: usize = 200;

/// Stable machine-readable error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// Filesystem read failure.
    Io,
    /// A manifest, instruction file, or reference exceeded its size bound.
    TooLarge,
    /// The manifest was not syntactically valid TOML or did not match the schema.
    MalformedManifest,
    /// A manifest field failed semantic validation.
    InvalidManifest,
    /// The skill identifier was invalid or did not match the directory name.
    InvalidId,
    /// The version string was not strict semantic versioning.
    InvalidVersion,
    /// Provenance metadata was missing or malformed.
    InvalidProvenance,
    /// A declared permission was malformed or duplicated.
    InvalidPermission,
    /// The instruction path was not the exact allowed filename.
    InvalidInstructionsPath,
    /// A reference path was malformed or missing.
    InvalidReference,
    /// A path attempted to escape the skill directory.
    Traversal,
    /// A reference or permission was duplicated.
    Duplicate,
    /// A bounded collection exceeded its maximum number of entries.
    TooMany,
    /// A symlink resolved outside the skill directory.
    UnsafeSymlink,
}

impl ErrorCode {
    /// Returns the stable lowercase string form of the code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Io => "io",
            Self::TooLarge => "too_large",
            Self::MalformedManifest => "malformed_manifest",
            Self::InvalidManifest => "invalid_manifest",
            Self::InvalidId => "invalid_id",
            Self::InvalidVersion => "invalid_version",
            Self::InvalidProvenance => "invalid_provenance",
            Self::InvalidPermission => "invalid_permission",
            Self::InvalidInstructionsPath => "invalid_instructions_path",
            Self::InvalidReference => "invalid_reference",
            Self::Traversal => "traversal",
            Self::Duplicate => "duplicate",
            Self::TooMany => "too_many",
            Self::UnsafeSymlink => "symlink_escape",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A validation or loading failure with a stable code and bounded message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    code: ErrorCode,
    message: String,
}

impl Error {
    /// Creates an error, truncating `message` to a bounded length and replacing
    /// control characters so diagnostics stay single-line and bounded.
    #[must_use]
    pub fn new(code: ErrorCode, message: impl AsRef<str>) -> Self {
        let raw = message.as_ref();
        let cleaned: String = raw
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(MAX_MESSAGE_CHARS)
            .collect();
        Self {
            code,
            message: cleaned,
        }
    }

    /// Returns the stable error code.
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    /// Returns the bounded human-readable message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "error[{}]: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}
