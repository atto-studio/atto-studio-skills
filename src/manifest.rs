//! Deterministic skill manifest schema (`skill.toml`) and semantic validation.
//!
//! The manifest is parsed with `serde(deny_unknown_fields)` into a conservative
//! TOML subset. Unknown fields, unknown permission kinds, malformed versions,
//! traversal paths, and oversized inputs are all rejected before any content is
//! trusted. Instruction text is never consulted here: permissions come only
//! from [`Manifest::permissions`].

use serde::{Deserialize, Serialize};

use crate::error::{Error, ErrorCode};
use crate::permissions::{validate_target, Permission};

/// Maximum accepted size of `skill.toml` in bytes (64 KiB).
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// Maximum accepted size of `INSTRUCTIONS.md` in bytes (256 KiB).
pub const MAX_INSTRUCTIONS_BYTES: usize = 256 * 1024;
/// Maximum number of declared permission requests.
pub const MAX_PERMISSIONS: usize = 32;
/// Maximum number of reference files.
pub const MAX_REFERENCES: usize = 32;
/// Maximum accepted size of a single reference file in bytes (256 KiB).
pub const MAX_REFERENCE_BYTES: usize = 256 * 1024;
/// Maximum accepted total size of all reference files in bytes (1 MiB).
pub const MAX_TOTAL_REFERENCE_BYTES: usize = 1024 * 1024;
/// Maximum length of a permission target in bytes.
pub const MAX_TARGET_BYTES: usize = 256;
/// Maximum length of a skill identifier in bytes.
pub const MAX_ID_BYTES: usize = 48;
/// Maximum length of a skill name in bytes.
pub const MAX_NAME_BYTES: usize = 128;
/// Maximum length of a skill description in bytes.
pub const MAX_DESCRIPTION_BYTES: usize = 1024;
/// The only accepted `instructions` value.
pub const INSTRUCTIONS_FILENAME: &str = "INSTRUCTIONS.md";

/// Provenance record for a skill package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    /// Canonical upstream source URL (must be `https://`).
    pub source: String,
    /// Full 40-character lowercase hexadecimal commit revision.
    pub revision: String,
    /// Optional relative path of the package inside the upstream source tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// A declarative skill manifest parsed from `skill.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Schema version; must be `1`.
    pub schema_version: u32,
    /// Kebab-case identifier; must match the package directory name.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Short description (at most 1024 bytes).
    pub description: String,
    /// Strict semantic version of the skill package.
    pub version: String,
    /// Permission **requests** (never grants). Effective permissions are the
    /// intersection of these with the host policy.
    pub permissions: Vec<Permission>,
    /// Instruction filename; must be exactly `INSTRUCTIONS.md`.
    pub instructions: String,
    /// Relative reference files inside the package directory.
    #[serde(default)]
    pub references: Vec<String>,
    /// Upstream provenance, including a fixed 40-hex revision.
    pub provenance: Provenance,
}

impl Manifest {
    /// Parses and validates a manifest from TOML text.
    ///
    /// The input length is checked against [`MAX_MANIFEST_BYTES`] before
    /// parsing. `dir_name` is the package directory name and must equal the
    /// manifest `id`.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] with a stable code when the input is oversized,
    /// malformed, contains unknown or missing fields, or fails semantic
    /// validation.
    pub fn parse_toml(input: &str, dir_name: &str) -> Result<Self, Error> {
        if input.len() > MAX_MANIFEST_BYTES {
            return Err(Error::new(
                ErrorCode::TooLarge,
                format!("manifest exceeds {MAX_MANIFEST_BYTES} bytes"),
            ));
        }
        let manifest: Self = toml::from_str(input).map_err(|_| {
            Error::new(
                ErrorCode::MalformedManifest,
                "manifest is not valid TOML or does not match the schema",
            )
        })?;
        manifest.validate(dir_name)?;
        Ok(manifest)
    }

    /// Validates semantic constraints against a package directory name.
    ///
    /// # Errors
    ///
    /// Returns the first semantic violation found, with a stable error code.
    pub fn validate(&self, dir_name: &str) -> Result<(), Error> {
        if self.schema_version != 1 {
            return Err(Error::new(
                ErrorCode::InvalidManifest,
                "schema_version must be 1",
            ));
        }
        validate_id(&self.id, dir_name)?;
        validate_display_name(&self.name)?;
        validate_description(&self.description)?;
        validate_semver(&self.version)?;
        validate_provenance(&self.provenance)?;
        validate_permissions(&self.permissions)?;
        if self.instructions != INSTRUCTIONS_FILENAME {
            return Err(Error::new(
                ErrorCode::InvalidInstructionsPath,
                "instructions must be exactly INSTRUCTIONS.md",
            ));
        }
        validate_references(&self.references)?;
        Ok(())
    }
}

/// Validates a skill identifier: kebab-case, 1..=48 ASCII bytes, and equal to
/// the package directory name.
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidId`] when the identifier or directory name is
/// not conservative kebab-case, or when they differ.
pub fn validate_id(id: &str, dir_name: &str) -> Result<(), Error> {
    if id.is_empty() || id.len() > MAX_ID_BYTES {
        return Err(Error::new(
            ErrorCode::InvalidId,
            "skill id must be 1..=48 bytes",
        ));
    }
    if !is_kebab_case(id) {
        return Err(Error::new(
            ErrorCode::InvalidId,
            "skill id must be lowercase kebab-case",
        ));
    }
    if id != dir_name {
        return Err(Error::new(
            ErrorCode::InvalidId,
            "skill id does not match the package directory name",
        ));
    }
    Ok(())
}

/// Returns `true` for lowercase kebab-case identifiers of 1..=48 bytes.
fn is_kebab_case(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_ID_BYTES {
        return false;
    }
    if value.starts_with('-') || value.ends_with('-') || value.contains("--") {
        return false;
    }
    value
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn validate_display_name(name: &str) -> Result<(), Error> {
    if name.trim().is_empty() || name.len() > MAX_NAME_BYTES {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "name must be non-empty and at most 128 bytes",
        ));
    }
    if name.chars().any(char::is_control) {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "name must not contain control characters",
        ));
    }
    Ok(())
}

fn validate_description(description: &str) -> Result<(), Error> {
    if description.trim().is_empty() || description.len() > MAX_DESCRIPTION_BYTES {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "description must be non-empty and at most 1024 bytes",
        ));
    }
    if description
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(Error::new(
            ErrorCode::InvalidManifest,
            "description contains disallowed control characters",
        ));
    }
    Ok(())
}

/// Returns `true` when `input` is a strict SemVer 2.0.0 version string
/// (bounded to 64 bytes).
#[must_use]
pub fn is_strict_semver(input: &str) -> bool {
    if input.is_empty() || input.len() > 64 || !input.is_ascii() {
        return false;
    }
    let (without_build, build) = match input.split_once('+') {
        Some((left, right)) => (left, Some(right)),
        None => (input, None),
    };
    if let Some(build) = build {
        if !valid_dot_identifiers(build, false) {
            return false;
        }
    }
    let (core, pre) = match without_build.split_once('-') {
        Some((left, right)) => (left, Some(right)),
        None => (without_build, None),
    };
    if let Some(pre) = pre {
        if !valid_dot_identifiers(pre, true) {
            return false;
        }
    }
    let mut parts = core.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    [major, minor, patch]
        .iter()
        .all(|part| valid_numeric_identifier(part))
}

fn valid_numeric_identifier(part: &str) -> bool {
    !part.is_empty()
        && part.bytes().all(|b| b.is_ascii_digit())
        && (part == "0" || !part.starts_with('0'))
        && part.len() <= 18
}

fn valid_dot_identifiers(value: &str, reject_leading_zero_numeric: bool) -> bool {
    if value.is_empty() {
        return false;
    }
    value.split('.').all(|identifier| {
        if identifier.is_empty() {
            return false;
        }
        let all_digits = identifier.bytes().all(|b| b.is_ascii_digit());
        if reject_leading_zero_numeric && all_digits && !valid_numeric_identifier(identifier) {
            return false;
        }
        identifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn validate_semver(version: &str) -> Result<(), Error> {
    if is_strict_semver(version) {
        Ok(())
    } else {
        Err(Error::new(
            ErrorCode::InvalidVersion,
            "version must be strict SemVer (major.minor.patch with optional prerelease/build)",
        ))
    }
}

fn validate_provenance(provenance: &Provenance) -> Result<(), Error> {
    let source = &provenance.source;
    if source.len() > 512
        || !source.starts_with("https://")
        || source.len() <= "https://".len()
        || source
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\'')
    {
        return Err(Error::new(
            ErrorCode::InvalidProvenance,
            "provenance.source must be a bounded https:// URL without whitespace",
        ));
    }
    if provenance.revision.len() != 40
        || !provenance
            .revision
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::new(
            ErrorCode::InvalidProvenance,
            "provenance.revision must be a 40-character lowercase hexadecimal commit sha",
        ));
    }
    if let Some(path) = &provenance.path {
        if path.len() > MAX_TARGET_BYTES || !is_safe_relative_path(path) {
            return Err(Error::new(
                ErrorCode::InvalidProvenance,
                "provenance.path must be a safe relative path without traversal",
            ));
        }
    }
    Ok(())
}

fn validate_permissions(permissions: &[Permission]) -> Result<(), Error> {
    if permissions.len() > MAX_PERMISSIONS {
        return Err(Error::new(
            ErrorCode::TooMany,
            format!("at most {MAX_PERMISSIONS} permissions may be declared"),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for permission in permissions {
        validate_target(permission.kind, &permission.target)?;
        if !seen.insert((permission.kind, permission.target.as_str())) {
            return Err(Error::new(
                ErrorCode::Duplicate,
                "duplicate permission declaration",
            ));
        }
    }
    Ok(())
}

fn validate_references(references: &[String]) -> Result<(), Error> {
    if references.len() > MAX_REFERENCES {
        return Err(Error::new(
            ErrorCode::TooMany,
            format!("at most {MAX_REFERENCES} references may be declared"),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for reference in references {
        if reference.len() > MAX_TARGET_BYTES || !is_safe_relative_path(reference) {
            return Err(Error::new(
                ErrorCode::InvalidReference,
                "reference must be a safe relative path without traversal",
            ));
        }
        if !seen.insert(reference.as_str()) {
            return Err(Error::new(
                ErrorCode::Duplicate,
                "duplicate reference declaration",
            ));
        }
    }
    Ok(())
}

/// Returns `true` when `path` is a bounded, relative, printable path without
/// empty, `.` or `..` components, backslashes, colons, or control characters.
#[must_use]
pub fn is_safe_relative_path(path: &str) -> bool {
    if path.is_empty() || path.len() > MAX_TARGET_BYTES || !path.is_ascii() {
        return false;
    }
    if path.starts_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path.ends_with('/')
        || path
            .chars()
            .any(|c| c.is_control() || !(c == ' ' || (c.is_ascii_graphic() && c != '\\')))
    {
        return false;
    }
    let mut count = 0_usize;
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." || component.contains("..")
        {
            return false;
        }
        count += 1;
        if count > 16 {
            return false;
        }
    }
    true
}
