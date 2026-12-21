//! Permission requests and host-policy intersection.
//!
//! Declared permissions in a skill manifest are *requests*, never grants. The
//! only permissions that may take effect are those that are both declared in
//! the manifest and allowed by the host policy:
//!
//! `effective = declared ∩ host_policy`.
//!
//! Instruction text is never inspected for permissions; it is untrusted data.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// A permission kind that a skill may request in its manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PermissionKind {
    /// Read files under the target path pattern.
    #[serde(rename = "fs.read")]
    FsRead,
    /// Write files under the target path pattern.
    #[serde(rename = "fs.write")]
    FsWrite,
    /// Execute the named program (single argv token, never a shell string).
    #[serde(rename = "exec")]
    Exec,
    /// Access the named network destination.
    #[serde(rename = "net")]
    Net,
    /// Invoke the named host tool.
    #[serde(rename = "tool")]
    Tool,
}

impl PermissionKind {
    /// Returns the manifest string form of the kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FsRead => "fs.read",
            Self::FsWrite => "fs.write",
            Self::Exec => "exec",
            Self::Net => "net",
            Self::Tool => "tool",
        }
    }
}

/// A single declared permission request: a kind plus a validated target.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permission {
    /// The permission kind.
    pub kind: PermissionKind,
    /// The validated target token or relative path pattern.
    pub target: String,
}

impl Permission {
    /// Creates a permission from a kind and target after validating the target.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorCode::InvalidPermission`] when the target does not
    /// match the conservative grammar for its kind.
    pub fn new(kind: PermissionKind, target: &str) -> Result<Self, crate::Error> {
        validate_target(kind, target)?;
        Ok(Self {
            kind,
            target: target.to_owned(),
        })
    }
}

/// Validates a permission target according to its kind.
///
/// # Errors
///
/// Returns an [`crate::Error`] with code `invalid_permission` when the target is
/// empty, too long, contains control characters, or violates the per-kind
/// grammar.
pub fn validate_target(kind: PermissionKind, target: &str) -> Result<(), crate::Error> {
    use crate::error::{Error, ErrorCode};

    if target.is_empty() || target.len() > crate::manifest::MAX_TARGET_BYTES {
        return Err(Error::new(
            ErrorCode::InvalidPermission,
            "permission target must be 1..=256 bytes",
        ));
    }
    if !target.is_ascii() || target.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(Error::new(
            ErrorCode::InvalidPermission,
            "permission target must be printable non-whitespace ASCII",
        ));
    }
    let valid = match kind {
        PermissionKind::FsRead | PermissionKind::FsWrite => is_safe_glob(target),
        PermissionKind::Exec => {
            target.len() <= 128
                && target
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-' | '/'))
        }
        PermissionKind::Net => {
            target.len() <= 253 && {
                let host_part = target.split('/').next().unwrap_or("");
                !host_part.is_empty()
                    && host_part.chars().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']')
                    })
            }
        }
        PermissionKind::Tool => {
            target.len() <= 64
                && target.chars().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')
                })
                && target
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        }
    };
    if valid {
        Ok(())
    } else {
        Err(Error::new(
            ErrorCode::InvalidPermission,
            format!("permission target is not valid for {}", kind.as_str()),
        ))
    }
}

/// Checks a relative filesystem path or glob pattern for `..` and absolute forms.
fn is_safe_glob(target: &str) -> bool {
    if target.starts_with('/') || target.contains('\\') || target.contains(':') {
        return false;
    }
    let mut components = target.split('/').peekable();
    let mut count = 0_usize;
    while let Some(component) = components.next() {
        if component.is_empty() || component == "." || component == ".." {
            return false;
        }
        if component
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '*' | '+')))
        {
            return false;
        }
        count += 1;
        if count > 16 {
            return false;
        }
        if components.peek().is_none() && component == "**" {
            // A bare trailing `**` segment is acceptable (e.g. `workspace/**`).
        }
    }
    true
}

/// Computes the effective permissions as the set intersection of declared
/// requests and the host policy.
///
/// The result never contains a permission that is absent from either input, so
/// a skill can never widen its own authority and the host policy can never be
/// widened by skill content. Output is deduplicated and deterministically
/// sorted.
#[must_use]
pub fn effective_permissions(
    declared: &[Permission],
    host_policy: &[Permission],
) -> Vec<Permission> {
    let policy: BTreeSet<&Permission> = host_policy.iter().collect();
    let effective: BTreeSet<Permission> = declared
        .iter()
        .filter(|permission| policy.contains(permission))
        .cloned()
        .collect();
    effective.into_iter().collect()
}
