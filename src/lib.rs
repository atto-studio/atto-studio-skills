//! Declarative skill packages for [Atto Studio](https://github.com/atto-studio).
//!
//! This crate validates skill manifests (`skill.toml`), loads package content
//! as untrusted text, and computes effective permissions as
//! `declared ∩ host_policy`. Instruction text is never parsed for authority:
//! declared permissions come only from the manifest and are always requests.
//!
//! # Example
//!
//! ```
//! use atto_studio_skills::{effective_permissions, Permission, PermissionKind};
//!
//! let read = Permission::new(PermissionKind::FsRead, "workspace/**")?;
//! let write = Permission::new(PermissionKind::FsWrite, "workspace/target/**")?;
//! let host_policy = vec![read.clone()];
//! let effective = effective_permissions(&[read, write], &host_policy);
//! assert_eq!(effective.len(), 1);
//! # Ok::<(), atto_studio_skills::Error>(())
//! ```
//!
//! Absolute and traversal targets are rejected, so invalid permission requests
//! fail closed.

#![forbid(unsafe_code)]

pub mod error;
pub mod loader;
pub mod manifest;
pub mod permissions;

pub use error::{Error, ErrorCode};
pub use loader::{load_skill_package, SkillPackage, UntrustedText, ENVELOPE_BEGIN, ENVELOPE_END};
pub use manifest::{
    is_safe_relative_path, is_strict_semver, validate_id, Manifest, Provenance,
    INSTRUCTIONS_FILENAME, MAX_DESCRIPTION_BYTES, MAX_INSTRUCTIONS_BYTES, MAX_MANIFEST_BYTES,
    MAX_NAME_BYTES, MAX_PERMISSIONS, MAX_REFERENCES, MAX_REFERENCE_BYTES,
};
pub use permissions::{effective_permissions, Permission, PermissionKind};
