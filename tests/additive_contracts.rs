//! Additive contract tests for `atto-studio-skills` (public API only).

use atto_studio_skills::{
    effective_permissions, is_safe_relative_path, is_strict_semver, validate_id, ErrorCode,
    Permission, PermissionKind, UntrustedText, ENVELOPE_BEGIN, ENVELOPE_END,
};

#[test]
fn strict_semver_accepts_core_and_rejects_leading_zeros() {
    assert!(is_strict_semver("1.0.0"));
    assert!(is_strict_semver("0.0.0"));
    assert!(is_strict_semver("1.2.3-alpha.1+build.5"));
    for bad in ["1.0", "01.0.0", "1.02.3", "v1.0.0", "1.0.0-", "1.0.0+", ""] {
        assert!(!is_strict_semver(bad), "{bad:?} must be rejected");
    }
}

#[test]
fn safe_relative_paths_reject_traversal_and_absolute_paths() {
    assert!(is_safe_relative_path("scripts/audit.atto"));
    assert!(is_safe_relative_path("INSTRUCTIONS.md"));
    for bad in ["../escape", "/absolute", "a//b", "a/./b", "a\\b", "a:b", ""] {
        assert!(!is_safe_relative_path(bad), "{bad:?} must be rejected");
    }
}

#[test]
fn validate_id_requires_kebab_case_matching_directory() {
    validate_id("atto-audit", "atto-audit").expect("valid id");
    assert!(validate_id("Atto-Audit", "Atto-Audit").is_err());
    assert!(validate_id("atto-audit", "other-dir").is_err());
    assert!(validate_id("-leading", "-leading").is_err());
}

#[test]
fn permission_targets_validate_per_kind() {
    assert!(Permission::new(PermissionKind::FsRead, "workspace/**").is_ok());
    assert!(Permission::new(PermissionKind::FsRead, "../escape").is_err());
    assert!(Permission::new(PermissionKind::FsRead, "/absolute").is_err());
    assert!(Permission::new(PermissionKind::FsRead, "").is_err());
    assert_eq!(PermissionKind::FsRead.as_str(), "fs.read");
    assert_eq!(PermissionKind::Net.as_str(), "net");
}

#[test]
fn effective_permissions_are_declared_intersect_host_policy() {
    let read = Permission::new(PermissionKind::FsRead, "workspace/**").expect("read");
    let write = Permission::new(PermissionKind::FsWrite, "workspace/target/**").expect("write");
    let declared = vec![read.clone(), write];
    let policy = vec![read.clone()];
    let effective = effective_permissions(&declared, &policy);
    assert_eq!(effective, vec![read.clone()]);
    assert!(effective_permissions(&[], &policy).is_empty());
}

#[test]
fn untrusted_text_envelope_delimits_and_hashes() {
    let text = UntrustedText::new("hello skill".to_string());
    assert_eq!(text.as_str(), "hello skill");
    assert_eq!(text.len(), 11);
    assert!(!text.is_empty());
    assert_eq!(text.sha256_hex().len(), 64);
    let envelope = text.prompt_envelope();
    assert!(envelope.starts_with(ENVELOPE_BEGIN), "{envelope}");
    assert!(envelope.ends_with(ENVELOPE_END), "{envelope}");
    assert!(envelope.contains("hello skill"), "{envelope}");
    assert!(UntrustedText::new(String::new()).is_empty());
}

#[test]
fn error_codes_have_stable_strings() {
    assert_eq!(ErrorCode::InvalidPermission.as_str(), "invalid_permission");
    assert_eq!(ErrorCode::InvalidManifest.as_str(), "invalid_manifest");
}
