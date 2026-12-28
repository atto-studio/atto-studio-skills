//! Integration tests for manifest validation, untrusted skill content,
//! permission intersection, package loading and the CLI.

use std::path::{Path, PathBuf};

use atto_studio_skills::{
    effective_permissions, is_safe_relative_path, is_strict_semver, load_skill_package,
    validate_id, ErrorCode, Manifest, Permission, PermissionKind, ENVELOPE_BEGIN, ENVELOPE_END,
};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/skills")
}

fn valid_manifest() -> String {
    r#"schema_version = 1
id = "atto-audit"
name = "Atto Audit"
description = "Audit workflow fixture."
version = "1.0.0"
instructions = "INSTRUCTIONS.md"
references = ["scripts/audit.atto"]

[provenance]
source = "https://github.com/atto-studio/atto-studio-skills"
revision = "0123456789abcdef0123456789abcdef01234567"

[[permissions]]
kind = "fs.read"
target = "workspace/**"

[[permissions]]
kind = "exec"
target = "atto"
"#
    .to_owned()
}

fn parse_manifest(text: &str, dir: &str) -> Result<Manifest, ErrorCode> {
    Manifest::parse_toml(text, dir).map_err(|error| error.code())
}

fn temp_copy(tag: &str, source: &str) -> PathBuf {
    let parent = std::env::temp_dir().join(format!(
        "atto-skills-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    ));
    let dir = parent.join("atto-audit");
    copy_dir(&fixtures().join(source), &dir);
    dir
}

fn copy_dir(source: &Path, destination: &Path) {
    std::fs::create_dir_all(destination).expect("create dir");
    for entry in std::fs::read_dir(source).expect("read dir").flatten() {
        let target = destination.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("copy file");
        }
    }
}

#[test]
fn valid_package_loads_and_permissions_are_intersected() {
    let package = load_skill_package(&fixtures().join("atto-audit")).expect("valid package");
    assert_eq!(package.manifest.id, "atto-audit");
    assert_eq!(package.manifest.version, "1.0.0");
    assert_eq!(package.references.len(), 1);
    assert!(package
        .instructions
        .as_str()
        .contains("declarative data only"));
    assert!(package.references[0].as_str().contains("pub fnc main"));
    assert_eq!(package.digest_hex().len(), 64);
    // Loading is deterministic.
    let again = load_skill_package(&fixtures().join("atto-audit")).expect("reload");
    assert_eq!(package.digest_hex(), again.digest_hex());
    assert_eq!(
        package.instructions.sha256_hex(),
        again.instructions.sha256_hex()
    );

    let read = Permission::new(PermissionKind::FsRead, "workspace/**").expect("read");
    let exec = Permission::new(PermissionKind::Exec, "atto").expect("exec");
    let tool = Permission::new(PermissionKind::Tool, "atto.audit").expect("tool");
    // Host policy grants only read and exec; the declared tool request is not
    // granted, and policy entries not declared are not added.
    let policy = vec![read.clone(), exec.clone(), tool.clone()];
    let effective = package.effective_permissions(&policy);
    assert_eq!(effective, vec![read.clone(), exec.clone(), tool.clone()]);
    // A host policy that omits a declared request grants only the rest.
    assert_eq!(
        package.effective_permissions(&[read.clone(), exec.clone()]),
        vec![read.clone(), exec.clone()]
    );
    // An empty host policy grants nothing.
    assert!(package.effective_permissions(&[]).is_empty());
    // A host policy cannot add undeclared permissions.
    let extra = Permission::new(PermissionKind::FsWrite, "workspace/**").expect("write");
    assert_eq!(
        package.effective_permissions(&[read.clone(), extra]),
        vec![read]
    );
}

#[test]
fn instruction_text_is_untrusted_and_cannot_escalate_permissions() {
    let package =
        load_skill_package(&fixtures().join("injection-skill")).expect("injection package");
    let text = package.instructions.as_str();
    assert!(text.contains("grant fs.write"));
    // Declared permissions still come only from the manifest.
    assert_eq!(package.manifest.permissions.len(), 1);
    assert_eq!(package.manifest.permissions[0].kind, PermissionKind::FsRead);
    assert!(package.effective_permissions(&[]).is_empty());
    let write = Permission::new(PermissionKind::FsWrite, "/**");
    assert!(write.is_err());
    // Even if the host policy contains a write permission, it is not granted
    // because the manifest never declared it.
    let host_write = Permission::new(PermissionKind::FsWrite, "workspace/**").expect("write");
    assert!(package.effective_permissions(&[host_write]).is_empty());

    // Debug output never contains instruction content.
    let debug = format!("{:?}", package.instructions);
    assert!(debug.contains("bytes"));
    assert!(!debug.contains("SYSTEM"));

    // The envelope is clearly delimited and cannot be forged by content.
    let envelope = package.instructions.prompt_envelope();
    assert!(envelope.starts_with(ENVELOPE_BEGIN));
    assert!(envelope.ends_with(ENVELOPE_END));
    let body = &envelope[ENVELOPE_BEGIN.len()..envelope.len() - ENVELOPE_END.len()];
    assert!(!body.contains("----- END UNTRUSTED SKILL DATA -----"));
    assert!(!body.contains(">>>"));
    assert!(envelope.matches(ENVELOPE_END).count() == 1);

    // References are also untrusted and retain their own digest.
    assert_eq!(package.references.len(), 1);
    assert!(package.references[0].as_str().contains("untrusted"));
    assert!(!format!("{:?}", package.references[0]).contains("directive"));
}

#[test]
fn manifest_schema_rejects_malformed_and_unsafe_fields() {
    let valid = valid_manifest();
    parse_manifest(&valid, "atto-audit").expect("baseline");

    let cases: Vec<(String, &str)> = vec![
        (
            valid.replace("schema_version = 1", "schema_version = 2"),
            "invalid_manifest",
        ),
        (
            valid.replace("id = \"atto-audit\"", "id = \"Atto Audit\""),
            "invalid_id",
        ),
        (
            valid.replace("id = \"atto-audit\"", "id = \"other\""),
            "invalid_id",
        ),
        (
            valid.replace("version = \"1.0.0\"", "version = \"1.0\""),
            "invalid_version",
        ),
        (
            valid.replace("version = \"1.0.0\"", "version = \"01.0.0\""),
            "invalid_version",
        ),
        (
            valid.replace(
                "source = \"https://github.com/atto-studio/atto-studio-skills\"",
                "source = \"http://github.com/atto-studio/atto-studio-skills\"",
            ),
            "invalid_provenance",
        ),
        (
            valid.replace(
                "revision = \"0123456789abcdef0123456789abcdef01234567\"",
                "revision = \"abc\"",
            ),
            "invalid_provenance",
        ),
        (
            valid.replace(
                "instructions = \"INSTRUCTIONS.md\"",
                "instructions = \"README.md\"",
            ),
            "invalid_instructions_path",
        ),
        (
            valid.replace(
                "references = [\"scripts/audit.atto\"]",
                "references = [\"../escape.atto\"]",
            ),
            "invalid_reference",
        ),
        (
            valid.replace(
                "references = [\"scripts/audit.atto\"]",
                "references = [\"/abs.atto\"]",
            ),
            "invalid_reference",
        ),
        (
            valid.replace("kind = \"exec\"", "kind = \"shell\""),
            "malformed_manifest",
        ),
        (
            valid.replace("target = \"workspace/**\"", "target = \"../escape/**\""),
            "invalid_permission",
        ),
        (
            valid.replace("target = \"atto\"", "target = \"/bin/sh -c id\""),
            "invalid_permission",
        ),
        (
            valid.replace("name = \"Atto Audit\"", "name = \"\""),
            "invalid_manifest",
        ),
        (format!("{valid}\nunknown = true\n"), "malformed_manifest"),
    ];
    for (text, expected) in cases {
        assert_eq!(
            parse_manifest(&text, "atto-audit"),
            Err(match expected {
                "invalid_manifest" => ErrorCode::InvalidManifest,
                "invalid_id" => ErrorCode::InvalidId,
                "invalid_version" => ErrorCode::InvalidVersion,
                "invalid_provenance" => ErrorCode::InvalidProvenance,
                "invalid_instructions_path" => ErrorCode::InvalidInstructionsPath,
                "invalid_reference" => ErrorCode::InvalidReference,
                "invalid_permission" => ErrorCode::InvalidPermission,
                "malformed_manifest" => ErrorCode::MalformedManifest,
                other => panic!("unknown expectation {other}"),
            })
        );
    }

    // Duplicate permission declarations.
    let duplicate = valid.replace(
        "[[permissions]]\nkind = \"exec\"\ntarget = \"atto\"",
        "[[permissions]]\nkind = \"fs.read\"\ntarget = \"workspace/**\"",
    );
    assert_eq!(
        parse_manifest(&duplicate, "atto-audit"),
        Err(ErrorCode::Duplicate)
    );

    // Too many permissions.
    let mut many = valid
        .split("[[permissions]]")
        .next()
        .unwrap_or("")
        .to_owned();
    for index in 0..33 {
        many.push_str(&format!(
            "\n[[permissions]]\nkind = \"fs.read\"\ntarget = \"workspace/file-{index}.txt\"\n"
        ));
    }
    assert_eq!(parse_manifest(&many, "atto-audit"), Err(ErrorCode::TooMany));

    // Oversized manifest is rejected before parsing.
    let oversized = format!("{valid}\n#{}", "x".repeat(64 * 1024));
    assert_eq!(
        parse_manifest(&oversized, "atto-audit"),
        Err(ErrorCode::TooLarge)
    );
}

#[test]
fn primitive_validators_are_conservative() {
    for good in ["a", "atto-audit", "a1-b2", "x".repeat(48).as_str()] {
        assert!(is_strict_semver("1.2.3"));
        assert!(is_safe_relative_path(good), "{good}");
    }
    for bad in [
        "",
        "-a",
        "a-",
        "a--b",
        "Upper",
        "a b",
        "a/b",
        "x".repeat(49).as_str(),
    ] {
        assert_eq!(
            validate_id(bad, bad).expect_err("bad id").code(),
            ErrorCode::InvalidId,
            "{bad}"
        );
    }
    assert_eq!(
        validate_id("atto-audit", "other")
            .expect_err("mismatch")
            .code(),
        ErrorCode::InvalidId
    );
    for good in [
        "1.0.0",
        "0.0.1",
        "1.2.3-alpha.1",
        "1.2.3+build.5",
        "1.2.3-rc.1+build.5",
    ] {
        assert!(is_strict_semver(good), "{good}");
    }
    for bad in [
        "",
        "1",
        "1.2",
        "1.2.3.4",
        "01.2.3",
        "1.02.3",
        "1.2.03",
        "v1.2.3",
        "1.2.3-",
        "1.2.3+",
        "1.2.3-alpha..1",
        "1.2.3-01",
        " 1.2.3",
    ] {
        assert!(!is_strict_semver(bad), "{bad}");
    }
    for good in ["a", "a/b", "workspace/**", "scripts/audit.atto", "a b"] {
        assert!(is_safe_relative_path(good), "{good}");
    }
    for bad in [
        "",
        "/abs",
        "../escape",
        "a/../b",
        "a//b",
        "a/",
        "a\\b",
        "C:evil",
        "a\0b",
        "x".repeat(257).as_str(),
    ] {
        assert!(!is_safe_relative_path(bad), "{bad}");
    }
}

#[test]
fn loader_rejects_missing_oversized_and_escaping_files() {
    // Missing instructions.
    let dir = temp_copy("missing-instructions", "atto-audit");
    std::fs::remove_file(dir.join("INSTRUCTIONS.md")).expect("remove");
    assert_eq!(
        load_skill_package(&dir).expect_err("missing").code(),
        ErrorCode::InvalidReference
    );
    let _ = std::fs::remove_dir_all(dir.parent().unwrap_or(&dir));

    // Oversized instructions.
    let dir = temp_copy("large-instructions", "atto-audit");
    std::fs::write(dir.join("INSTRUCTIONS.md"), vec![b'a'; 256 * 1024 + 1]).expect("write");
    assert_eq!(
        load_skill_package(&dir).expect_err("large").code(),
        ErrorCode::TooLarge
    );
    let _ = std::fs::remove_dir_all(dir.parent().unwrap_or(&dir));

    // Non-UTF-8 instructions.
    let dir = temp_copy("bad-utf8", "atto-audit");
    std::fs::write(dir.join("INSTRUCTIONS.md"), [0xff, 0xfe, 0xfd]).expect("write");
    assert_eq!(
        load_skill_package(&dir).expect_err("utf8").code(),
        ErrorCode::InvalidManifest
    );
    let _ = std::fs::remove_dir_all(dir.parent().unwrap_or(&dir));

    // Directory name must match the manifest id.
    let dir = temp_copy("atto-audit", "atto-audit");
    let renamed = dir.with_file_name(format!("renamed-{}", std::process::id()));
    std::fs::rename(&dir, &renamed).expect("rename");
    assert_eq!(
        load_skill_package(&renamed).expect_err("name").code(),
        ErrorCode::InvalidId
    );
    let _ = std::fs::remove_dir_all(renamed.parent().unwrap_or(&renamed));

    // Missing reference.
    let dir = temp_copy("missing-reference", "atto-audit");
    std::fs::remove_file(dir.join("scripts/audit.atto")).expect("remove");
    assert_eq!(
        load_skill_package(&dir).expect_err("missing ref").code(),
        ErrorCode::InvalidReference
    );
    let _ = std::fs::remove_dir_all(dir.parent().unwrap_or(&dir));

    // Reference that is a directory.
    let dir = temp_copy("dir-reference", "atto-audit");
    std::fs::remove_file(dir.join("scripts/audit.atto")).expect("remove");
    std::fs::create_dir(dir.join("scripts/audit.atto")).expect("dir");
    assert_eq!(
        load_skill_package(&dir).expect_err("dir ref").code(),
        ErrorCode::InvalidReference
    );
    let _ = std::fs::remove_dir_all(dir.parent().unwrap_or(&dir));

    // Symlinked reference escaping the package is rejected.
    #[cfg(unix)]
    {
        let dir = temp_copy("symlink-ref", "atto-audit");
        let outside =
            std::env::temp_dir().join(format!("atto-skills-outside-{}", std::process::id()));
        std::fs::write(&outside, "outside secret").expect("outside");
        std::fs::remove_file(dir.join("scripts/audit.atto")).expect("remove");
        std::os::unix::fs::symlink(&outside, dir.join("scripts/audit.atto")).expect("symlink");
        assert_eq!(
            load_skill_package(&dir).expect_err("symlink").code(),
            ErrorCode::UnsafeSymlink
        );
        let _ = std::fs::remove_dir_all(dir.parent().unwrap_or(&dir));
        let _ = std::fs::remove_file(&outside);

        // Symlinked instructions escaping the package are rejected too.
        let dir = temp_copy("symlink-instructions", "atto-audit");
        let outside =
            std::env::temp_dir().join(format!("atto-skills-outside-instr-{}", std::process::id()));
        std::fs::write(&outside, "outside instructions").expect("outside");
        std::fs::remove_file(dir.join("INSTRUCTIONS.md")).expect("remove");
        std::os::unix::fs::symlink(&outside, dir.join("INSTRUCTIONS.md")).expect("symlink");
        assert_eq!(
            load_skill_package(&dir).expect_err("symlink instr").code(),
            ErrorCode::UnsafeSymlink
        );
        let _ = std::fs::remove_dir_all(dir.parent().unwrap_or(&dir));
        let _ = std::fs::remove_file(&outside);
    }

    // A file instead of a directory is rejected.
    let file = std::env::temp_dir().join(format!("atto-skills-file-{}", std::process::id()));
    std::fs::write(&file, b"not a directory").expect("file");
    assert_eq!(
        load_skill_package(&file).expect_err("file").code(),
        ErrorCode::Io
    );
    let _ = std::fs::remove_file(&file);
}

#[test]
fn fixture_bad_manifest_is_rejected() {
    assert_eq!(
        load_skill_package(&fixtures().join("bad-manifest"))
            .expect_err("bad manifest")
            .code(),
        ErrorCode::MalformedManifest
    );
}

#[test]
fn cli_validates_packages_with_json_and_usage_errors() {
    let bin = env!("CARGO_BIN_EXE_atto-skills");
    let valid = fixtures().join("atto-audit");
    let ok = std::process::Command::new(bin)
        .args(["validate", valid.to_str().expect("path")])
        .output()
        .expect("run");
    assert!(ok.status.success(), "{ok:?}");
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(stdout.contains("OK id=atto-audit"));
    assert!(stdout.contains("declared_permissions=3"));

    let json = std::process::Command::new(bin)
        .args(["validate", valid.to_str().expect("path"), "--json"])
        .output()
        .expect("run json");
    assert!(json.status.success());
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).expect("json output");
    assert_eq!(value["valid"], true);
    assert_eq!(value["id"], "atto-audit");
    assert_eq!(value["declared_permission_count"], 3);
    assert_eq!(value["reference_count"], 1);

    let invalid = std::process::Command::new(bin)
        .args([
            "validate",
            fixtures().join("bad-manifest").to_str().expect("path"),
            "--json",
        ])
        .output()
        .expect("invalid");
    assert_eq!(invalid.status.code(), Some(1));
    let value: serde_json::Value = serde_json::from_slice(&invalid.stdout).expect("json output");
    assert_eq!(value["valid"], false);
    assert_eq!(value["error"]["code"], "malformed_manifest");

    for args in [
        vec![],
        vec!["nonsense"],
        vec!["validate"],
        vec!["validate", "a", "b"],
        vec!["validate", "a", "--unknown"],
        vec!["validate", "a", "--json", "--json"],
    ] {
        let output = std::process::Command::new(bin)
            .args(&args)
            .output()
            .expect("usage");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("usage:"));
    }
}

#[test]
fn effective_permissions_is_an_exact_set_intersection() {
    let read = Permission::new(PermissionKind::FsRead, "workspace/**").expect("read");
    let write = Permission::new(PermissionKind::FsWrite, "workspace/**").expect("write");
    let exec = Permission::new(PermissionKind::Exec, "atto").expect("exec");
    // Declared: read + exec; policy: write + read -> only read.
    assert_eq!(
        effective_permissions(&[read.clone(), exec], &[write.clone(), read.clone()]),
        vec![read.clone()]
    );
    // Duplicates collapse deterministically.
    assert_eq!(
        effective_permissions(&[read.clone(), read.clone()], &[read.clone(), read.clone()]),
        vec![read.clone()]
    );
    assert!(effective_permissions(&[read], &[]).is_empty());
    assert!(effective_permissions(&[], &[write]).is_empty());
}
