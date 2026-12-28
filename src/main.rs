//! `atto-skills` command line interface.
//!
//! Usage: `atto-skills validate <skill-dir> [--json]`
//!
//! Exit codes: `0` valid, `1` invalid package, `2` usage or argument error.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

use atto_studio_skills::load_skill_package;

/// Maximum accepted length of any single CLI argument in bytes.
const MAX_ARG_BYTES: usize = 1024;

const USAGE: &str = "usage: atto-skills validate <skill-dir> [--json]";

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match run(&args) {
        Outcome::Valid => ExitCode::from(0),
        Outcome::Invalid => ExitCode::from(1),
        Outcome::Usage(message) => {
            eprintln!("error[usage]: {message}");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

enum Outcome {
    Valid,
    Invalid,
    Usage(&'static str),
}

fn run(args: &[OsString]) -> Outcome {
    if args.len() > 4 {
        return Outcome::Usage("too many arguments");
    }
    let Some(subcommand) = args.first().and_then(|arg| arg.to_str()) else {
        return Outcome::Usage("missing subcommand");
    };
    if subcommand != "validate" {
        return Outcome::Usage("unknown subcommand");
    }
    let mut json = false;
    let mut path: Option<&str> = None;
    for arg in &args[1..] {
        let Some(text) = arg.to_str() else {
            return Outcome::Usage("arguments must be valid UTF-8");
        };
        if text.len() > MAX_ARG_BYTES {
            return Outcome::Usage("argument exceeds the 1024-byte bound");
        }
        if text == "--json" {
            if json {
                return Outcome::Usage("duplicate --json flag");
            }
            json = true;
        } else if text.starts_with('-') {
            return Outcome::Usage("unknown flag");
        } else if path.is_some() {
            return Outcome::Usage("expected exactly one skill directory");
        } else {
            path = Some(text);
        }
    }
    let Some(path) = path else {
        return Outcome::Usage("missing skill directory");
    };
    let result = load_skill_package(Path::new(path));
    match result {
        Ok(package) => {
            if json {
                let output = serde_json::json!({
                    "valid": true,
                    "id": package.manifest.id,
                    "version": package.manifest.version,
                    "digest": package.digest_hex(),
                    "declared_permissions": package.manifest.permissions,
                    "declared_permission_count": package.manifest.permissions.len(),
                    "reference_count": package.references.len(),
                    "instructions_bytes": package.instructions.len(),
                    "instructions_sha256": package.instructions.sha256_hex(),
                });
                println!("{output}");
            } else {
                println!(
                    "OK id={} version={} declared_permissions={} references={} digest={}",
                    package.manifest.id,
                    package.manifest.version,
                    package.manifest.permissions.len(),
                    package.references.len(),
                    package.digest_hex()
                );
            }
            Outcome::Valid
        }
        Err(error) => {
            if json {
                let output = serde_json::json!({
                    "valid": false,
                    "error": {
                        "code": error.code().as_str(),
                        "message": error.message(),
                    }
                });
                println!("{output}");
            } else {
                eprintln!("INVALID: {error}");
            }
            Outcome::Invalid
        }
    }
}
