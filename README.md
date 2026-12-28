# atto-studio-skills

Reusable agent skills for [Atto Studio](https://github.com/atto-studio), a native Rust IDE and model-independent AI coding harness.

## Status

> Status: local hardened scaffold for declarative, untrusted agent skill packages, with manifest validation, permission intersection and the `atto-skills` CLI. Nothing is published; Linux CI passed on GitHub Actions; Windows and other non-host platforms are NOT_EXECUTED.

## Implementation status

- Strict `skill.toml` schema: schema version, id matching directory name, strict SemVer, provenance (HTTPS source + 40-hex revision), safe relative instruction/reference paths, bounded instruction size and permission counts.
- Instructions and reference files are loaded as untrusted text with SHA-256 digests and escaped in a delimited prompt envelope; instruction text is never parsed for authority.
- Effective permissions are exactly `declared ∩ host_policy`; absolute paths, traversal, symlinks escaping the package and oversized files fail closed.
- Fixtures: `atto-audit` (with `scripts/audit.atto`), `injection-skill` (prompt-injection text that cannot escalate permissions) and `bad-manifest`.
- CLI: `atto-skills validate <skill-dir> [--json]` with exit codes 0 valid, 1 invalid, 2 usage.

## Build and test

Use a current stable Rust toolchain (verified with rustc/cargo 1.98.0):

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

Example:

```sh
cargo run --bin atto-skills -- validate fixtures/skills/atto-audit
```

## Verification record

- Date: 2026-12-20
- Platform: macOS 26.6.2 arm64 (Apple Silicon)
- Toolchain: rustc 1.98.0 (88d9e12ae 2026-08-18), cargo 1.98.0 (797e8a9bc 2026-08-05)
- Implementation revision: `0151f46f3ea4e8ba11728dc66a21f702d81b904c` (this README status update is the following documentation-only commit)
- Source audit: no `LICENSE` file added (licensing pending); `#![forbid(unsafe_code)]`; crate lints deny `clippy::all` and `missing_docs`; shell-interpolation greps clean; `src` has no `unwrap`/`expect` (test code uses `expect` only in tests).
- Evidence labels: `VERIFIED` = command executed locally with the stated outcome; `FAILED` = executed and failed (none at final verification); `NOT_EXECUTED` = not run or not available.

| Check | Outcome |
| --- | --- |
| Formatting: `cargo fmt --all -- --check` | VERIFIED (pass) |
| Lints: `cargo clippy --all-targets --all-features -- -D warnings` | VERIFIED (pass) |
| Tests: `cargo test --all-targets --all-features` | VERIFIED (8 passed, 0 failed); 1 additional doc test passed separately via `cargo test --doc` |
| `attoc --check fixtures/skills/atto-audit/scripts/audit.atto` | VERIFIED (passed) |
| `cargo test --doc` | VERIFIED (1 passed) |
| GitHub Actions CI on `ubuntu-latest` | VERIFIED (run 50699917968 passed for revision `f6e139c73ec18c0ac1e00bff2e952f0a7f6d976e`) |
| Windows builds/tests | NOT_EXECUTED (no Windows runner configured) |

## Known limitations and non-claims

- Skills are data-only: this crate does not execute skill workflows or tool calls and does not fetch skills from a remote registry.
- No signing, version resolution across installed skills or UI is implemented.
- Linux CI passed on GitHub Actions; Windows execution is NOT_EXECUTED.


## Scope and ownership

Owns declarative workflows, not privileged execution.

## Planned capabilities

- Skill manifests and scoped instructions
- Atto build, audit and verification workflows
- Provenance and permission declarations

## Security and correctness requirements

Treat skill instructions as untrusted data; declared permissions are requests, never grants; pin provenance and review updates.

## Qualification criteria

Reject malformed manifests and unauthorized tool requests; test prompt injection fixtures. Record exact revisions, commands and actual outcomes. Unexecuted checks remain NOT_EXECUTED.

## First implementation milestone

Validate a fixture skill without granting undeclared capabilities.

## Ecosystem

- [Desktop IDE](https://github.com/atto-studio/atto-studio.rs): first-class source, agent chat and terminal tabs.
- [Harness](https://github.com/atto-studio/atto-harness.rs) and [agent runtime](https://github.com/atto-studio/atto-agent.rs): reusable headless execution.
- [Protocol](https://github.com/atto-studio/atto-studio-protocol.rs): versioned internal contracts.
- [Atto language and tooling](https://github.com/atto-lang): canonical syntax, compiler, indexing and developer services.

## Engineering principles

Local-first, model-independent, explicit permissions, bounded resources, recoverable state and reproducible evidence. Keep desktop components in one Rust workspace. Target macOS, Linux and Windows where applicable; platform support must be demonstrated by tests.

## Development roadmap

1. Establish repository documentation (this pass).
2. Define interfaces, architecture, fixtures and minimal buildable scaffolding.
3. Implement and qualify the first milestone with executable positive and negative tests.

## Contributing

Use focused pull requests with tests and documented limitations. Do not claim support without execution evidence. Licensing remains pending; public visibility is not a license grant. Report suspected vulnerabilities privately to maintainers; a dedicated disclosure channel is pending. Never commit credentials or private source.
