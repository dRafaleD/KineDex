# Contributing to KineDex

Thank you for your interest in contributing to KineDex!

## Core Engineering Rules

1. **Zero Unsafe Code in Analyzer:** `crates/kinedex-analyzer` enforces `#![forbid(unsafe_code)]`. Do not weaken or remove this attribute, and keep all binary parsers bounds-checked (`get(...)`, `checked_add`, bounded loops).
2. **Host Safety & Isolation:** Host-side crates must **never** execute analyzed samples. Any live execution logic belongs strictly inside `kinedex-guest-agent` behind `--i-am-inside-isolated-vm`, and VM backends must preserve network/snapshot isolation checks (`verify_vm_prerequisites`).
3. **Standalone Workspace:** Do not introduce mandatory runtime dependencies on external Dex binaries (`AsphDex`, `VespDex`, `Banshee`). Cross-tool support in `kinedex-ecosystem` must remain strictly optional.
4. **Neutral & Honest Findings:** Never synthesize detections or inflate counts when telemetry is missing or incomplete.

## Local Verification Gate

Before opening a pull request, verify all checks locally:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
.\target\release\kinedex.exe rules --validate
```

## Reporting Bugs or Suggesting Rules

- Use **GitHub Issues** for reproducible bugs, rule false positives/negatives, and hypervisor backend improvements.
- For security vulnerabilities involving host execution, quarantine escape, IPC framing, or parser safety, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
