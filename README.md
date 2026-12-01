<div align="center">

<img src="assets/kinedex-banner.jpg" alt="KineDex — Dynamic Malware Analysis Sandbox Orchestrator" width="100%">

# KineDex

### Modular dynamic malware analysis sandbox orchestrator & isolated telemetry engine in Rust

**Run untrusted PE, ELF, Mach-O, LNK, and script artifacts safely inside isolated Hyper-V, QEMU, or VirtualBox VMs — capturing ETW/Win32 behavior, sinkhole PCAP/DNS/HTTP/TLS JA4 telemetry, quarantined drops, and MITRE ATT&CK detections with zero sample execution on the host.**

[![Version](https://img.shields.io/badge/version-2.14.0-28ff73?style=flat-square)](Cargo.toml)
[![CI](https://github.com/dRafaleD/KineDex/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/dRafaleD/KineDex/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-2024_Edition-000000?style=flat-square&logo=rust&logoColor=white)](Cargo.toml)
[![Platform](https://img.shields.io/badge/platform-Windows_x64-0078D6?style=flat-square&logo=windows&logoColor=white)](#quick-start)
[![Analyzer Safety](https://img.shields.io/badge/analyzer-%23!%5Bforbid(unsafe_code)%5D-16a34a?style=flat-square)](crates/kinedex-analyzer/src/lib.rs)
[![MITRE Rules](https://img.shields.io/badge/MITRE_ATT%26CK-79_rules-f59e0b?style=flat-square)](rules/default_rules.json)
[![License: ISC](https://img.shields.io/badge/license-ISC-blue?style=flat-square)](LICENSE)

[Download v2.14.0 (Windows x64)](https://github.com/dRafaleD/KineDex/releases/tag/v2.14.0) ·
[Türkçe](README.tr.md) ·
[Architecture](docs/ARCHITECTURE.md) ·
[Isolated VM Setup](docs/VM_SETUP.md) ·
[Security Policy](SECURITY.md) ·
[Changelog](CHANGELOG.md) ·
[Roadmap](ROADMAP.md) ·
[Contributing](CONTRIBUTING.md)

</div>

---

> [!WARNING]
> **Isolated lab use only.** KineDex orchestrates live sample execution **only inside isolated guest virtual machines** (`--backend hyperv|qemu|vbox`) or via its safe offline simulator (`--backend dry-run`). Never execute untrusted samples or run `kinedex-agent.exe` directly on your host operating system.

> [!IMPORTANT]
> Findings, risk scores, YARA/Sigma drafts, and MITRE ATT&CK mappings are automated triage signals — **not** authoritative verdicts. Always verify alerts independently before incident-response decisions, and treat all exported artifacts, PCAPs, and `.kinedex-quarantine` files as potentially sensitive/malicious.

---

## Overview

**KineDex** is a standalone 9-crate Rust workspace engineered for deterministic, host-safe dynamic malware analysis and offline artifact triage:

- **Host-Safe Orchestration:** Reads only sample bytes and SHA-256 digests on the host; never spawns sample binaries on the host OS.
- **Zero-Internet Isolated Sinkhole (`kinedex-network`):** Terminates DNS (`A`/`AAAA`/`TXT`/`HTTPS`), DoH, optional DoT (`:853`), HTTP/HTTP2 (`h2c`), WebSocket (`ws-upgrade:`), and TLS (`ClientHello` **JA3** & **FoxIO JA4**, SNI, ALPN) in a local listener while capturing bidirectional `network.pcap`.
- **Snapshot-Enforced VM Backends (`kinedex-vm`):** Supports **Hyper-V** (`Internal` switch enforcement), **QEMU** (`restrict=on` usernet + `guestfwd` + `-snapshot` ephemeral overlay + QMP lifecycle), **VirtualBox** (`hostonly`/`intnet` enforcement), and offline **`DryRun`** simulation.
- **Memory-Safe Analyzer (`kinedex-analyzer` with `#![forbid(unsafe_code)]`):** Deep static PE/ELF/Mach-O/LNK parsing, RFC 4648 Base64 & PowerShell `-EncodedCommand` decoding, **79 built-in MITRE ATT&CK rules**, multi-event sequence correlations (`KDX-DYN-062..080`, `KDX-NET-012..014`), and **10 SOC/DevSecOps export formats**.
- **Native Windows GUI & Threat-Hunting CLI:** Interactive `eframe` + `wgpu` DX12 workbench (`TR`/`EN`, 4 themes, MITRE matrix, subtree timeline, protocol breakdown, rule builder) and scriptable CLI (`triage`, `analyze`, `batch`, `replay`, `search`, `diff`, `rules`, `export`, `doctor`).

### Standalone & Dex Ecosystem Compatibility

KineDex runs completely **standalone** (`dry-run` simulation, host-safe static `triage`, offline `replay`, and VM orchestration require zero external Dex binaries). Optionally, when paired with sibling tools, it speaks the shared **VespDex v1 Capture** contract:

- **KineDex** (this repo): Isolated VM orchestrator, guest ETW/Win32 sensor, network sinkhole, quarantine collector, `#![forbid(unsafe_code)]` analyzer, and GUI/CLI.
- **AsphDex**: Optional pure-static PE/ELF/Mach-O/YARA workstation (`--behavior` correlation).
- **VespDex**: Optional neutral Sysmon/v1 capture timeline & process-tree analyzer (`vespdex --validate`).
- **Banshee**: Optional offline forensics & IOC extractor (`behavior v1` network indicators).

## Live Preview

<p align="center">
  <img src="assets/kinedex-gui.png" alt="KineDex DX12 desktop workbench with dry-run engine and ecosystem readiness status" width="49%">
  <img src="assets/kinedex-report-html.png" alt="KineDex standalone interactive HTML triage report showing risk gauge, kill-chain stages, and PE/ETW breakdown" width="49%">
</p>

---

## Workspace Architecture

| Crate | Responsibility |
| --- | --- |
| [`kinedex-protocol`](crates/kinedex-protocol/Cargo.toml) | Length-prefixed/NDJSON Host ↔ Guest IPC frames (`ExecuteSample`, `TelemetryBatch`, BMP `ScreenshotFrame`, bounded `DroppedArtifact`, sanitized `ConsoleOutput`), `MAX_IPC_FRAME_BYTES = 16 MiB`. |
| [`kinedex-ecosystem`](crates/kinedex-ecosystem/Cargo.toml) | VespDex v1 schema emission/validation (`schemaVersion = 1`) and optional `AsphDex` / `Banshee` / `VespDex` CLI bridges. |
| [`kinedex-analyzer`](crates/kinedex-analyzer/Cargo.toml) | Pure safe Rust (`#![forbid(unsafe_code)]`) PE32/PE32+/ELF/Mach-O/LNK analyzer, Base64/deobfuscation decoder, `79` JSON MITRE ATT&CK rules + dynamic sequence correlation, risk breakdown, and 10 exporters. |
| [`kinedex-vm`](crates/kinedex-vm/Cargo.toml) | `VmBackend` abstraction (`HyperVBackend`, `QemuBackend`, `VirtualBoxBackend`, `DryRunBackend`), `SandboxPreset` (`quick`, `standard`, `deep`, `offline`), and network isolation pre-checks. |
| [`kinedex-network`](crates/kinedex-network/Cargo.toml) | Host-only/isolated sinkhole listeners (DNS, DoH, DoT, HTTP/h2c/WS, NCSI emulation, TLS JA3/JA4/ALPN/SNI, SOCKS4/5, SMTP, FTP, SSH, RDP, SMB), DNS exfil decoding, `SweepTracker`, and PCAP writer. |
| [`kinedex-orchestrator`](crates/kinedex-orchestrator/Cargo.toml) | Run directory hygiene (`prepare_clean_run_dir`), snapshot revert lifecycle, `--smart-idle`, VM-less `replay_capture_file`, quarantine manifest (`MAX_ARTIFACT_BYTES = 2 MiB`, max 8 files), and cancellation. |
| [`kinedex-guest-agent`](crates/kinedex-guest-agent/Cargo.toml) | Guest-only sensor gated by `--i-am-inside-isolated-vm`: Win32 Job isolation, 8 ETW providers (`Kernel-Process`, `Kernel-File`, `Kernel-Registry`, `Kernel-Network`, `DNS-Client`, `AMSI`, `PowerShell 4103/4104`, `.NET Runtime`, `TaskScheduler`, `WMI-Activity`), `SocketTracker`, `ServiceTracker`, `NamedPipeTracker`, canary directories, and GDI screenshots. |
| [`kinedex-cli`](crates/kinedex-cli/Cargo.toml) | Threat-hunting CLI (`triage`, `analyze`, `batch`, `replay`, `search`, `diff`, `rules`, `export`, `doctor`). |
| [`kinedex-gui`](crates/kinedex-gui/Cargo.toml) | Native Windows DX12 desktop UI (`eframe` + `wgpu`, TR/EN UI, live telemetry/timeline, process tree, MITRE coverage matrix, custom rule builder, diff view). |

---

## Key Capabilities (`v2.14.0`)

- **79 MITRE ATT&CK JSON Rules + Sequence Correlations (`KDX-DYN-001..080`, `KDX-NET-001..014`, `KDX-STAT-001..013`):** Covers ransomware burst + shadow copy deletion, BYOVD driver drops, ETW `.NET Runtime` (`143`/`152`/`154`) in-memory loading, TaskScheduler/WMI event subscriptions, LSASS/SAM credential access, LOLBins, C2 statistical beaconing (`jitter <= 35%`), DGA, DNS tunneling (`dns-exfil:`), port sweeps, QUIC Initial probes, and cleartext credential exfiltration.
- **Deep Binary & Mitigation Inspection (`#![forbid(unsafe_code)]`):**
  - **PE32/PE32+:** `IMAGEHLP` CheckSum, `ASLR`/`DEP`/`CFG`/`NoSEH`, EP outside code sections, `RWX` sections, IAT/Delay-Load IAT `[13]`, EAT & forwarders, TLS `[9]`, `.NET CLR` `[14]`, `DanS..Rich` (`rich_hash`), `RSDS` `.pdb`, `VS_VERSION_INFO`, bounded Authenticode signer extraction, masquerading (`KDX-STAT-012`), overlay signatures (`MZ`/`ZIP`/`MSCF`/`7z`/`RAR`/`GZip`), crypto constants (AES/ChaCha20/SHA-256).
  - **ELF32/64 & Thin/Fat Mach-O:** `NX`, `PIE`, `RELRO`, `PT_INTERP`, `W+X PT_LOAD`, `UPX!`, `ALLOW_STACK_EXECUTION`, `LC_UUID` (`0x1b`), `LC_RPATH`, `LC_CODE_SIGNATURE`, and `Encrypted FairPlay` detection.
  - **Windows Shortcuts (`MS-SHLLINK`):** Parses `.lnk` targets, hidden window flags (`SW_HIDE`), and padded/encoded command arguments (`KDX-STAT-013`).
- **10 SOC & DevSecOps Export Formats (`--format all`):**
  - `sarif-report.json` (**OASIS SARIF v2.1.0**, including merged multi-sample `batch --sarif` & `triage --sarif`)
  - `stix-bundle.json` (**STIX 2.1**)
  - `attack-layer.json` (**MITRE ATT&CK Navigator v4.5**)
  - `misp-event.json` (**MISP Event JSON**)
  - `iocs.json` & `iocs.jsonl` (structured IOCs + NDJSON streaming for findings, Non-PE & LNK targets)
  - `iocs-defanged.txt`, `rule.yar`, `sigma-rule.yml`, `summary.md`, plus standalone interactive `report.html`.

---

## Quick Start

> [!NOTE]
> All verification commands below run locally on Windows x64 without launching real malware samples (`dry-run` is the default backend). Release archives created locally via `package-windows.ps1` are **unsigned**.

```powershell
# 1. Verify formatting, strict Clippy, full workspace tests, and release binaries
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace

# 2. Validate environment diagnostics & all 79 embedded MITRE rules
.\target\release\kinedex.exe doctor --json --backend dry-run
.\target\release\kinedex.exe rules --validate
.\target\release\kinedex.exe rules --tactic persistence

# 3. Host-safe static triage of a file or directory (zero VM required, optional SARIF)
.\target\release\kinedex.exe triage .\Cargo.toml --json
.\target\release\kinedex.exe triage .\path\to\samples --min-risk 20 --sarif .\target\triage.sarif

# 4. Run offline DryRun behavioral simulation + export all 10 SOC formats
.\target\release\kinedex.exe analyze .\Cargo.toml --profile standard --backend dry-run --out .\runs
.\target\release\kinedex.exe export .\runs\<case_id> --format all

# 5. Replay a saved VespDex v1 capture.json offline (no VM needed) & diff runs
.\target\release\kinedex.exe replay .\runs\<case_id>\capture.json --json
.\target\release\kinedex.exe diff .\runs\<case_a> .\runs\<case_b>

# 6. Launch the native desktop workbench or package a portable Windows x64 ZIP
.\target\release\kinedex-gui.exe
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\package-windows.ps1
```

For real isolated Hyper-V or QEMU VM execution (`--backend hyperv|qemu|vbox`), follow [docs/VM_SETUP.md](docs/VM_SETUP.md) and preflight with:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup-hyperv-sandbox.ps1 -DryRun
.\target\release\kinedex.exe doctor --backend hyperv --vm kinedex-win11-sandbox --snapshot clean-base
```

---

## Security & Trust Boundaries

1. **Zero Host Execution:** `kinedex`, `kinedex-cli`, `kinedex-gui`, and `kinedex-analyzer` inspect files strictly read-only on the host.
2. **Explicit Guest Safety Lock:** `kinedex-agent.exe` refuses execution unless invoked with `--i-am-inside-isolated-vm`.
3. **Mandatory Network & Snapshot Isolation:** Real VM runs require pre-run snapshot revert capability plus `Internal` (Hyper-V), `restrict=on` usernet (QEMU), or `hostonly`/`intnet` (VirtualBox) networking.
4. **Quarantined Drops & Bounded IPC:** Guest-dropped files are written host-side as non-executable `.kinedex-quarantine` artifacts capped at `2 MiB` per file (`8` artifacts/run), and IPC frames are capped at `16 MiB`.

See [SECURITY.md](SECURITY.md) for the complete trust model and responsible vulnerability reporting instructions.

---

## License

KineDex is open-source software licensed under the **[ISC License](LICENSE)** (`Copyright (c) 2026 Eren Erdoğan (dRafaleD)`).
