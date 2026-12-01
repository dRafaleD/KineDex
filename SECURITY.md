# Security Policy / Güvenlik Politikası

## Supported Scope / Kapsam

KineDex is an open-source dynamic malware analysis sandbox orchestrator and static triage workbench targeting Windows x64 hosts and isolated Windows/Linux/macOS artifact parsing. Security fixes target the active `main` branch and latest tagged release. No SLA or warranty is implied.

## Trust Boundaries & Isolation Model / İzolasyon ve Güven Sınırları

1. **Zero Host Execution (`Host Üzerinde Sıfır Çalıştırma`):**
   - `kinedex`, `kinedex-cli`, `kinedex-gui`, and `kinedex-analyzer` never launch analyzed samples or load untrusted DLLs on the host operating system. Only byte reads and SHA-256 digests are performed host-side.
   - Analyzing untrusted PE/ELF/Mach-O/LNK inputs with `kinedex-analyzer` (`#![forbid(unsafe_code)]`) avoids `unsafe` memory operations and enforces checked bounds (`checked_add`, slice bounds), though parsing hostile files should still be treated as untrusted input handling inside a non-privileged account.
2. **Explicit Guest Agent Lock (`Guest Ajan Güvenlik Kilidi`):**
   - `kinedex-agent.exe` refuses to start unless `--i-am-inside-isolated-vm` is explicitly supplied. **Never** run `kinedex-agent.exe` on a production workstation or host OS.
3. **Network & Snapshot Enforcement (`Ağ ve Snapshot İzolasyonu`):**
   - Live VM execution requires a clean pre-run snapshot and isolated host-only networking (`Internal` switch on Hyper-V, `-netdev user,restrict=on` + `guestfwd` on QEMU, `hostonly`/`intnet` on VirtualBox).
   - Never attach NAT or Default Switch bridges to an analysis VM.
4. **Bounded IPC & Non-Executable Quarantine (`Sınırlandırılmış IPC ve Karantina`):**
   - Host ↔ Guest IPC frames (`kinedex-protocol`) enforce `MAX_IPC_FRAME_BYTES = 16 MiB`, single-line UTF-8 console sanitization, and strict JSON validation.
   - Guest-dropped files are captured with SHA-256 verification and written host-side strictly with a non-executable `.kinedex-quarantine` extension (`MAX_ARTIFACT_BYTES = 2 MiB`, max `8` artifacts per run).
5. **Untrusted Output Handling (`Çıktıların Güvenliği`):**
   - Generated captures, PCAPs, HTML/Markdown/JSON reports, and console logs may contain attacker-controlled domains, commands, or URLs. Review and sanitize before sharing externally (`iocs-defanged.txt` is recommended for threat sharing).

## Reporting a Vulnerability / Güvenlik Açığı Bildirimi

Do **not** open a public GitHub issue containing exploit PoCs, malicious samples, credentials, or sensitive host details.

- **Preferred:** Use GitHub **Private Vulnerability Reporting** under the repository's **Security** tab (`Security → Advisories → Report a vulnerability`).
- **Fallback:** If private reporting is unavailable, open a minimal public issue asking for a private contact channel without sharing technical exploit details.

Please include:
- Affected KineDex version / commit hash and OS / hypervisor backend (`dry-run`, `hyperv`, `qemu`, `vbox`)
- Reproduction steps with synthetic / benign test inputs (never attach live malware or real keys)
- Expected vs. observed behavior and security impact
