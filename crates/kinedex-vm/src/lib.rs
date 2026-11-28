use serde::{Deserialize, Serialize};
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::process::Command;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Error)]
pub enum VmError {
    #[error("hypervisor CLI '{binary}' not found on PATH")]
    HypervisorUnavailable { binary: String },
    #[error("VM '{vm_name}' or snapshot '{snapshot_name}' configuration invalid: {reason}")]
    InvalidConfig {
        vm_name: String,
        snapshot_name: String,
        reason: String,
    },
    #[error("hypervisor command failed ({command}): {stderr}")]
    CommandFailed { command: String, stderr: String },
    #[error("I/O error invoking hypervisor: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum VmBackendKind {
    #[default]
    DryRun,
    HyperV,
    Qemu,
    VirtualBox,
}

impl VmBackendKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::DryRun => "DryRun (Simülasyon - Host Güvenli)",
            Self::HyperV => "Hyper-V (Windows)",
            Self::Qemu => "QEMU / KVM",
            Self::VirtualBox => "VirtualBox",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::DryRun => "dry-run",
            Self::HyperV => "hyperv",
            Self::Qemu => "qemu",
            Self::VirtualBox => "vbox",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmConfig {
    pub vm_name: String,
    pub snapshot_name: String,
    pub restore_before_run: bool,
    pub revert_after_run: bool,
    pub qemu_binary: Option<String>,
    pub qemu_disk_image: Option<String>,
    #[serde(default)]
    pub qemu_qmp_addr: Option<String>,
    #[serde(default)]
    pub qemu_guest_forwards: Vec<String>,
    #[serde(default)]
    pub qemu_ephemeral_overlay: bool,
}

impl Default for VmConfig {
    fn default() -> Self {
        Self {
            vm_name: "kinedex-win11-sandbox".to_string(),
            snapshot_name: "clean-base".to_string(),
            restore_before_run: true,
            revert_after_run: true,
            qemu_binary: None,
            qemu_disk_image: None,
            qemu_qmp_addr: None,
            qemu_guest_forwards: Vec::new(),
            qemu_ephemeral_overlay: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxPreset {
    QuickTriage,
    Standard,
    DeepAnalysis,
    OfflineStatic,
}

impl SandboxPreset {
    pub fn timeout_secs(self) -> u64 {
        match self {
            Self::QuickTriage => 15,
            Self::Standard => 45,
            Self::DeepAnalysis => 120,
            Self::OfflineStatic => 10,
        }
    }

    pub fn network_isolated(self) -> bool {
        !matches!(self, Self::OfflineStatic)
    }

    pub fn capture_screenshots(self) -> bool {
        matches!(self, Self::Standard | Self::DeepAnalysis)
    }

    pub fn collect_artifacts(self) -> bool {
        !matches!(self, Self::OfflineStatic)
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::QuickTriage => "quick",
            Self::Standard => "standard",
            Self::DeepAnalysis => "deep",
            Self::OfflineStatic => "offline",
        }
    }

    pub fn label_tr(self) -> &'static str {
        match self {
            Self::QuickTriage => "Hızlı Triyaj (15sn)",
            Self::Standard => "Standart Sandbox (45sn)",
            Self::DeepAnalysis => "Derin Analiz (120sn)",
            Self::OfflineStatic => "Çevrimdışı Statik (10sn)",
        }
    }

    pub fn label_en(self) -> &'static str {
        match self {
            Self::QuickTriage => "Quick Triage (15s)",
            Self::Standard => "Standard Sandbox (45s)",
            Self::DeepAnalysis => "Deep Analysis (120s)",
            Self::OfflineStatic => "Offline Static (10s)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmHealth {
    pub backend: VmBackendKind,
    pub available: bool,
    pub detail: String,
}

/// Unified hypervisor lifecycle abstraction. Every real backend must support clean snapshot restore & poweroff.
pub trait VmBackend: Send + Sync {
    fn kind(&self) -> VmBackendKind;
    fn healthcheck(&self) -> BoxFuture<'_, VmHealth>;
    fn restore_snapshot<'a>(&'a self, cfg: &'a VmConfig) -> BoxFuture<'a, Result<(), VmError>>;
    fn start<'a>(&'a self, cfg: &'a VmConfig) -> BoxFuture<'a, Result<(), VmError>>;
    fn stop<'a>(&'a self, cfg: &'a VmConfig) -> BoxFuture<'a, Result<(), VmError>>;
}

pub fn create_backend(kind: VmBackendKind) -> Box<dyn VmBackend> {
    match kind {
        VmBackendKind::DryRun => Box::new(DryRunBackend),
        VmBackendKind::HyperV => Box::new(HyperVBackend),
        VmBackendKind::Qemu => Box::new(QemuBackend),
        VmBackendKind::VirtualBox => Box::new(VirtualBoxBackend),
    }
}

/// Probe all supported hypervisors on the current machine.
pub async fn probe_hypervisors() -> Vec<VmHealth> {
    let backends: [Box<dyn VmBackend>; 4] = [
        Box::new(DryRunBackend),
        Box::new(HyperVBackend),
        Box::new(QemuBackend),
        Box::new(VirtualBoxBackend),
    ];
    let mut results = Vec::with_capacity(backends.len());
    for backend in backends {
        results.push(backend.healthcheck().await);
    }
    results
}

/// Read-only pre-flight check verifying target VM, snapshot, or disk image readiness before analysis.
pub async fn verify_vm_prerequisites(kind: VmBackendKind, cfg: &VmConfig) -> VmHealth {
    if let Err(err) = validate_identifier(&cfg.vm_name, "vm_name", &cfg.vm_name, &cfg.snapshot_name)
        .and_then(|()| {
            validate_identifier(
                &cfg.snapshot_name,
                "snapshot_name",
                &cfg.vm_name,
                &cfg.snapshot_name,
            )
        })
    {
        return VmHealth {
            backend: kind,
            available: false,
            detail: err.to_string(),
        };
    }

    match kind {
        VmBackendKind::DryRun => DryRunBackend.healthcheck().await,
        VmBackendKind::HyperV => {
            let script = format!(
                "$vm = Get-VM -Name '{}' -ErrorAction Stop; $snap = Get-VMSnapshot -VMName '{}' -Name '{}' -ErrorAction Stop; $nics = @(Get-VMNetworkAdapter -VMName '{}' -ErrorAction SilentlyContinue | ForEach-Object {{ if (-not $_.SwitchName) {{ 'Disconnected:Internal' }} else {{ $sw = Get-VMSwitch -Name $_.SwitchName -ErrorAction SilentlyContinue; $st = if ($sw) {{ $sw.SwitchType }} else {{ 'Unknown' }}; \"$($_.SwitchName):$st\" }} }}); $nicStr = if ($nics.Count -eq 0) {{ 'none' }} else {{ $nics -join ',' }}; Write-Output ('OK state=' + $vm.State + ' snap=' + $snap.Name + ' nics=' + $nicStr)",
                cfg.vm_name, cfg.vm_name, cfg.snapshot_name, cfg.vm_name
            );
            match run_cmd(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", &script],
            )
            .await
            {
                Ok(out) => match parse_hyperv_preflight_output(&out) {
                    Ok(summary) => VmHealth {
                        backend: kind,
                        available: true,
                        detail: summary,
                    },
                    Err(reason) => VmHealth {
                        backend: kind,
                        available: false,
                        detail: reason,
                    },
                },
                Err(err) => VmHealth {
                    backend: kind,
                    available: false,
                    detail: format!("Hyper-V pre-flight failed: {err}"),
                },
            }
        }
        VmBackendKind::Qemu => {
            let Some(disk) = cfg.qemu_disk_image.as_deref() else {
                return VmHealth {
                    backend: kind,
                    available: false,
                    detail: "QEMU disk image (.qcow2) path is not configured".to_string(),
                };
            };
            if !Path::new(disk).is_file() {
                return VmHealth {
                    backend: kind,
                    available: false,
                    detail: format!("QEMU disk image not found: {disk}"),
                };
            }
            if let Err(err) = build_qemu_launch_args(cfg) {
                return VmHealth {
                    backend: kind,
                    available: false,
                    detail: err.to_string(),
                };
            }
            let base = QemuBackend.healthcheck().await;
            if base.available {
                let mode = if cfg.qemu_ephemeral_overlay {
                    "ephemeral-snapshot"
                } else {
                    "qcow2-snapshot"
                };
                VmHealth {
                    backend: kind,
                    available: true,
                    detail: format!("{} | disk ready ({mode}): {disk}", base.detail),
                }
            } else {
                base
            }
        }
        VmBackendKind::VirtualBox => match run_cmd("VBoxManage", &["list", "vms"]).await {
            Ok(out) if out.contains(&cfg.vm_name) => {
                match run_cmd(
                    "VBoxManage",
                    &["showvminfo", &cfg.vm_name, "--machinereadable"],
                )
                .await
                {
                    Ok(info) => match parse_vbox_isolation_info(&info, &cfg.snapshot_name) {
                        Ok(detail) => VmHealth {
                            backend: kind,
                            available: true,
                            detail: format!("VirtualBox VM '{}' {detail}", cfg.vm_name),
                        },
                        Err(reason) => VmHealth {
                            backend: kind,
                            available: false,
                            detail: reason,
                        },
                    },
                    Err(err) => VmHealth {
                        backend: kind,
                        available: false,
                        detail: format!("VirtualBox VM inspection failed: {err}"),
                    },
                }
            }
            Ok(_) => VmHealth {
                backend: kind,
                available: false,
                detail: format!(
                    "VirtualBox VM '{}' not found in VBoxManage list",
                    cfg.vm_name
                ),
            },
            Err(err) => VmHealth {
                backend: kind,
                available: false,
                detail: format!("VirtualBox pre-flight failed: {err}"),
            },
        },
    }
}

/// Verify that Hyper-V pre-flight output reports no External or non-Internal bridged switches.
pub fn parse_hyperv_preflight_output(out: &str) -> Result<String, String> {
    let trimmed = out.trim();
    if let Some(nics_part) = trimmed
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("nics="))
        && nics_part != "none"
    {
        for nic in nics_part.split(',').filter(|s| !s.is_empty()) {
            let (switch_name, switch_type) = nic.split_once(':').unwrap_or((nic, "Unknown"));
            if !switch_type.eq_ignore_ascii_case("Internal") {
                return Err(format!(
                    "Hyper-V isolation blocked: NIC switch '{switch_name}' has type '{switch_type}' (expected Internal). Run scripts/setup-hyperv-sandbox.ps1 first."
                ));
            }
        }
    }
    Ok(format!("Hyper-V pre-flight passed: {trimmed}"))
}

/// Verify VirtualBox VM NIC isolation (`hostonly`/`intnet`/`none`) and snapshot existence.
pub fn parse_vbox_isolation_info(
    showvminfo_out: &str,
    snapshot_name: &str,
) -> Result<String, String> {
    let mut nics = Vec::new();
    let mut snapshots = Vec::new();
    for line in showvminfo_out.lines() {
        let trimmed = line.trim();
        if let Some((key, val)) = trimmed.split_once('=') {
            let clean_val = val.trim_matches('"');
            if key.starts_with("nic")
                && key.len() == 4
                && key.as_bytes()[3].is_ascii_digit()
                && !matches!(clean_val, "none" | "null" | "")
            {
                if matches!(
                    clean_val.to_ascii_lowercase().as_str(),
                    "nat" | "natnetwork" | "bridged"
                ) {
                    return Err(format!(
                        "VirtualBox isolation blocked: {key}={clean_val} allows external network access; switch to hostonly or intnet."
                    ));
                }
                nics.push(format!("{key}={clean_val}"));
            } else if key.starts_with("SnapshotName") {
                snapshots.push(clean_val.to_string());
            }
        }
    }
    if !snapshot_name.trim().is_empty() && !snapshots.iter().any(|s| s == snapshot_name) {
        return Err(format!(
            "VirtualBox snapshot '{snapshot_name}' not found on VM"
        ));
    }
    let nic_desc = if nics.is_empty() {
        "nics=none".to_string()
    } else {
        nics.join(",")
    };
    Ok(format!("isolated ({nic_desc}, snap={snapshot_name})"))
}

/// Validate a QEMU `guestfwd` specification (`tcp:10.0.2.2:9440-tcp:127.0.0.1:9440`).
pub fn validate_qemu_guest_forward(raw: &str) -> Result<String, VmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.contains([' ', ',', ';', '"', '\'']) {
        return Err(VmError::InvalidConfig {
            vm_name: "qemu".to_string(),
            snapshot_name: "netdev".to_string(),
            reason: format!("invalid qemu_guest_forward '{raw}'"),
        });
    }
    let parse_ep = |side: &str| -> bool {
        let mut parts = side.split(':');
        let (Some(proto), Some(ip_str), Some(port_str), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        matches!(proto, "tcp" | "udp")
            && ip_str.parse::<std::net::Ipv4Addr>().is_ok()
            && port_str.parse::<u16>().is_ok_and(|p| p > 0)
    };
    let Some((left, right)) = trimmed.split_once('-') else {
        return Err(VmError::InvalidConfig {
            vm_name: "qemu".to_string(),
            snapshot_name: "netdev".to_string(),
            reason: format!("qemu_guest_forward '{raw}' must be <proto:ip:port>-<proto:ip:port>"),
        });
    };
    if !parse_ep(left) || !parse_ep(right) {
        return Err(VmError::InvalidConfig {
            vm_name: "qemu".to_string(),
            snapshot_name: "netdev".to_string(),
            reason: format!("qemu_guest_forward '{raw}' has invalid endpoint address or port"),
        });
    }
    Ok(trimmed.to_string())
}

/// Build an isolated QEMU `-netdev user,id=net0,restrict=on[,guestfwd=...]` string.
pub fn build_qemu_netdev_arg(cfg: &VmConfig) -> Result<String, VmError> {
    let mut netdev = "user,id=net0,restrict=on".to_string();
    let mut seen = Vec::new();
    for raw in &cfg.qemu_guest_forwards {
        let fwd = validate_qemu_guest_forward(raw)?;
        if !seen.contains(&fwd) {
            netdev.push_str(",guestfwd=");
            netdev.push_str(&fwd);
            seen.push(fwd);
        }
    }
    Ok(netdev)
}

/// Build validated `qemu-system-x86_64` launch arguments including isolated sinkhole forwarding.
pub fn build_qemu_launch_args(cfg: &VmConfig) -> Result<Vec<String>, VmError> {
    validate_identifier(&cfg.vm_name, "vm_name", &cfg.vm_name, &cfg.snapshot_name)?;
    let disk = cfg
        .qemu_disk_image
        .as_deref()
        .ok_or_else(|| VmError::InvalidConfig {
            vm_name: cfg.vm_name.clone(),
            snapshot_name: cfg.snapshot_name.clone(),
            reason: "qemu_disk_image path is required for QEMU launch".to_string(),
        })?;
    let netdev = build_qemu_netdev_arg(cfg)?;
    let mut args = vec![
        "-name".to_string(),
        cfg.vm_name.clone(),
        "-m".to_string(),
        "4096".to_string(),
        "-smp".to_string(),
        "2".to_string(),
        "-hda".to_string(),
        disk.to_string(),
        "-netdev".to_string(),
        netdev,
        "-device".to_string(),
        "e1000,netdev=net0".to_string(),
    ];
    if cfg.qemu_ephemeral_overlay {
        args.push("-snapshot".to_string());
    }
    if let Some(qmp_raw) = cfg.qemu_qmp_addr.as_deref() {
        let qmp_addr = validate_qmp_addr(qmp_raw, &cfg.vm_name, &cfg.snapshot_name)?;
        args.push("-qmp".to_string());
        args.push(format!("tcp:{qmp_addr},server,nowait"));
    }
    Ok(args)
}

fn validate_qmp_addr(raw: &str, vm_name: &str, snapshot_name: &str) -> Result<SocketAddr, VmError> {
    raw.trim()
        .parse::<SocketAddr>()
        .map_err(|_| VmError::InvalidConfig {
            vm_name: vm_name.to_string(),
            snapshot_name: snapshot_name.to_string(),
            reason: format!("qemu_qmp_addr '{raw}' must be a valid host:port SocketAddr"),
        })
}

fn validate_identifier(
    value: &str,
    field: &str,
    vm_name: &str,
    snapshot_name: &str,
) -> Result<(), VmError> {
    let valid = !value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '));
    if !valid {
        return Err(VmError::InvalidConfig {
            vm_name: vm_name.to_string(),
            snapshot_name: snapshot_name.to_string(),
            reason: format!("{field} contains disallowed characters or is empty"),
        });
    }
    Ok(())
}

async fn run_cmd(binary: &str, args: &[&str]) -> Result<String, VmError> {
    let output = Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                VmError::HypervisorUnavailable {
                    binary: binary.to_string(),
                }
            } else {
                VmError::Io(e)
            }
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        return Err(VmError::CommandFailed {
            command: format!("{binary} {}", args.join(" ")),
            stderr: if stderr.is_empty() { stdout } else { stderr },
        });
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Deterministic zero-risk backend for architecture validation, CI, and UI demos.
pub struct DryRunBackend;

impl VmBackend for DryRunBackend {
    fn kind(&self) -> VmBackendKind {
        VmBackendKind::DryRun
    }

    fn healthcheck(&self) -> BoxFuture<'_, VmHealth> {
        Box::pin(async {
            VmHealth {
                backend: VmBackendKind::DryRun,
                available: true,
                detail: "Built-in isolated protocol & sinkhole simulator ready".to_string(),
            }
        })
    }

    fn restore_snapshot<'a>(&'a self, cfg: &'a VmConfig) -> BoxFuture<'a, Result<(), VmError>> {
        Box::pin(async move {
            validate_identifier(&cfg.vm_name, "vm_name", &cfg.vm_name, &cfg.snapshot_name)?;
            validate_identifier(
                &cfg.snapshot_name,
                "snapshot_name",
                &cfg.vm_name,
                &cfg.snapshot_name,
            )?;
            tracing::info!(vm = %cfg.vm_name, snapshot = %cfg.snapshot_name, "dry-run snapshot restored");
            Ok(())
        })
    }

    fn start<'a>(&'a self, cfg: &'a VmConfig) -> BoxFuture<'a, Result<(), VmError>> {
        Box::pin(async move {
            tracing::info!(vm = %cfg.vm_name, "dry-run VM started");
            Ok(())
        })
    }

    fn stop<'a>(&'a self, cfg: &'a VmConfig) -> BoxFuture<'a, Result<(), VmError>> {
        Box::pin(async move {
            tracing::info!(vm = %cfg.vm_name, "dry-run VM stopped");
            Ok(())
        })
    }
}

/// Hyper-V PowerShell backend for Windows 10/11 Pro and Windows Server hosts.
pub struct HyperVBackend;

impl VmBackend for HyperVBackend {
    fn kind(&self) -> VmBackendKind {
        VmBackendKind::HyperV
    }

    fn healthcheck(&self) -> BoxFuture<'_, VmHealth> {
        Box::pin(async {
            let check = run_cmd(
                "powershell.exe",
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "if (Get-Command Get-VM -ErrorAction SilentlyContinue) { 'hyperv-ok' } else { exit 1 }",
                ],
            )
            .await;
            match check {
                Ok(_) => VmHealth {
                    backend: VmBackendKind::HyperV,
                    available: true,
                    detail: "Hyper-V PowerShell module detected".to_string(),
                },
                Err(err) => VmHealth {
                    backend: VmBackendKind::HyperV,
                    available: false,
                    detail: format!("Hyper-V unavailable: {err}"),
                },
            }
        })
    }

    fn restore_snapshot<'a>(&'a self, cfg: &'a VmConfig) -> BoxFuture<'a, Result<(), VmError>> {
        Box::pin(async move {
            validate_identifier(&cfg.vm_name, "vm_name", &cfg.vm_name, &cfg.snapshot_name)?;
            validate_identifier(
                &cfg.snapshot_name,
                "snapshot_name",
                &cfg.vm_name,
                &cfg.snapshot_name,
            )?;
            let script = format!(
                "Restore-VMSnapshot -VMName '{}' -Name '{}' -Confirm:$false",
                cfg.vm_name, cfg.snapshot_name
            );
            run_cmd(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", &script],
            )
            .await?;
            Ok(())
        })
    }

    fn start<'a>(&'a self, cfg: &'a VmConfig) -> BoxFuture<'a, Result<(), VmError>> {
        Box::pin(async move {
            validate_identifier(&cfg.vm_name, "vm_name", &cfg.vm_name, &cfg.snapshot_name)?;
            let script = format!("Start-VM -Name '{}'", cfg.vm_name);
            run_cmd(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", &script],
            )
            .await?;
            Ok(())
        })
    }

    fn stop<'a>(&'a self, cfg: &'a VmConfig) -> BoxFuture<'a, Result<(), VmError>> {
        Box::pin(async move {
            validate_identifier(&cfg.vm_name, "vm_name", &cfg.vm_name, &cfg.snapshot_name)?;
            let script = format!("Stop-VM -Name '{}' -TurnOff -Force", cfg.vm_name);
            run_cmd(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", &script],
            )
            .await?;
            Ok(())
        })
    }
}

/// VirtualBox backend via `VBoxManage`.
pub struct VirtualBoxBackend;

impl VmBackend for VirtualBoxBackend {
    fn kind(&self) -> VmBackendKind {
        VmBackendKind::VirtualBox
    }

    fn healthcheck(&self) -> BoxFuture<'_, VmHealth> {
        Box::pin(async {
            match run_cmd("VBoxManage", &["--version"]).await {
                Ok(ver) => VmHealth {
                    backend: VmBackendKind::VirtualBox,
                    available: true,
                    detail: format!("VBoxManage {ver}"),
                },
                Err(err) => VmHealth {
                    backend: VmBackendKind::VirtualBox,
                    available: false,
                    detail: format!("VBoxManage unavailable: {err}"),
                },
            }
        })
    }

    fn restore_snapshot<'a>(&'a self, cfg: &'a VmConfig) -> BoxFuture<'a, Result<(), VmError>> {
        Box::pin(async move {
            validate_identifier(&cfg.vm_name, "vm_name", &cfg.vm_name, &cfg.snapshot_name)?;
            validate_identifier(
                &cfg.snapshot_name,
                "snapshot_name",
                &cfg.vm_name,
                &cfg.snapshot_name,
            )?;
            run_cmd(
                "VBoxManage",
                &["snapshot", &cfg.vm_name, "restore", &cfg.snapshot_name],
            )
            .await?;
            Ok(())
        })
    }

    fn start<'a>(&'a self, cfg: &'a VmConfig) -> BoxFuture<'a, Result<(), VmError>> {
        Box::pin(async move {
            validate_identifier(&cfg.vm_name, "vm_name", &cfg.vm_name, &cfg.snapshot_name)?;
            run_cmd(
                "VBoxManage",
                &["startvm", &cfg.vm_name, "--type", "headless"],
            )
            .await?;
            Ok(())
        })
    }

    fn stop<'a>(&'a self, cfg: &'a VmConfig) -> BoxFuture<'a, Result<(), VmError>> {
        Box::pin(async move {
            validate_identifier(&cfg.vm_name, "vm_name", &cfg.vm_name, &cfg.snapshot_name)?;
            run_cmd("VBoxManage", &["controlvm", &cfg.vm_name, "poweroff"]).await?;
            Ok(())
        })
    }
}

/// QEMU backend using `qemu-img` snapshots and `qemu-system-x86_64`.
pub struct QemuBackend;

impl VmBackend for QemuBackend {
    fn kind(&self) -> VmBackendKind {
        VmBackendKind::Qemu
    }

    fn healthcheck(&self) -> BoxFuture<'_, VmHealth> {
        Box::pin(async {
            match run_cmd("qemu-system-x86_64", &["--version"]).await {
                Ok(ver) => VmHealth {
                    backend: VmBackendKind::Qemu,
                    available: true,
                    detail: ver.lines().next().unwrap_or("QEMU ready").to_string(),
                },
                Err(err) => VmHealth {
                    backend: VmBackendKind::Qemu,
                    available: false,
                    detail: format!("QEMU unavailable: {err}"),
                },
            }
        })
    }

    fn restore_snapshot<'a>(&'a self, cfg: &'a VmConfig) -> BoxFuture<'a, Result<(), VmError>> {
        Box::pin(async move {
            validate_identifier(
                &cfg.snapshot_name,
                "snapshot_name",
                &cfg.vm_name,
                &cfg.snapshot_name,
            )?;
            let disk = cfg
                .qemu_disk_image
                .as_deref()
                .ok_or_else(|| VmError::InvalidConfig {
                    vm_name: cfg.vm_name.clone(),
                    snapshot_name: cfg.snapshot_name.clone(),
                    reason: "qemu_disk_image path is required for QEMU snapshot restore"
                        .to_string(),
                })?;
            run_cmd("qemu-img", &["snapshot", "-a", &cfg.snapshot_name, disk]).await?;
            Ok(())
        })
    }

    fn start<'a>(&'a self, cfg: &'a VmConfig) -> BoxFuture<'a, Result<(), VmError>> {
        Box::pin(async move {
            let args = build_qemu_launch_args(cfg)?;
            let bin = cfg.qemu_binary.as_deref().unwrap_or("qemu-system-x86_64");
            // Launch detached QEMU instance with isolated user-mode restrict=on network.
            Command::new(bin)
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            Ok(())
        })
    }

    fn stop<'a>(&'a self, cfg: &'a VmConfig) -> BoxFuture<'a, Result<(), VmError>> {
        Box::pin(async move {
            let Some(qmp_raw) = cfg.qemu_qmp_addr.as_deref() else {
                tracing::warn!(vm = %cfg.vm_name, "QEMU stop requested; set qemu_qmp_addr for QMP shutdown");
                return Ok(());
            };
            let qmp_addr = validate_qmp_addr(qmp_raw, &cfg.vm_name, &cfg.snapshot_name)?;
            match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(qmp_addr)).await {
                Ok(Ok(mut stream)) => {
                    let cmd = b"{\"execute\":\"qmp_capabilities\"}\r\n{\"execute\":\"quit\"}\r\n";
                    let _ = stream.write_all(cmd).await;
                    let _ = stream.flush().await;
                    tracing::info!(vm = %cfg.vm_name, qmp = %qmp_addr, "sent QMP quit to QEMU VM");
                }
                Ok(Err(err)) => {
                    tracing::warn!(vm = %cfg.vm_name, qmp = %qmp_addr, error = %err, "QEMU QMP endpoint unreachable during stop");
                }
                Err(_) => {
                    tracing::warn!(vm = %cfg.vm_name, qmp = %qmp_addr, "timed out connecting to QEMU QMP endpoint");
                }
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn dry_run_lifecycle_succeeds() {
        let backend = create_backend(VmBackendKind::DryRun);
        let cfg = VmConfig::default();
        assert!(backend.healthcheck().await.available);
        backend.restore_snapshot(&cfg).await.unwrap();
        backend.start(&cfg).await.unwrap();
        backend.stop(&cfg).await.unwrap();
    }

    #[tokio::test]
    async fn rejects_unsafe_vm_identifier() {
        let backend = create_backend(VmBackendKind::DryRun);
        let cfg = VmConfig {
            vm_name: "bad;Start-Process calc".to_string(),
            ..Default::default()
        };
        assert!(backend.restore_snapshot(&cfg).await.is_err());
    }

    #[tokio::test]
    async fn qemu_qmp_stop_sends_quit_sequence() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let mut acc = String::new();
            while let Ok(n) = sock.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                acc.push_str(&String::from_utf8_lossy(&buf[..n]));
                if acc.contains("\"quit\"") {
                    break;
                }
            }
            acc
        });

        let cfg = VmConfig {
            qemu_qmp_addr: Some(addr.to_string()),
            ..Default::default()
        };
        QemuBackend.stop(&cfg).await.unwrap();
        let received = server.await.unwrap();
        assert!(received.contains("qmp_capabilities"));
        assert!(received.contains("\"quit\""));
    }

    #[tokio::test]
    async fn sandbox_presets_and_qmp_addr_validation() {
        assert_eq!(SandboxPreset::QuickTriage.timeout_secs(), 15);
        assert!(!SandboxPreset::OfflineStatic.network_isolated());
        let bad = VmConfig {
            qemu_qmp_addr: Some("127.0.0.1:4444;calc".to_string()),
            ..Default::default()
        };
        let health = verify_vm_prerequisites(VmBackendKind::Qemu, &bad).await;
        assert!(!health.available);
        let dry = verify_vm_prerequisites(VmBackendKind::DryRun, &VmConfig::default()).await;
        assert!(dry.available);
    }

    #[test]
    fn qemu_launch_args_include_guestfwd_and_ephemeral_snapshot() {
        let cfg = VmConfig {
            qemu_disk_image: Some("C:\\vms\\win11.qcow2".to_string()),
            qemu_qmp_addr: Some("127.0.0.1:4444".to_string()),
            qemu_guest_forwards: vec![
                "tcp:10.0.2.2:9440-tcp:127.0.0.1:9440".to_string(),
                "tcp:10.0.2.2:80-tcp:127.0.0.1:8080".to_string(),
            ],
            qemu_ephemeral_overlay: true,
            ..Default::default()
        };
        let args = build_qemu_launch_args(&cfg).expect("valid qemu launch args");
        assert!(args.contains(&"-snapshot".to_string()));
        let netdev = args.iter().find(|a| a.starts_with("user,id=net0")).unwrap();
        assert!(netdev.contains("restrict=on"));
        assert!(netdev.contains("guestfwd=tcp:10.0.2.2:9440-tcp:127.0.0.1:9440"));
        assert!(netdev.contains("guestfwd=tcp:10.0.2.2:80-tcp:127.0.0.1:8080"));

        let bad_fwd = VmConfig {
            qemu_disk_image: Some("win11.qcow2".to_string()),
            qemu_guest_forwards: vec!["tcp:10.0.2.2:9440-cmd:evil".to_string()],
            ..Default::default()
        };
        assert!(build_qemu_launch_args(&bad_fwd).is_err());
    }

    #[test]
    fn hyperv_and_vbox_isolation_parsers_block_external_bridging() {
        assert!(
            parse_hyperv_preflight_output(
                "OK state=Off snap=clean-base nics=KineDex-Isolated:Internal"
            )
            .is_ok()
        );
        assert!(
            parse_hyperv_preflight_output(
                "OK state=Running snap=clean-base nics=Default Switch:External"
            )
            .is_err()
        );

        let safe_vbox = "nic1=\"hostonly\"\nSnapshotName=\"clean-base\"\n";
        assert!(parse_vbox_isolation_info(safe_vbox, "clean-base").is_ok());

        let unsafe_vbox = "nic1=\"bridged\"\nSnapshotName=\"clean-base\"\n";
        assert!(parse_vbox_isolation_info(unsafe_vbox, "clean-base").is_err());
        assert!(parse_vbox_isolation_info(safe_vbox, "missing-snap").is_err());
    }
}
