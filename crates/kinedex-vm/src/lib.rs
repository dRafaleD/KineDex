use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;
use std::process::Stdio;
use thiserror::Error;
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
            let disk = cfg
                .qemu_disk_image
                .as_deref()
                .ok_or_else(|| VmError::InvalidConfig {
                    vm_name: cfg.vm_name.clone(),
                    snapshot_name: cfg.snapshot_name.clone(),
                    reason: "qemu_disk_image path is required for QEMU launch".to_string(),
                })?;
            let bin = cfg.qemu_binary.as_deref().unwrap_or("qemu-system-x86_64");
            // Launch detached QEMU instance with isolated user-mode restrict=on network.
            Command::new(bin)
                .args([
                    "-name",
                    &cfg.vm_name,
                    "-m",
                    "4096",
                    "-smp",
                    "2",
                    "-hda",
                    disk,
                    "-netdev",
                    "user,id=net0,restrict=on",
                    "-device",
                    "e1000,netdev=net0",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            Ok(())
        })
    }

    fn stop<'a>(&'a self, cfg: &'a VmConfig) -> BoxFuture<'a, Result<(), VmError>> {
        Box::pin(async move {
            tracing::warn!(vm = %cfg.vm_name, "QEMU stop requested; configure QMP monitor for graceful/hard shutdown");
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
