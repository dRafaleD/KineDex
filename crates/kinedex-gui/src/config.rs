use crate::i18n::Lang;
use kinedex_vm::VmBackendKind;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::PathBuf;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AppConfig {
    pub lang: Lang,
    pub backend: VmBackendKind,
    pub vm_name: String,
    pub snapshot_name: String,
    pub timeout_secs: u64,
    #[serde(default)]
    pub smart_idle_secs: u64,
    pub network_isolated: bool,
    #[serde(default = "default_true")]
    pub capture_screenshots: bool,
    pub run_vespdex: bool,
    pub run_banshee: bool,
    pub run_asphdex_static: bool,
    pub output_dir: PathBuf,
    #[serde(default)]
    pub qemu_disk_image: String,
    #[serde(default)]
    pub qemu_qmp_addr: String,
    #[serde(default)]
    pub qemu_ephemeral_overlay: bool,
    #[serde(default)]
    pub agent_listen_addr: String,
    #[serde(default)]
    pub sinkhole_ip: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            lang: Lang::Tr,
            backend: VmBackendKind::DryRun,
            vm_name: "kinedex-win11-sandbox".to_string(),
            snapshot_name: "clean-base".to_string(),
            timeout_secs: 30,
            smart_idle_secs: 0,
            network_isolated: true,
            capture_screenshots: true,
            run_vespdex: true,
            run_banshee: true,
            run_asphdex_static: true,
            output_dir: default_output_dir(),
            qemu_disk_image: String::new(),
            qemu_qmp_addr: String::new(),
            qemu_ephemeral_overlay: false,
            agent_listen_addr: String::new(),
            sinkhole_ip: String::new(),
        }
    }
}

impl AppConfig {
    pub fn load() -> Self {
        let Some(path) = config_path() else {
            return Self::default();
        };
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save(&self) {
        let Some(path) = config_path() else {
            return;
        };
        let Some(folder) = path.parent() else {
            return;
        };
        if std::fs::create_dir_all(folder).is_err() {
            return;
        }
        let Ok(json) = serde_json::to_string_pretty(self) else {
            return;
        };
        if let Ok(mut tmp) = tempfile::NamedTempFile::new_in(folder)
            && writeln!(tmp, "{json}").is_ok()
        {
            let _ = tmp.persist(path);
        }
    }
}

fn config_path() -> Option<PathBuf> {
    #[cfg(windows)]
    let root = std::env::var_os("LOCALAPPDATA")?;
    #[cfg(not(windows))]
    let root = std::env::var_os("XDG_CONFIG_HOME").or_else(|| std::env::var_os("HOME"))?;
    Some(PathBuf::from(root).join("KineDex").join("config.json"))
}

pub fn default_output_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let dir_str = dir.to_string_lossy().to_ascii_lowercase();
        if !dir_str.contains("\\windows\\") {
            return dir.join("runs");
        }
    }
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local).join("KineDex").join("runs");
    }
    PathBuf::from("./runs")
}
