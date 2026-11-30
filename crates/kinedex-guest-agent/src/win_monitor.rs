use kinedex_protocol::{EventKind, TelemetryEvent, TelemetrySource, encode_hex};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessSnapshotEntry {
    pub pid: u32,
    pub ppid: u32,
    pub image: String,
}

/// Tracks a root sandbox PID and all spawned descendant PIDs with stable GUIDs.
pub struct ProcessTreeTracker {
    root_pid: u32,
    known: HashMap<u32, String>,
}

impl ProcessTreeTracker {
    pub fn new(root_pid: u32, root_guid: String) -> Self {
        let mut known = HashMap::new();
        known.insert(root_pid, root_guid);
        Self { root_pid, known }
    }

    pub fn ingest_snapshot(&mut self, entries: &[ProcessSnapshotEntry]) -> Vec<TelemetryEvent> {
        let mut emitted = Vec::new();
        // Loop until fixed point in case child appears before parent in snapshot ordering.
        loop {
            let mut added_any = false;
            for entry in entries {
                if self.known.contains_key(&entry.pid) || entry.pid == 0 {
                    continue;
                }
                if let Some(parent_guid) = self.known.get(&entry.ppid).cloned() {
                    let guid = uuid::Uuid::new_v4().to_string();
                    self.known.insert(entry.pid, guid.clone());
                    let mut ev = TelemetryEvent::new_now(
                        EventKind::ProcessStart,
                        entry.image.clone(),
                        TelemetrySource::GuestAgent,
                    );
                    ev.process_guid = Some(guid);
                    ev.parent_process_guid = Some(parent_guid);
                    ev.pid = Some(entry.pid);
                    ev.ppid = Some(entry.ppid);
                    emitted.push(ev);
                    added_any = true;
                }
            }
            if !added_any {
                break;
            }
        }
        let _ = self.root_pid;
        emitted
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectedArtifact {
    pub file_name: String,
    pub guest_path: String,
    pub sha256: String,
    pub bytes: Vec<u8>,
}

/// Diffs watched directories to detect newly created or modified files without invasive kernel drivers.
pub struct DirectoryWriteTracker {
    dirs: Vec<PathBuf>,
    seen: HashMap<PathBuf, (u64, Option<SystemTime>)>,
}

impl DirectoryWriteTracker {
    pub fn new(dirs: Vec<PathBuf>) -> Self {
        let mut tracker = Self {
            dirs,
            seen: HashMap::new(),
        };
        tracker.seed();
        tracker
    }

    fn seed(&mut self) {
        for dir in self.dirs.clone() {
            Self::scan_dir(&dir, 2, &mut self.seen);
        }
    }

    #[allow(dead_code)]
    pub fn poll_changes(&mut self) -> Vec<TelemetryEvent> {
        self.poll_changes_with_artifacts(false, 0, 0).0
    }

    pub fn poll_changes_with_artifacts(
        &mut self,
        collect: bool,
        max_bytes: usize,
        remaining_budget: usize,
    ) -> (Vec<TelemetryEvent>, Vec<CollectedArtifact>) {
        const BURST_THRESHOLD: usize = 12;
        const RANSOM_EXT_THRESHOLD: usize = 5;
        const MAX_INDIVIDUAL_EVENTS: usize = 24;

        let mut current = HashMap::new();
        for dir in &self.dirs {
            Self::scan_dir(dir, 2, &mut current);
        }

        let mut changed: Vec<(&PathBuf, &(u64, Option<SystemTime>))> = current
            .iter()
            .filter(|(path, meta)| self.seen.get(*path) != Some(*meta))
            .collect();
        changed.sort_by(|a, b| a.0.cmp(b.0));

        let mut events = Vec::new();
        let mut artifacts = Vec::new();
        let mut ransom_ext_count = 0usize;
        let mut sample_paths = Vec::new();

        for (path, meta) in &changed {
            if is_ransomware_indicator_path(path) {
                ransom_ext_count += 1;
            }
            if sample_paths.len() < 4 {
                sample_paths.push(
                    path.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("file")
                        .to_string(),
                );
            }
            let (detail, artifact) = inspect_dropped_file(
                path,
                meta.0,
                collect && artifacts.len() < remaining_budget,
                max_bytes,
            );
            let is_high_value = detail.contains("[sha256=") || is_ransomware_indicator_path(path);
            if let Some(art) = artifact {
                artifacts.push(art);
            }
            if is_high_value || events.len() < MAX_INDIVIDUAL_EVENTS {
                events.push(TelemetryEvent::new_now(
                    EventKind::FileWrite,
                    detail,
                    TelemetrySource::GuestAgent,
                ));
            }
        }

        if changed.len() >= BURST_THRESHOLD || ransom_ext_count >= RANSOM_EXT_THRESHOLD {
            events.push(TelemetryEvent::new_now(
                EventKind::FileWrite,
                format!(
                    "ransomware-burst: {} rapid file writes (ransom_indicators={ransom_ext_count}; samples={})",
                    changed.len(),
                    sample_paths.join(", ")
                ),
                TelemetrySource::GuestAgent,
            ));
        }
        self.seen = current;
        (events, artifacts)
    }

    fn scan_dir(dir: &Path, depth: usize, out: &mut HashMap<PathBuf, (u64, Option<SystemTime>)>) {
        if depth == 0 || out.len() >= 4096 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten().take(512) {
            let path = entry.path();
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                Self::scan_dir(&path, depth - 1, out);
            } else {
                out.insert(path, (meta.len(), meta.modified().ok()));
            }
        }
    }
}

fn inspect_dropped_file(
    path: &Path,
    size_bytes: u64,
    collect_bytes: bool,
    max_collect_bytes: usize,
) -> (String, Option<CollectedArtifact>) {
    const HASH_EXTENSIONS: &[&str] = &[
        "exe", "dll", "sys", "ps1", "bat", "vbs", "js", "jse", "wsf", "hta", "lnk", "scr", "msi",
        "cmd", "cpl", "reg", "inf",
    ];
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if HASH_EXTENSIONS.contains(&ext.as_str())
        && size_bytes <= 16 * 1024 * 1024
        && let Ok(bytes) = std::fs::read(path)
    {
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let digest = encode_hex(&hasher.finalize());
        let detail = format!("{} [sha256={digest} size={}B]", path.display(), bytes.len());
        let artifact = if collect_bytes && !bytes.is_empty() && bytes.len() <= max_collect_bytes {
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("dropped.bin")
                .to_string();
            Some(CollectedArtifact {
                file_name,
                guest_path: path.display().to_string(),
                sha256: digest,
                bytes,
            })
        } else {
            None
        };
        return (detail, artifact);
    }
    (path.display().to_string(), None)
}

/// Diffs Windows Run / RunOnce persistence keys safely.
pub struct RegistryRunTracker {
    baseline: BTreeMap<String, String>,
}

impl RegistryRunTracker {
    pub fn new() -> Self {
        Self {
            baseline: read_run_persistence_values(),
        }
    }

    pub fn poll_changes(&mut self) -> Vec<TelemetryEvent> {
        let current = read_run_persistence_values();
        let mut events = Vec::new();
        for (key, val) in &current {
            if self.baseline.get(key) != Some(val) {
                events.push(TelemetryEvent::new_now(
                    EventKind::RegistryWrite,
                    format!("{key} = {val}"),
                    TelemetrySource::GuestAgent,
                ));
            }
        }
        self.baseline = current;
        events
    }
}

fn is_ransomware_indicator_path(path: &Path) -> bool {
    const RANSOM_EXTS: &[&str] = &[
        "locked", "enc", "crypted", "crypt", "ryk", "lockbit", "blackcat", "akira", "wncry",
        "wcry", "zepto", "cerber",
    ];
    if let Some(ext) = path.extension().and_then(|e| e.to_str())
        && RANSOM_EXTS.contains(&ext.to_ascii_lowercase().as_str())
    {
        return true;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    [
        "readme_decrypt",
        "decrypt_instructions",
        "how_to_decrypt",
        "restore_files",
    ]
    .iter()
    .any(|kw| name.contains(kw))
}

pub fn default_watch_dirs(staging_dir: &Path) -> Vec<PathBuf> {
    let mut set = HashSet::new();
    set.insert(staging_dir.to_path_buf());
    set.insert(std::env::temp_dir());
    for var in ["LOCALAPPDATA", "APPDATA", "PUBLIC"] {
        if let Ok(val) = std::env::var(var) {
            set.insert(PathBuf::from(val));
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        let user_startup = PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        if user_startup.is_dir() {
            set.insert(user_startup);
        }
    }
    if let Ok(program_data) = std::env::var("ProgramData") {
        let pd_path = PathBuf::from(&program_data);
        if pd_path.is_dir() {
            set.insert(pd_path);
        }
        let common_startup = PathBuf::from(program_data)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        if common_startup.is_dir() {
            set.insert(common_startup);
        }
    }
    for sys_dir in [
        r"C:\Windows\System32\Tasks",
        r"C:\Windows\System32\drivers\etc",
    ] {
        let p = PathBuf::from(sys_dir);
        if p.is_dir() {
            set.insert(p);
        }
    }
    if let Ok(userprofile) = std::env::var("USERPROFILE") {
        let home = PathBuf::from(userprofile);
        for user_canary in ["Desktop", "Downloads"] {
            let p = home.join(user_canary);
            if p.is_dir() {
                set.insert(p);
            }
        }
        let docs = home.join("Documents");
        for ps_dir in ["WindowsPowerShell", "PowerShell"] {
            let p = docs.join(ps_dir);
            if p.is_dir() {
                set.insert(p);
            }
        }
    }
    set.into_iter().collect()
}

pub fn decode_registry_value_bytes(val_type: u32, data: &[u8]) -> String {
    if val_type == 4 && data.len() >= 4 {
        return u32::from_le_bytes([data[0], data[1], data[2], data[3]]).to_string();
    }
    if val_type == 7 {
        let words: Vec<u16> = data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let mut parts = Vec::new();
        let mut start = 0usize;
        let mut double_null = false;
        for (idx, &w) in words.iter().enumerate() {
            if w == 0 {
                if idx > start {
                    parts.push(String::from_utf16_lossy(&words[start..idx]));
                    start = idx + 1;
                } else {
                    double_null = true;
                    break;
                }
            }
        }
        if !double_null && start < words.len() {
            parts.push(String::from_utf16_lossy(&words[start..]));
        }
        return parts.join(", ");
    }
    let words: Vec<u16> = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&w| w != 0)
        .collect();
    String::from_utf16_lossy(&words)
}

fn is_baseline_system_pipe(name_lower: &str) -> bool {
    const SYSTEM_PIPE_PREFIXES: &[&str] = &[
        "initshutdown",
        "lsass",
        "lsarpc",
        "samr",
        "wkssvc",
        "srvsvc",
        "atsvc",
        "epmapper",
        "spoolss",
        "winreg",
        "ntsvcs",
        "scerpc",
        "eventlog",
        "netlogon",
        "protected_storage",
        "winsock",
        "mojo.",
        "crashpad_",
        "pshost.",
        "msys-",
        "cygwin-",
    ];
    SYSTEM_PIPE_PREFIXES
        .iter()
        .any(|prefix| name_lower.starts_with(prefix))
}

#[cfg(windows)]
pub fn snapshot_named_pipes() -> BTreeSet<String> {
    let mut pipes = BTreeSet::new();
    if let Ok(entries) = std::fs::read_dir(r"\\.\pipe\") {
        for entry in entries.flatten().take(1024) {
            let name = entry.file_name().to_string_lossy().to_string();
            let lower = name.to_ascii_lowercase();
            if !name.is_empty() && !is_baseline_system_pipe(&lower) {
                pipes.insert(name);
            }
        }
    }
    pipes
}

#[cfg(not(windows))]
pub fn snapshot_named_pipes() -> BTreeSet<String> {
    BTreeSet::new()
}

/// Tracks newly created non-baseline Windows named pipes inside the guest VM.
pub struct NamedPipeTracker {
    known: BTreeSet<String>,
}

impl Default for NamedPipeTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl NamedPipeTracker {
    pub fn new() -> Self {
        Self {
            known: snapshot_named_pipes(),
        }
    }

    #[cfg(test)]
    pub fn from_baseline(baseline: BTreeSet<String>) -> Self {
        Self { known: baseline }
    }

    pub fn poll_changes(&mut self) -> Vec<TelemetryEvent> {
        let current = snapshot_named_pipes();
        self.diff_pipes(&current)
    }

    pub fn diff_pipes(&mut self, current: &BTreeSet<String>) -> Vec<TelemetryEvent> {
        const MAX_PIPE_EVENTS_PER_POLL: usize = 24;
        let mut events = Vec::new();
        for name in current {
            let lower = name.to_ascii_lowercase();
            if is_baseline_system_pipe(&lower) || !self.known.insert(name.clone()) {
                continue;
            }
            if events.len() < MAX_PIPE_EVENTS_PER_POLL {
                events.push(TelemetryEvent::new_now(
                    EventKind::FileWrite,
                    format!("named-pipe: \\\\.\\pipe\\{name}"),
                    TelemetrySource::GuestAgent,
                ));
            }
        }
        events
    }
}

/// Tracks newly observed non-loopback remote TCP endpoints inside the guest VM via IP Helper.
pub struct SocketTracker {
    known: BTreeSet<(u32, String, u16)>,
}

impl Default for SocketTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl SocketTracker {
    pub fn new() -> Self {
        Self {
            known: snapshot_tcp_endpoints().into_iter().collect(),
        }
    }

    #[cfg(test)]
    pub fn from_baseline(baseline: BTreeSet<(u32, String, u16)>) -> Self {
        Self { known: baseline }
    }

    pub fn poll_changes(&mut self) -> Vec<TelemetryEvent> {
        let current: BTreeSet<(u32, String, u16)> = snapshot_tcp_endpoints().into_iter().collect();
        self.diff_endpoints(&current)
    }

    pub fn diff_endpoints(
        &mut self,
        current: &BTreeSet<(u32, String, u16)>,
    ) -> Vec<TelemetryEvent> {
        const MAX_SOCKET_EVENTS_PER_POLL: usize = 32;
        let mut events = Vec::new();
        for entry in current {
            if !self.known.insert(entry.clone()) {
                continue;
            }
            if events.len() < MAX_SOCKET_EVENTS_PER_POLL {
                let (pid, ip, port) = entry;
                events.push(TelemetryEvent::new_now(
                    EventKind::NetworkConnection,
                    format!("raw-ip-socket: {ip}:{port} pid={pid}"),
                    TelemetrySource::GuestAgent,
                ));
            }
        }
        events
    }
}

/// Tracks newly registered Windows services under `HKLM\SYSTEM\CurrentControlSet\Services`.
pub struct ServiceTracker {
    known: BTreeSet<String>,
}

impl Default for ServiceTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceTracker {
    pub fn new() -> Self {
        Self {
            known: snapshot_service_names(),
        }
    }

    #[cfg(test)]
    pub fn from_baseline(baseline: BTreeSet<String>) -> Self {
        Self { known: baseline }
    }

    pub fn poll_changes(&mut self) -> Vec<TelemetryEvent> {
        let current = snapshot_service_names();
        self.diff_services(&current)
    }

    pub fn diff_services(&mut self, current: &BTreeSet<String>) -> Vec<TelemetryEvent> {
        const MAX_SERVICE_EVENTS_PER_POLL: usize = 24;
        let mut events = Vec::new();
        for name in current {
            if !self.known.insert(name.clone()) {
                continue;
            }
            if events.len() < MAX_SERVICE_EVENTS_PER_POLL {
                events.push(TelemetryEvent::new_now(
                    EventKind::RegistryWrite,
                    format!("service-create: {name}"),
                    TelemetrySource::GuestAgent,
                ));
            }
        }
        events
    }
}

fn default_tasks_dir() -> PathBuf {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    PathBuf::from(sys_root).join("System32").join("Tasks")
}

fn collect_relative_task_files(root: &Path) -> BTreeSet<String> {
    const MAX_TASK_FILES: usize = 4096;
    let mut out = BTreeSet::new();
    if !root.is_dir() {
        return out;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if out.len() >= MAX_TASK_FILES {
                return out;
            }
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file()
                && let Ok(rel) = path.strip_prefix(root)
            {
                let norm = rel.to_string_lossy().replace('\\', "/");
                if !norm.is_empty() {
                    out.insert(norm);
                }
            }
        }
    }
    out
}

/// Tracks newly written Windows Scheduled Task definitions under `%SystemRoot%\System32\Tasks`.
pub struct TaskTracker {
    root: PathBuf,
    known: BTreeSet<String>,
}

impl Default for TaskTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskTracker {
    pub fn new() -> Self {
        Self::from_dir(default_tasks_dir())
    }

    pub fn from_dir(root: PathBuf) -> Self {
        let known = collect_relative_task_files(&root);
        Self { root, known }
    }

    pub fn poll_changes(&mut self) -> Vec<TelemetryEvent> {
        let current = collect_relative_task_files(&self.root);
        self.diff_tasks(&current)
    }

    pub fn diff_tasks(&mut self, current: &BTreeSet<String>) -> Vec<TelemetryEvent> {
        const MAX_TASK_EVENTS_PER_POLL: usize = 24;
        let mut events = Vec::new();
        for rel_path in current {
            if !self.known.insert(rel_path.clone()) {
                continue;
            }
            if events.len() < MAX_TASK_EVENTS_PER_POLL {
                events.push(TelemetryEvent::new_now(
                    EventKind::RegistryWrite,
                    format!("task-create: {rel_path}"),
                    TelemetrySource::GuestAgent,
                ));
            }
        }
        events
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win32_impl {
    use super::ProcessSnapshotEntry;
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::Ipv4Addr;
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegEnumKeyExW,
        RegEnumValueW, RegOpenKeyExW,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
        PROCESS_TERMINATE, QueryFullProcessImageNameW,
    };
    use windows::core::PCWSTR;

    pub struct JobContainment {
        handle: HANDLE,
    }

    // SAFETY: Windows Job object handle is safe to move across Tokio tasks and close on drop.
    unsafe impl Send for JobContainment {}
    unsafe impl Sync for JobContainment {}

    impl JobContainment {
        pub fn attach_pid(pid: u32) -> Option<Self> {
            // SAFETY: Creates an anonymous job object with kill-on-close limits and assigns target PID.
            unsafe {
                let job = CreateJobObjectW(None, PCWSTR::null()).ok()?;
                if job.is_invalid() {
                    return None;
                }
                let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let set_ok = SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                if set_ok.is_err() {
                    let _ = CloseHandle(job);
                    return None;
                }

                let Ok(proc_handle) =
                    OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, false, pid)
                else {
                    let _ = CloseHandle(job);
                    return None;
                };
                let assign_res = AssignProcessToJobObject(job, proc_handle);
                let _ = CloseHandle(proc_handle);
                if assign_res.is_err() {
                    let _ = CloseHandle(job);
                    return None;
                }
                Some(Self { handle: job })
            }
        }

        pub fn terminate_tree(&self) {
            // SAFETY: Terminates all processes inside the sandbox job object atomically.
            unsafe {
                let _ = TerminateJobObject(self.handle, 1);
            }
        }
    }

    impl Drop for JobContainment {
        fn drop(&mut self) {
            // SAFETY: Closes owned Job object handle once.
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }

    pub fn snapshot_processes() -> Vec<ProcessSnapshotEntry> {
        let mut out = Vec::new();
        // SAFETY: Standard Toolhelp32 process enumeration with bounded iteration and closed handle.
        unsafe {
            let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
                return out;
            };
            if snap == INVALID_HANDLE_VALUE {
                return out;
            }
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if Process32FirstW(snap, &raw mut entry).is_ok() {
                loop {
                    let exe_len = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let fallback_name = String::from_utf16_lossy(&entry.szExeFile[..exe_len]);
                    let image = query_full_image_path(entry.th32ProcessID).unwrap_or(fallback_name);
                    out.push(ProcessSnapshotEntry {
                        pid: entry.th32ProcessID,
                        ppid: entry.th32ParentProcessID,
                        image,
                    });
                    if Process32NextW(snap, &raw mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
        out
    }

    fn query_full_image_path(pid: u32) -> Option<String> {
        // SAFETY: Queries full image path for a PID with read-only limited information access.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let mut buf = [0u16; 512];
            let mut size = buf.len() as u32;
            let res = QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_FORMAT(0),
                windows::core::PWSTR(buf.as_mut_ptr()),
                &raw mut size,
            );
            let _ = CloseHandle(handle);
            res.ok()?;
            Some(String::from_utf16_lossy(&buf[..size as usize]))
        }
    }

    pub fn read_run_persistence_values() -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for subkey in [
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnceEx",
        ] {
            read_registry_values(HKEY_CURRENT_USER, "HKCU", subkey, None, &mut out);
        }
        read_registry_values(
            HKEY_CURRENT_USER,
            "HKCU",
            r"Environment",
            Some(&["userinitmprlogonscript"]),
            &mut out,
        );
        for uac_subkey in [
            r"Software\Classes\ms-settings\Shell\Open\command",
            r"Software\Classes\mscfile\Shell\Open\command",
        ] {
            read_registry_values(HKEY_CURRENT_USER, "HKCU", uac_subkey, None, &mut out);
        }
        for subkey in [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        ] {
            read_registry_values(HKEY_LOCAL_MACHINE, "HKLM", subkey, None, &mut out);
        }
        read_registry_values(
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
            Some(&["userinit", "shell"]),
            &mut out,
        );
        read_registry_values(
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
            Some(&["appinit_dlls", "loadappinit_dlls"]),
            &mut out,
        );
        read_registry_values(
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SYSTEM\CurrentControlSet\Control\Lsa",
            Some(&[
                "authentication packages",
                "notification packages",
                "security packages",
            ]),
            &mut out,
        );
        read_subkey_filtered_values(
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
            &["debugger"],
            &mut out,
        );
        read_subkey_filtered_values(
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Active Setup\Installed Components",
            &["stubpath"],
            &mut out,
        );
        read_subkey_filtered_values(
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SYSTEM\CurrentControlSet\Services",
            &["imagepath"],
            &mut out,
        );
        read_subkey_filtered_values(
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SYSTEM\CurrentControlSet\Control\Print\Monitors",
            &["driver"],
            &mut out,
        );
        read_subkey_filtered_values(
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit",
            &["monitorprocess"],
            &mut out,
        );
        read_registry_values(
            HKEY_CURRENT_USER,
            "HKCU",
            r"Software\Microsoft\Command Processor",
            Some(&["autorun"]),
            &mut out,
        );
        read_registry_values(
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Command Processor",
            Some(&["autorun"]),
            &mut out,
        );
        read_registry_values(
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility",
            Some(&["configuration"]),
            &mut out,
        );
        read_registry_values(
            HKEY_CURRENT_USER,
            "HKCU",
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            Some(&["proxyenable", "proxyserver", "autoconfigurl"]),
            &mut out,
        );
        read_registry_values(
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SYSTEM\CurrentControlSet\Control\Terminal Server",
            Some(&["fdenytsconnections"]),
            &mut out,
        );
        read_com_clsid_inproc_values(&mut out);
        out
    }

    fn read_com_clsid_inproc_values(out: &mut BTreeMap<String, String>) {
        let base = r"Software\Classes\CLSID";
        let wide_base: Vec<u16> = base.encode_utf16().chain(std::iter::once(0)).collect();
        let mut clsids = Vec::new();
        // SAFETY: Enumerates HKCU CLSID subkeys read-only (capped at 512 entries).
        unsafe {
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(wide_base.as_ptr()),
                0,
                KEY_READ,
                &raw mut hkey,
            )
            .is_err()
            {
                return;
            }
            for idx in 0..512u32 {
                let mut sub_buf = [0u16; 256];
                let mut sub_len = sub_buf.len() as u32;
                let res = RegEnumKeyExW(
                    hkey,
                    idx,
                    windows::core::PWSTR(sub_buf.as_mut_ptr()),
                    &raw mut sub_len,
                    None,
                    windows::core::PWSTR::null(),
                    None,
                    None,
                );
                if res.is_err() {
                    break;
                }
                clsids.push(String::from_utf16_lossy(&sub_buf[..sub_len as usize]));
            }
            let _ = RegCloseKey(hkey);
        }
        for clsid in clsids {
            for srv in ["InprocServer32", "LocalServer32"] {
                read_registry_values(
                    HKEY_CURRENT_USER,
                    "HKCU",
                    &format!(r"{base}\{clsid}\{srv}"),
                    Some(&[""]),
                    out,
                );
            }
        }
    }

    fn read_registry_values(
        root: HKEY,
        root_label: &str,
        subkey: &str,
        filter_names: Option<&[&str]>,
        out: &mut BTreeMap<String, String>,
    ) {
        let wide_subkey: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: Opens persistence registry key read-only and enumerates up to 256 values.
        unsafe {
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(
                root,
                PCWSTR(wide_subkey.as_ptr()),
                0,
                KEY_READ,
                &raw mut hkey,
            )
            .is_err()
            {
                return;
            }
            for idx in 0..256u32 {
                let mut name_buf = [0u16; 256];
                let mut name_len = name_buf.len() as u32;
                let mut val_type: u32 = 0;
                let mut data_buf = [0u8; 2048];
                let mut data_len = data_buf.len() as u32;
                let res = RegEnumValueW(
                    hkey,
                    idx,
                    windows::core::PWSTR(name_buf.as_mut_ptr()),
                    &raw mut name_len,
                    None,
                    Some(&raw mut val_type),
                    Some(data_buf.as_mut_ptr()),
                    Some(&raw mut data_len),
                );
                if res.is_err() {
                    break;
                }
                let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                if let Some(allowed) = filter_names {
                    let lower_name = name.to_ascii_lowercase();
                    if !allowed.iter().any(|&a| lower_name == a) {
                        continue;
                    }
                }
                let value =
                    super::decode_registry_value_bytes(val_type, &data_buf[..data_len as usize]);
                let display_name = if name.is_empty() {
                    "(default)"
                } else {
                    name.as_str()
                };
                out.insert(format!(r"{root_label}\{subkey}\{display_name}"), value);
            }
            let _ = RegCloseKey(hkey);
        }
    }

    fn read_subkey_filtered_values(
        root: HKEY,
        root_label: &str,
        base: &str,
        allowed_names: &[&str],
        out: &mut BTreeMap<String, String>,
    ) {
        let wide_base: Vec<u16> = base.encode_utf16().chain(std::iter::once(0)).collect();
        let mut subkeys = Vec::new();
        // SAFETY: Enumerates persistence subkeys read-only (capped at 2048 entries).
        unsafe {
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(root, PCWSTR(wide_base.as_ptr()), 0, KEY_READ, &raw mut hkey).is_err()
            {
                return;
            }
            for idx in 0..2048u32 {
                let mut sub_buf = [0u16; 256];
                let mut sub_len = sub_buf.len() as u32;
                let res = RegEnumKeyExW(
                    hkey,
                    idx,
                    windows::core::PWSTR(sub_buf.as_mut_ptr()),
                    &raw mut sub_len,
                    None,
                    windows::core::PWSTR::null(),
                    None,
                    None,
                );
                if res.is_err() {
                    break;
                }
                subkeys.push(String::from_utf16_lossy(&sub_buf[..sub_len as usize]));
            }
            let _ = RegCloseKey(hkey);
        }
        for sub in subkeys {
            read_registry_values(
                root,
                root_label,
                &format!(r"{base}\{sub}"),
                Some(allowed_names),
                out,
            );
        }
    }

    pub fn snapshot_service_names() -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        let wide_base: Vec<u16> = r"SYSTEM\CurrentControlSet\Services"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: Read-only enumeration of HKLM service subkey names bounded to 2,048 entries.
        unsafe {
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(wide_base.as_ptr()),
                0,
                KEY_READ,
                &raw mut hkey,
            )
            .is_err()
            {
                return names;
            }
            for idx in 0..2048u32 {
                let mut sub_buf = [0u16; 256];
                let mut sub_len = sub_buf.len() as u32;
                let res = RegEnumKeyExW(
                    hkey,
                    idx,
                    windows::core::PWSTR(sub_buf.as_mut_ptr()),
                    &raw mut sub_len,
                    None,
                    windows::core::PWSTR::null(),
                    None,
                    None,
                );
                if res.is_err() {
                    break;
                }
                let name = String::from_utf16_lossy(&sub_buf[..sub_len as usize])
                    .trim()
                    .to_string();
                if !name.is_empty() {
                    names.insert(name);
                }
            }
            let _ = RegCloseKey(hkey);
        }
        names
    }

    pub fn snapshot_tcp_endpoints() -> Vec<(u32, String, u16)> {
        let mut out = Vec::new();
        let mut size: u32 = 0;
        // AF_INET = 2
        const AF_INET_FAMILY: u32 = 2;
        // SAFETY: Two-step Win32 GetExtendedTcpTable size query + bounded read inside aligned buffer.
        unsafe {
            let first = GetExtendedTcpTable(
                None,
                &raw mut size,
                false,
                AF_INET_FAMILY,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if first != ERROR_INSUFFICIENT_BUFFER.0 || size < std::mem::size_of::<u32>() as u32 {
                return out;
            }
            let capped_bytes = (size as usize).min(1024 * 1024);
            let word_len = capped_bytes.div_ceil(std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>());
            let mut buf = vec![MIB_TCPTABLE_OWNER_PID::default(); word_len.max(1)];
            let mut buf_size = (buf.len() * std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>()) as u32;
            let rc = GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                &raw mut buf_size,
                false,
                AF_INET_FAMILY,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc != 0 {
                return out;
            }
            let table_ptr = buf.as_ptr();
            let count = (*table_ptr).dwNumEntries as usize;
            let header_bytes = std::mem::size_of::<u32>();
            let row_bytes = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
            let max_rows = (buf_size as usize).saturating_sub(header_bytes) / row_bytes;
            let rows_ptr = (&raw const (*table_ptr).table).cast::<MIB_TCPROW_OWNER_PID>();
            let rows = std::slice::from_raw_parts(rows_ptr, count.min(max_rows).min(2048));
            for row in rows {
                let ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                let port = u16::from_be(row.dwRemotePort as u16);
                if ip.is_unspecified() || ip.is_loopback() || port == 0 {
                    continue;
                }
                out.push((row.dwOwningPid, ip.to_string(), port));
            }
        }
        out
    }
}

#[cfg(not(windows))]
mod win32_impl {
    use super::ProcessSnapshotEntry;
    use std::collections::{BTreeMap, BTreeSet};

    pub struct JobContainment;
    impl JobContainment {
        pub fn attach_pid(_pid: u32) -> Option<Self> {
            None
        }
        pub fn terminate_tree(&self) {}
    }

    pub fn snapshot_processes() -> Vec<ProcessSnapshotEntry> {
        Vec::new()
    }

    pub fn read_run_persistence_values() -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    pub fn snapshot_service_names() -> BTreeSet<String> {
        BTreeSet::new()
    }

    pub fn snapshot_tcp_endpoints() -> Vec<(u32, String, u16)> {
        Vec::new()
    }
}

pub use win32_impl::{
    JobContainment, read_run_persistence_values, snapshot_processes, snapshot_service_names,
    snapshot_tcp_endpoints,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_tree_tracker_links_nested_descendants() {
        let mut tracker = ProcessTreeTracker::new(100, "root-guid".into());
        let snapshot = vec![
            ProcessSnapshotEntry {
                pid: 201,
                ppid: 200,
                image: "cmd.exe".into(),
            },
            ProcessSnapshotEntry {
                pid: 200,
                ppid: 100,
                image: "powershell.exe".into(),
            },
            ProcessSnapshotEntry {
                pid: 999,
                ppid: 4,
                image: "unrelated.exe".into(),
            },
        ];

        let events = tracker.ingest_snapshot(&snapshot);
        assert_eq!(events.len(), 2);
        let ps = events.iter().find(|e| e.pid == Some(200)).unwrap();
        let cmd = events.iter().find(|e| e.pid == Some(201)).unwrap();
        assert_eq!(ps.parent_process_guid.as_deref(), Some("root-guid"));
        assert_eq!(cmd.parent_process_guid, ps.process_guid);
    }

    #[test]
    fn directory_tracker_detects_new_file() {
        let tmp = tempfile::tempdir().unwrap();
        let mut tracker = DirectoryWriteTracker::new(vec![tmp.path().to_path_buf()]);
        assert!(tracker.poll_changes().is_empty());

        let dropped = tmp.path().join("dropped.bin");
        std::fs::write(&dropped, b"payload").unwrap();
        let changes = tracker.poll_changes();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].kind, EventKind::FileWrite);
    }

    #[test]
    fn directory_tracker_hashes_dropped_scripts_and_executables() {
        let tmp = tempfile::tempdir().unwrap();
        let mut tracker = DirectoryWriteTracker::new(vec![tmp.path().to_path_buf()]);

        let script = tmp.path().join("stage2.ps1");
        std::fs::write(&script, b"Write-Host 'test'").unwrap();
        let shortcut = tmp.path().join("update.lnk");
        std::fs::write(&shortcut, b"LNKDATA").unwrap();
        let hta = tmp.path().join("drop.hta");
        std::fs::write(&hta, b"<script>close()</script>").unwrap();
        let drv = tmp.path().join("byovd.sys");
        std::fs::write(&drv, b"MZSYSDRIVER").unwrap();

        let changes = tracker.poll_changes();
        assert_eq!(changes.len(), 4);
        for ev in &changes {
            assert!(
                ev.detail.contains("[sha256="),
                "expected sha256 tag in detail: {}",
                ev.detail
            );
        }
        let ps1 = changes
            .iter()
            .find(|e| e.detail.contains("stage2.ps1"))
            .unwrap();
        assert!(ps1.detail.contains("size=17B]"));
    }

    #[test]
    fn decodes_registry_dword_sz_and_multi_sz_values() {
        let dword = 1u32.to_le_bytes();
        assert_eq!(decode_registry_value_bytes(4, &dword), "1");

        let sz: Vec<u8> = "cmd.exe\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(decode_registry_value_bytes(1, &sz), "cmd.exe");

        let multi: Vec<u8> = "kerberos\0msv1_0\0evilssp\0\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(
            decode_registry_value_bytes(7, &multi),
            "kerberos, msv1_0, evilssp"
        );
    }

    #[test]
    fn directory_tracker_emits_ransomware_burst_and_caps_ordinary_noise() {
        let tmp = tempfile::tempdir().unwrap();
        let mut tracker = DirectoryWriteTracker::new(vec![tmp.path().to_path_buf()]);
        for i in 0..30 {
            let ext = if i < 6 { "locked" } else { "txt" };
            std::fs::write(tmp.path().join(format!("doc_{i:02}.{ext}")), b"enc").unwrap();
        }
        let changes = tracker.poll_changes();
        let burst = changes
            .iter()
            .find(|e| e.detail.contains("ransomware-burst:"))
            .expect("expected ransomware-burst telemetry event");
        assert!(burst.detail.contains("30 rapid file writes"));
        assert!(burst.detail.contains("ransom_indicators=6"));
        // 24 ordinary + 1 summary = 25 max events even when 30 files changed.
        assert!(changes.len() <= 25);
    }

    #[cfg(windows)]
    #[test]
    fn windows_read_only_snapshots_do_not_panic() {
        let procs = snapshot_processes();
        assert!(!procs.is_empty());
        let _run_keys = read_run_persistence_values();
        let _pipes = snapshot_named_pipes();
    }

    #[test]
    fn named_pipe_tracker_emits_new_custom_pipes_only_once() {
        let mut baseline = BTreeSet::new();
        baseline.insert("existing_pipe".to_string());
        let mut tracker = NamedPipeTracker::from_baseline(baseline);

        let mut next = BTreeSet::new();
        next.insert("existing_pipe".to_string());
        next.insert("lsass".to_string());
        next.insert("kdx_beacon_ipc".to_string());

        let first = tracker.diff_pipes(&next);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].detail, "named-pipe: \\\\.\\pipe\\kdx_beacon_ipc");

        // Second poll with unchanged pipe set emits nothing new.
        assert!(tracker.diff_pipes(&next).is_empty());
    }

    #[test]
    fn socket_and_service_trackers_emit_new_entries_once() {
        let mut sock_base = BTreeSet::new();
        sock_base.insert((100, "192.0.2.1".to_string(), 80));
        let mut sock_tracker = SocketTracker::from_baseline(sock_base.clone());

        let mut sock_next = sock_base;
        sock_next.insert((4242, "203.0.113.50".to_string(), 4444));
        let sock_evs = sock_tracker.diff_endpoints(&sock_next);
        assert_eq!(sock_evs.len(), 1);
        assert_eq!(sock_evs[0].kind, EventKind::NetworkConnection);
        assert_eq!(
            sock_evs[0].detail,
            "raw-ip-socket: 203.0.113.50:4444 pid=4242"
        );
        assert!(sock_tracker.diff_endpoints(&sock_next).is_empty());

        let svc_base = BTreeSet::from(["RpcSs".to_string()]);
        let mut svc_tracker = ServiceTracker::from_baseline(svc_base.clone());
        let mut svc_next = svc_base;
        svc_next.insert("EvilDropSvc".to_string());
        let svc_evs = svc_tracker.diff_services(&svc_next);
        assert_eq!(svc_evs.len(), 1);
        assert_eq!(svc_evs[0].kind, EventKind::RegistryWrite);
        assert_eq!(svc_evs[0].detail, "service-create: EvilDropSvc");
        assert!(svc_tracker.diff_services(&svc_next).is_empty());
    }

    #[test]
    fn task_tracker_emits_new_scheduled_task_files_only_once() {
        let tmp = tempfile::tempdir().unwrap();
        let ms_dir = tmp.path().join("Microsoft");
        std::fs::create_dir_all(&ms_dir).unwrap();
        std::fs::write(ms_dir.join("ExistingTask"), b"<Task/>").unwrap();

        let mut tracker = TaskTracker::from_dir(tmp.path().to_path_buf());
        assert!(tracker.poll_changes().is_empty());

        let custom_dir = tmp.path().join("KineDex");
        std::fs::create_dir_all(&custom_dir).unwrap();
        std::fs::write(custom_dir.join("PersistJob"), b"<Task/>").unwrap();

        let first = tracker.poll_changes();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].kind, EventKind::RegistryWrite);
        assert_eq!(first[0].detail, "task-create: KineDex/PersistJob");

        assert!(tracker.poll_changes().is_empty());
    }
}
