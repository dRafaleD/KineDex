#![forbid(unsafe_code)]

pub mod rules;

use kinedex_protocol::{EventKind, TelemetryEvent};
use serde::{Deserialize, Serialize};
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
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StaticIndicators {
    pub suspicious_apis: Vec<String>,
    pub urls: Vec<String>,
    pub notable_strings: Vec<String>,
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

/// Extract printable ASCII and UTF-16LE strings (bounded) and match suspicious Win32 APIs & URLs.
pub fn extract_static_indicators(bytes: &[u8]) -> StaticIndicators {
    let slice = &bytes[..bytes.len().min(4 * 1024 * 1024)];
    let mut all_strings = BTreeSet::new();

    // Printable ASCII sequences >= 5 chars
    let mut cur = Vec::new();
    for &b in slice {
        if (0x20..=0x7e).contains(&b) {
            if cur.len() < 256 {
                cur.push(b);
            }
        } else {
            if cur.len() >= 5
                && let Ok(s) = std::str::from_utf8(&cur)
            {
                all_strings.insert(s.to_string());
                if all_strings.len() >= 1500 {
                    break;
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= 5
        && all_strings.len() < 1500
        && let Ok(s) = std::str::from_utf8(&cur)
    {
        all_strings.insert(s.to_string());
    }

    // Printable UTF-16LE sequences >= 5 chars at both even and odd alignments.
    for start_offset in [0usize, 1usize] {
        if let Some(aligned) = slice.get(start_offset..) {
            let mut u16_cur = Vec::new();
            for pair in aligned.as_chunks::<2>().0 {
                if (0x20..=0x7e).contains(&pair[0]) && pair[1] == 0 {
                    if u16_cur.len() < 256 {
                        u16_cur.push(pair[0]);
                    }
                } else {
                    if u16_cur.len() >= 5
                        && let Ok(s) = std::str::from_utf8(&u16_cur)
                    {
                        all_strings.insert(s.to_string());
                        if all_strings.len() >= 2500 {
                            break;
                        }
                    }
                    u16_cur.clear();
                }
            }
            if u16_cur.len() >= 5
                && all_strings.len() < 2500
                && let Ok(s) = std::str::from_utf8(&u16_cur)
            {
                all_strings.insert(s.to_string());
            }
        }
    }

    let mut suspicious_apis = BTreeSet::new();
    let mut urls = BTreeSet::new();
    let mut notable_strings = Vec::new();

    for s in &all_strings {
        for &api in SUSPICIOUS_API_KEYWORDS {
            if s.contains(api) {
                suspicious_apis.insert(api.to_string());
            }
        }
        let lower = s.to_ascii_lowercase();
        if (lower.contains("http://") || lower.contains("https://")) && urls.len() < 64 {
            urls.insert(s.clone());
        }
        if notable_strings.len() < 200 {
            notable_strings.push(s.clone());
        }
    }

    StaticIndicators {
        suspicious_apis: suspicious_apis.into_iter().collect(),
        urls: urls.into_iter().collect(),
        notable_strings,
    }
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

/// Pure safe bounds-checked Windows PE header/section inspector (never executes bytes).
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
    let subsystem_offset = match read_u16_le(bytes, opt_off) {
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

    let Some(sec_table_off) = opt_off.checked_add(opt_size) else {
        return non_pe;
    };

    // Cap section iteration to avoid malformed header amplification.
    let capped_sections = num_sections.min(96);
    let mut sections = Vec::with_capacity(capped_sections);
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
        let raw_size = read_u32_le(bytes, off + 16).unwrap_or(0);
        let raw_ptr = read_u32_le(bytes, off + 20).unwrap_or(0) as usize;
        let sec_chars = read_u32_le(bytes, off + 36).unwrap_or(0);

        let sec_entropy = if raw_size > 0 && raw_ptr < bytes.len() {
            let end = raw_ptr.saturating_add(raw_size as usize).min(bytes.len());
            shannon_entropy(&bytes[raw_ptr..end])
        } else {
            0.0
        };

        sections.push(PeSectionInfo {
            name,
            virtual_size,
            raw_size,
            entropy: sec_entropy,
            executable: (sec_chars & 0x2000_0000) != 0,
            writable: (sec_chars & 0x8000_0000) != 0,
        });
    }

    let rwx_or_high_entropy =
        file_entropy >= 7.2 || sections.iter().any(|s| s.executable && s.entropy >= 7.2);

    PeMetadata {
        is_pe: true,
        arch,
        is_dll,
        subsystem,
        file_entropy,
        high_entropy_packed_hint: rwx_or_high_entropy,
        sections,
    }
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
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

    let mut domains = BTreeSet::new();
    let mut network_endpoints = BTreeSet::new();
    let mut dropped_files = BTreeSet::new();
    let mut registry_keys = BTreeSet::new();
    let mut commands = BTreeSet::new();

    for ev in events {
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
            }
        }
    }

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

    let extra_rules_dir = Path::new("rules");
    let loaded_rules = rules::load_rules(extra_rules_dir.is_dir().then_some(extra_rules_dir));
    findings.extend(rules::evaluate_dynamic_rules(&loaded_rules, events));

    let raw_score: u16 = findings.iter().map(|f| f.severity.weight() as u16).sum();
    let risk_score = raw_score.min(100) as u8;
    let verdict = match risk_score {
        70..=100 => "Yüksek Riskli / Şüpheli Davranış",
        35..=69 => "Orta Riskli / İncelenmeli",
        1..=34 => "Düşük Riskli Sinyal",
        _ => "Belirgin Kötücül Sinyal Yok",
    }
    .to_string();

    AnalysisReport {
        case_id: case_id.to_string(),
        sample_sha256: sample_sha256.to_string(),
        sample_size_bytes: sample_bytes.len(),
        risk_score,
        verdict,
        static_pe,
        findings,
        iocs: ExtractedIocs {
            domains: domains.into_iter().collect(),
            network_endpoints: network_endpoints.into_iter().collect(),
            dropped_files: dropped_files.into_iter().collect(),
            registry_keys: registry_keys.into_iter().collect(),
            commands: commands.into_iter().collect(),
        },
        total_events: events.len(),
    }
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
        Some(pe) if pe.is_pe => format!(
            "PE {} | {} | Entropy: {:.2} | Sections: {}",
            escape_html(&pe.arch),
            escape_html(&pe.subsystem),
            pe.file_entropy,
            pe.sections.len()
        ),
        Some(pe) => format!("Non-PE | Entropy: {:.2}", pe.file_entropy),
        None => "N/A".to_string(),
    };

    // SVG semicircle arc length = PI * 80 = 251.3
    let dash = ((report.risk_score.min(100) as f64) / 100.0) * 251.3;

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
  .btn.active, .btn:hover {{ background:#1b3324; }}
  table {{ width:100%; border-collapse:collapse; margin-top:8px; }}
  th, td {{ border-bottom:1px solid var(--line); padding:8px; text-align:left; font-size:12.5px; }}
  code {{ font-family:Consolas, monospace; color:#9effbb; word-break:break-all; }}
  ul {{ margin:8px 0 0 18px; padding:0; }}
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
    </div>
  </div>
  <h2>Bulgular ve MITRE ATT&amp;CK ({finding_count})</h2>
  {findings_html}
  <h2>Process Ağacı</h2>
  <div class="card"><ul>{proc_items}</ul></div>
  <h2>IOC Özeti</h2>
  {ioc_sections}
  <h2>Telemetri Zaman Çizelgesi ({total_events})</h2>
  <div class="row" style="margin-bottom:8px">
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
        findings_html = findings_html,
        proc_items = proc_items,
        ioc_sections = ioc_sections,
        total_events = events.len(),
        rows_html = rows_html,
    )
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
}
