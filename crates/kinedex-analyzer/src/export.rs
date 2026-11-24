#![forbid(unsafe_code)]

use crate::AnalysisReport;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Defang URL schemes (`http`/`https`) and `.` separators so IOCs cannot be clicked accidentally.
pub fn defang_indicator(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let bytes = trimmed.as_bytes();
    let mut scheme_fixed = String::with_capacity(trimmed.len() + 8);
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 8 <= bytes.len() && bytes[i..i + 8].eq_ignore_ascii_case(b"https://") {
            scheme_fixed.push_str("hxxps://");
            i += 8;
        } else if i + 7 <= bytes.len() && bytes[i..i + 7].eq_ignore_ascii_case(b"http://") {
            scheme_fixed.push_str("hxxp://");
            i += 7;
        } else if let Some(ch) = trimmed[i..].chars().next() {
            scheme_fixed.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    let s_bytes = scheme_fixed.as_bytes();
    let mut out = String::with_capacity(scheme_fixed.len() + 12);
    let mut idx = 0usize;
    while idx < s_bytes.len() {
        if s_bytes[idx] == b'.' {
            let already_bracketed = idx > 0
                && idx + 1 < s_bytes.len()
                && s_bytes[idx - 1] == b'['
                && s_bytes[idx + 1] == b']';
            if already_bracketed {
                out.push('.');
            } else {
                out.push_str("[.]");
            }
            idx += 1;
        } else if let Some(ch) = scheme_fixed[idx..].chars().next() {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Defang only URL/domain patterns inside a command line while keeping Windows file paths readable.
fn defang_urls_in_text(raw: &str) -> String {
    raw.split(' ')
        .map(|tok| {
            let lower = tok.to_ascii_lowercase();
            if lower.contains("http://") || lower.contains("https://") {
                defang_indicator(tok)
            } else {
                tok.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Render SOC-friendly plain text with safely defanged network indicators.
pub fn render_defanged_iocs(report: &AnalysisReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# KineDex Defanged IOC Report");
    let _ = writeln!(out, "Case ID    : {}", report.case_id);
    let _ = writeln!(out, "SHA-256    : {}", report.sample_sha256);
    let _ = writeln!(
        out,
        "Risk Score : {}/100 ({})",
        report.risk_score, report.verdict
    );
    if let Some(corr) = &report.suite_correlation {
        let _ = writeln!(
            out,
            "Suite Score: {}/100 ({}) | AsphDex={:?} | Banshee IOC={}",
            corr.combined_score, corr.combined_verdict, corr.asphdex_score, corr.banshee_ioc_count
        );
    }

    let push_section = |buf: &mut String, heading: &str, items: &[String], defang_all: bool| {
        let _ = writeln!(buf, "\n[{heading} ({})]", items.len());
        if items.is_empty() {
            let _ = writeln!(buf, "(yok)");
        } else {
            for item in items {
                let val = if defang_all {
                    defang_indicator(item)
                } else {
                    defang_urls_in_text(item)
                };
                let _ = writeln!(buf, "{val}");
            }
        }
    };

    push_section(&mut out, "Domains / DNS", &report.iocs.domains, true);
    push_section(
        &mut out,
        "Network Endpoints",
        &report.iocs.network_endpoints,
        true,
    );
    push_section(&mut out, "Dropped Files", &report.iocs.dropped_files, false);
    push_section(&mut out, "Registry Keys", &report.iocs.registry_keys, false);
    push_section(&mut out, "Commands", &report.iocs.commands, false);
    out
}

/// Render a GitHub/SOC ticket-ready Markdown analysis summary.
pub fn render_markdown_summary(report: &AnalysisReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# KineDex Analiz Özeti — `{}`\n", report.case_id);
    let _ = writeln!(out, "- **SHA-256:** `{}`", report.sample_sha256);
    let _ = writeln!(out, "- **Boyut:** {} bayt", report.sample_size_bytes);
    let _ = writeln!(
        out,
        "- **Dinamik Risk Skoru:** `{}/100` — {}",
        report.risk_score, report.verdict
    );
    if let Some(corr) = &report.suite_correlation {
        let _ = writeln!(
            out,
            "- **Birleşik Dex Suite Skoru:** `{}/100` ({}) · AsphDex=`{:?}` · Banshee IOC=`{}`",
            corr.combined_score, corr.combined_verdict, corr.asphdex_score, corr.banshee_ioc_count
        );
    }
    if let Some(pe) = &report.static_pe {
        let total_fns: usize = pe.imports.iter().map(|d| d.functions.len()).sum();
        let _ = writeln!(
            out,
            "- **Statik PE:** is_pe=`{}`, arch=`{}`, entropy=`{:.2}`, imports=`{} DLL / {} fn`",
            pe.is_pe,
            pe.arch,
            pe.file_entropy,
            pe.imports.len(),
            total_fns
        );
    }

    let _ = writeln!(
        out,
        "\n## MITRE ATT&CK Bulguları ({})\n",
        report.findings.len()
    );
    if report.findings.is_empty() {
        let _ = writeln!(out, "_Davranışsal kural tetiklenmedi._");
    } else {
        let _ = writeln!(out, "| Şiddet | Kural | MITRE ATT&CK | Başlık |");
        let _ = writeln!(out, "|---|---|---|---|");
        for f in &report.findings {
            let _ = writeln!(
                out,
                "| {} | `{}` | {} | {} |",
                f.severity.label(),
                f.rule_id,
                f.mitre_technique,
                f.title
            );
        }
    }

    let _ = writeln!(out, "\n## Defanged IOC Özeti");
    for (label, items, defang_all) in [
        ("Domainler", &report.iocs.domains, true),
        ("Ağ Bağlantıları", &report.iocs.network_endpoints, true),
        ("Bırakılan Dosyalar", &report.iocs.dropped_files, false),
        ("Registry Anahtarları", &report.iocs.registry_keys, false),
        ("Çalıştırılan Komutlar", &report.iocs.commands, false),
    ] {
        let _ = writeln!(out, "\n### {label} ({})", items.len());
        if items.is_empty() {
            let _ = writeln!(out, "- _(yok)_");
        } else {
            for item in items {
                let text = if defang_all {
                    defang_indicator(item)
                } else {
                    defang_urls_in_text(item)
                };
                let _ = writeln!(out, "- `{text}`");
            }
        }
    }
    out
}

/// Export findings and indicators as a valid STIX 2.1 JSON bundle.
pub fn render_stix_bundle(report: &AnalysisReport) -> String {
    let now = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "2026-11-24T00:00:00Z".to_string());

    let malware_id = deterministic_stix_id("malware", &format!("malware|{}", report.sample_sha256));
    let mut objects: Vec<Value> = Vec::new();

    objects.push(json!({
        "type": "malware",
        "spec_version": "2.1",
        "id": malware_id,
        "created": now,
        "modified": now,
        "name": report.case_id,
        "description": format!(
            "KineDex analyzed Windows sample (sha256={}, risk={}/100, verdict={})",
            report.sample_sha256, report.risk_score, report.verdict
        ),
        "is_family": false,
        "malware_types": ["unknown"]
    }));

    // SHA-256 file indicator
    let hash_ind_id =
        deterministic_stix_id("indicator", &format!("sha256|{}", report.sample_sha256));
    let sha_escaped = escape_stix_value(&report.sample_sha256);
    objects.push(json!({
        "type": "indicator",
        "spec_version": "2.1",
        "id": hash_ind_id,
        "created": now,
        "modified": now,
        "name": format!("Sample SHA-256 ({})", report.case_id),
        "pattern": format!("[file:hashes.'SHA-256' = '{sha_escaped}']"),
        "pattern_type": "stix",
        "valid_from": now,
        "indicator_types": ["malicious-activity"]
    }));
    objects.push(stix_relationship(
        &hash_ind_id,
        &malware_id,
        "indicates",
        &now,
    ));

    // Domain indicators
    for domain in &report.iocs.domains {
        let ind_id = deterministic_stix_id("indicator", &format!("domain|{domain}"));
        let dom_esc = escape_stix_value(domain);
        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": now,
            "modified": now,
            "name": format!("DNS Query: {domain}"),
            "pattern": format!("[domain-name:value = '{dom_esc}']"),
            "pattern_type": "stix",
            "valid_from": now,
            "indicator_types": ["malicious-activity"]
        }));
        objects.push(stix_relationship(&ind_id, &malware_id, "indicates", &now));
    }

    // Network endpoint indicators
    for ep in &report.iocs.network_endpoints {
        let host = ep.split(':').next().unwrap_or(ep.as_str()).trim();
        if host.is_empty() {
            continue;
        }
        let ind_id = deterministic_stix_id("indicator", &format!("endpoint|{ep}"));
        let host_esc = escape_stix_value(host);
        let pattern = if host.parse::<std::net::Ipv4Addr>().is_ok() {
            format!("[ipv4-addr:value = '{host_esc}']")
        } else {
            format!("[domain-name:value = '{host_esc}']")
        };
        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": now,
            "modified": now,
            "name": format!("Network Endpoint: {ep}"),
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": now,
            "indicator_types": ["malicious-activity"]
        }));
        objects.push(stix_relationship(&ind_id, &malware_id, "indicates", &now));
    }

    // MITRE ATT&CK attack-patterns
    let mut seen_techniques = BTreeSet::new();
    for f in &report.findings {
        let tech_id = f
            .mitre_technique
            .split_whitespace()
            .next()
            .unwrap_or(&f.rule_id);
        if !seen_techniques.insert(tech_id.to_string()) {
            continue;
        }
        let ap_id = deterministic_stix_id("attack-pattern", &format!("mitre|{tech_id}"));
        let ext_refs = if tech_id.starts_with('T') {
            json!([{
                "source_name": "mitre-attack",
                "external_id": tech_id
            }])
        } else {
            json!([])
        };
        objects.push(json!({
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": ap_id,
            "created": now,
            "modified": now,
            "name": format!("{tech_id} - {}", f.title),
            "description": format!("Triggered rule {}: {}", f.rule_id, f.mitre_technique),
            "external_references": ext_refs
        }));
        objects.push(stix_relationship(&malware_id, &ap_id, "uses", &now));
    }

    let bundle_id = deterministic_stix_id("bundle", &format!("bundle|{}", report.case_id));
    let bundle = json!({
        "type": "bundle",
        "id": bundle_id,
        "spec_version": "2.1",
        "objects": objects
    });
    serde_json::to_string_pretty(&bundle).unwrap_or_else(|_| "{}".to_string()) + "\n"
}

fn stix_relationship(source: &str, target: &str, rel_type: &str, timestamp: &str) -> Value {
    let rel_id = deterministic_stix_id("relationship", &format!("{source}|{rel_type}|{target}"));
    json!({
        "type": "relationship",
        "spec_version": "2.1",
        "id": rel_id,
        "created": timestamp,
        "modified": timestamp,
        "relationship_type": rel_type,
        "source_ref": source,
        "target_ref": target
    })
}

fn escape_stix_value(val: &str) -> String {
    val.replace('\\', "\\\\").replace('\'', "\\'")
}

fn deterministic_stix_id(prefix: &str, seed: &str) -> String {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x9e37_79b9_7f4a_7c15;
    for (idx, &b) in seed.as_bytes().iter().enumerate() {
        h1 ^= u64::from(b);
        h1 = h1.wrapping_mul(0x0100_0000_01b3);
        h2 ^= u64::from(b).wrapping_add(idx as u64);
        h2 = h2.wrapping_mul(0xff51_afd7_ed55_8ccd);
    }
    // SplitMix64 finalizer
    let mix = |mut z: u64| -> u64 {
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    let a = mix(h1).to_be_bytes();
    let b = mix(h2).to_be_bytes();
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&a);
    bytes[8..].copy_from_slice(&b);
    // RFC 4122 UUID v4 version & variant bits
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    format!(
        "{prefix}--{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BehavioralFinding, ExtractedIocs, Severity};

    fn sample_report() -> AnalysisReport {
        AnalysisReport {
            case_id: "kinedex-test001".to_string(),
            sample_sha256: "a".repeat(64),
            sample_size_bytes: 2048,
            risk_score: 85,
            verdict: "Yüksek Riskli / Şüpheli Davranış".to_string(),
            static_pe: None,
            findings: vec![BehavioralFinding {
                rule_id: "KDX-DYN-001".to_string(),
                title: "PowerShell Encoded".to_string(),
                mitre_technique: "T1059.001 (PowerShell)".to_string(),
                severity: Severity::High,
                evidence: vec!["powershell -enc SQBFAFgA".to_string()],
            }],
            iocs: ExtractedIocs {
                domains: vec!["c2.example.invalid".to_string()],
                network_endpoints: vec!["198.51.100.10:443".to_string()],
                dropped_files: vec![r"C:\Users\Public\drop.dll".to_string()],
                registry_keys: vec![r"HKCU\...\Run\Updater = drop.exe".to_string()],
                commands: vec!["certutil -urlcache -f http://c2.example.invalid/a.bin".to_string()],
            },
            total_events: 5,
            suite_correlation: None,
            screenshots: Vec::new(),
        }
    }

    #[test]
    fn defangs_urls_domains_and_stays_idempotent() {
        let url = "https://c2.example.invalid/stage2.bin";
        let defanged = defang_indicator(url);
        assert_eq!(defanged, "hxxps://c2[.]example[.]invalid/stage2[.]bin");
        assert_eq!(defang_indicator(&defanged), defanged);
        assert_eq!(
            defang_indicator("http://198.51.100.10:8080"),
            "hxxp://198[.]51[.]100[.]10:8080"
        );
    }

    #[test]
    fn stix_bundle_and_markdown_export_valid() {
        let rep = sample_report();
        let stix_raw = render_stix_bundle(&rep);
        let parsed: Value = serde_json::from_str(&stix_raw).expect("valid JSON");
        assert_eq!(parsed["type"], "bundle");
        assert_eq!(parsed["spec_version"], "2.1");
        let objects = parsed["objects"].as_array().expect("objects array");
        assert!(objects.iter().any(|o| o["type"] == "malware"));
        assert!(objects.iter().any(|o| o["type"] == "attack-pattern"));
        assert!(objects.iter().any(|o| o["type"] == "indicator"));

        let md = render_markdown_summary(&rep);
        assert!(md.contains("kinedex-test001"));
        assert!(md.contains("T1059.001"));
        assert!(md.contains("c2[.]example[.]invalid"));
        assert!(md.contains("hxxp://c2[.]example[.]invalid/a[.]bin"));
    }
}
