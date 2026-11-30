use crate::ioc::DecodedPayload;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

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

pub(crate) fn score_findings(
    findings: &[BehavioralFinding],
) -> (u8, String, Vec<ScoreContribution>) {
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

pub(crate) fn classify_capabilities(findings: &[BehavioralFinding]) -> Vec<String> {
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
            "KDX-DYN-066" | "KDX-DYN-070" => {
                caps.insert("PowerShell ETW ScriptBlock Execution".to_string());
            }
            "KDX-DYN-067" => {
                caps.insert("Inter-Process Communication (Named Pipe)".to_string());
            }
            "KDX-DYN-069" => {
                caps.insert("Crypto & Impact / Ransomware".to_string());
            }
            "KDX-DYN-071" => {
                caps.insert("System Persistence".to_string());
            }
            "KDX-DYN-072" => {
                caps.insert("Raw Socket / Unencrypted Protocol C2".to_string());
            }
            "KDX-NET-009" => {
                caps.insert("Network Scanning & Discovery".to_string());
            }
            "KDX-NET-010" => {
                caps.insert("Exfiltration & Tunneling".to_string());
            }
            "KDX-NET-011" => {
                caps.insert("C2 & Network Communication".to_string());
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
            || code.starts_with("T1095")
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
    } else if code.starts_with("T1033") || code.starts_with("T1087") || code.starts_with("T1046") {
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
        || code.starts_with("T1095")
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

pub(crate) fn build_kill_chain(findings: &[BehavioralFinding]) -> Vec<KillChainStage> {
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

pub(crate) fn derive_behavioral_tags(
    findings: &[BehavioralFinding],
    decoded_commands: &[DecodedPayload],
    quarantined: &[crate::QuarantinedArtifact],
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
            "KDX-NET-001" | "KDX-STAT-004" | "KDX-NET-011" => {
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
            "KDX-DYN-031" | "KDX-DYN-032" | "KDX-DYN-035" | "KDX-DYN-036" | "KDX-DYN-071" => {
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
            "KDX-DYN-066" | "KDX-DYN-070" => {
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
            "KDX-DYN-072" => {
                tags.insert("c2-network".to_string());
                tags.insert("raw-socket".to_string());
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
        } else if code.starts_with("T1071") || code.starts_with("T1095") {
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
