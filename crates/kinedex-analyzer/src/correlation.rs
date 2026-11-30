use crate::ioc::{ExtractedIocs, is_likely_dga_domain};
use crate::pe::shannon_entropy;
use crate::scoring::{BehavioralFinding, Severity};
use kinedex_protocol::{EventKind, TelemetryEvent, TelemetrySource};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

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

pub(crate) fn is_plain_process_start(ev: &TelemetryEvent) -> bool {
    ev.is_plain_process_start()
}

fn compute_tree_depth(guid: &str, parents: &BTreeMap<&str, Option<&str>>) -> usize {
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
    let mut parents: BTreeMap<&str, Option<&str>> = BTreeMap::new();

    for ev in events {
        if let Ok(dt) = time::OffsetDateTime::parse(
            &ev.timestamp,
            &time::format_description::well_known::Rfc3339,
        ) {
            timestamps.push(dt.unix_timestamp());
        }
        match ev.origin {
            TelemetrySource::GuestEtw => etw_events += 1,
            TelemetrySource::GuestAgent => agent_events += 1,
            TelemetrySource::GuestHook => hook_events += 1,
            TelemetrySource::HostNetworkSink => net_sink_events += 1,
            TelemetrySource::Simulator => sim_events += 1,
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

pub(crate) fn correlate_dynamic_sequences(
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
    let mut proc_by_guid: BTreeMap<&str, (String, &str)> = BTreeMap::new();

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
    let mut stage_hits = Vec::new();
    let mut persistence_hits = Vec::new();
    let mut cred_hits = Vec::new();
    let mut lateral_hits = Vec::new();
    let mut driver_hits = Vec::new();
    let mut svc_hits = Vec::new();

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
            && !ev.detail.starts_with("ps-module: ")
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

        if ev.kind == EventKind::ProcessStart && !ev.detail.starts_with("process-stop: ") {
            let is_staging = lower.starts_with("ps-scriptblock:")
                || [
                    " -enc ",
                    " -encodedcommand ",
                    "frombase64string",
                    "downloadstring",
                    "invoke-expression",
                    "certutil -urlcache",
                    "bitsadmin /transfer",
                    "mshta ",
                    "regsvr32 ",
                    "rundll32 ",
                ]
                .iter()
                .any(|kw| lower.contains(kw));
            if is_staging && stage_hits.len() < 6 && !stage_hits.contains(&ev.detail) {
                stage_hits.push(ev.detail.clone());
            }

            let is_rt_persist = lower.starts_with("task-scheduler:")
                || (lower.starts_with("wmi-activity:")
                    && (lower.contains("id=5861")
                        || lower.contains("commandlineeventconsumer")
                        || lower.contains("activescripteventconsumer")
                        || lower.contains("filtertoconsumerbinding")))
                || (lower.contains("schtasks") && lower.contains("/create"));
            if is_rt_persist && persistence_hits.len() < 6 && !persistence_hits.contains(&ev.detail)
            {
                persistence_hits.push(ev.detail.clone());
            }

            let is_cred = (lower.starts_with("process-access:") && lower.contains("lsass"))
                || lower.contains("mimikatz")
                || lower.contains("sekurlsa")
                || lower.contains("procdump")
                || (lower.contains("comsvcs.dll") && lower.contains("minidump"));
            if is_cred && cred_hits.len() < 6 && !cred_hits.contains(&ev.detail) {
                cred_hits.push(ev.detail.clone());
            }

            let is_recon = lower.contains("nltest")
                || lower.contains("whoami /priv")
                || lower.contains("domain admins");
            if is_recon && lateral_hits.len() < 6 && !lateral_hits.contains(&ev.detail) {
                lateral_hits.push(ev.detail.clone());
            }

            if (lower.contains("sc create")
                || lower.contains("sc.exe create")
                || lower.contains("new-service"))
                && svc_hits.len() < 6
                && !svc_hits.contains(&ev.detail)
            {
                svc_hits.push(ev.detail.clone());
            }
        } else if ev.kind == EventKind::RegistryWrite {
            let is_reg_persist = lower.starts_with("service-create:")
                || lower.starts_with("task-create:")
                || lower.contains("\\currentversion\\run")
                || lower.contains("\\image file execution options\\");
            if is_reg_persist
                && persistence_hits.len() < 6
                && !persistence_hits.contains(&ev.detail)
            {
                persistence_hits.push(ev.detail.clone());
            }
            if lower.starts_with("service-create:")
                && svc_hits.len() < 6
                && !svc_hits.contains(&ev.detail)
            {
                svc_hits.push(ev.detail.clone());
            }
        } else if ev.kind == EventKind::FileWrite {
            let raw_path = ev
                .detail
                .split(" [sha256=")
                .next()
                .unwrap_or(&ev.detail)
                .trim()
                .trim_matches('"')
                .to_ascii_lowercase();
            if (lower.starts_with("driver-load:") || raw_path.ends_with(".sys"))
                && driver_hits.len() < 6
                && !driver_hits.contains(&ev.detail)
            {
                driver_hits.push(ev.detail.clone());
            }
        } else if ev.kind == EventKind::NetworkConnection
            && (lower.starts_with("smb:")
                || lower.starts_with("rdp:")
                || lower.starts_with("ssh:")
                || lower.starts_with("net-cred-exfil:"))
            && lateral_hits.len() < 6
            && !lateral_hits.contains(&ev.detail)
        {
            lateral_hits.push(ev.detail.clone());
        }
    }

    for item in &drop_exec_evidence {
        if stage_hits.len() < 6 && !stage_hits.contains(item) {
            stage_hits.push(item.clone());
        }
    }
    for item in &escalation_evidence {
        if stage_hits.len() < 6 && !stage_hits.contains(item) {
            stage_hits.push(item.clone());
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
        combined_ev.extend(shadow_inhibit_hits.iter().cloned());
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

    if !stage_hits.is_empty() && !persistence_hits.is_empty() {
        let mut combined_ev = stage_hits;
        for item in persistence_hits {
            if !combined_ev.contains(&item) {
                combined_ev.push(item);
            }
        }
        findings.push(BehavioralFinding {
            rule_id: "KDX-DYN-075".to_string(),
            title: "Çok Aşamalı Yürütme + Kalıcılık Korelasyonu (Drop/Betik + Servis/Görev/WMI)"
                .to_string(),
            mitre_technique: "T1547 (Boot or Logon Autostart Execution)".to_string(),
            severity: Severity::High,
            evidence: combined_ev,
        });
    }

    if !cred_hits.is_empty() && !lateral_hits.is_empty() {
        let mut combined_ev = cred_hits;
        for item in lateral_hits {
            if !combined_ev.contains(&item) {
                combined_ev.push(item);
            }
        }
        findings.push(BehavioralFinding {
            rule_id: "KDX-DYN-076".to_string(),
            title: "Kimlik Bilgisi Erişimi (LSASS) + Yanal Hareket / Keşif Korelasyonu".to_string(),
            mitre_technique: "T1003 / T1021 (Credential Access & Lateral Movement)".to_string(),
            severity: Severity::Critical,
            evidence: combined_ev,
        });
    }

    if !driver_hits.is_empty() && !svc_hits.is_empty() {
        let mut combined_ev = driver_hits;
        for item in svc_hits {
            if !combined_ev.contains(&item) {
                combined_ev.push(item);
            }
        }
        findings.push(BehavioralFinding {
            rule_id: "KDX-DYN-077".to_string(),
            title: "BYOVD / Çekirdek Sürücü (.sys) Bırakma + Servis Kaydı Korelasyonu".to_string(),
            mitre_technique: "T1068 / T1543.003 (Kernel Driver Service)".to_string(),
            severity: Severity::High,
            evidence: combined_ev,
        });
    }

    let mut inmem_hits = Vec::new();
    let mut c2_channel_hits = Vec::new();
    for ev in events {
        let lower = ev.detail.to_ascii_lowercase();
        if ev.kind == EventKind::ProcessStart
            && (lower.starts_with("dotnet-etw:")
                || lower.starts_with("amsi-scan:")
                || lower.starts_with("ps-scriptblock:"))
        {
            if inmem_hits.len() < 4 && !inmem_hits.contains(&ev.detail) {
                inmem_hits.push(ev.detail.clone());
            }
        } else if ((ev.kind == EventKind::ProcessStart && lower.starts_with("named-pipe:"))
            || ev.kind == EventKind::NetworkConnection)
            && c2_channel_hits.len() < 4
            && !c2_channel_hits.contains(&ev.detail)
        {
            c2_channel_hits.push(ev.detail.clone());
        }
    }
    if !inmem_hits.is_empty() && !c2_channel_hits.is_empty() {
        let mut combined_ev = inmem_hits;
        for item in c2_channel_hits {
            if !combined_ev.contains(&item) {
                combined_ev.push(item);
            }
        }
        findings.push(BehavioralFinding {
            rule_id: "KDX-DYN-079".to_string(),
            title: "Bellek İçi .NET / AMSI / ScriptBlock + Harici C2 / Named Pipe Korelasyonu"
                .to_string(),
            mitre_technique: "T1620 / T1562.001 (Reflective Loading & Defense Evasion)".to_string(),
            severity: Severity::Critical,
            evidence: combined_ev,
        });
    }

    let proc_stop_hits: Vec<String> = events
        .iter()
        .filter(|ev| {
            ev.kind == EventKind::ProcessStart
                && ev.detail.to_ascii_lowercase().starts_with("process-stop:")
        })
        .map(|ev| ev.detail.clone())
        .take(4)
        .collect();
    if !proc_stop_hits.is_empty() && !shadow_inhibit_hits.is_empty() {
        let mut combined_ev = proc_stop_hits;
        for item in shadow_inhibit_hits {
            if !combined_ev.contains(&item) {
                combined_ev.push(item);
            }
        }
        findings.push(BehavioralFinding {
            rule_id: "KDX-DYN-080".to_string(),
            title: "Süreç Durdurma (ProcessStop) + Gölge Kopya / Kurtarma Devre Dışı Korelasyonu"
                .to_string(),
            mitre_technique: "T1562.001 / T1490 (Defense Evasion & Inhibit System Recovery)"
                .to_string(),
            severity: Severity::Critical,
            evidence: combined_ev,
        });
    }

    findings
}

pub(crate) fn detect_network_correlations(
    iocs: &ExtractedIocs,
    events: &[TelemetryEvent],
) -> Vec<BehavioralFinding> {
    let mut findings = Vec::new();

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
    let mut net_entries: BTreeMap<(bool, &str), Vec<Option<f64>>> = BTreeMap::new();
    for ev in events {
        if matches!(ev.kind, EventKind::DnsQuery | EventKind::NetworkConnection) {
            net_total += 1;
            let is_dns = ev.kind == EventKind::DnsQuery;
            let secs = time::OffsetDateTime::parse(
                &ev.timestamp,
                &time::format_description::well_known::Rfc3339,
            )
            .ok()
            .map(|dt| dt.unix_timestamp_nanos() as f64 / 1_000_000_000.0);
            net_entries
                .entry((is_dns, ev.detail.as_str()))
                .or_default()
                .push(secs);
        }
    }
    if net_total >= 5 {
        let mut repeated = Vec::new();
        for ((is_dns, detail), raw_times) in net_entries {
            let count = raw_times.len();
            if count < 3 {
                continue;
            }
            let prefix = if is_dns { "DNS" } else { "NET" };
            let mut times: Vec<f64> = raw_times.into_iter().flatten().collect();
            times.sort_by(|a, b| a.total_cmp(b));
            let deltas: Vec<f64> = times
                .windows(2)
                .filter_map(|w| {
                    let dt = w[1] - w[0];
                    (dt > 0.05).then_some(dt)
                })
                .collect();
            if deltas.len() >= 2 {
                let mean = deltas.iter().sum::<f64>() / (deltas.len() as f64);
                let variance = deltas.iter().map(|dt| (dt - mean).powi(2)).sum::<f64>()
                    / (deltas.len() as f64);
                let jitter_pct = if mean > 0.0 {
                    (variance.sqrt() / mean) * 100.0
                } else {
                    0.0
                };
                if jitter_pct <= 35.0 {
                    repeated.push(format!(
                        "{prefix}: {detail} (x{count}, mean={mean:.1}s jitter={jitter_pct:.1}%)"
                    ));
                }
            } else {
                repeated.push(format!("{prefix}: {detail} (x{count})"));
            }
        }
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

    let mut staging_hits = Vec::new();
    let mut outbound_hits = Vec::new();
    for ev in events {
        let lower = ev.detail.to_ascii_lowercase();
        let is_staging = matches!(ev.kind, EventKind::ProcessStart | EventKind::FileWrite)
            && ([
                "compress-archive",
                "7z.exe",
                "7za.exe",
                "rar.exe",
                "makecab",
                "tar.exe",
                "clipboard-capture",
                "get-clipboard",
                "clip.exe",
            ]
            .iter()
            .any(|p| lower.contains(p))
                || ([".zip", ".7z", ".rar", ".tar.gz", ".cab"]
                    .iter()
                    .any(|ext| lower.contains(ext))
                    && (lower.contains("\\temp\\")
                        || lower.contains("\\appdata\\")
                        || lower.contains("\\public\\")
                        || lower.contains("stage")
                        || lower.contains("exfil"))));
        if is_staging && !staging_hits.contains(&ev.detail) {
            staging_hits.push(ev.detail.clone());
        } else if ev.kind == EventKind::NetworkConnection && !outbound_hits.contains(&ev.detail) {
            outbound_hits.push(ev.detail.clone());
        }
    }
    if !staging_hits.is_empty() && !outbound_hits.is_empty() {
        let mut evidence = Vec::new();
        evidence.extend(
            staging_hits
                .into_iter()
                .take(4)
                .map(|s| format!("Stage/Collection: {s}")),
        );
        evidence.extend(
            outbound_hits
                .into_iter()
                .take(4)
                .map(|n| format!("Outbound channel: {n}")),
        );
        findings.push(BehavioralFinding {
            rule_id: "KDX-NET-013".to_string(),
            title: "Veri Arşivleme / Pano Toplama + Ağ Dışa Aktarım Korelasyonu".to_string(),
            mitre_technique:
                "T1560 (Archive Collected Data) / T1041 (Exfiltration Over C2 Channel)".to_string(),
            severity: Severity::High,
            evidence,
        });
    }

    let has_dga = findings.iter().any(|f| f.rule_id == "KDX-NET-002");
    let has_beacon = findings.iter().any(|f| f.rule_id == "KDX-NET-003");
    let has_proxy_or_raw = findings.iter().any(|f| f.rule_id == "KDX-NET-006");
    let has_encrypted_tunnel = events.iter().any(|ev| {
        ev.kind == EventKind::NetworkConnection
            && (ev.detail.starts_with("doh-query:") || ev.detail.starts_with("quic-initial:"))
    });
    if (has_dga && has_beacon) || (has_proxy_or_raw && has_encrypted_tunnel) {
        let mut evidence = Vec::new();
        for f in &findings {
            if matches!(
                f.rule_id.as_str(),
                "KDX-NET-002" | "KDX-NET-003" | "KDX-NET-006"
            ) {
                evidence.push(format!("{}: {}", f.rule_id, f.title));
            }
        }
        if has_encrypted_tunnel {
            for ev in events {
                if ev.kind == EventKind::NetworkConnection
                    && (ev.detail.starts_with("doh-query:")
                        || ev.detail.starts_with("quic-initial:"))
                {
                    evidence.push(ev.detail.clone());
                    break;
                }
            }
        }
        findings.push(BehavioralFinding {
            rule_id: "KDX-NET-014".to_string(),
            title: "Çoklu C2 / Tünel Kanalı Korelasyonu (DGA+Beacon veya Proxy+DoH/QUIC)"
                .to_string(),
            mitre_technique: "T1071 / T1572 (Multi-Channel C2 & Protocol Tunneling)".to_string(),
            severity: Severity::Critical,
            evidence,
        });
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net_event(ts: &str, detail: &str) -> TelemetryEvent {
        TelemetryEvent {
            timestamp: ts.to_string(),
            kind: EventKind::NetworkConnection,
            detail: detail.to_string(),
            origin: TelemetrySource::HostNetworkSink,
            process_guid: None,
            parent_process_guid: None,
            pid: None,
            ppid: None,
        }
    }

    #[test]
    fn statistical_beacon_detector_flags_periodic_callbacks_with_mean_and_jitter() {
        let events = vec![
            net_event("2026-11-29T10:00:00Z", "http GET http://c2.invalid/ping"),
            net_event("2026-11-29T10:00:10Z", "http GET http://c2.invalid/ping"),
            net_event("2026-11-29T10:00:21Z", "http GET http://c2.invalid/ping"),
            net_event("2026-11-29T10:00:30Z", "http GET http://c2.invalid/ping"),
            net_event("2026-11-29T10:00:40Z", "http GET http://c2.invalid/ping"),
        ];
        let findings = detect_network_correlations(&ExtractedIocs::default(), &events);
        let beacon = findings
            .iter()
            .find(|f| f.rule_id == "KDX-NET-003")
            .expect("periodic beacon flagged");
        assert!(
            beacon.evidence[0].contains("mean=10.0s"),
            "{:?}",
            beacon.evidence
        );
        assert!(
            beacon.evidence[0].contains("jitter="),
            "{:?}",
            beacon.evidence
        );
    }

    #[test]
    fn statistical_beacon_detector_ignores_high_jitter_irregular_traffic() {
        let events = vec![
            net_event("2026-11-29T10:00:00Z", "http GET http://cdn.invalid/asset"),
            net_event("2026-11-29T10:00:01Z", "http GET http://cdn.invalid/asset"),
            net_event("2026-11-29T10:01:40Z", "http GET http://cdn.invalid/asset"),
            net_event("2026-11-29T10:01:41Z", "http GET http://cdn.invalid/asset"),
            net_event("2026-11-29T10:05:00Z", "http GET http://cdn.invalid/asset"),
        ];
        let findings = detect_network_correlations(&ExtractedIocs::default(), &events);
        assert!(
            !findings.iter().any(|f| f.rule_id == "KDX-NET-003"),
            "irregular traffic should not trigger beacon rule: {findings:?}"
        );
    }

    #[test]
    fn multi_stage_persistence_correlator_flags_script_plus_scheduled_task_or_service() {
        let events = vec![
            TelemetryEvent::new_now(
                EventKind::ProcessStart,
                "powershell.exe -NoP -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=",
                TelemetrySource::GuestAgent,
            ),
            TelemetryEvent::new_now(
                EventKind::RegistryWrite,
                "task-create: KineDex/PersistJob",
                TelemetrySource::GuestAgent,
            ),
        ];
        let findings = correlate_dynamic_sequences(&events, None);
        let persist = findings
            .iter()
            .find(|f| f.rule_id == "KDX-DYN-075")
            .expect("expected KDX-DYN-075 persistence correlation");
        assert!(
            persist
                .evidence
                .iter()
                .any(|e| e.contains("task-create: KineDex/PersistJob")),
            "{:?}",
            persist.evidence
        );

        let isolated = vec![TelemetryEvent::new_now(
            EventKind::RegistryWrite,
            "task-create: KineDex/PersistJob",
            TelemetrySource::GuestAgent,
        )];
        let isolated_findings = correlate_dynamic_sequences(&isolated, None);
        assert!(
            !isolated_findings.iter().any(|f| f.rule_id == "KDX-DYN-075"),
            "persistence without staging should not trigger KDX-DYN-075"
        );
    }

    #[test]
    fn credential_lateral_and_byovd_correlators_require_both_stages() {
        let cred_events = vec![
            TelemetryEvent::new_now(
                EventKind::ProcessStart,
                "process-access: src=abcd target=C:\\Windows\\System32\\lsass.exe access=0x1010",
                TelemetrySource::GuestEtw,
            ),
            TelemetryEvent::new_now(
                EventKind::NetworkConnection,
                "smb:SMB2/3 (192.168.56.20:445)",
                TelemetrySource::HostNetworkSink,
            ),
        ];
        let cred_findings = correlate_dynamic_sequences(&cred_events, None);
        assert!(cred_findings.iter().any(|f| f.rule_id == "KDX-DYN-076"));
        assert!(!cred_findings.iter().any(|f| f.rule_id == "KDX-DYN-077"));

        let byovd_events = vec![
            TelemetryEvent::new_now(
                EventKind::FileWrite,
                "C:\\Temp\\vuln_drv.sys [sha256=aaaa]",
                TelemetrySource::GuestAgent,
            ),
            TelemetryEvent::new_now(
                EventKind::RegistryWrite,
                "service-create: VulnDrvSvc",
                TelemetrySource::GuestAgent,
            ),
        ];
        let byovd_findings = correlate_dynamic_sequences(&byovd_events, None);
        assert!(byovd_findings.iter().any(|f| f.rule_id == "KDX-DYN-077"));
        assert!(!byovd_findings.iter().any(|f| f.rule_id == "KDX-DYN-076"));

        let isolated_cred = vec![cred_events[0].clone()];
        assert!(
            !correlate_dynamic_sequences(&isolated_cred, None)
                .iter()
                .any(|f| f.rule_id == "KDX-DYN-076")
        );
    }

    #[test]
    fn data_staging_and_exfil_correlation_requires_staging_plus_network() {
        let staged_only = vec![TelemetryEvent::new_now(
            EventKind::FileWrite,
            "C:\\Temp\\stage_dump.zip",
            TelemetrySource::GuestAgent,
        )];
        assert!(
            !detect_network_correlations(&ExtractedIocs::default(), &staged_only)
                .iter()
                .any(|f| f.rule_id == "KDX-NET-013")
        );

        let exfil = vec![
            staged_only[0].clone(),
            net_event(
                "2026-11-30T10:00:05Z",
                "http POST http://drop.invalid/upload",
            ),
        ];
        let findings = detect_network_correlations(&ExtractedIocs::default(), &exfil);
        let hit = findings
            .iter()
            .find(|f| f.rule_id == "KDX-NET-013")
            .expect("expected KDX-NET-013");
        assert!(hit.evidence.iter().any(|e| e.contains("stage_dump.zip")));
        assert!(hit.evidence.iter().any(|e| e.contains("drop.invalid")));
    }

    #[test]
    fn in_memory_dotnet_or_amsi_plus_c2_triggers_kdx_dyn_079() {
        let isolated = vec![TelemetryEvent::new_now(
            EventKind::ProcessStart,
            "dotnet-etw: AssemblyLoad MemoryAssembly",
            TelemetrySource::GuestEtw,
        )];
        assert!(
            !correlate_dynamic_sequences(&isolated, None)
                .iter()
                .any(|f| f.rule_id == "KDX-DYN-079")
        );

        let chain = vec![
            isolated[0].clone(),
            TelemetryEvent::new_now(
                EventKind::ProcessStart,
                "named-pipe: \\\\.\\pipe\\mojo.c2",
                TelemetrySource::GuestAgent,
            ),
        ];
        let findings = correlate_dynamic_sequences(&chain, None);
        let hit = findings
            .iter()
            .find(|f| f.rule_id == "KDX-DYN-079")
            .expect("expected KDX-DYN-079");
        assert_eq!(hit.severity, Severity::Critical);
        assert!(hit.evidence.iter().any(|e| e.contains("MemoryAssembly")));
        assert!(hit.evidence.iter().any(|e| e.contains("mojo.c2")));
    }

    #[test]
    fn process_stop_plus_shadow_inhibit_triggers_kdx_dyn_080() {
        let chain = vec![
            TelemetryEvent::new_now(
                EventKind::ProcessStart,
                "process-stop: MsMpEng.exe guid=abcd pid=444",
                TelemetrySource::GuestEtw,
            ),
            TelemetryEvent::new_now(
                EventKind::ProcessStart,
                "vssadmin.exe delete shadows /all /quiet",
                TelemetrySource::GuestAgent,
            ),
        ];
        let findings = correlate_dynamic_sequences(&chain, None);
        let hit = findings
            .iter()
            .find(|f| f.rule_id == "KDX-DYN-080")
            .expect("expected KDX-DYN-080");
        assert_eq!(hit.severity, Severity::Critical);
        assert!(hit.evidence.iter().any(|e| e.contains("MsMpEng.exe")));
        assert!(hit.evidence.iter().any(|e| e.contains("vssadmin.exe")));
    }

    #[test]
    fn multi_channel_c2_triggers_kdx_net_014() {
        let events = vec![
            net_event("2026-11-30T10:00:00Z", "socks5:127.0.0.1:1080"),
            net_event("2026-11-30T10:00:02Z", "doh-query:c2.example.invalid"),
        ];
        let findings = detect_network_correlations(&ExtractedIocs::default(), &events);
        let hit = findings
            .iter()
            .find(|f| f.rule_id == "KDX-NET-014")
            .expect("expected KDX-NET-014");
        assert_eq!(hit.severity, Severity::Critical);
        assert!(hit.evidence.iter().any(|e| e.contains("KDX-NET-006")));
        assert!(hit.evidence.iter().any(|e| e.contains("doh-query:")));
    }
}
