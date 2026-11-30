use kinedex_protocol::{EventKind, TelemetryEvent};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Maximum events allowed in a VespDex v1 capture / AsphDex v1 report.
pub const MAX_VESPDEX_EVENTS: usize = 2000;

/// Maximum UTF-8 byte length for a single event detail string.
pub const MAX_DETAIL_BYTES: usize = 1024;

/// Maximum JSON artifact byte length per VespDex v1 specification (4 MiB).
pub const MAX_CAPTURE_JSON_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum EcosystemError {
    #[error("invalid caseId '{0}': must be 1..=64 ASCII [A-Za-z0-9_-]")]
    InvalidCaseId(String),
    #[error("invalid sampleSha256 '{0}': must be 64 lowercase hex characters")]
    InvalidSha256(String),
    #[error("unsupported schemaVersion {0}, expected 1")]
    UnsupportedSchemaVersion(u32),
    #[error("event {index} has invalid timestamp '{timestamp}': {reason}")]
    InvalidTimestamp {
        index: usize,
        timestamp: String,
        reason: String,
    },
    #[error("event {index} has empty detail")]
    EmptyDetail { index: usize },
    #[error("event {index} detail exceeds {MAX_DETAIL_BYTES} UTF-8 bytes")]
    DetailTooLong { index: usize },
    #[error("event {index} detail contains newline or control characters")]
    MultilineDetail { index: usize },
    #[error("too many events ({0}), VespDex v1 limit is {MAX_VESPDEX_EVENTS}")]
    TooManyEvents(usize),
    #[error(
        "serialized capture exceeds {MAX_CAPTURE_JSON_BYTES} byte VespDex v1 limit ({0} bytes)"
    )]
    CaptureTooLarge(usize),
    #[error("JSON serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// VespDex v1 input capture event (`capture.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VespDexCaptureEvent {
    pub timestamp: String,
    pub kind: EventKind,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_process_guid: Option<String>,
}

/// VespDex v1 inclusive capture window bounds (RFC 3339).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureWindow {
    pub start: String,
    pub end: String,
}

/// VespDex v1 input capture document (`capture.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VespDexCaptureV1 {
    pub schema_version: u32,
    pub case_id: String,
    pub sample_sha256: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_window: Option<CaptureWindow>,
    pub events: Vec<VespDexCaptureEvent>,
}

/// Normalize any identifier into a valid VespDex `caseId` (1..=64 ASCII `[A-Za-z0-9_-]`).
pub fn sanitize_case_id(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "kinedex-case".to_string()
    } else {
        cleaned
    }
}

/// Normalize a Windows/UUID GUID into lowercase without curly braces, per VespDex v1 spec.
pub fn normalize_guid(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('{').trim_end_matches('}');
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Collapse newlines/tabs/control chars into single spaces and truncate safely at UTF-8 boundary <= 1024 bytes.
pub fn sanitize_detail(raw: &str) -> String {
    let mut single_line = String::with_capacity(raw.len().min(MAX_DETAIL_BYTES));
    let mut last_was_space = true;
    for ch in raw.chars() {
        let mapped = if ch.is_control() || ch.is_whitespace() {
            ' '
        } else {
            ch
        };
        if mapped == ' ' {
            if !last_was_space {
                single_line.push(' ');
                last_was_space = true;
            }
        } else {
            single_line.push(mapped);
            last_was_space = false;
        }
    }
    let trimmed = single_line.trim();
    if trimmed.is_empty() {
        return "observed-event".to_string();
    }
    if trimmed.len() <= MAX_DETAIL_BYTES {
        return trimmed.to_string();
    }
    let mut end = MAX_DETAIL_BYTES;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].trim_end().to_string()
}

/// Convert internal `TelemetryEvent` slice into a validated `VespDexCaptureV1` document.
pub fn build_vespdex_capture(
    case_id: &str,
    sample_sha256: &str,
    source: &str,
    events: &[TelemetryEvent],
) -> Result<VespDexCaptureV1, EcosystemError> {
    let safe_case = sanitize_case_id(case_id);
    let safe_sha = sample_sha256.trim().to_ascii_lowercase();

    let mut mapped: Vec<(i128, bool, VespDexCaptureEvent)> = events
        .iter()
        .map(|ev| {
            let parsed_ns = OffsetDateTime::parse(&ev.timestamp, &Rfc3339)
                .map(|dt| dt.unix_timestamp_nanos())
                .unwrap_or(0);
            let process_guid = ev.process_guid.as_deref().and_then(normalize_guid);
            let parent_process_guid = if ev.kind == EventKind::ProcessStart {
                ev.parent_process_guid.as_deref().and_then(normalize_guid)
            } else {
                None
            };
            let non_plain_start = ev.kind == EventKind::ProcessStart
                && (ev.detail.starts_with("image-load: ")
                    || ev.detail.starts_with("amsi-scan: ")
                    || ev.detail.starts_with("ps-scriptblock: ")
                    || ev.detail.starts_with("ps-module: ")
                    || ev.detail.starts_with("process-stop: "));
            (
                parsed_ns,
                non_plain_start,
                VespDexCaptureEvent {
                    timestamp: ev.timestamp.clone(),
                    kind: ev.kind,
                    detail: sanitize_detail(&ev.detail),
                    process_guid,
                    parent_process_guid,
                },
            )
        })
        .collect();

    // VespDex expects ascending instant order and at most 2,000 events.
    mapped.sort_by_key(|(ns, non_plain, _)| (*ns, *non_plain));
    // VespDex allows at most one `process-start` event per `processGuid`.
    let mut seen_start_guids = std::collections::HashSet::new();
    let events_vec: Vec<VespDexCaptureEvent> = mapped
        .into_iter()
        .take(MAX_VESPDEX_EVENTS)
        .map(|(_, _, mut ev)| {
            if ev.kind == EventKind::ProcessStart
                && let Some(guid) = ev.process_guid.as_ref()
                && !seen_start_guids.insert(guid.clone())
            {
                ev.process_guid = None;
                ev.parent_process_guid = None;
            }
            ev
        })
        .collect();

    let capture_window = match (events_vec.first(), events_vec.last()) {
        (Some(first), Some(last)) => Some(CaptureWindow {
            start: first.timestamp.clone(),
            end: last.timestamp.clone(),
        }),
        _ => None,
    };

    let doc = VespDexCaptureV1 {
        schema_version: 1,
        case_id: safe_case,
        sample_sha256: safe_sha,
        source: sanitize_detail(source),
        capture_window,
        events: events_vec,
    };

    validate_vespdex_capture(&doc)?;
    Ok(doc)
}

/// Validate a `VespDexCaptureV1` document against `BEHAVIOR_REPORT_V1.md` rules.
pub fn validate_vespdex_capture(doc: &VespDexCaptureV1) -> Result<(), EcosystemError> {
    if doc.schema_version != 1 {
        return Err(EcosystemError::UnsupportedSchemaVersion(doc.schema_version));
    }
    if doc.case_id.is_empty()
        || doc.case_id.len() > 64
        || !doc
            .case_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(EcosystemError::InvalidCaseId(doc.case_id.clone()));
    }
    if doc.sample_sha256.len() != 64
        || !doc
            .sample_sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(EcosystemError::InvalidSha256(doc.sample_sha256.clone()));
    }
    if doc.events.len() > MAX_VESPDEX_EVENTS {
        return Err(EcosystemError::TooManyEvents(doc.events.len()));
    }

    for (index, ev) in doc.events.iter().enumerate() {
        OffsetDateTime::parse(&ev.timestamp, &Rfc3339).map_err(|e| {
            EcosystemError::InvalidTimestamp {
                index,
                timestamp: ev.timestamp.clone(),
                reason: e.to_string(),
            }
        })?;
        if ev.detail.trim().is_empty() {
            return Err(EcosystemError::EmptyDetail { index });
        }
        if ev.detail.len() > MAX_DETAIL_BYTES {
            return Err(EcosystemError::DetailTooLong { index });
        }
        if ev
            .detail
            .chars()
            .any(|c| c == '\n' || c == '\r' || c.is_control())
        {
            return Err(EcosystemError::MultilineDetail { index });
        }
    }

    Ok(())
}

/// Serialize `VespDexCaptureV1` to JSON + trailing newline and enforce the 4 MiB ceiling.
pub fn serialize_vespdex_capture(doc: &VespDexCaptureV1) -> Result<String, EcosystemError> {
    validate_vespdex_capture(doc)?;
    let mut json = serde_json::to_string_pretty(doc)?;
    json.push('\n');
    if json.len() > MAX_CAPTURE_JSON_BYTES {
        return Err(EcosystemError::CaptureTooLarge(json.len()));
    }
    Ok(json)
}

/// Locate a local `vespdex` binary (on PATH, relative to CWD, or relative to executable ancestors).
pub fn find_vespdex_binary() -> Option<PathBuf> {
    let exe_name = if cfg!(windows) {
        "vespdex.exe"
    } else {
        "vespdex"
    };
    let mut candidates = vec![
        PathBuf::from(format!("../VespDex/target/release/{exe_name}")),
        PathBuf::from(format!("../VespDex/target/debug/{exe_name}")),
    ];

    if let Ok(curr) = std::env::current_exe() {
        let mut dir = curr.parent();
        for _ in 0..5 {
            if let Some(d) = dir {
                candidates.push(d.join(exe_name));
                candidates.push(d.join(format!("VespDex/target/release/{exe_name}")));
                candidates.push(d.join(format!("VespDex/target/debug/{exe_name}")));
                dir = d.parent();
            } else {
                break;
            }
        }
    }

    for candidate in candidates {
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let p = dir.join(exe_name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Invoke `vespdex` CLI to produce an `asphdex-behavior-report` v1 JSON file from `capture.json`.
pub fn generate_vespdex_behavior_report(
    capture_path: &Path,
    behavior_out: &Path,
) -> Result<PathBuf, std::io::Error> {
    let bin = find_vespdex_binary().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "vespdex binary not found")
    })?;
    // VespDex preserves existing output files; remove stale file from prior runs of the same case.
    if behavior_out.exists() {
        let _ = std::fs::remove_file(behavior_out);
    }
    let output = Command::new(bin)
        .arg(capture_path)
        .arg("--output")
        .arg(behavior_out)
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(std::io::Error::other(format!("vespdex failed: {stderr}")));
    }
    Ok(behavior_out.to_path_buf())
}

/// Read a VespDex-generated `asphdex-behavior-report` v1 JSON file and extract summary counts.
pub fn inspect_vespdex_behavior_summary(
    path: &Path,
) -> Result<VespDexBehaviorSummary, std::io::Error> {
    let raw = std::fs::read_to_string(path)?;
    let val: serde_json::Value = serde_json::from_str(&raw).map_err(std::io::Error::other)?;
    let kind = val.get("kind").and_then(|v| v.as_str()).unwrap_or_default();
    let ver = val
        .get("schemaVersion")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if kind != "asphdex-behavior-report" || ver != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unexpected behavior report header: kind={kind} schemaVersion={ver}"),
        ));
    }
    let case_id = val
        .get("caseId")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let sample_sha256 = val
        .get("sampleSha256")
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase());
    let event_count = val
        .get("events")
        .and_then(|v| v.as_array())
        .map_or(0, Vec::len);
    let unattributed_events = val
        .get("unattributedEventCount")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let process_count = val
        .get("processes")
        .and_then(|v| v.as_object())
        .map_or(0, |m| m.len());
    Ok(VespDexBehaviorSummary {
        case_id,
        sample_sha256,
        event_count,
        unattributed_events,
        process_count,
    })
}

/// Launch the sibling VespDex desktop GUI with a generated `capture.json` file.
pub fn launch_vespdex_gui(capture_path: &Path) -> Result<(), std::io::Error> {
    let bin = find_vespdex_binary().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "vespdex binary not found")
    })?;
    Command::new(bin).arg("--gui").arg(capture_path).spawn()?;
    Ok(())
}

/// Discovered sibling Dex suite executables and CLI entrypoints.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EcosystemTools {
    pub vespdex: Option<PathBuf>,
    #[serde(default)]
    pub vespdex_supports_validate: bool,
    pub banshee: Option<PathBuf>,
    #[serde(default)]
    pub banshee_supports_behavior: bool,
    pub banshee_stale_candidates: Vec<PathBuf>,
    pub node_bin: Option<PathBuf>,
    pub asphdex_cli: Option<PathBuf>,
    #[serde(default)]
    pub asphdex_supports_behavior_report: bool,
}

impl EcosystemTools {
    /// Returns `true` when all three sibling Dex suite tools are available.
    pub fn ecosystem_ready(&self) -> bool {
        self.vespdex.is_some() && self.banshee.is_some() && self.asphdex_cli.is_some()
    }
}

/// Summary metadata extracted from a VespDex `asphdex-behavior-report` v1 JSON document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VespDexBehaviorSummary {
    pub case_id: Option<String>,
    pub sample_sha256: Option<String>,
    pub event_count: usize,
    pub unattributed_events: usize,
    pub process_count: usize,
}

/// Network observable extracted by Banshee (`extract` / `behavior`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BansheeIoc {
    pub value: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub first_line: Option<usize>,
}

/// Parsed summary returned from Banshee (`extract` / `behavior`) JSON output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BansheeSummary {
    pub sample_sha256: String,
    pub event_count: usize,
    pub iocs: Vec<BansheeIoc>,
}

/// Parsed static analysis summary returned from `asphdex analyze --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AsphDexStaticSummary {
    pub sha256: String,
    pub score: Option<u64>,
    pub verdict: Option<String>,
    pub yara_hits: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yara_coverage: Option<String>,
    #[serde(default)]
    pub mitre_techniques: Vec<String>,
    #[serde(default)]
    pub behavior_attached: bool,
}

fn find_on_path(exe_name: &str) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let p = dir.join(exe_name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn collect_relative_candidates(rel_paths: &[&str]) -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = rel_paths.iter().map(PathBuf::from).collect();
    if let Ok(curr) = std::env::current_exe() {
        let mut dir = curr.parent();
        for _ in 0..5 {
            if let Some(d) = dir {
                for rel in rel_paths {
                    let trimmed = rel.trim_start_matches("../");
                    candidates.push(d.join(trimmed));
                }
                dir = d.parent();
            } else {
                break;
            }
        }
    }
    candidates
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BansheeSubcommand {
    Behavior,
    Extract,
}

fn detect_banshee_subcommand(bin: &Path) -> Option<BansheeSubcommand> {
    if Command::new(bin)
        .args(["behavior", "--help"])
        .output()
        .is_ok_and(|out| out.status.success())
    {
        return Some(BansheeSubcommand::Behavior);
    }
    if Command::new(bin)
        .args(["extract", "--help"])
        .output()
        .is_ok_and(|out| out.status.success())
    {
        return Some(BansheeSubcommand::Extract);
    }
    None
}

/// Locate a `banshee` binary supporting `extract` or `behavior`, plus any incompatible candidates.
pub fn find_banshee_binary_with_stale() -> (Option<PathBuf>, Vec<PathBuf>) {
    let exe_name = if cfg!(windows) {
        "banshee.exe"
    } else {
        "banshee"
    };
    let rels = [
        format!("../Banshee/target/release/{exe_name}"),
        format!("../Banshee/target/debug/{exe_name}"),
        exe_name.to_string(),
    ];
    let rel_refs: Vec<&str> = rels.iter().map(String::as_str).collect();
    let mut candidates = collect_relative_candidates(&rel_refs);
    if let Some(p) = find_on_path(exe_name) {
        candidates.push(p);
    }

    let mut stale = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for cand in candidates {
        if !cand.is_file() || !seen.insert(cand.clone()) {
            continue;
        }
        if detect_banshee_subcommand(&cand).is_some() {
            return (Some(cand), stale);
        }
        stale.push(cand);
    }
    (None, stale)
}

pub fn find_banshee_binary() -> Option<PathBuf> {
    find_banshee_binary_with_stale().0
}

pub fn find_asphdex_cli() -> Option<(PathBuf, PathBuf)> {
    let node_name = if cfg!(windows) { "node.exe" } else { "node" };
    let node_bin = find_on_path(node_name)?;
    let candidates = collect_relative_candidates(&[
        "../Malware-analysis-AsphDex/bin/asphdex.js",
        "../AsphDex/bin/asphdex.js",
        "../MalScannerDesktop/bin/asphdex.js",
    ]);
    let asphdex_js = candidates.into_iter().find(|p| p.is_file())?;
    Some((node_bin, asphdex_js))
}

/// Check whether an AsphDex checkout provides `js/behavior-report.js` (`--behavior` importer).
pub fn asphdex_has_behavior_report(asphdex_cli: &Path) -> bool {
    asphdex_cli
        .parent()
        .and_then(|bin| bin.parent())
        .is_some_and(|root| root.join("js").join("behavior-report.js").is_file())
}

fn detect_vespdex_validate(bin: &Path) -> bool {
    Command::new(bin).arg("--help").output().is_ok_and(|out| {
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("--validate")
    })
}

/// Probe all sibling Dex suite tools (VespDex, Banshee, AsphDex).
pub fn discover_ecosystem_tools() -> EcosystemTools {
    let vespdex = find_vespdex_binary();
    let vespdex_supports_validate = vespdex.as_deref().is_some_and(detect_vespdex_validate);
    let (banshee, banshee_stale_candidates) = find_banshee_binary_with_stale();
    let banshee_supports_behavior = banshee
        .as_deref()
        .is_some_and(|b| detect_banshee_subcommand(b) == Some(BansheeSubcommand::Behavior));
    let (node_bin, asphdex_cli) = match find_asphdex_cli() {
        Some((n, a)) => (Some(n), Some(a)),
        None => (None, None),
    };
    let asphdex_supports_behavior_report = asphdex_cli
        .as_deref()
        .is_some_and(asphdex_has_behavior_report);
    EcosystemTools {
        vespdex,
        vespdex_supports_validate,
        banshee,
        banshee_supports_behavior,
        banshee_stale_candidates,
        node_bin,
        asphdex_cli,
        asphdex_supports_behavior_report,
    }
}

pub fn parse_banshee_summary(json_str: &str) -> Result<BansheeSummary, EcosystemError> {
    let val: serde_json::Value = serde_json::from_str(json_str)?;
    let sample_sha256 = val
        .get("sample_sha256")
        .or_else(|| val.get("sampleSha256"))
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let event_count = val
        .get("event_count")
        .or_else(|| val.get("eventCount"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let raw_iocs = val
        .get("observables")
        .and_then(|o| o.get("iocs"))
        .or_else(|| val.get("iocs"))
        .and_then(|arr| arr.as_array())
        .cloned()
        .unwrap_or_default();

    let mut iocs = Vec::with_capacity(raw_iocs.len());
    for item in raw_iocs {
        if let Some(value) = item.get("value").and_then(|v| v.as_str()) {
            let kind = item
                .get("kind")
                .or_else(|| item.get("ioc_type"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            if kind.as_deref() == Some("hash")
                && !sample_sha256.is_empty()
                && value.eq_ignore_ascii_case(&sample_sha256)
            {
                continue;
            }
            iocs.push(BansheeIoc {
                value: value.to_string(),
                kind,
                first_line: item
                    .get("first_line")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize),
            });
        }
    }

    Ok(BansheeSummary {
        sample_sha256,
        event_count,
        iocs,
    })
}

/// Fill missing sample metadata on [`BansheeSummary`] and strip self-hash IOC noise.
pub fn finalize_banshee_summary(
    summary: &mut BansheeSummary,
    fallback_sha256: &str,
    fallback_event_count: usize,
) {
    if summary.sample_sha256.is_empty() && !fallback_sha256.is_empty() {
        summary.sample_sha256 = fallback_sha256.to_string();
    }
    if summary.event_count == 0 && fallback_event_count > 0 {
        summary.event_count = fallback_event_count;
    }
    if !summary.sample_sha256.is_empty() {
        summary.iocs.retain(|ioc| {
            !(ioc.kind.as_deref() == Some("hash")
                && ioc.value.eq_ignore_ascii_case(&summary.sample_sha256))
        });
    }
}

/// Invoke `banshee` (`behavior` or `extract --file <behavior.json> --json`) and parse observables.
pub fn run_banshee_behavior(
    behavior_path: &Path,
    out_path: &Path,
) -> Result<BansheeSummary, std::io::Error> {
    let bin = find_banshee_binary().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "banshee binary supporting `extract` or `behavior` subcommand not found",
        )
    })?;
    let subcmd = detect_banshee_subcommand(&bin).unwrap_or(BansheeSubcommand::Extract);
    let mut cmd = Command::new(bin);
    match subcmd {
        BansheeSubcommand::Behavior => {
            cmd.arg("behavior").arg(behavior_path);
        }
        BansheeSubcommand::Extract => {
            cmd.arg("extract")
                .arg("--file")
                .arg(behavior_path)
                .arg("--json");
        }
    }
    let output = cmd.arg("-o").arg(out_path).arg("--force").output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(std::io::Error::other(format!("banshee failed: {stderr}")));
    }
    let json_raw = std::fs::read_to_string(out_path)?;
    let mut summary = parse_banshee_summary(&json_raw).map_err(std::io::Error::other)?;
    let mut fallback_sha256 = String::new();
    let mut fallback_event_count = 0usize;
    if (summary.sample_sha256.is_empty() || summary.event_count == 0)
        && let Ok(beh_raw) = std::fs::read_to_string(behavior_path)
        && let Ok(beh_val) = serde_json::from_str::<serde_json::Value>(&beh_raw)
    {
        if let Some(sha) = beh_val
            .get("sampleSha256")
            .or_else(|| beh_val.get("sample_sha256"))
            .and_then(|v| v.as_str())
        {
            fallback_sha256 = sha.to_string();
        }
        if let Some(ev_cnt) = beh_val
            .get("events")
            .and_then(|v| v.as_array())
            .map(Vec::len)
        {
            fallback_event_count = ev_cnt;
        }
    }
    finalize_banshee_summary(&mut summary, &fallback_sha256, fallback_event_count);
    Ok(summary)
}

pub fn parse_asphdex_static_summary(
    json_str: &str,
) -> Result<AsphDexStaticSummary, EcosystemError> {
    let val: serde_json::Value = serde_json::from_str(json_str)?;
    let sha256 = val
        .get("hashes")
        .and_then(|h| h.get("sha256"))
        .and_then(|s| s.as_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let score = val
        .get("analysis")
        .and_then(|a| a.get("threatScore"))
        .or_else(|| {
            val.get("executiveSummary")
                .and_then(|e| e.get("threatScore"))
        })
        .or_else(|| val.get("score"))
        .or_else(|| val.get("threatScore"))
        .or_else(|| val.get("riskScore"))
        .and_then(|v| v.as_u64());
    let verdict = val
        .get("analysis")
        .and_then(|a| a.get("threatLevel"))
        .or_else(|| val.get("executiveSummary").and_then(|e| e.get("verdict")))
        .or_else(|| val.get("verdict"))
        .or_else(|| val.get("riskLevel"))
        .or_else(|| val.get("classification"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);

    let yara_hits = val
        .get("yaraResults")
        .or_else(|| val.get("yaraMatches"))
        .or_else(|| val.get("yara"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    item.as_str().map(ToString::to_string).or_else(|| {
                        item.get("ruleName")
                            .or_else(|| item.get("rule"))
                            .or_else(|| item.get("name"))
                            .and_then(|r| r.as_str())
                            .map(ToString::to_string)
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let yara_coverage = val
        .get("yaraCoverage")
        .or_else(|| val.get("analysis").and_then(|a| a.get("yaraCoverage")))
        .and_then(|v| {
            v.as_str().map(ToString::to_string).or_else(|| {
                v.get("mode")
                    .or_else(|| v.get("status"))
                    .and_then(|s| s.as_str())
                    .map(ToString::to_string)
            })
        });

    let mitre_techniques = val
        .get("analysis")
        .and_then(|a| a.get("mitreTechniques"))
        .or_else(|| val.get("mitreTechniques"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    item.as_str().map(ToString::to_string).or_else(|| {
                        item.get("id")
                            .or_else(|| item.get("technique"))
                            .or_else(|| item.get("name"))
                            .and_then(|s| s.as_str())
                            .map(ToString::to_string)
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let behavior_attached = val
        .get("behaviorObservation")
        .is_some_and(serde_json::Value::is_object);

    Ok(AsphDexStaticSummary {
        sha256,
        score,
        verdict,
        yara_hits,
        yara_coverage,
        mitre_techniques,
        behavior_attached,
    })
}

/// Run AsphDex static CLI (`node asphdex.js analyze --json --engine auto --privacy`) and optionally
/// attach a VespDex `asphdex-behavior-report` v1 JSON via `--behavior`.
pub fn run_asphdex_static_with_behavior(
    sample_path: &Path,
    out_path: &Path,
    behavior_path: Option<&Path>,
) -> Result<AsphDexStaticSummary, std::io::Error> {
    let (node_bin, asphdex_js) = find_asphdex_cli().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "AsphDex CLI or Node.js not found",
        )
    })?;
    let mut cmd = Command::new(node_bin);
    cmd.arg(&asphdex_js)
        .args(["analyze", "--json", "--engine", "auto", "--privacy"]);
    if let Some(beh) = behavior_path
        && beh.is_file()
        && asphdex_has_behavior_report(&asphdex_js)
    {
        cmd.arg("--behavior").arg(beh);
    }
    let output = cmd.arg(sample_path).output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(std::io::Error::other(format!(
            "asphdex CLI failed: {stderr}"
        )));
    }
    let json_raw = String::from_utf8_lossy(&output.stdout).to_string();
    std::fs::write(out_path, &json_raw)?;
    parse_asphdex_static_summary(&json_raw).map_err(std::io::Error::other)
}

/// Run AsphDex static CLI (`node asphdex.js analyze --json --engine auto --privacy <sample>`) and save output.
pub fn run_asphdex_static(
    sample_path: &Path,
    out_path: &Path,
) -> Result<AsphDexStaticSummary, std::io::Error> {
    run_asphdex_static_with_behavior(sample_path, out_path, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kinedex_protocol::TelemetrySource;

    #[test]
    fn sanitizes_and_sorts_capture_for_vespdex() {
        let ev1 = TelemetryEvent {
            timestamp: "2026-11-24T10:00:05Z".into(),
            kind: EventKind::DnsQuery,
            detail: "evil.example\nline2".into(),
            process_guid: Some("{AABBCCDD-1111-2222-3333-444455556666}".into()),
            parent_process_guid: Some("{00000000-0000-0000-0000-000000000001}".into()),
            pid: Some(42),
            ppid: Some(4),
            origin: TelemetrySource::HostNetworkSink,
        };
        let ev2 = TelemetryEvent {
            timestamp: "2026-11-24T10:00:01Z".into(),
            kind: EventKind::ProcessStart,
            detail: "sample.exe".into(),
            process_guid: Some("{AABBCCDD-1111-2222-3333-444455556666}".into()),
            parent_process_guid: Some("{00000000-0000-0000-0000-000000000001}".into()),
            pid: Some(42),
            ppid: Some(4),
            origin: TelemetrySource::GuestEtw,
        };

        let ev3 = TelemetryEvent {
            timestamp: "2026-11-24T10:00:02Z".into(),
            kind: EventKind::ProcessStart,
            detail: "image-load: C:\\Users\\Public\\stage2.dll".into(),
            process_guid: Some("{AABBCCDD-1111-2222-3333-444455556666}".into()),
            parent_process_guid: None,
            pid: Some(42),
            ppid: Some(4),
            origin: TelemetrySource::GuestEtw,
        };

        let sha = "a".repeat(64);
        let doc =
            build_vespdex_capture("case 01!", &sha, "kinedex-test", &[ev1, ev2, ev3]).unwrap();
        assert_eq!(doc.case_id, "case-01-");
        assert_eq!(doc.events.len(), 3);
        // Sorted chronologically: process-start first, image-load second (deduped GUID), dns-query third
        assert_eq!(doc.events[0].kind, EventKind::ProcessStart);
        assert!(doc.events[0].parent_process_guid.is_some());
        assert_eq!(doc.events[1].kind, EventKind::ProcessStart);
        assert!(doc.events[1].process_guid.is_none());
        assert!(doc.events[1].parent_process_guid.is_none());
        assert_eq!(doc.events[2].kind, EventKind::DnsQuery);
        assert_eq!(doc.events[2].detail, "evil.example line2");
        // Non-process-start must omit parentProcessGuid per VespDex v1
        assert!(doc.events[2].parent_process_guid.is_none());
        assert_eq!(
            doc.events[0].process_guid.as_deref(),
            Some("aabbccdd-1111-2222-3333-444455556666")
        );
        let win = doc.capture_window.as_ref().unwrap();
        assert_eq!(win.start, "2026-11-24T10:00:01Z");
        assert_eq!(win.end, "2026-11-24T10:00:05Z");
    }

    #[test]
    fn parses_banshee_and_asphdex_summaries() {
        let b_json = r#"{"sample_sha256":"abc","event_count":3,"observables":{"iocs":[{"value":"192.0.2.1","kind":"ip","first_line":3}]}}"#;
        let b = parse_banshee_summary(b_json).unwrap();
        assert_eq!(b.event_count, 3);
        assert_eq!(b.iocs.len(), 1);
        assert_eq!(b.iocs[0].value, "192.0.2.1");

        let b_extract = r#"{"sample_sha256":"abc","iocs":[{"kind":"domain","value":"tele.kinedex.local","first_line":1},{"kind":"hash","value":"abc","first_line":1}]}"#;
        let be = parse_banshee_summary(b_extract).unwrap();
        assert_eq!(be.iocs.len(), 1);
        assert_eq!(be.iocs[0].value, "tele.kinedex.local");

        let b_raw_extract = r#"{"iocs":[{"kind":"domain","value":"c2.example","first_line":2},{"kind":"hash","value":"DEAD","first_line":1}]}"#;
        let mut bf = parse_banshee_summary(b_raw_extract).unwrap();
        assert!(bf.sample_sha256.is_empty());
        assert_eq!(bf.event_count, 0);
        finalize_banshee_summary(&mut bf, "dead", 9);
        assert_eq!(bf.sample_sha256, "dead");
        assert_eq!(bf.event_count, 9);
        assert_eq!(bf.iocs.len(), 1);
        assert_eq!(bf.iocs[0].value, "c2.example");

        let a_json = r#"{"hashes":{"sha256":"DEAD"},"yaraCoverage":"native-complete","behaviorObservation":{"caseId":"c1"},"analysis":{"threatScore":42,"threatLevel":"medium","mitreTechniques":["T1059.001","T1547.001"]},"yaraResults":[{"rule":"Suspicious_Rule"},{"ruleName":"Obfuscation_PowerShell_EncodedCommand"}]}"#;
        let a = parse_asphdex_static_summary(a_json).unwrap();
        assert_eq!(a.sha256, "dead");
        assert_eq!(a.score, Some(42));
        assert_eq!(a.verdict.as_deref(), Some("medium"));
        assert_eq!(a.yara_coverage.as_deref(), Some("native-complete"));
        assert!(a.behavior_attached);
        assert_eq!(
            a.mitre_techniques,
            vec!["T1059.001".to_string(), "T1547.001".to_string()]
        );
        assert_eq!(
            a.yara_hits,
            vec![
                "Suspicious_Rule".to_string(),
                "Obfuscation_PowerShell_EncodedCommand".to_string(),
            ]
        );
    }

    #[test]
    fn detail_truncation_respects_utf8_boundaries() {
        let long_tr = "ğ".repeat(700); // 1400 UTF-8 bytes
        let sanitized = sanitize_detail(&long_tr);
        assert!(sanitized.len() <= MAX_DETAIL_BYTES);
        assert!(std::str::from_utf8(sanitized.as_bytes()).is_ok());
    }

    #[test]
    fn detects_asphdex_behavior_report_capability() {
        let root = std::env::temp_dir().join(format!("kinedex-asph-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bin_dir = root.join("bin");
        let js_dir = root.join("js");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&js_dir).unwrap();
        let cli = bin_dir.join("asphdex.js");
        std::fs::write(&cli, "// stub\n").unwrap();
        assert!(!asphdex_has_behavior_report(&cli));

        std::fs::write(js_dir.join("behavior-report.js"), "module.exports = {};\n").unwrap();
        assert!(asphdex_has_behavior_report(&cli));

        let beh_path = root.join("behavior.json");
        std::fs::write(
            &beh_path,
            r#"{"kind":"asphdex-behavior-report","schemaVersion":1,"caseId":"demo","sampleSha256":"DEAD","processes":{"p1":{"image":"a.exe"},"p2":{"image":"b.exe"}},"unattributedEventCount":3,"events":[1,2,3,4,5]}"#,
        )
        .unwrap();
        let vsum = inspect_vespdex_behavior_summary(&beh_path).unwrap();
        assert_eq!(vsum.case_id.as_deref(), Some("demo"));
        assert_eq!(vsum.sample_sha256.as_deref(), Some("dead"));
        assert_eq!(vsum.event_count, 5);
        assert_eq!(vsum.unattributed_events, 3);
        assert_eq!(vsum.process_count, 2);

        let mut tools = EcosystemTools::default();
        assert!(!tools.ecosystem_ready());
        tools.vespdex = Some(cli.clone());
        tools.banshee = Some(cli.clone());
        tools.asphdex_cli = Some(cli);
        assert!(tools.ecosystem_ready());

        let _ = std::fs::remove_dir_all(&root);
    }
}
