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

/// VespDex v1 input capture document (`capture.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VespDexCaptureV1 {
    pub schema_version: u32,
    pub case_id: String,
    pub sample_sha256: String,
    pub source: String,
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

    let mut mapped: Vec<(i128, VespDexCaptureEvent)> = events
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
            (
                parsed_ns,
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
    mapped.sort_by_key(|(ns, _)| *ns);
    let events_vec: Vec<VespDexCaptureEvent> = mapped
        .into_iter()
        .take(MAX_VESPDEX_EVENTS)
        .map(|(_, ev)| ev)
        .collect();

    let doc = VespDexCaptureV1 {
        schema_version: 1,
        case_id: safe_case,
        sample_sha256: safe_sha,
        source: sanitize_detail(source),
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

        let sha = "a".repeat(64);
        let doc = build_vespdex_capture("case 01!", &sha, "kinedex-test", &[ev1, ev2]).unwrap();
        assert_eq!(doc.case_id, "case-01-");
        assert_eq!(doc.events.len(), 2);
        // Sorted chronologically: process-start first, dns-query second
        assert_eq!(doc.events[0].kind, EventKind::ProcessStart);
        assert!(doc.events[0].parent_process_guid.is_some());
        assert_eq!(doc.events[1].kind, EventKind::DnsQuery);
        assert_eq!(doc.events[1].detail, "evil.example line2");
        // Non-process-start must omit parentProcessGuid per VespDex v1
        assert!(doc.events[1].parent_process_guid.is_none());
        assert_eq!(
            doc.events[0].process_guid.as_deref(),
            Some("aabbccdd-1111-2222-3333-444455556666")
        );
    }

    #[test]
    fn detail_truncation_respects_utf8_boundaries() {
        let long_tr = "ğ".repeat(700); // 1400 UTF-8 bytes
        let sanitized = sanitize_detail(&long_tr);
        assert!(sanitized.len() <= MAX_DETAIL_BYTES);
        assert!(std::str::from_utf8(sanitized.as_bytes()).is_ok());
    }
}
