use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

/// Hard cap on a single NDJSON IPC frame from an untrusted guest VM (16 MiB).
pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum telemetry events accepted per batch frame.
pub const MAX_BATCH_EVENTS: usize = 512;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("IPC frame exceeded maximum size of {MAX_IPC_FRAME_BYTES} bytes")]
    FrameTooLarge,
    #[error("IPC connection closed cleanly")]
    Eof,
    #[error("JSON serialization/deserialization failed: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid hex payload: {0}")]
    InvalidHex(String),
}

/// Supported dynamic observation categories (aligned with VespDex v1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventKind {
    ProcessStart,
    FileWrite,
    RegistryWrite,
    NetworkConnection,
    DnsQuery,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProcessStart => "process-start",
            Self::FileWrite => "file-write",
            Self::RegistryWrite => "registry-write",
            Self::NetworkConnection => "network-connection",
            Self::DnsQuery => "dns-query",
        }
    }
}

/// Origin subsystem that observed an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TelemetrySource {
    #[default]
    GuestAgent,
    GuestEtw,
    GuestHook,
    HostNetworkSink,
    Simulator,
}

/// Canonical dynamic telemetry event exchanged between Guest/NetworkSink and Orchestrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryEvent {
    pub timestamp: String,
    pub kind: EventKind,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_process_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    #[serde(default)]
    pub origin: TelemetrySource,
}

impl TelemetryEvent {
    pub fn new_now(kind: EventKind, detail: impl Into<String>, origin: TelemetrySource) -> Self {
        let timestamp = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        Self {
            timestamp,
            kind,
            detail: detail.into(),
            process_guid: None,
            parent_process_guid: None,
            pid: None,
            ppid: None,
            origin,
        }
    }
}

/// Execution constraints sent from Host to Guest Agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionPolicy {
    pub timeout_secs: u64,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub capture_screenshots: bool,
}

impl Default for ExecutionPolicy {
    fn default() -> Self {
        Self {
            timeout_secs: 60,
            args: Vec::new(),
            capture_screenshots: true,
        }
    }
}

/// Bidirectional NDJSON wire messages between Host Orchestrator and Guest Agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum WireMessage {
    AgentHello {
        agent_version: String,
        os_arch: String,
        hostname: String,
    },
    HostAck {
        case_id: String,
    },
    ExecuteSample {
        case_id: String,
        file_name: String,
        sample_sha256: String,
        payload_hex: String,
        policy: ExecutionPolicy,
    },
    TelemetryBatch {
        events: Vec<TelemetryEvent>,
    },
    Heartbeat {
        uptime_secs: u64,
    },
    ExecutionFinished {
        exit_code: Option<i32>,
        timed_out: bool,
        error: Option<String>,
    },
    TerminateExecution,
}

/// Encode bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode lowercase or uppercase hexadecimal string into bytes.
pub fn decode_hex(input: &str) -> Result<Vec<u8>, ProtocolError> {
    let trimmed = input.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err(ProtocolError::InvalidHex("odd hex length".to_string()));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, ProtocolError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ProtocolError::InvalidHex(format!(
            "invalid hex byte 0x{b:02x}"
        ))),
    }
}

/// Write a single bounded NDJSON wire frame.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &WireMessage,
) -> Result<(), ProtocolError> {
    let mut encoded = serde_json::to_vec(msg)?;
    if encoded.len() + 1 > MAX_IPC_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge);
    }
    encoded.push(b'\n');
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a single bounded NDJSON wire frame without trusting guest lengths.
pub async fn read_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<WireMessage, ProtocolError> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if total == 0 {
                return Err(ProtocolError::Eof);
            }
            break;
        }
        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            total += newline_pos + 1;
            if total > MAX_IPC_FRAME_BYTES {
                return Err(ProtocolError::FrameTooLarge);
            }
            buf.extend_from_slice(&available[..newline_pos]);
            reader.consume(newline_pos + 1);
            break;
        } else {
            total += available.len();
            if total > MAX_IPC_FRAME_BYTES {
                return Err(ProtocolError::FrameTooLarge);
            }
            buf.extend_from_slice(available);
            let len = available.len();
            reader.consume(len);
        }
    }

    let msg: WireMessage = serde_json::from_slice(&buf)?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[test]
    fn hex_roundtrip() {
        let data = b"\x00\x4d\x5a\xffhello";
        let hex = encode_hex(data);
        assert_eq!(hex, "004d5aff68656c6c6f");
        let decoded = decode_hex(&hex).unwrap();
        assert_eq!(decoded, data);
    }

    #[tokio::test]
    async fn frame_roundtrip() {
        let msg = WireMessage::AgentHello {
            agent_version: "0.1.0".into(),
            os_arch: "x86_64".into(),
            hostname: "sandbox-win11".into(),
        };
        let mut pipe = Vec::new();
        write_frame(&mut pipe, &msg).await.unwrap();

        let mut reader = BufReader::new(&pipe[..]);
        let decoded = read_frame(&mut reader).await.unwrap();
        assert_eq!(decoded, msg);
    }
}
