use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

/// Hard cap on a single NDJSON IPC frame from an untrusted guest VM (16 MiB).
pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum telemetry events accepted per batch frame.
pub const MAX_BATCH_EVENTS: usize = 512;

/// Hard cap on a decoded VM screenshot payload (2 MiB).
pub const MAX_SCREENSHOT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum screenshots captured and stored per sandbox run.
pub const MAX_SCREENSHOTS_PER_RUN: usize = 12;

/// Hard cap on a single quarantined dropped artifact transferred from Guest to Host (2 MiB).
pub const MAX_ARTIFACT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum dropped artifacts collected and quarantined per sandbox run.
pub const MAX_ARTIFACTS_PER_RUN: usize = 8;

/// Hard cap on a single guest console chunk frame (4 KiB).
pub const MAX_CONSOLE_CHUNK_BYTES: usize = 4096;

/// Hard cap on total guest stdout/stderr captured per sandbox run (64 KiB).
pub const MAX_CONSOLE_BYTES_PER_RUN: usize = 64 * 1024;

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

    /// True only when this event represents an actual process creation record rather than
    /// overloaded sub-telemetry (`image-load:`, `amsi-scan:`, `ps-scriptblock:`, etc.).
    pub fn is_plain_process_start(&self) -> bool {
        self.kind == EventKind::ProcessStart
            && !self.detail.starts_with("image-load: ")
            && !self.detail.starts_with("amsi-scan: ")
            && !self.detail.starts_with("ps-scriptblock: ")
            && !self.detail.starts_with("ps-module: ")
            && !self.detail.starts_with("process-stop: ")
            && !self.detail.starts_with("task-scheduler: ")
            && !self.detail.starts_with("wmi-activity: ")
            && !self.detail.starts_with("dotnet-etw: ")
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
    #[serde(default = "default_true")]
    pub collect_artifacts: bool,
}

fn default_true() -> bool {
    true
}

impl Default for ExecutionPolicy {
    fn default() -> Self {
        Self {
            timeout_secs: 60,
            args: Vec::new(),
            capture_screenshots: true,
            collect_artifacts: true,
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
    ScreenshotFrame {
        sequence: u32,
        timestamp: String,
        width: u32,
        height: u32,
        mime_type: String,
        data_hex: String,
    },
    DroppedArtifact {
        file_name: String,
        guest_path: String,
        sha256: String,
        size_bytes: u64,
        data_hex: String,
    },
    ConsoleOutput {
        stream: String,
        text: String,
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

/// Encode tightly packed RGB24 pixels (`width * height * 3`) into an uncompressed Windows BMP.
pub fn encode_rgb24_bmp(width: u32, height: u32, rgb: &[u8]) -> Vec<u8> {
    if width == 0 || height == 0 || rgb.len() < (width as usize) * (height as usize) * 3 {
        return Vec::new();
    }
    let row_stride = (width as usize * 3).div_ceil(4) * 4;
    let pixel_bytes = row_stride * height as usize;
    let file_size = 54 + pixel_bytes;

    let mut bmp = vec![0u8; file_size];
    bmp[0..2].copy_from_slice(b"BM");
    bmp[2..6].copy_from_slice(&(file_size as u32).to_le_bytes());
    bmp[10..14].copy_from_slice(&54u32.to_le_bytes());

    bmp[14..18].copy_from_slice(&40u32.to_le_bytes()); // BITMAPINFOHEADER
    bmp[18..22].copy_from_slice(&(width as i32).to_le_bytes());
    bmp[22..26].copy_from_slice(&(height as i32).to_le_bytes()); // bottom-up
    bmp[26..28].copy_from_slice(&1u16.to_le_bytes()); // planes
    bmp[28..30].copy_from_slice(&24u16.to_le_bytes()); // bpp
    bmp[34..38].copy_from_slice(&(pixel_bytes as u32).to_le_bytes());

    let w = width as usize;
    let h = height as usize;
    for y in 0..h {
        let src_row = (h - 1 - y) * w * 3;
        let dst_row = 54 + y * row_stride;
        for x in 0..w {
            let s = src_row + x * 3;
            let d = dst_row + x * 3;
            bmp[d] = rgb[s + 2]; // B
            bmp[d + 1] = rgb[s + 1]; // G
            bmp[d + 2] = rgb[s]; // R
        }
    }
    bmp
}

/// Safely decode an uncompressed 24-bit or 32-bit Windows BMP into `(width, height, rgba)`.
pub fn decode_bmp_rgba(bytes: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    if bytes.len() < 54 || &bytes[0..2] != b"BM" {
        return None;
    }
    let pixel_offset = u32::from_le_bytes(bytes[10..14].try_into().ok()?) as usize;
    let header_size = u32::from_le_bytes(bytes[14..18].try_into().ok()?);
    if header_size < 40 || pixel_offset >= bytes.len() {
        return None;
    }
    let width_i32 = i32::from_le_bytes(bytes[18..22].try_into().ok()?);
    let height_i32 = i32::from_le_bytes(bytes[22..26].try_into().ok()?);
    let bpp = u16::from_le_bytes(bytes[28..30].try_into().ok()?);
    let compression = u32::from_le_bytes(bytes[30..34].try_into().ok()?);
    if width_i32 <= 0 || height_i32 == 0 || compression != 0 || (bpp != 24 && bpp != 32) {
        return None;
    }
    let width = width_i32 as usize;
    let height = height_i32.unsigned_abs() as usize;
    if width > 3840 || height > 2160 {
        return None;
    }
    let top_down = height_i32 < 0;
    let bytes_per_pixel = (bpp / 8) as usize;
    let row_stride = width.checked_mul(bytes_per_pixel)?.div_ceil(4) * 4;
    let required = pixel_offset.checked_add(row_stride.checked_mul(height)?)?;
    if required > bytes.len() {
        return None;
    }

    let mut rgba = vec![255u8; width * height * 4];
    for y in 0..height {
        let src_y = if top_down { y } else { height - 1 - y };
        let src_row = pixel_offset + src_y * row_stride;
        let dst_row = y * width * 4;
        for x in 0..width {
            let s = src_row + x * bytes_per_pixel;
            let d = dst_row + x * 4;
            rgba[d] = bytes[s + 2];
            rgba[d + 1] = bytes[s + 1];
            rgba[d + 2] = bytes[s];
            rgba[d + 3] = 255;
        }
    }
    Some((width as u32, height as u32, rgba))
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
    async fn frame_roundtrip_and_screenshot_bmp() {
        let rgb = vec![0x28u8, 0xff, 0x73, 0x05, 0x08, 0x06]; // 2x1 pixels
        let bmp = encode_rgb24_bmp(2, 1, &rgb);
        assert_eq!(&bmp[0..2], b"BM");
        let (w, h, rgba) = decode_bmp_rgba(&bmp).unwrap();
        assert_eq!((w, h), (2, 1));
        assert_eq!(&rgba[0..4], &[0x28, 0xff, 0x73, 255]);
        assert_eq!(&rgba[4..8], &[0x05, 0x08, 0x06, 255]);

        let msg = WireMessage::ScreenshotFrame {
            sequence: 1,
            timestamp: "2026-11-24T12:00:00Z".into(),
            width: 2,
            height: 1,
            mime_type: "image/bmp".into(),
            data_hex: encode_hex(&bmp),
        };
        let mut pipe = Vec::new();
        write_frame(&mut pipe, &msg).await.unwrap();

        let mut reader = BufReader::new(&pipe[..]);
        let decoded = read_frame(&mut reader).await.unwrap();
        assert_eq!(decoded, msg);

        let art = WireMessage::DroppedArtifact {
            file_name: "stage2.dll".into(),
            guest_path: r"C:\Temp\stage2.dll".into(),
            sha256: "a".repeat(64),
            size_bytes: 5,
            data_hex: encode_hex(b"hello"),
        };
        let mut art_pipe = Vec::new();
        write_frame(&mut art_pipe, &art).await.unwrap();
        let mut art_reader = BufReader::new(&art_pipe[..]);
        assert_eq!(read_frame(&mut art_reader).await.unwrap(), art);

        let con = WireMessage::ConsoleOutput {
            stream: "stdout".into(),
            text: "stage2 initialized".into(),
        };
        let mut con_pipe = Vec::new();
        write_frame(&mut con_pipe, &con).await.unwrap();
        let mut con_reader = BufReader::new(&con_pipe[..]);
        assert_eq!(read_frame(&mut con_reader).await.unwrap(), con);
    }
}
