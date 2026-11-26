use std::fs::File;
use std::io::{BufWriter, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Thread-safe standard libpcap (`0xa1b2c3d4`, LINKTYPE_ETHERNET = 1) writer.
pub struct PcapWriter {
    inner: Mutex<BufWriter<File>>,
}

impl PcapWriter {
    pub fn create(path: &Path) -> Result<Self, std::io::Error> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = File::create(path)?;
        let mut writer = BufWriter::new(file);
        // Global libpcap header (little-endian magic 0xa1b2c3d4, v2.4, snaplen 65535, Ethernet=1)
        writer.write_all(&0xa1b2c3d4u32.to_le_bytes())?;
        writer.write_all(&2u16.to_le_bytes())?;
        writer.write_all(&4u16.to_le_bytes())?;
        writer.write_all(&0i32.to_le_bytes())?;
        writer.write_all(&0u32.to_le_bytes())?;
        writer.write_all(&65535u32.to_le_bytes())?;
        writer.write_all(&1u32.to_le_bytes())?;
        writer.flush()?;
        Ok(Self {
            inner: Mutex::new(writer),
        })
    }

    pub fn write_udp_packet(&self, src: SocketAddr, dst: SocketAddr, payload: &[u8]) {
        let frame = build_ethernet_ipv4_udp(src, dst, payload);
        self.write_raw_frame(&frame);
    }

    pub fn write_tcp_packet(&self, src: SocketAddr, dst: SocketAddr, payload: &[u8]) {
        let frame = build_ethernet_ipv4_tcp(src, dst, payload);
        self.write_raw_frame(&frame);
    }

    fn write_raw_frame(&self, frame: &[u8]) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let ts_sec = dur.as_secs() as u32;
        let ts_usec = dur.subsec_micros();
        let len = frame.len().min(65535) as u32;

        let _ = guard.write_all(&ts_sec.to_le_bytes());
        let _ = guard.write_all(&ts_usec.to_le_bytes());
        let _ = guard.write_all(&len.to_le_bytes());
        let _ = guard.write_all(&len.to_le_bytes());
        let _ = guard.write_all(&frame[..len as usize]);
        let _ = guard.flush();
    }
}

fn ipv4_octets(addr: SocketAddr) -> [u8; 4] {
    match addr {
        SocketAddr::V4(v4) => v4.ip().octets(),
        SocketAddr::V6(_) => Ipv4Addr::LOCALHOST.octets(),
    }
}

fn build_ethernet_header(out: &mut Vec<u8>) {
    // Destination MAC, Source MAC, EtherType 0x0800 (IPv4)
    out.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    out.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    out.extend_from_slice(&[0x08, 0x00]);
}

fn write_ipv4_header(out: &mut Vec<u8>, proto: u8, total_len: u16, src: [u8; 4], dst: [u8; 4]) {
    let start = out.len();
    out.extend_from_slice(&[
        0x45,
        0x00,
        (total_len >> 8) as u8,
        (total_len & 0xff) as u8,
        0x00,
        0x01,
        0x40,
        0x00,
        64,
        proto,
        0x00,
        0x00,
    ]);
    out.extend_from_slice(&src);
    out.extend_from_slice(&dst);

    let mut sum: u32 = 0;
    for pair in out[start..start + 20].as_chunks::<2>().0 {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    out[start + 10..start + 12].copy_from_slice(&csum.to_be_bytes());
}

fn build_ethernet_ipv4_udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let capped = &payload[..payload.len().min(60000)];
    let udp_len = (8 + capped.len()) as u16;
    let total_len = 20 + udp_len;
    let mut out = Vec::with_capacity(14 + total_len as usize);
    build_ethernet_header(&mut out);
    write_ipv4_header(&mut out, 17, total_len, ipv4_octets(src), ipv4_octets(dst));
    out.extend_from_slice(&src.port().to_be_bytes());
    out.extend_from_slice(&dst.port().to_be_bytes());
    out.extend_from_slice(&udp_len.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00]); // UDP checksum optional in IPv4
    out.extend_from_slice(capped);
    out
}

fn build_ethernet_ipv4_tcp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let capped = &payload[..payload.len().min(60000)];
    let total_len = (20 + 20 + capped.len()) as u16;
    let mut out = Vec::with_capacity(14 + total_len as usize);
    build_ethernet_header(&mut out);
    write_ipv4_header(&mut out, 6, total_len, ipv4_octets(src), ipv4_octets(dst));
    out.extend_from_slice(&src.port().to_be_bytes());
    out.extend_from_slice(&dst.port().to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes()); // seq
    out.extend_from_slice(&0u32.to_be_bytes()); // ack
    out.push(0x50); // data offset 5 (20 bytes)
    out.push(0x18); // PSH | ACK
    out.extend_from_slice(&65535u16.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    out.extend_from_slice(capped);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientHelloInfo {
    pub sni: Option<String>,
    pub tls_version: u16,
    pub cipher_count: usize,
    pub extension_ids: Vec<u16>,
    pub ja3_string: String,
    pub ja3_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestInfo {
    pub method: String,
    pub path: String,
    pub host: Option<String>,
    pub user_agent: Option<String>,
    pub body_preview: Option<String>,
}

fn is_tls_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a
}

fn join_u16_dash(vals: &[u16]) -> String {
    vals.iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join("-")
}

/// Safely parse TLS ClientHello metadata (version, SNI, extensions, and JA3 CSV fingerprint).
pub fn parse_tls_client_hello(buf: &[u8]) -> Option<TlsClientHelloInfo> {
    // TLS record header: ContentType=0x16 (Handshake), Version (2), Length (2)
    if buf.len() < 43 || buf[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let record = buf.get(5..5 + rec_len.min(buf.len() - 5))?;

    // Handshake header: HandshakeType=0x01 (ClientHello), Length (3)
    if record.len() < 38 || record[0] != 0x01 {
        return None;
    }
    let tls_version = u16::from_be_bytes([record[4], record[5]]);
    // ClientHello: Version(2) + Random(32) = offset 38
    let mut idx = 38usize;
    let sid_len = *record.get(idx)? as usize;
    idx = idx.checked_add(1 + sid_len)?;

    let cs_hi = *record.get(idx)? as usize;
    let cs_lo = *record.get(idx + 1)? as usize;
    let cs_len = (cs_hi << 8) | cs_lo;
    let cs_start = idx + 2;
    let cs_end = cs_start.checked_add(cs_len)?;
    let cs_bytes = record.get(cs_start..cs_end)?;
    let cipher_count = cs_len / 2;
    let mut ciphers = Vec::with_capacity(cipher_count);
    for pair in cs_bytes.as_chunks::<2>().0 {
        let code = u16::from_be_bytes([pair[0], pair[1]]);
        if !is_tls_grease(code) {
            ciphers.push(code);
        }
    }
    idx = cs_end;

    let comp_len = *record.get(idx)? as usize;
    idx = idx.checked_add(1 + comp_len)?;

    let mut sni = None;
    let mut extension_ids = Vec::new();
    let mut curves = Vec::new();
    let mut ec_points = Vec::new();

    if let (Some(&ext_hi), Some(&ext_lo)) = (record.get(idx), record.get(idx + 1)) {
        let ext_total = ((ext_hi as usize) << 8) | (ext_lo as usize);
        idx += 2;
        let ext_end = idx.checked_add(ext_total)?.min(record.len());
        while idx + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([record[idx], record[idx + 1]]);
            let ext_len = u16::from_be_bytes([record[idx + 2], record[idx + 3]]) as usize;
            idx += 4;
            if idx + ext_len > ext_end {
                break;
            }
            if !is_tls_grease(ext_type) {
                extension_ids.push(ext_type);
            }
            let ext_body = &record[idx..idx + ext_len];
            if ext_type == 0x0000 && ext_len >= 5 && ext_body[2] == 0x00 {
                let name_len = u16::from_be_bytes([ext_body[3], ext_body[4]]) as usize;
                if let Some(host_bytes) = ext_body.get(5..5 + name_len)
                    && let Ok(raw_host) = std::str::from_utf8(host_bytes)
                {
                    let host = raw_host.trim();
                    if !host.is_empty() && !host.chars().any(char::is_control) {
                        sni = Some(host.to_string());
                    }
                }
            } else if ext_type == 0x000a && ext_len >= 2 {
                let groups_len = u16::from_be_bytes([ext_body[0], ext_body[1]]) as usize;
                if let Some(groups) = ext_body.get(2..2 + groups_len.min(ext_len - 2)) {
                    for pair in groups.as_chunks::<2>().0 {
                        let g = u16::from_be_bytes([pair[0], pair[1]]);
                        if !is_tls_grease(g) {
                            curves.push(g);
                        }
                    }
                }
            } else if ext_type == 0x000b && ext_len >= 1 {
                let pts_len = ext_body[0] as usize;
                if let Some(pts) = ext_body.get(1..1 + pts_len.min(ext_len - 1)) {
                    for &pt in pts {
                        ec_points.push(u16::from(pt));
                    }
                }
            }
            idx += ext_len;
        }
    }

    let ja3_string = format!(
        "{tls_version},{},{},{},{}",
        join_u16_dash(&ciphers),
        join_u16_dash(&extension_ids),
        join_u16_dash(&curves),
        join_u16_dash(&ec_points),
    );
    let ja3_hash = md5_hex(ja3_string.as_bytes());

    Some(TlsClientHelloInfo {
        sni,
        tls_version,
        cipher_count,
        extension_ids,
        ja3_string,
        ja3_hash,
    })
}

/// Pure-Rust RFC 1321 MD5 hex digest used for standard JA3 TLS fingerprints.
pub fn md5_hex(input: &[u8]) -> String {
    const SHIFTS: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) =
        (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (dst, src) in m.iter_mut().zip(chunk.as_chunks::<4>().0) {
            *dst = u32::from_le_bytes(*src);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64usize {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(sum.rotate_left(SHIFTS[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = String::with_capacity(32);
    for word in [a0, b0, c0, d0] {
        for byte in word.to_le_bytes() {
            use std::fmt::Write;
            let _ = write!(out, "{byte:02x}");
        }
    }
    out
}

/// Safely extract the Server Name Indication (SNI) hostname from a TLS ClientHello packet.
pub fn extract_tls_sni(buf: &[u8]) -> Option<String> {
    parse_tls_client_hello(buf).and_then(|info| info.sni)
}

fn clean_http_field(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Parse an HTTP/1.x request head cleanly (method, path, Host, User-Agent, and optional body preview).
pub fn parse_http_request(buf: &[u8]) -> Option<HttpRequestInfo> {
    const METHODS: &[&str] = &[
        "GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "PATCH", "CONNECT",
    ];
    let sep_pos = buf.windows(4).position(|w| w == b"\r\n\r\n");
    let head_end = sep_pos
        .map(|pos| pos + 4)
        .unwrap_or_else(|| buf.len().min(4096));
    let head_text = std::str::from_utf8(&buf[..head_end]).ok()?;
    let mut lines = head_text.lines();
    let req_line = lines.next()?.trim();
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?;
    let raw_path = parts.next()?;
    let version = parts.next()?;
    if !METHODS.contains(&method) || !version.starts_with("HTTP/") {
        return None;
    }

    let mut host = None;
    let mut user_agent = None;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let cleaned = clean_http_field(val, 160);
            if cleaned.is_empty() {
                continue;
            }
            if lower == "host" && host.is_none() {
                host = Some(clean_http_field(&cleaned, 128));
            } else if lower == "user-agent" && user_agent.is_none() {
                user_agent = Some(cleaned);
            }
        }
    }

    let body_preview = sep_pos.and_then(|pos| {
        let body = &buf[pos + 4..];
        if body.is_empty() {
            return None;
        }
        let lossy = String::from_utf8_lossy(&body[..body.len().min(256)]);
        let cleaned = clean_http_field(&lossy, 160);
        (!cleaned.is_empty()).then_some(cleaned)
    });

    Some(HttpRequestInfo {
        method: method.to_string(),
        path: clean_http_field(raw_path, 256),
        host,
        user_agent,
        body_preview,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_sni_from_synthetic_tls_client_hello() {
        let sni_host = b"c2.tls-beacon.test";
        // SNI extension body: list_len(2) + type(1=0) + host_len(2) + host
        let mut sni_ext = Vec::new();
        let entry_len = 3 + sni_host.len() as u16;
        sni_ext.extend_from_slice(&entry_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_host);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name
        extensions.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext);
        // Supported groups (0x000a): list_len=2, x25519 (29)
        extensions.extend_from_slice(&0x000au16.to_be_bytes());
        extensions.extend_from_slice(&4u16.to_be_bytes());
        extensions.extend_from_slice(&2u16.to_be_bytes());
        extensions.extend_from_slice(&29u16.to_be_bytes());
        // EC point formats (0x000b): len=1, uncompressed (0)
        extensions.extend_from_slice(&0x000bu16.to_be_bytes());
        extensions.extend_from_slice(&2u16.to_be_bytes());
        extensions.push(1);
        extensions.push(0);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0x11; 32]); // Random
        body.push(0x00); // Session ID len 0
        body.extend_from_slice(&[0x00, 0x04, 0x0a, 0x0a, 0x13, 0x01]); // GREASE + TLS_AES_128_GCM_SHA256
        body.extend_from_slice(&[0x01, 0x00]); // 1 compression method (null)
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = vec![0x01]; // ClientHello
        let hs_len = body.len() as u32;
        handshake.push(((hs_len >> 16) & 0xff) as u8);
        handshake.push(((hs_len >> 8) & 0xff) as u8);
        handshake.push((hs_len & 0xff) as u8);
        handshake.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);

        assert_eq!(
            extract_tls_sni(&record).as_deref(),
            Some("c2.tls-beacon.test")
        );
        let info = parse_tls_client_hello(&record).expect("valid TLS ClientHello");
        assert_eq!(info.tls_version, 0x0303);
        assert_eq!(info.cipher_count, 2);
        assert_eq!(info.ja3_string, "771,4865,0-10-11,29,0");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(info.ja3_hash.len(), 32);
        assert!(info.ja3_hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn parses_http_request_host_and_user_agent() {
        let req = b"GET /stage2.bin HTTP/1.1\r\nHost: c2.evil.local:8443\r\nUser-Agent: KineDexTest/1.0\r\n\r\n";
        let info = parse_http_request(req).expect("valid HTTP request");
        assert_eq!(info.method, "GET");
        assert_eq!(info.path, "/stage2.bin");
        assert_eq!(info.host.as_deref(), Some("c2.evil.local:8443"));
        assert_eq!(info.user_agent.as_deref(), Some("KineDexTest/1.0"));
        assert!(info.body_preview.is_none());
        assert!(parse_http_request(b"\x16\x03\x01binary").is_none());

        let post =
            b"POST /exfil HTTP/1.1\r\nHost: drop.c2.test\r\n\r\nuser=victim&host=WIN11-SANDBOX";
        let post_info = parse_http_request(post).expect("valid POST request");
        assert_eq!(post_info.method, "POST");
        assert_eq!(
            post_info.body_preview.as_deref(),
            Some("user=victim&host=WIN11-SANDBOX")
        );
    }

    #[test]
    fn writes_valid_pcap_global_header_and_packet() {
        let dir = tempfile::tempdir().unwrap();
        let pcap_path = dir.path().join("test.pcap");
        let writer = PcapWriter::create(&pcap_path).unwrap();
        writer.write_udp_packet(
            SocketAddr::from(([192, 168, 56, 10], 51234)),
            SocketAddr::from(([192, 168, 56, 1], 53)),
            b"dns-payload",
        );

        let bytes = std::fs::read(&pcap_path).unwrap();
        assert!(bytes.len() > 24 + 16 + 42);
        assert_eq!(&bytes[0..4], &0xa1b2c3d4u32.to_le_bytes());
    }
}
