use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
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
    pub alpn_protocols: Vec<String>,
    pub ja3_string: String,
    pub ja3_hash: String,
    pub ja4_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawProtocolProbe {
    pub protocol: &'static str,
    pub detail: String,
    pub target_domain: Option<String>,
    pub needs_socks5_connect: bool,
    pub response: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestInfo {
    pub method: String,
    pub path: String,
    pub host: Option<String>,
    pub user_agent: Option<String>,
    pub content_type: Option<String>,
    pub cookie: Option<String>,
    pub authorization: Option<String>,
    pub upgrade: Option<String>,
    pub custom_headers: Vec<String>,
    pub body_preview: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DohQueryInfo {
    pub qname: String,
    pub qtype: u16,
    pub wire_query: Option<Vec<u8>>,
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
    let mut alpn_protocols = Vec::new();
    let mut sig_algs = Vec::new();
    let mut supported_version: Option<u16> = None;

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
            } else if ext_type == 0x000d && ext_len >= 2 {
                let sig_len = u16::from_be_bytes([ext_body[0], ext_body[1]]) as usize;
                if let Some(sigs) = ext_body.get(2..2 + sig_len.min(ext_len - 2)) {
                    for pair in sigs.as_chunks::<2>().0 {
                        sig_algs.push(u16::from_be_bytes([pair[0], pair[1]]));
                    }
                }
            } else if ext_type == 0x0010 && ext_len >= 2 {
                let list_len = u16::from_be_bytes([ext_body[0], ext_body[1]]) as usize;
                let mut pos = 2usize;
                let end = (2 + list_len).min(ext_len);
                while pos < end {
                    let proto_len = ext_body[pos] as usize;
                    pos += 1;
                    if proto_len == 0 || pos + proto_len > end {
                        break;
                    }
                    if let Ok(proto) = std::str::from_utf8(&ext_body[pos..pos + proto_len]) {
                        let cleaned = clean_http_field(proto, 32);
                        if !cleaned.is_empty() && alpn_protocols.len() < 8 {
                            alpn_protocols.push(cleaned);
                        }
                    }
                    pos += proto_len;
                }
            } else if ext_type == 0x002b && ext_len >= 1 {
                let list_len = ext_body[0] as usize;
                if let Some(vers) = ext_body.get(1..1 + list_len.min(ext_len - 1)) {
                    for pair in vers.as_chunks::<2>().0 {
                        let ver = u16::from_be_bytes([pair[0], pair[1]]);
                        if !is_tls_grease(ver) && supported_version.is_none_or(|cur| ver > cur) {
                            supported_version = Some(ver);
                        }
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
    let ja4_hash = compute_ja4_hash(
        supported_version.unwrap_or(tls_version),
        sni.is_some(),
        &ciphers,
        &extension_ids,
        &sig_algs,
        alpn_protocols.first().map(String::as_str),
    );

    Some(TlsClientHelloInfo {
        sni,
        tls_version,
        cipher_count,
        extension_ids,
        alpn_protocols,
        ja3_string,
        ja3_hash,
        ja4_hash,
    })
}

fn sha256_prefix_12(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(12);
    for byte in &digest[..6] {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn compute_ja4_hash(
    effective_version: u16,
    has_sni: bool,
    ciphers: &[u16],
    extensions: &[u16],
    sig_algs: &[u16],
    first_alpn: Option<&str>,
) -> String {
    let ver_code = match effective_version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00",
    };
    let sni_flag = if has_sni { 'd' } else { 'i' };
    let cipher_cnt = ciphers.len().min(99);
    let ext_cnt = extensions.len().min(99);
    let alpn_code = first_alpn
        .and_then(|proto| {
            let bytes = proto.as_bytes();
            let first = *bytes.first()?;
            let last = *bytes.last()?;
            (first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric())
                .then(|| format!("{}{}", first as char, last as char))
        })
        .unwrap_or_else(|| "00".to_string());

    let mut sorted_ciphers = ciphers.to_vec();
    sorted_ciphers.sort_unstable();
    let ja4_b = if sorted_ciphers.is_empty() {
        "000000000000".to_string()
    } else {
        let csv = sorted_ciphers
            .iter()
            .map(|c| format!("{c:04x}"))
            .collect::<Vec<_>>()
            .join(",");
        sha256_prefix_12(&csv)
    };

    let mut sorted_exts: Vec<u16> = extensions
        .iter()
        .copied()
        .filter(|ext| !matches!(*ext, 0x0000 | 0x0010))
        .collect();
    sorted_exts.sort_unstable();
    let exts_csv = sorted_exts
        .iter()
        .map(|ext| format!("{ext:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_c_input = if exts_csv.is_empty() && sig_algs.is_empty() {
        String::new()
    } else if sig_algs.is_empty() {
        exts_csv
    } else {
        let sigs_csv = sig_algs
            .iter()
            .map(|sig| format!("{sig:04x}"))
            .collect::<Vec<_>>()
            .join(",");
        if exts_csv.is_empty() {
            sigs_csv
        } else {
            format!("{exts_csv}_{sigs_csv}")
        }
    };
    let ja4_c = if ja4_c_input.is_empty() {
        "000000000000".to_string()
    } else {
        sha256_prefix_12(&ja4_c_input)
    };

    format!("t{ver_code}{sni_flag}{cipher_cnt:02}{ext_cnt:02}{alpn_code}_{ja4_b}_{ja4_c}")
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
    let mut content_type = None;
    let mut cookie = None;
    let mut authorization = None;
    let mut upgrade = None;
    let mut custom_headers = Vec::new();
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let header_name = name.trim();
            let lower = header_name.to_ascii_lowercase();
            let cleaned = clean_http_field(val, 160);
            if cleaned.is_empty() {
                continue;
            }
            if lower == "host" && host.is_none() {
                host = Some(clean_http_field(&cleaned, 128));
            } else if lower == "user-agent" && user_agent.is_none() {
                user_agent = Some(cleaned);
            } else if lower == "content-type" && content_type.is_none() {
                content_type = Some(clean_http_field(&cleaned, 96));
            } else if lower == "cookie" && cookie.is_none() {
                cookie = Some(clean_http_field(&cleaned, 128));
            } else if lower == "authorization" && authorization.is_none() {
                authorization = Some(clean_http_field(&cleaned, 128));
            } else if lower == "upgrade" && upgrade.is_none() {
                upgrade = Some(clean_http_field(&cleaned, 64));
            } else if lower.starts_with("x-") && custom_headers.len() < 4 && header_name.len() <= 40
            {
                let safe_name = clean_http_field(header_name, 40);
                custom_headers.push(format!("{safe_name}={}", clean_http_field(&cleaned, 96)));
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
        content_type,
        cookie,
        authorization,
        upgrade,
        custom_headers,
        body_preview,
    })
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'-' | b'+' => Some(62),
            b'_' | b'/' => Some(63),
            _ => None,
        }
    }

    let cleaned: Vec<u8> = input
        .bytes()
        .take_while(|&b| b != b'=')
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.len() < 4 {
        return None;
    }

    let mut out = Vec::with_capacity((cleaned.len() * 3) / 4);
    let mut idx = 0usize;
    while idx < cleaned.len() {
        let rem = cleaned.len() - idx;
        if rem == 1 {
            return None;
        }
        let a = val(cleaned[idx])?;
        let b = val(cleaned[idx + 1])?;
        out.push((a << 2) | (b >> 4));
        if rem >= 3 {
            let c = val(cleaned[idx + 2])?;
            out.push((b << 4) | (c >> 2));
            if rem >= 4 {
                let d = val(cleaned[idx + 3])?;
                out.push((c << 6) | d);
            }
        }
        idx += 4;
    }
    Some(out)
}

fn parse_doh_qtype(raw: &str) -> u16 {
    let up = raw.trim().to_ascii_uppercase();
    match up.as_str() {
        "AAAA" => 28,
        "TXT" => 16,
        "HTTPS" => 65,
        _ => up.parse::<u16>().unwrap_or(1),
    }
}

/// Extract a DNS-over-HTTPS (DoH JSON GET or RFC 8484 DNS wire GET/POST) query cleanly.
pub fn parse_doh_request(buf: &[u8], req: &HttpRequestInfo) -> Option<DohQueryInfo> {
    let (base_path, query_str) = req
        .path
        .split_once('?')
        .map_or((req.path.as_str(), ""), |(p, q)| (p, q));
    let lower_base = base_path.to_ascii_lowercase();
    let is_doh_ctype = req
        .content_type
        .as_deref()
        .is_some_and(|c| c.to_ascii_lowercase().contains("application/dns-"));
    let is_doh_path = lower_base == "/dns-query" || lower_base == "/resolve";
    if !is_doh_path && !is_doh_ctype {
        return None;
    }

    if req.method == "POST"
        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
    {
        let body = &buf[pos + 4..];
        if let Some(q) = crate::parse_dns_question(body) {
            return Some(DohQueryInfo {
                qname: q.qname,
                qtype: q.qtype,
                wire_query: Some(body.to_vec()),
            });
        }
    }

    let mut qname: Option<String> = None;
    let mut qtype = 1u16;
    for pair in query_str.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        match k.to_ascii_lowercase().as_str() {
            "dns" => {
                if let Some(wire) = decode_base64url(v)
                    && let Some(q) = crate::parse_dns_question(&wire)
                {
                    return Some(DohQueryInfo {
                        qname: q.qname,
                        qtype: q.qtype,
                        wire_query: Some(wire),
                    });
                }
            }
            "name" => {
                let safe: String = v
                    .trim()
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                    .take(253)
                    .collect();
                if !safe.is_empty() {
                    qname = Some(safe);
                }
            }
            "type" => qtype = parse_doh_qtype(v),
            _ => {}
        }
    }

    qname.map(|q| DohQueryInfo {
        qname: q,
        qtype,
        wire_query: None,
    })
}

/// Build an RFC 8484 (`application/dns-message`) or JSON (`application/dns-json`) DoH response.
pub fn build_doh_http_response(doh: &DohQueryInfo, sinkhole_ip: Ipv4Addr) -> Vec<u8> {
    if let Some(wire) = &doh.wire_query
        && let Some(dns_reply) = crate::build_dns_response(wire, sinkhole_ip)
    {
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            dns_reply.len()
        )
        .into_bytes();
        resp.extend_from_slice(&dns_reply);
        return resp;
    }

    let safe_name: String = doh
        .qname
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(253)
        .collect();
    let answer_data = match doh.qtype {
        28 => Ipv6Addr::LOCALHOST.to_string(),
        16 => "kinedex-sinkhole".to_string(),
        _ => sinkhole_ip.to_string(),
    };
    let body = format!(
        r#"{{"Status":0,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false,"Question":[{{"name":"{safe_name}","type":{}}}],"Answer":[{{"name":"{safe_name}","type":{},"TTL":60,"data":"{answer_data}"}}]}}"#,
        doh.qtype, doh.qtype
    );
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Build a valid minimal TLS fatal alert record (`handshake_failure`) for TLS sinkhole peers.
pub fn build_tls_handshake_failure_alert(tls_version: u16) -> [u8; 7] {
    let ver = tls_version.to_be_bytes();
    let minor = if ver[0] == 0x03 && matches!(ver[1], 0x01..=0x03) {
        ver[1]
    } else {
        0x03
    };
    [0x15, 0x03, minor, 0x00, 0x02, 0x02, 0x28]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicInitialInfo {
    pub version_label: &'static str,
    pub dcid_hex: String,
    pub packet_len: usize,
}

/// Detect a QUIC v1/v2 Initial long-header UDP datagram safely.
pub fn parse_quic_initial_packet(buf: &[u8]) -> Option<QuicInitialInfo> {
    if buf.len() < 16 {
        return None;
    }
    let first = buf[0];
    // Long header bit (0x80) and QUIC fixed bit (0x40) must both be set.
    if (first & 0xC0) != 0xC0 {
        return None;
    }
    let version = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let version_label = match version {
        0x0000_0001 if (first & 0x30) == 0x00 => "QUICv1",
        0x6B33_43CF if (first & 0x30) == 0x10 => "QUICv2",
        _ => return None,
    };
    let dcid_len = usize::from(buf[5]);
    if dcid_len > 20 || 6 + dcid_len > buf.len() {
        return None;
    }
    let mut dcid_hex = String::with_capacity(dcid_len * 2);
    for &b in &buf[6..6 + dcid_len] {
        use std::fmt::Write;
        let _ = write!(dcid_hex, "{b:02x}");
    }
    Some(QuicInitialInfo {
        version_label,
        dcid_hex: if dcid_hex.is_empty() {
            "-".to_string()
        } else {
            dcid_hex
        },
        packet_len: buf.len(),
    })
}

/// Parse a SOCKS5 CONNECT/UDP request following a `05 00` method selection reply.
pub fn parse_socks5_connect(buf: &[u8]) -> Option<(String, Option<String>)> {
    if buf.len() < 7 || buf[0] != 0x05 || !matches!(buf[1], 1..=3) {
        return None;
    }
    match buf[3] {
        0x01 if buf.len() >= 10 => {
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            Some((format!("{ip}:{port}"), None))
        }
        0x03 => {
            let dlen = buf[4] as usize;
            if dlen == 0 || buf.len() < 7 + dlen {
                return None;
            }
            let raw = std::str::from_utf8(&buf[5..5 + dlen]).ok()?;
            let host = clean_http_field(raw, 128);
            if host.is_empty() {
                return None;
            }
            let port = u16::from_be_bytes([buf[5 + dlen], buf[6 + dlen]]);
            Some((format!("{host}:{port}"), Some(host)))
        }
        0x04 if buf.len() >= 22 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[20], buf[21]]);
            Some((format!("[{ip}]:{port}"), None))
        }
        _ => None,
    }
}

/// Classify raw non-HTTP/non-TLS C2 or proxy traffic (`SOCKS4/5`, `SMTP`, `FTP`, `IRC`, binary C2).
pub fn inspect_raw_tcp_protocol(buf: &[u8]) -> Option<RawProtocolProbe> {
    if buf.is_empty() {
        return None;
    }
    if buf.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        return Some(RawProtocolProbe {
            protocol: "http2",
            detail: "http2-preface: cleartext h2c client preface".to_string(),
            target_domain: None,
            needs_socks5_connect: false,
            response: b"\x00\x00\x00\x04\x00\x00\x00\x00\x00".to_vec(),
        });
    }
    if buf.len() >= 3 && buf[0] == 0x05 && buf[1] >= 1 && usize::from(buf[1]) + 2 <= buf.len() {
        return Some(RawProtocolProbe {
            protocol: "socks5",
            detail: format!("socks5:greeting methods={}", buf[1]),
            target_domain: None,
            needs_socks5_connect: true,
            response: vec![0x05, 0x00],
        });
    }
    if buf.len() >= 9 && buf[0] == 0x04 && matches!(buf[1], 1 | 2) {
        let port = u16::from_be_bytes([buf[2], buf[3]]);
        let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
        let mut target = format!("{ip}:{port}");
        let mut domain = None;
        if buf[4] == 0
            && buf[5] == 0
            && buf[6] == 0
            && buf[7] != 0
            && let Some(user_end) = buf[8..].iter().position(|&b| b == 0)
            && let Some(dom_slice) = buf.get(8 + user_end + 1..)
            && let Some(dom_end) = dom_slice.iter().position(|&b| b == 0)
            && let Ok(raw_dom) = std::str::from_utf8(&dom_slice[..dom_end])
        {
            let cleaned = clean_http_field(raw_dom, 128);
            if !cleaned.is_empty() {
                target = format!("{cleaned}:{port}");
                domain = Some(cleaned);
            }
        }
        return Some(RawProtocolProbe {
            protocol: "socks4",
            detail: format!("socks4:connect target={target}"),
            target_domain: domain,
            needs_socks5_connect: false,
            response: vec![0x00, 0x5B, 0, 0, 0, 0, 0, 0],
        });
    }

    let lossy = String::from_utf8_lossy(&buf[..buf.len().min(256)]);
    let first_line = clean_http_field(lossy.lines().next().unwrap_or(""), 160);
    let upper = first_line.to_ascii_uppercase();
    if upper.starts_with("EHLO ")
        || upper.starts_with("HELO ")
        || upper.starts_with("MAIL FROM:")
        || upper.starts_with("RCPT TO:")
        || upper.starts_with("AUTH ")
    {
        return Some(RawProtocolProbe {
            protocol: "smtp",
            detail: format!("smtp:{first_line}"),
            target_domain: None,
            needs_socks5_connect: false,
            response: b"250 OK\r\n".to_vec(),
        });
    }
    if upper.starts_with("USER ") || upper.starts_with("PASS ") {
        let resp = if upper.starts_with("USER ") {
            b"331 Password required\r\n".to_vec()
        } else {
            b"230 Login ok\r\n".to_vec()
        };
        return Some(RawProtocolProbe {
            protocol: "ftp",
            detail: format!("ftp:{first_line}"),
            target_domain: None,
            needs_socks5_connect: false,
            response: resp,
        });
    }
    if upper.starts_with("NICK ") || upper.starts_with("JOIN ") {
        return Some(RawProtocolProbe {
            protocol: "irc",
            detail: format!("irc:{first_line}"),
            target_domain: None,
            needs_socks5_connect: false,
            response: b":kinedex-sink 001 sandbox :Welcome\r\n".to_vec(),
        });
    }
    if upper.starts_with("SSH-1.") || upper.starts_with("SSH-2.") {
        return Some(RawProtocolProbe {
            protocol: "ssh",
            detail: format!("ssh:banner {first_line}"),
            target_domain: None,
            needs_socks5_connect: false,
            response: b"SSH-2.0-OpenSSH_8.9\r\n".to_vec(),
        });
    }
    if buf.len() >= 11 && buf[0] == 0x03 && buf[1] == 0x00 && buf[5] == 0xE0 {
        let user_suffix = lossy
            .find("mstshash=")
            .map(|pos| {
                let raw_user = &lossy[pos + 9..];
                let clean = clean_http_field(raw_user.split(['\r', '\n']).next().unwrap_or(""), 48);
                if clean.is_empty() {
                    String::new()
                } else {
                    format!(" user={clean}")
                }
            })
            .unwrap_or_default();
        return Some(RawProtocolProbe {
            protocol: "rdp",
            detail: format!("rdp:connect{user_suffix}"),
            target_domain: None,
            needs_socks5_connect: false,
            response: vec![
                0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
            ],
        });
    }
    if buf.len() >= 8 && (&buf[4..8] == b"\xfeSMB" || &buf[4..8] == b"\xffSMB") {
        let dialect = if &buf[4..8] == b"\xfeSMB" {
            "SMB2/3"
        } else {
            "SMB1"
        };
        return Some(RawProtocolProbe {
            protocol: "smb",
            detail: format!("smb:negotiate proto={dialect} ({}B)", buf.len()),
            target_domain: None,
            needs_socks5_connect: false,
            response: Vec::new(),
        });
    }

    if buf[..buf.len().min(16)]
        .iter()
        .any(|&b| b < 0x20 && !matches!(b, b'\r' | b'\n' | b'\t'))
    {
        let mut hex_prefix = String::new();
        for &b in &buf[..buf.len().min(16)] {
            use std::fmt::Write;
            let _ = write!(hex_prefix, "{b:02x}");
        }
        return Some(RawProtocolProbe {
            protocol: "binary",
            detail: format!("bin:{hex_prefix} ({}B)", buf.len()),
            target_domain: None,
            needs_socks5_connect: false,
            response: Vec::new(),
        });
    }

    None
}

/// Build an appropriate synthetic HTTP response based on the requested path and sinkhole IP.
pub fn build_synthetic_http_response_for_ip(
    req: &HttpRequestInfo,
    sinkhole_ip: Ipv4Addr,
) -> Vec<u8> {
    let lower_path = req.path.to_ascii_lowercase();
    let lower_host = req.host.as_deref().unwrap_or("").to_ascii_lowercase();
    if lower_path == "/ncsi.txt" || lower_host.contains("msftncsi.com") {
        let body = b"Microsoft NCSI";
        return format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            String::from_utf8_lossy(body)
        )
        .into_bytes();
    }
    if lower_path == "/connecttest.txt" || lower_host.contains("msftconnecttest.com") {
        let body = b"Microsoft Connect Test";
        return format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            String::from_utf8_lossy(body)
        )
        .into_bytes();
    }
    if lower_path == "/ip"
        || lower_host.contains("ipify.org")
        || lower_host.contains("ifconfig.me")
        || lower_host.contains("icanhazip.com")
    {
        let body = sinkhole_ip.to_string();
        return format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes();
    }
    if lower_path.ends_with(".ps1") || lower_path.ends_with(".bat") || lower_path.ends_with(".cmd")
    {
        let body = b"# kinedex sinkhole stub\r\n";
        return format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            String::from_utf8_lossy(body)
        )
        .into_bytes();
    }
    if lower_path.ends_with(".json")
        || lower_path.contains("api")
        || lower_path.contains("checkin")
        || lower_path.contains("gate")
    {
        let body = r#"{"status":"ok","interval":60}"#;
        return format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes();
    }
    if lower_path.ends_with(".xml") || lower_path.ends_with(".config") {
        let body = r#"<?xml version="1.0" encoding="utf-8"?><config><status>ok</status></config>"#;
        return format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes();
    }
    if lower_path.ends_with(".ini") || lower_path.ends_with(".inf") || lower_path.ends_with(".cfg")
    {
        let body = "[settings]\r\nstatus=ok\r\n";
        return format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes();
    }
    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
}

/// Build an appropriate synthetic HTTP response based on the requested path.
pub fn build_synthetic_http_response(req: &HttpRequestInfo) -> Vec<u8> {
    build_synthetic_http_response_for_ip(req, Ipv4Addr::LOCALHOST)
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
        // ALPN (0x0010): "h2" and "http/1.1"
        extensions.extend_from_slice(&0x0010u16.to_be_bytes());
        let alpn_entries = b"\x02h2\x08http/1.1";
        let alpn_ext_len = (2 + alpn_entries.len()) as u16;
        extensions.extend_from_slice(&alpn_ext_len.to_be_bytes());
        extensions.extend_from_slice(&(alpn_entries.len() as u16).to_be_bytes());
        extensions.extend_from_slice(alpn_entries);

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
        assert_eq!(info.alpn_protocols, vec!["h2", "http/1.1"]);
        assert_eq!(info.ja3_string, "771,4865,0-10-11-16,29,0");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(info.ja3_hash.len(), 32);
        assert!(info.ja3_hash.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(
            info.ja4_hash.starts_with("t12d0104h2_"),
            "{}",
            info.ja4_hash
        );
        let ja4_parts: Vec<&str> = info.ja4_hash.split('_').collect();
        assert_eq!(ja4_parts.len(), 3);
        assert_eq!(ja4_parts[1].len(), 12);
        assert_eq!(ja4_parts[2].len(), 12);
        assert_eq!(
            build_tls_handshake_failure_alert(info.tls_version),
            [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]
        );

        let h2 = inspect_raw_tcp_protocol(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00")
            .expect("http2 preface probe");
        assert_eq!(h2.protocol, "http2");
        assert!(h2.detail.starts_with("http2-preface:"));

        let ws = parse_http_request(
            b"GET /ws HTTP/1.1\r\nHost: ws.c2.invalid\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .expect("ws http request");
        assert_eq!(ws.upgrade.as_deref(), Some("websocket"));

        for (path, marker) in [
            ("/stage.ps1", "sinkhole stub"),
            ("/cfg.json", "\"status\":\"ok\""),
            ("/manifest.xml", "<status>ok</status>"),
            ("/agent.ini", "[settings]"),
        ] {
            let reply = build_synthetic_http_response(&HttpRequestInfo {
                method: "GET".to_string(),
                path: path.to_string(),
                host: Some("c2.invalid".to_string()),
                user_agent: None,
                content_type: None,
                cookie: None,
                authorization: None,
                upgrade: None,
                custom_headers: Vec::new(),
                body_preview: None,
            });
            let text = String::from_utf8_lossy(&reply);
            assert!(text.contains(marker), "{path}: {text}");
        }
    }

    #[test]
    fn inspects_socks4_smtp_and_binary_probes() {
        let socks4 = [
            0x04, 0x01, 0x01, 0xbb, 0, 0, 0, 1, b'u', 0, b'c', b'2', b'.', b'i', b'o', 0,
        ];
        let p4 = inspect_raw_tcp_protocol(&socks4).expect("socks4 probe");
        assert_eq!(p4.protocol, "socks4");
        assert_eq!(p4.target_domain.as_deref(), Some("c2.io"));
        assert!(p4.detail.contains("c2.io:443"));

        let smtp = inspect_raw_tcp_protocol(b"EHLO infected.local\r\n").expect("smtp probe");
        assert_eq!(smtp.protocol, "smtp");
        assert_eq!(smtp.response, b"250 OK\r\n");

        let bin = inspect_raw_tcp_protocol(&[0x00, 0xff, 0xab, 0xcd, 0xef]).expect("bin probe");
        assert_eq!(bin.protocol, "binary");
        assert!(bin.detail.starts_with("bin:00ffabcdef"));

        let s5_conn = [
            0x05, 0x01, 0x00, 0x03, 7, b't', b'o', b'r', b'.', b'n', b'e', b't', 0x23, 0x5a,
        ];
        let (target, dom) = parse_socks5_connect(&s5_conn).expect("socks5 connect");
        assert_eq!(target, "tor.net:9050");
        assert_eq!(dom.as_deref(), Some("tor.net"));

        let ssh = inspect_raw_tcp_protocol(b"SSH-2.0-libssh_0.10.0\r\n").expect("ssh probe");
        assert_eq!(ssh.protocol, "ssh");
        assert!(ssh.detail.contains("SSH-2.0-libssh_0.10.0"));

        let mut rdp = vec![0x03, 0x00, 0x00, 0x24, 0x1f, 0xe0, 0, 0, 0, 0, 0];
        rdp.extend_from_slice(b"Cookie: mstshash=Administrator\r\n");
        let rdp_probe = inspect_raw_tcp_protocol(&rdp).expect("rdp probe");
        assert_eq!(rdp_probe.protocol, "rdp");
        assert!(rdp_probe.detail.contains("user=Administrator"));

        let smb = [0x00, 0x00, 0x00, 0x20, 0xfe, b'S', b'M', b'B', 0x40, 0x00];
        let smb_probe = inspect_raw_tcp_protocol(&smb).expect("smb probe");
        assert_eq!(smb_probe.protocol, "smb");
        assert!(smb_probe.detail.contains("SMB2/3"));
    }

    #[test]
    fn parses_http_request_host_and_user_agent() {
        let req = b"GET /stage2.bin HTTP/1.1\r\nHost: c2.evil.local:8443\r\nUser-Agent: KineDexTest/1.0\r\nAuthorization: Bearer topsecret\r\nCookie: sid=xyz\r\nX-C2-Session: node-01\r\n\r\n";
        let info = parse_http_request(req).expect("valid HTTP request");
        assert_eq!(info.method, "GET");
        assert_eq!(info.path, "/stage2.bin");
        assert_eq!(info.host.as_deref(), Some("c2.evil.local:8443"));
        assert_eq!(info.user_agent.as_deref(), Some("KineDexTest/1.0"));
        assert_eq!(info.authorization.as_deref(), Some("Bearer topsecret"));
        assert_eq!(info.cookie.as_deref(), Some("sid=xyz"));
        assert_eq!(info.custom_headers, vec!["X-C2-Session=node-01"]);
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
    fn parses_doh_json_and_wire_requests_and_ncsi_stubs() {
        let get_json =
            b"GET /dns-query?name=beacon.doh.test&type=AAAA HTTP/1.1\r\nHost: dns.google\r\n\r\n";
        let req = parse_http_request(get_json).unwrap();
        let doh = parse_doh_request(get_json, &req).expect("DoH GET");
        assert_eq!(doh.qname, "beacon.doh.test");
        assert_eq!(doh.qtype, 28);
        let resp = String::from_utf8(build_doh_http_response(
            &doh,
            Ipv4Addr::new(192, 168, 56, 1),
        ))
        .unwrap();
        assert!(resp.contains("application/dns-json"));
        assert!(resp.contains("beacon.doh.test"));

        // RFC 8484 POST application/dns-message
        let mut dns_wire = vec![
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        dns_wire.extend_from_slice(b"\x03doh\x04evil\x03org\x00");
        dns_wire.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let mut post_wire = format!(
            "POST /dns-query HTTP/1.1\r\nHost: cloudflare-dns.com\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
            dns_wire.len()
        )
        .into_bytes();
        post_wire.extend_from_slice(&dns_wire);
        let post_req = parse_http_request(&post_wire).unwrap();
        let post_doh = parse_doh_request(&post_wire, &post_req).expect("DoH wire POST");
        assert_eq!(post_doh.qname, "doh.evil.org");
        let wire_resp = build_doh_http_response(&post_doh, Ipv4Addr::new(10, 10, 0, 5));
        assert!(String::from_utf8_lossy(&wire_resp).contains("application/dns-message"));
        assert_eq!(&wire_resp[wire_resp.len() - 4..], &[10, 10, 0, 5]);

        let ncsi = parse_http_request(b"GET /ncsi.txt HTTP/1.1\r\nHost: www.msftncsi.com\r\n\r\n")
            .unwrap();
        assert!(
            String::from_utf8_lossy(&build_synthetic_http_response(&ncsi))
                .ends_with("Microsoft NCSI")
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

    #[test]
    fn parses_quic_v1_and_v2_initial_packets() {
        let mut v1 = vec![0xC0, 0x00, 0x00, 0x00, 0x01, 0x04, 0xde, 0xad, 0xbe, 0xef];
        v1.extend_from_slice(&[0u8; 16]);
        let q1 = parse_quic_initial_packet(&v1).expect("QUIC v1 initial");
        assert_eq!(q1.version_label, "QUICv1");
        assert_eq!(q1.dcid_hex, "deadbeef");

        let mut v2 = vec![0xD0, 0x6B, 0x33, 0x43, 0xCF, 0x00];
        v2.extend_from_slice(&[0u8; 16]);
        let q2 = parse_quic_initial_packet(&v2).expect("QUIC v2 initial");
        assert_eq!(q2.version_label, "QUICv2");
        assert_eq!(q2.dcid_hex, "-");

        assert!(parse_quic_initial_packet(b"GET / HTTP/1.1\r\n").is_none());
    }
}
