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

/// Safely extract the Server Name Indication (SNI) hostname from a TLS ClientHello packet.
pub fn extract_tls_sni(buf: &[u8]) -> Option<String> {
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
    // ClientHello: Version(2) + Random(32) = offset 38
    let mut idx = 38usize;
    let sid_len = *record.get(idx)? as usize;
    idx = idx.checked_add(1 + sid_len)?;

    let cs_hi = *record.get(idx)? as usize;
    let cs_lo = *record.get(idx + 1)? as usize;
    let cs_len = (cs_hi << 8) | cs_lo;
    idx = idx.checked_add(2 + cs_len)?;

    let comp_len = *record.get(idx)? as usize;
    idx = idx.checked_add(1 + comp_len)?;

    let ext_hi = *record.get(idx)? as usize;
    let ext_lo = *record.get(idx + 1)? as usize;
    let ext_total = (ext_hi << 8) | ext_lo;
    idx += 2;

    let ext_end = idx.checked_add(ext_total)?.min(record.len());
    while idx + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([record[idx], record[idx + 1]]);
        let ext_len = u16::from_be_bytes([record[idx + 2], record[idx + 3]]) as usize;
        idx += 4;
        if idx + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // ServerNameList: list_len(2), name_type(1)==0 (host_name), name_len(2), name
            let ext_body = &record[idx..idx + ext_len];
            if ext_body[2] == 0x00 {
                let name_len = u16::from_be_bytes([ext_body[3], ext_body[4]]) as usize;
                let host_bytes = ext_body.get(5..5 + name_len)?;
                let host = std::str::from_utf8(host_bytes).ok()?.trim();
                if !host.is_empty() && !host.chars().any(char::is_control) {
                    return Some(host.to_string());
                }
            }
        }
        idx += ext_len;
    }
    None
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

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0x11; 32]); // Random
        body.push(0x00); // Session ID len 0
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // 1 cipher suite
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
