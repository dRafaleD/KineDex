pub mod pcap;

use kinedex_protocol::{EventKind, TelemetryEvent, TelemetrySource};
use pcap::PcapWriter;
pub use pcap::{
    DohQueryInfo, HttpRequestInfo, QuicInitialInfo, RawProtocolProbe, TlsClientHelloInfo,
    build_doh_http_response, build_synthetic_http_response, build_synthetic_http_response_for_ip,
    build_tls_handshake_failure_alert, inspect_raw_tcp_protocol, md5_hex, parse_doh_request,
    parse_http_request, parse_quic_initial_packet, parse_socks5_connect, parse_tls_client_hello,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("network sinkhole bind error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    Disabled,
    #[default]
    HostOnlySinkhole,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkholeConfig {
    pub mode: NetworkMode,
    pub dns_bind_addr: SocketAddr,
    pub http_bind_addr: SocketAddr,
    #[serde(default)]
    pub tls_bind_addr: Option<SocketAddr>,
    #[serde(default)]
    pub dot_bind_addr: Option<SocketAddr>,
    #[serde(default)]
    pub udp_quic_bind_addr: Option<SocketAddr>,
    pub sinkhole_ip: Ipv4Addr,
    #[serde(default)]
    pub pcap_path: Option<PathBuf>,
}

impl Default for SinkholeConfig {
    fn default() -> Self {
        Self {
            mode: NetworkMode::HostOnlySinkhole,
            dns_bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            http_bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            tls_bind_addr: None,
            dot_bind_addr: None,
            udp_quic_bind_addr: None,
            sinkhole_ip: Ipv4Addr::new(127, 0, 0, 1),
            pcap_path: None,
        }
    }
}

/// Active Host-side DNS, HTTP & TLS sinkhole handle. Dropping or calling `shutdown` stops listeners cleanly.
pub struct SinkholeHandle {
    pub dns_addr: Option<SocketAddr>,
    pub http_addr: Option<SocketAddr>,
    pub tls_addr: Option<SocketAddr>,
    pub dot_addr: Option<SocketAddr>,
    pub udp_quic_addr: Option<SocketAddr>,
    pub pcap_path: Option<PathBuf>,
    shutdown_tx: watch::Sender<bool>,
}

impl SinkholeHandle {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for SinkholeHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Start isolated Host-side DNS/HTTP/TLS sinkhole listeners that emit `TelemetryEvent`s without external internet access.
pub async fn start_sinkhole(
    config: SinkholeConfig,
    event_tx: mpsc::Sender<TelemetryEvent>,
) -> Result<SinkholeHandle, NetworkError> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    if config.mode == NetworkMode::Disabled {
        return Ok(SinkholeHandle {
            dns_addr: None,
            http_addr: None,
            tls_addr: None,
            dot_addr: None,
            udp_quic_addr: None,
            pcap_path: None,
            shutdown_tx,
        });
    }

    let pcap_writer = match &config.pcap_path {
        Some(path) => Some(Arc::new(PcapWriter::create(path)?)),
        None => None,
    };

    let dns_socket = UdpSocket::bind(config.dns_bind_addr).await?;
    let dns_addr = dns_socket.local_addr()?;

    let http_listener = TcpListener::bind(config.http_bind_addr).await?;
    let http_addr = http_listener.local_addr()?;

    let tls_listener = match config.tls_bind_addr {
        Some(addr) => Some(TcpListener::bind(addr).await?),
        None => None,
    };
    let tls_addr = match &tls_listener {
        Some(l) => Some(l.local_addr()?),
        None => None,
    };
    let dot_listener = match config.dot_bind_addr {
        Some(addr) => Some(TcpListener::bind(addr).await?),
        None => None,
    };
    let dot_addr = match &dot_listener {
        Some(l) => Some(l.local_addr()?),
        None => None,
    };

    // DNS sinkhole loop
    let dns_tx = event_tx.clone();
    let mut dns_shutdown = shutdown_rx.clone();
    let sink_ip = config.sinkhole_ip;
    let dns_pcap = pcap_writer.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            tokio::select! {
                _ = dns_shutdown.changed() => break,
                recv = dns_socket.recv_from(&mut buf) => {
                    let Ok((len, peer)) = recv else { break; };
                    let packet = &buf[..len];
                    if let Some(writer) = &dns_pcap {
                        writer.write_udp_packet(peer, dns_addr, packet);
                    }
                    if let Some(q) = parse_dns_question(packet) {
                        let ev = TelemetryEvent::new_now(
                            EventKind::DnsQuery,
                            q.qname.clone(),
                            TelemetrySource::HostNetworkSink,
                        );
                        let _ = dns_tx.send(ev).await;
                        if let Some(decoded) = extract_dns_exfil_preview(&q.qname) {
                            let exfil_ev = TelemetryEvent::new_now(
                                EventKind::NetworkConnection,
                                format!("dns-exfil: {} -> decoded='{}'", q.qname, decoded),
                                TelemetrySource::HostNetworkSink,
                            );
                            let _ = dns_tx.send(exfil_ev).await;
                        }
                        if let Some(tag_label) = match q.qtype {
                            16 => Some("TXT"),
                            65 => Some("HTTPS"),
                            _ => None,
                        } {
                            let meta_ev = TelemetryEvent::new_now(
                                EventKind::NetworkConnection,
                                format!("dns-qtype:{tag_label}:{}", q.qname),
                                TelemetrySource::HostNetworkSink,
                            );
                            let _ = dns_tx.send(meta_ev).await;
                        }
                    }
                    if let Some(reply) = build_dns_response(packet, sink_ip) {
                        if let Some(writer) = &dns_pcap {
                            writer.write_udp_packet(dns_addr, peer, &reply);
                        }
                        let _ = dns_socket.send_to(&reply, peer).await;
                    }
                }
            }
        }
    });

    let sweep_tracker = Arc::new(Mutex::new(SweepTracker::default()));
    spawn_tcp_sinkhole_loop(
        http_listener,
        http_addr,
        sink_ip,
        event_tx.clone(),
        shutdown_rx.clone(),
        pcap_writer.clone(),
        Arc::clone(&sweep_tracker),
    );
    if let (Some(listener), Some(local_addr)) = (tls_listener, tls_addr) {
        spawn_tcp_sinkhole_loop(
            listener,
            local_addr,
            sink_ip,
            event_tx.clone(),
            shutdown_rx.clone(),
            pcap_writer.clone(),
            Arc::clone(&sweep_tracker),
        );
    }
    if let (Some(listener), Some(local_addr)) = (dot_listener, dot_addr) {
        spawn_tcp_sinkhole_loop(
            listener,
            local_addr,
            sink_ip,
            event_tx.clone(),
            shutdown_rx.clone(),
            pcap_writer.clone(),
            sweep_tracker,
        );
    }

    let udp_quic_socket = match config.udp_quic_bind_addr {
        Some(addr) => Some(UdpSocket::bind(addr).await?),
        None => None,
    };
    let udp_quic_addr = match &udp_quic_socket {
        Some(s) => Some(s.local_addr()?),
        None => None,
    };
    if let (Some(sock), Some(local_addr)) = (udp_quic_socket, udp_quic_addr) {
        let q_tx = event_tx;
        let mut q_shutdown = shutdown_rx;
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                tokio::select! {
                    _ = q_shutdown.changed() => break,
                    recv = sock.recv_from(&mut buf) => {
                        let Ok((len, peer)) = recv else { break; };
                        let packet = &buf[..len];
                        if let Some(w) = &pcap_writer {
                            w.write_udp_packet(peer, local_addr, packet);
                        }
                        let detail = if let Some(q) = parse_quic_initial_packet(packet) {
                            format!(
                                "quic-initial:{} dcid={} ({}B) ({peer})",
                                q.version_label, q.dcid_hex, q.packet_len
                            )
                        } else {
                            format!("udp:{}B ({peer})", packet.len())
                        };
                        let _ = q_tx
                            .send(TelemetryEvent::new_now(
                                EventKind::NetworkConnection,
                                detail,
                                TelemetrySource::HostNetworkSink,
                            ))
                            .await;
                    }
                }
            }
        });
    }

    Ok(SinkholeHandle {
        dns_addr: Some(dns_addr),
        http_addr: Some(http_addr),
        tls_addr,
        dot_addr,
        udp_quic_addr,
        pcap_path: config.pcap_path,
        shutdown_tx,
    })
}

#[derive(Default)]
struct SweepTracker {
    targets: BTreeSet<String>,
    emitted: bool,
}

impl SweepTracker {
    fn record(&mut self, target: &str) -> Option<String> {
        let trimmed = target.trim();
        if trimmed.is_empty() || self.emitted {
            return None;
        }
        self.targets.insert(trimmed.chars().take(64).collect());
        if self.targets.len() >= 6 {
            self.emitted = true;
            let sample: Vec<&str> = self.targets.iter().take(6).map(String::as_str).collect();
            Some(format!(
                "port-sweep: {} distinct network targets/channels probed ({})",
                self.targets.len(),
                sample.join(", ")
            ))
        } else {
            None
        }
    }
}

async fn record_sweep_target(
    tracker: &Arc<Mutex<SweepTracker>>,
    tx: &mpsc::Sender<TelemetryEvent>,
    target: &str,
) {
    let maybe_msg = tracker.lock().ok().and_then(|mut s| s.record(target));
    if let Some(msg) = maybe_msg {
        let _ = tx
            .send(TelemetryEvent::new_now(
                EventKind::NetworkConnection,
                msg,
                TelemetrySource::HostNetworkSink,
            ))
            .await;
    }
}

fn spawn_tcp_sinkhole_loop(
    listener: TcpListener,
    local_addr: SocketAddr,
    sink_ip: Ipv4Addr,
    event_tx: mpsc::Sender<TelemetryEvent>,
    mut shutdown: watch::Receiver<bool>,
    pcap_writer: Option<Arc<PcapWriter>>,
    sweep_tracker: Arc<Mutex<SweepTracker>>,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else { break; };
                    let tx = event_tx.clone();
                    let writer = pcap_writer.clone();
                    let tracker = Arc::clone(&sweep_tracker);
                    tokio::spawn(async move {
                        handle_tcp_sinkhole_connection(stream, peer, local_addr, sink_ip, tx, writer, tracker).await;
                    });
                }
            }
        }
    });
}

async fn emit_domain_if_hostname(tx: &mpsc::Sender<TelemetryEvent>, raw_host: &str) {
    let host_only = raw_host.split(':').next().unwrap_or(raw_host).trim();
    if !host_only.is_empty() && host_only.parse::<std::net::IpAddr>().is_err() {
        let dns_ev = TelemetryEvent::new_now(
            EventKind::DnsQuery,
            host_only.to_string(),
            TelemetrySource::HostNetworkSink,
        );
        let _ = tx.send(dns_ev).await;
    }
}

async fn write_reply_and_pcap(
    stream: &mut TcpStream,
    local_addr: SocketAddr,
    peer: SocketAddr,
    writer: &Option<Arc<PcapWriter>>,
    bytes: &[u8],
) {
    if bytes.is_empty() {
        return;
    }
    if let Some(w) = writer {
        w.write_tcp_packet(local_addr, peer, bytes);
    }
    let _ = stream.write_all(bytes).await;
}

async fn handle_tcp_sinkhole_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    local_addr: SocketAddr,
    sink_ip: Ipv4Addr,
    tx: mpsc::Sender<TelemetryEvent>,
    writer: Option<Arc<PcapWriter>>,
    sweep_tracker: Arc<Mutex<SweepTracker>>,
) {
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).await.unwrap_or(0);
    let slice = &buf[..n];
    if let Some(w) = &writer
        && n > 0
    {
        w.write_tcp_packet(peer, local_addr, slice);
    }

    if let Some(tls) = parse_tls_client_hello(slice) {
        if let Some(sni) = &tls.sni {
            emit_domain_if_hostname(&tx, sni).await;
        }
        let alpn_part = if tls.alpn_protocols.is_empty() {
            String::new()
        } else {
            format!(" alpn={}", tls.alpn_protocols.join(","))
        };
        let conn_ev = TelemetryEvent::new_now(
            EventKind::NetworkConnection,
            format!(
                "tls-sni:{} [ver=0x{:04x} ciphers={}{} ja3_hash={} ja4_hash={} ja3={}] ({peer})",
                tls.sni.as_deref().unwrap_or("unknown"),
                tls.tls_version,
                tls.cipher_count,
                alpn_part,
                tls.ja3_hash,
                tls.ja4_hash,
                tls.ja3_string
            ),
            TelemetrySource::HostNetworkSink,
        );
        let _ = tx.send(conn_ev).await;
        record_sweep_target(
            &sweep_tracker,
            &tx,
            &format!("tls:{}", tls.sni.as_deref().unwrap_or("raw")),
        )
        .await;
        let alert = build_tls_handshake_failure_alert(tls.tls_version);
        write_reply_and_pcap(&mut stream, local_addr, peer, &writer, &alert).await;
        return;
    }

    if let Some(http) = parse_http_request(slice) {
        if let Some(host) = &http.host {
            emit_domain_if_hostname(&tx, host).await;
        }
        let ua = http.user_agent.as_deref().unwrap_or("-");
        if let Some(doh) = parse_doh_request(slice, &http) {
            emit_domain_if_hostname(&tx, &doh.qname).await;
            let doh_ev = TelemetryEvent::new_now(
                EventKind::NetworkConnection,
                format!(
                    "doh-query:{} [type={} ua={ua}] ({peer})",
                    doh.qname, doh.qtype
                ),
                TelemetrySource::HostNetworkSink,
            );
            let _ = tx.send(doh_ev).await;
            let resp = build_doh_http_response(&doh, sink_ip);
            write_reply_and_pcap(&mut stream, local_addr, peer, &writer, &resp).await;
            return;
        }

        let host = http.host.as_deref().unwrap_or("-");
        let mut extras = String::new();
        if let Some(auth) = &http.authorization {
            extras.push_str(&format!("; auth={auth}"));
        }
        if let Some(cookie) = &http.cookie {
            extras.push_str(&format!("; cookie={cookie}"));
        }
        if !http.custom_headers.is_empty() {
            extras.push_str(&format!("; hdr={}", http.custom_headers.join(",")));
        }
        if let Some(body) = &http.body_preview {
            extras.push_str(&format!("; body={body}"));
        }
        let ev = TelemetryEvent::new_now(
            EventKind::NetworkConnection,
            format!(
                "http {} {host}{} [ua={ua}{extras}] ({peer})",
                http.method, http.path
            ),
            TelemetrySource::HostNetworkSink,
        );
        let _ = tx.send(ev).await;
        if let Some(upgrade) = &http.upgrade
            && upgrade.eq_ignore_ascii_case("websocket")
        {
            let _ = tx
                .send(TelemetryEvent::new_now(
                    EventKind::NetworkConnection,
                    format!("ws-upgrade: {host}{} ({peer})", http.path),
                    TelemetrySource::HostNetworkSink,
                ))
                .await;
        }
        if let Some(auth) = &http.authorization {
            let _ = tx
                .send(TelemetryEvent::new_now(
                    EventKind::NetworkConnection,
                    format!("net-cred-exfil: http-auth host={host} preview={auth} ({peer})"),
                    TelemetrySource::HostNetworkSink,
                ))
                .await;
        }
        record_sweep_target(&sweep_tracker, &tx, &format!("http:{host}{}", http.path)).await;
        let resp = build_synthetic_http_response_for_ip(&http, sink_ip);
        write_reply_and_pcap(&mut stream, local_addr, peer, &writer, &resp).await;
        return;
    }

    if let Some(probe) = inspect_raw_tcp_protocol(slice) {
        if probe.needs_socks5_connect {
            write_reply_and_pcap(&mut stream, local_addr, peer, &writer, &probe.response).await;
            let mut next_buf = [0u8; 512];
            if let Ok(Ok(m)) = tokio::time::timeout(
                std::time::Duration::from_millis(300),
                stream.read(&mut next_buf),
            )
            .await
                && m > 0
            {
                let next_slice = &next_buf[..m];
                if let Some(w) = &writer {
                    w.write_tcp_packet(peer, local_addr, next_slice);
                }
                if let Some((target, maybe_dom)) = parse_socks5_connect(next_slice) {
                    if let Some(dom) = &maybe_dom {
                        emit_domain_if_hostname(&tx, dom).await;
                    }
                    let ev = TelemetryEvent::new_now(
                        EventKind::NetworkConnection,
                        format!("socks5:connect target={target} ({peer})"),
                        TelemetrySource::HostNetworkSink,
                    );
                    let _ = tx.send(ev).await;
                    record_sweep_target(&sweep_tracker, &tx, &format!("socks5:{target}")).await;
                    write_reply_and_pcap(
                        &mut stream,
                        local_addr,
                        peer,
                        &writer,
                        &[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0],
                    )
                    .await;
                    return;
                }
            }
        }
        if let Some(dom) = &probe.target_domain {
            emit_domain_if_hostname(&tx, dom).await;
        }
        let ev = TelemetryEvent::new_now(
            EventKind::NetworkConnection,
            format!("{} ({peer})", probe.detail),
            TelemetrySource::HostNetworkSink,
        );
        let _ = tx.send(ev).await;
        write_reply_and_pcap(&mut stream, local_addr, peer, &writer, &probe.response).await;
        return;
    }

    let req_line = String::from_utf8_lossy(slice)
        .lines()
        .next()
        .unwrap_or("tcp-connect")
        .to_string();
    let upper_raw = req_line.to_ascii_uppercase();
    if upper_raw.starts_with("USER ")
        || upper_raw.starts_with("PASS ")
        || upper_raw.starts_with("AUTH PLAIN")
        || upper_raw.starts_with("AUTH LOGIN")
    {
        let _ = tx
            .send(TelemetryEvent::new_now(
                EventKind::NetworkConnection,
                format!(
                    "net-cred-exfil: cleartext-auth '{}' ({peer})",
                    req_line.trim()
                ),
                TelemetrySource::HostNetworkSink,
            ))
            .await;
    }
    record_sweep_target(&sweep_tracker, &tx, &req_line).await;
    let ev = TelemetryEvent::new_now(
        EventKind::NetworkConnection,
        format!("{peer} ({req_line})"),
        TelemetrySource::HostNetworkSink,
    );
    let _ = tx.send(ev).await;
    write_reply_and_pcap(
        &mut stream,
        local_addr,
        peer,
        &writer,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    )
    .await;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub qname: String,
    pub qtype: u16,
}

/// Extract the first DNS question QNAME and QTYPE from a raw UDP DNS packet safely.
pub fn parse_dns_question(packet: &[u8]) -> Option<DnsQuestion> {
    if packet.len() < 13 {
        return None;
    }
    let mut idx = 12usize;
    let mut labels = Vec::new();
    while idx < packet.len() {
        let len = packet[idx] as usize;
        if len == 0 {
            idx += 1;
            break;
        }
        // Reject compressed pointers in question section or out-of-bounds lengths.
        if (len & 0xc0) != 0 || idx + 1 + len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[idx + 1..idx + 1 + len]).ok()?;
        labels.push(label);
        idx += 1 + len;
    }
    if labels.is_empty() {
        return None;
    }
    let qtype = if idx + 2 <= packet.len() {
        u16::from_be_bytes([packet[idx], packet[idx + 1]])
    } else {
        1
    };
    Some(DnsQuestion {
        qname: labels.join("."),
        qtype,
    })
}

/// Extract the first DNS question QNAME from a raw UDP DNS packet safely.
pub fn parse_dns_qname(packet: &[u8]) -> Option<String> {
    parse_dns_question(packet).map(|q| q.qname)
}

/// Decode hex- or base64url-encoded DNS tunneling subdomains into a bounded printable ASCII preview.
pub fn extract_dns_exfil_preview(qname: &str) -> Option<String> {
    for raw_label in qname.split('.') {
        let label = raw_label.trim();
        if label.len() < 12 {
            continue;
        }
        let decoded_bytes =
            if label.len().is_multiple_of(2) && label.bytes().all(|b| b.is_ascii_hexdigit()) {
                let mut bytes = Vec::with_capacity(label.len() / 2);
                for pair in label.as_bytes().as_chunks::<2>().0 {
                    let hi = (pair[0] as char).to_digit(16)? as u8;
                    let lo = (pair[1] as char).to_digit(16)? as u8;
                    bytes.push((hi << 4) | lo);
                }
                Some(bytes)
            } else {
                decode_base64url_label(label)
            };
        if let Some(bytes) = decoded_bytes {
            let printable = bytes.iter().filter(|b| matches!(b, 0x20..=0x7e)).count();
            let alnum = bytes.iter().filter(|b| b.is_ascii_alphanumeric()).count();
            if bytes.len() >= 6 && printable * 4 >= bytes.len() * 3 && alnum >= 4 {
                let text = String::from_utf8_lossy(&bytes)
                    .chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .take(96)
                    .collect::<String>();
                return Some(text);
            }
        }
    }
    None
}

fn decode_base64url_label(input: &str) -> Option<Vec<u8>> {
    if !input
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+'))
    {
        return None;
    }
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut val = 0u32;
    let mut bits = -8i32;
    for b in input.bytes() {
        let idx = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        val = (val << 6) | u32::from(idx);
        bits += 6;
        if bits >= 0 {
            out.push(((val >> bits) & 0xff) as u8);
            bits -= 8;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Build a synthetic DNS response (Type `A` -> IPv4 sinkhole, Type `AAAA` -> IPv6 sinkhole, others -> NoError NODATA).
pub fn build_dns_response(query: &[u8], sinkhole_ip: Ipv4Addr) -> Option<Vec<u8>> {
    if query.len() < 13 {
        return None;
    }
    // Locate end of QNAME
    let mut idx = 12usize;
    while idx < query.len() {
        let len = query[idx] as usize;
        if len == 0 {
            idx += 1;
            break;
        }
        if (len & 0xc0) != 0 || idx + 1 + len > query.len() {
            return None;
        }
        idx += 1 + len;
    }
    // Need QTYPE (2) + QCLASS (2)
    if idx + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[idx], query[idx + 1]]);
    let question_end = idx + 4;

    let mut resp = Vec::with_capacity(question_end + 28);
    resp.extend_from_slice(&query[..2]); // Transaction ID
    resp.extend_from_slice(&[0x81, 0x80]); // Standard query response, no error
    resp.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1

    match qtype {
        1 => {
            resp.extend_from_slice(&[0x00, 0x01]); // ANCOUNT = 1
            resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // NSCOUNT / ARCOUNT
            resp.extend_from_slice(&query[12..question_end]);
            resp.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
            ]);
            resp.extend_from_slice(&sinkhole_ip.octets());
        }
        28 => {
            let v6 = if sinkhole_ip.is_loopback() {
                Ipv6Addr::LOCALHOST
            } else {
                sinkhole_ip.to_ipv6_mapped()
            };
            resp.extend_from_slice(&[0x00, 0x01]); // ANCOUNT = 1
            resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            resp.extend_from_slice(&query[12..question_end]);
            resp.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10,
            ]);
            resp.extend_from_slice(&v6.octets());
        }
        _ => {
            // Valid empty NOERROR answer avoids resolver stalls on TXT/HTTPS/SRV lookups.
            resp.extend_from_slice(&[0x00, 0x00]); // ANCOUNT = 0
            resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            resp.extend_from_slice(&query[12..question_end]);
        }
    }
    Some(resp)
}

/// Build a minimal Type A DNS reply pointing to `sinkhole_ip`.
pub fn build_dns_a_response(query: &[u8], sinkhole_ip: Ipv4Addr) -> Option<Vec<u8>> {
    build_dns_response(query, sinkhole_ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dns_sinkhole_captures_query_and_replies() {
        let (tx, mut rx) = mpsc::channel(16);
        let handle = start_sinkhole(SinkholeConfig::default(), tx).await.unwrap();
        let dns_addr = handle.dns_addr.unwrap();

        // Build DNS query for "c2.evil.test"
        let mut query = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        query.extend_from_slice(b"\x02c2\x04evil\x04test\x00");
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&query, dns_addr).await.unwrap();

        let mut resp = [0u8; 256];
        let (n, _) = client.recv_from(&mut resp).await.unwrap();
        assert!(n > query.len());
        assert_eq!(&resp[n - 4..n], &[127, 0, 0, 1]);

        let ev = rx.recv().await.unwrap();
        assert_eq!(ev.kind, EventKind::DnsQuery);
        assert_eq!(ev.detail, "c2.evil.test");
    }

    #[tokio::test]
    async fn dns_aaaa_and_http_post_body_captured_by_sinkhole() {
        let (tx, mut rx) = mpsc::channel(16);
        let handle = start_sinkhole(SinkholeConfig::default(), tx).await.unwrap();
        let dns_addr = handle.dns_addr.unwrap();
        let http_addr = handle.http_addr.unwrap();

        // AAAA query (QTYPE = 28)
        let mut aaaa = vec![
            0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        aaaa.extend_from_slice(b"\x04ipv6\x04evil\x04test\x00");
        aaaa.extend_from_slice(&[0x00, 0x1c, 0x00, 0x01]);

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.send_to(&aaaa, dns_addr).await.unwrap();
        let mut resp = [0u8; 256];
        let (n, _) = udp.recv_from(&mut resp).await.unwrap();
        assert!(n >= aaaa.len() + 28);
        assert_eq!(&resp[n - 16..n], &Ipv6Addr::LOCALHOST.octets());

        // HTTP POST with exfil body
        let mut tcp = tokio::net::TcpStream::connect(http_addr).await.unwrap();
        tcp.write_all(b"POST /gate HTTP/1.1\r\nHost: exfil.c2.test\r\nUser-Agent: Dropper/2\r\n\r\nsecret=abc")
            .await
            .unwrap();
        drop(tcp);

        let mut saw_dns = false;
        let mut saw_post_body = false;
        for _ in 0..8 {
            if let Ok(Some(ev)) =
                tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await
            {
                if ev.kind == EventKind::DnsQuery && ev.detail == "ipv6.evil.test" {
                    saw_dns = true;
                }
                if ev.kind == EventKind::NetworkConnection && ev.detail.contains("body=secret=abc")
                {
                    saw_post_body = true;
                }
                if saw_dns && saw_post_body {
                    break;
                }
            }
        }
        assert!(saw_dns);
        assert!(saw_post_body);
    }

    #[tokio::test]
    async fn socks5_handshake_and_tls_listener_emit_telemetry_and_protocol_replies() {
        let (tx, mut rx) = mpsc::channel(16);
        let cfg = SinkholeConfig {
            tls_bind_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            ..Default::default()
        };
        let handle = start_sinkhole(cfg, tx).await.unwrap();
        let http_addr = handle.http_addr.unwrap();
        let tls_addr = handle.tls_addr.unwrap();

        // SOCKS5 greeting -> 05 00 -> CONNECT domain:443 -> 05 05
        let mut s5 = tokio::net::TcpStream::connect(http_addr).await.unwrap();
        s5.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut s5_sel = [0u8; 2];
        s5.read_exact(&mut s5_sel).await.unwrap();
        assert_eq!(s5_sel, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x03, 12];
        req.extend_from_slice(b"socks.c2.net");
        req.extend_from_slice(&443u16.to_be_bytes());
        s5.write_all(&req).await.unwrap();
        let mut s5_rep = [0u8; 10];
        s5.read_exact(&mut s5_rep).await.unwrap();
        assert_eq!(s5_rep[0..2], [0x05, 0x05]);

        // Secondary TLS listener returns TLS handshake_failure alert
        let mut tls_stream = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
        // Minimal valid TLS 1.2 ClientHello with 0x0303 + zero random + 0 sid + 2B cipher + 1B comp
        let mut ch = vec![0x16, 0x03, 0x01, 0x00, 45, 0x01, 0x00, 0x00, 41, 0x03, 0x03];
        ch.extend_from_slice(&[0x22; 32]);
        ch.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        tls_stream.write_all(&ch).await.unwrap();
        let mut alert = [0u8; 7];
        tls_stream.read_exact(&mut alert).await.unwrap();
        assert_eq!(alert, [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);

        let mut saw_socks_conn = false;
        let mut saw_socks_dns = false;
        let mut saw_tls = false;
        for _ in 0..8 {
            if let Ok(Some(ev)) =
                tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await
            {
                if ev.kind == EventKind::DnsQuery && ev.detail == "socks.c2.net" {
                    saw_socks_dns = true;
                } else if ev.kind == EventKind::NetworkConnection
                    && ev.detail.contains("socks5:connect target=socks.c2.net:443")
                {
                    saw_socks_conn = true;
                } else if ev.kind == EventKind::NetworkConnection
                    && ev.detail.starts_with("tls-sni:")
                {
                    saw_tls = true;
                }
            }
        }
        assert!(saw_socks_dns);
        assert!(saw_socks_conn);
        assert!(saw_tls);
    }

    #[tokio::test]
    async fn doh_over_http_emits_dns_and_doh_telemetry_and_json_reply() {
        let (tx, mut rx) = mpsc::channel(16);
        let cfg = SinkholeConfig {
            sinkhole_ip: Ipv4Addr::new(192, 168, 56, 1),
            ..Default::default()
        };
        let handle = start_sinkhole(cfg, tx).await.unwrap();
        let http_addr = handle.http_addr.unwrap();

        let mut stream = tokio::net::TcpStream::connect(http_addr).await.unwrap();
        stream
            .write_all(b"GET /dns-query?name=doh-c2.kinedex.local&type=A HTTP/1.1\r\nHost: dns.google\r\nUser-Agent: DoHClient/1\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut buf)
            .await
            .unwrap();
        let resp_text = String::from_utf8_lossy(&buf);
        assert!(resp_text.contains("192.168.56.1"));

        let mut saw_dns = false;
        let mut saw_doh_conn = false;
        for _ in 0..8 {
            if let Ok(Some(ev)) =
                tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await
            {
                if ev.kind == EventKind::DnsQuery && ev.detail == "doh-c2.kinedex.local" {
                    saw_dns = true;
                }
                if ev.kind == EventKind::NetworkConnection
                    && ev.detail.contains("doh-query:doh-c2.kinedex.local")
                {
                    saw_doh_conn = true;
                }
            }
        }
        assert!(saw_dns);
        assert!(saw_doh_conn);
    }

    #[tokio::test]
    async fn dns_exfil_hex_and_http_cred_and_port_sweep_emit_telemetry() {
        assert_eq!(
            extract_dns_exfil_preview("63322e626561636f6e.evil.invalid").as_deref(),
            Some("c2.beacon")
        );

        let (tx, mut rx) = mpsc::channel(32);
        let handle = start_sinkhole(SinkholeConfig::default(), tx).await.unwrap();
        let dns_addr = handle.dns_addr.unwrap();
        let http_addr = handle.http_addr.unwrap();

        let mut query = vec![
            0x22, 0x11, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        query.extend_from_slice(b"\x1263322e626561636f6e\x04evil\x04test\x00");
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.send_to(&query, dns_addr).await.unwrap();

        for i in 0..6u8 {
            let mut tcp = tokio::net::TcpStream::connect(http_addr).await.unwrap();
            let req = if i == 0 {
                "GET /gate0 HTTP/1.1\r\nHost: exfil.c2.test\r\nAuthorization: Bearer topsecret\r\n\r\n".to_string()
            } else {
                format!("PROBE_{i} target_{i}\r\n")
            };
            tcp.write_all(req.as_bytes()).await.unwrap();
        }

        let mut saw_dns_exfil = false;
        let mut saw_cred_exfil = false;
        let mut saw_sweep = false;
        for _ in 0..20 {
            if let Ok(Some(ev)) =
                tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await
            {
                if ev.detail.contains("dns-exfil:") && ev.detail.contains("c2.beacon") {
                    saw_dns_exfil = true;
                }
                if ev.detail.contains("net-cred-exfil:") {
                    saw_cred_exfil = true;
                }
                if ev.detail.contains("port-sweep:") {
                    saw_sweep = true;
                }
            }
        }
        assert!(saw_dns_exfil);
        assert!(saw_cred_exfil);
        assert!(saw_sweep);
    }

    #[tokio::test]
    async fn dot_listener_websocket_and_ja4_emit_telemetry() {
        let (tx, mut rx) = mpsc::channel(16);
        let cfg = SinkholeConfig {
            dot_bind_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            ..Default::default()
        };
        let handle = start_sinkhole(cfg, tx).await.unwrap();
        let dot_addr = handle.dot_addr.unwrap();
        let http_addr = handle.http_addr.unwrap();

        let mut dot_stream = tokio::net::TcpStream::connect(dot_addr).await.unwrap();
        let mut ch = vec![0x16, 0x03, 0x01, 0x00, 45, 0x01, 0x00, 0x00, 41, 0x03, 0x03];
        ch.extend_from_slice(&[0x33; 32]);
        ch.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        dot_stream.write_all(&ch).await.unwrap();
        let mut alert = [0u8; 7];
        dot_stream.read_exact(&mut alert).await.unwrap();
        assert_eq!(alert[0], 0x15);

        let mut ws_stream = tokio::net::TcpStream::connect(http_addr).await.unwrap();
        ws_stream
            .write_all(b"GET /beacon HTTP/1.1\r\nHost: ws.evil.invalid\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            .await
            .unwrap();

        let mut saw_ja4 = false;
        let mut saw_ws = false;
        for _ in 0..10 {
            if let Ok(Some(ev)) =
                tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await
            {
                if ev.detail.contains("ja4_hash=t12i010000_") {
                    saw_ja4 = true;
                }
                if ev.detail.contains("ws-upgrade: ws.evil.invalid/beacon") {
                    saw_ws = true;
                }
            }
        }
        assert!(saw_ja4);
        assert!(saw_ws);
    }
}
