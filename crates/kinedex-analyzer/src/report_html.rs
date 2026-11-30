#![forbid(unsafe_code)]

use crate::{
    AnalysisReport, ExtractedIocs, PeImportDll, Severity, format_pe_timestamp,
    render_attack_navigator_layer, render_defanged_iocs, render_iocs_json, render_misp_event,
    render_sarif_report, render_sigma_rule, render_yara_rule,
};
use kinedex_protocol::{TelemetryEvent, TelemetrySource};

fn origin_badge(origin: TelemetrySource) -> &'static str {
    match origin {
        TelemetrySource::GuestEtw => "ETW",
        TelemetrySource::GuestHook => "HOOK",
        TelemetrySource::GuestAgent => "AGENT",
        TelemetrySource::HostNetworkSink => "NET",
        TelemetrySource::Simulator => "SIM",
    }
}

fn render_import_list(dlls: &[PeImportDll]) -> String {
    let mut items = String::new();
    for imp in dlls {
        let preview = if imp.functions.len() > 16 {
            format!(
                "{}, ... (+{})",
                imp.functions[..16].join(", "),
                imp.functions.len() - 16
            )
        } else {
            imp.functions.join(", ")
        };
        items.push_str(&format!(
            "<li><strong>{}</strong> ({}) — <code>{}</code></li>",
            escape_html(&imp.dll),
            imp.functions.len(),
            escape_html(&preview)
        ));
    }
    items
}

fn render_protocol_breakdown_html(iocs: &ExtractedIocs) -> String {
    let mut doh = 0usize;
    let mut dot = 0usize;
    let mut quic = 0usize;
    let mut ws_h2c = 0usize;
    let mut rdp_smb_ssh = 0usize;
    let mut socks_raw = 0usize;
    let mut http_auth_cookie = 0usize;

    for req in &iocs.http_requests {
        let lower = req.to_ascii_lowercase();
        if lower.contains("; auth=") || lower.contains("; cookie=") || lower.contains("; hdr=") {
            http_auth_cookie += 1;
        }
        if lower.contains("ws-upgrade:") || lower.contains("http2-preface:") {
            ws_h2c += 1;
        }
    }
    for ep in &iocs.network_endpoints {
        let lower = ep.to_ascii_lowercase();
        if lower.starts_with("doh-query:") {
            doh += 1;
        } else if lower.starts_with("dot-query:") {
            dot += 1;
        } else if lower.starts_with("quic-initial:") || lower.starts_with("quic:") {
            quic += 1;
        } else if lower.starts_with("ws-upgrade:") || lower.starts_with("http2-preface:") {
            ws_h2c += 1;
        } else if lower.starts_with("rdp:")
            || lower.starts_with("smb:")
            || lower.starts_with("ssh:")
        {
            rdp_smb_ssh += 1;
        } else if lower.starts_with("socks4:")
            || lower.starts_with("socks5:")
            || lower.starts_with("smtp:")
            || lower.starts_with("ftp:")
            || lower.starts_with("irc:")
            || lower.starts_with("bin:")
        {
            socks_raw += 1;
        }
    }

    let items = [
        ("DNS", iocs.domains.len()),
        ("DoH", doh),
        ("DoT", dot),
        ("QUIC", quic),
        ("TLS JA3", iocs.ja3_hashes.len()),
        ("TLS JA4", iocs.ja4_hashes.len()),
        ("HTTP", iocs.http_requests.len()),
        ("HTTP Auth/Cookie", http_auth_cookie),
        ("WS/h2c", ws_h2c),
        ("RDP/SMB/SSH", rdp_smb_ssh),
        ("SOCKS/Raw", socks_raw),
    ];
    let badges: String = items
        .iter()
        .map(|(label, count)| {
            let cls = if *count > 0 { "sev-med" } else { "sev-low" };
            format!(
                "<span class='badge {cls}'>{}: {}</span>",
                escape_html(label),
                count
            )
        })
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "<div class='card'><div class='row'><strong>Protokol Dağılımı</strong></div><div class='row' style='margin-top:8px'>{badges}</div></div>"
    )
}

/// Render a self-contained AsphDex-themed single-file HTML report (all dynamic text HTML-escaped).
pub fn render_html_report(report: &AnalysisReport, events: &[TelemetryEvent]) -> String {
    let mut findings_html = String::new();
    if report.findings.is_empty() {
        findings_html.push_str("<p class='muted'>Davranışsal kural tetiklenmedi.</p>");
    } else {
        for f in &report.findings {
            let ev_list: String = f
                .evidence
                .iter()
                .map(|e| format!("<li><code>{}</code></li>", escape_html(e)))
                .collect();
            let sev_cls = match f.severity {
                Severity::Critical | Severity::High => "sev-high",
                Severity::Medium => "sev-med",
                _ => "sev-low",
            };
            let sev_attr = match f.severity {
                Severity::Critical | Severity::High => "high",
                Severity::Medium => "medium",
                _ => "low",
            };
            findings_html.push_str(&format!(
                "<div class='card finding-card' data-sev='{sev_attr}'><div class='row'><span class='badge {sev_cls}'>{} · {}</span><strong>{}</strong><span class='tag'>{}</span></div><ul>{}</ul></div>",
                escape_html(f.severity.label()),
                escape_html(&f.rule_id),
                escape_html(&f.title),
                escape_html(&f.mitre_technique),
                ev_list
            ));
        }
    }

    let mut proc_items = String::new();
    for ev in events.iter().filter(|e| e.is_plain_process_start()) {
        let indent = if ev.parent_process_guid.is_some() {
            "└─ "
        } else {
            "● "
        };
        let guid = ev.process_guid.as_deref().unwrap_or("-");
        let filter_btn = if let Some(g) = ev.process_guid.as_deref() {
            format!(
                " <button class='btn' style='margin-left:6px;padding:1px 6px;font-size:11px' data-guid='{}' data-pguid='{}' onclick='filterProc(this.dataset.guid)'>Filtrele</button>",
                escape_html(g),
                escape_html(ev.parent_process_guid.as_deref().unwrap_or(""))
            )
        } else {
            String::new()
        };
        proc_items.push_str(&format!(
            "<li><code>{indent}{}</code> <span class='muted'>[{}]</span>{filter_btn}</li>",
            escape_html(&ev.detail),
            escape_html(guid)
        ));
    }
    if proc_items.is_empty() {
        proc_items.push_str("<li class='muted'>Process olayı kaydedilmedi.</li>");
    }

    let mut ioc_sections = String::new();
    for (title, items) in [
        ("Domain / DNS", &report.iocs.domains),
        ("Ağ Bağlantıları", &report.iocs.network_endpoints),
        ("HTTP İstekleri", &report.iocs.http_requests),
        ("TLS JA3 Parmak İzleri", &report.iocs.ja3_hashes),
        ("TLS JA4 Parmak İzleri", &report.iocs.ja4_hashes),
        ("Mutex / Named Pipes", &report.iocs.mutexes_and_pipes),
        ("Bırakılan Dosyalar", &report.iocs.dropped_files),
        ("Registry Anahtarları", &report.iocs.registry_keys),
    ] {
        let joined = items.join("\n");
        let list_html = if items.is_empty() {
            "<li class='muted'>(yok)</li>".to_string()
        } else {
            items
                .iter()
                .map(|x| format!("<li><code>{}</code></li>", escape_html(x)))
                .collect()
        };
        ioc_sections.push_str(&format!(
            "<div class='card'><div class='row'><strong>{} ({})</strong><button class='btn' onclick='copyText(this)' data-copy='{}'>Kopyala</button></div><ul>{}</ul></div>",
            escape_html(title),
            items.len(),
            escape_html(&joined),
            list_html
        ));
    }

    let mut rows_html = String::new();
    for ev in events {
        let kind_str = ev.kind.as_str();
        let src_str = origin_badge(ev.origin);
        let guid_str = ev.process_guid.as_deref().unwrap_or("");
        rows_html.push_str(&format!(
            "<tr data-kind='{}' data-origin='{}' data-guid='{}'><td><code>{}</code></td><td><span class='badge sev-low'>{}</span></td><td><span class='tag'>{}</span></td><td><code>{}</code></td></tr>\n",
            escape_html(kind_str),
            escape_html(src_str),
            escape_html(guid_str),
            escape_html(&ev.timestamp),
            escape_html(src_str),
            escape_html(kind_str),
            escape_html(&ev.detail)
        ));
    }

    let pe_summary = match &report.static_pe {
        Some(pe) if pe.is_pe => {
            let total_fns: usize = pe.imports.iter().map(|d| d.functions.len()).sum();
            let delay_fns: usize = pe.delay_imports.iter().map(|d| d.functions.len()).sum();
            let mut base = format!(
                "PE {} | {} | Entropy: {:.2} | Sections: {} | IAT: {} DLL ({} fn)",
                escape_html(&pe.arch),
                escape_html(&pe.subsystem),
                pe.file_entropy,
                pe.sections.len(),
                pe.imports.len(),
                total_fns
            );
            if !pe.delay_imports.is_empty() {
                base.push_str(&format!(
                    " | Delay-IAT: {} DLL ({} fn)",
                    pe.delay_imports.len(),
                    delay_fns
                ));
            }
            if let Some(ts) = pe.compile_timestamp {
                base.push_str(&format!(
                    "<br><strong>Derleme Zamanı:</strong> <code>{}</code>",
                    escape_html(&format_pe_timestamp(ts))
                ));
            }
            if let Some(pdb) = &pe.pdb_path {
                base.push_str(&format!(
                    "<br><strong>PDB Yolu:</strong> <code>{}</code>",
                    escape_html(pdb)
                ));
            }
            if let Some(imph) = &pe.import_hash {
                base.push_str(&format!(
                    "<br><strong>Import Hash:</strong> <code>{}</code>",
                    escape_html(imph)
                ));
            }
            if let Some(rh) = &pe.rich_hash {
                base.push_str(&format!(
                    "<br><strong>Rich Hash:</strong> <code>{}</code> ({} girdi)",
                    escape_html(rh),
                    pe.rich_entries.len()
                ));
            }
            base.push_str(&format!(
                "<br><strong>Mitigasyonlar:</strong> ASLR={} · DEP/NX={} · CFG={}",
                if pe.mitigations.aslr {
                    "Açık"
                } else {
                    "Kapalı"
                },
                if pe.mitigations.dep_nx {
                    "Açık"
                } else {
                    "Kapalı"
                },
                if pe.mitigations.cfg {
                    "Açık"
                } else {
                    "Kapalı"
                },
            ));
            if let Some(ep) = &pe.ep_section {
                base.push_str(&format!(
                    " · <strong>EP:</strong> <code>{}</code>",
                    escape_html(ep)
                ));
            } else if pe.ep_outside_code_section {
                base.push_str(
                    " · <strong style='color:var(--red)'>EP: Kod Bölümü Dışında</strong>",
                );
            }
            if !pe.rwx_sections.is_empty() {
                base.push_str(&format!(
                    "<br><strong style='color:var(--warn)'>RWX Sections:</strong> <code>{}</code>",
                    escape_html(&pe.rwx_sections.join(", "))
                ));
            }
            let auth_desc = if pe.has_authenticode {
                match &pe.authenticode_signer {
                    Some(signer) => format!("İmzalı ({})", escape_html(signer)),
                    None => "İmzalı".to_string(),
                }
            } else {
                "İmzasız".to_string()
            };
            base.push_str(&format!(
                "<br><strong>Authenticode:</strong> {} · <strong>Exports:</strong> {}",
                auth_desc,
                pe.exports.len()
            ));
            if pe.overlay_bytes > 0 {
                base.push_str(&format!(
                    " · <strong>Overlay:</strong> {} B (entropy={:.2})",
                    pe.overlay_bytes, pe.overlay_entropy
                ));
            }
            if pe.has_tls_callbacks {
                base.push_str(" · <strong>TLS Dir:</strong> Present");
            }
            if pe.is_dotnet {
                base.push_str(" · <strong>Runtime:</strong> .NET CLR");
            }
            if let Some(claimed) = pe.claimed_checksum {
                let sum_text = match pe.computed_checksum {
                    Some(calc) if calc == claimed => format!("0x{claimed:08x} (OK)"),
                    Some(calc) => format!(
                        "<span style='color:var(--warn)'>0x{claimed:08x} != 0x{calc:08x}</span>"
                    ),
                    None => format!("0x{claimed:08x}"),
                };
                base.push_str(&format!(" · <strong>CheckSum:</strong> {sum_text}"));
            }
            if !pe.packer_sections.is_empty()
                || !pe.truncated_sections.is_empty()
                || pe.overlay_payload_type.is_some()
                || pe.masquerade_hint.is_some()
                || pe.timestomp_hint.is_some()
                || (pe.has_tls_callbacks && pe.high_entropy_packed_hint)
            {
                let mut anom = Vec::new();
                if let Some(kind) = &pe.overlay_payload_type {
                    anom.push(format!("Overlay: {kind}"));
                }
                if pe.has_tls_callbacks && pe.high_entropy_packed_hint {
                    anom.push("TLS Callbacks (packed PE)".to_string());
                }
                if !pe.packer_sections.is_empty() {
                    anom.push(format!("Packer: {}", pe.packer_sections.join(", ")));
                }
                if !pe.truncated_sections.is_empty() {
                    anom.push(format!("Truncated: {}", pe.truncated_sections.join(", ")));
                }
                if let Some(ts_hint) = &pe.timestomp_hint {
                    anom.push(ts_hint.clone());
                }
                if let Some(masq) = &pe.masquerade_hint {
                    anom.push(masq.clone());
                }
                base.push_str(&format!(
                    "<br><strong style='color:var(--warn)'>PE Anomalileri:</strong> <code>{}</code>",
                    escape_html(&anom.join(" | "))
                ));
            }
            if let Some(vi) = &pe.version_info
                && !vi.is_empty()
            {
                let mut parts = Vec::new();
                if let Some(v) = &vi.original_filename {
                    parts.push(format!("Original={v}"));
                }
                if let Some(v) = &vi.company_name {
                    parts.push(format!("Company={v}"));
                }
                if let Some(v) = &vi.product_name {
                    parts.push(format!("Product={v}"));
                }
                if let Some(v) = &vi.file_version {
                    parts.push(format!("Version={v}"));
                }
                if let Some(v) = &vi.file_description {
                    parts.push(format!("Desc={v}"));
                }
                base.push_str(&format!(
                    "<br><strong>PE Sürüm Bilgisi:</strong> <code>{}</code>",
                    escape_html(&parts.join(" · "))
                ));
            }
            base
        }
        Some(pe) => {
            if let Some(lnk) = &report.static_lnk {
                format!(
                    "Windows Kısayol (.lnk) | Hedef: <code>{}</code> | Argümanlar: <code>{}</code> | Pencere: <code>{}</code>",
                    escape_html(
                        lnk.target_path
                            .as_deref()
                            .or(lnk.relative_path.as_deref())
                            .unwrap_or("-")
                    ),
                    escape_html(lnk.arguments.as_deref().unwrap_or("-")),
                    escape_html(lnk.show_command.as_deref().unwrap_or("-"))
                )
            } else if let Some(bin) = &report.non_pe_binary {
                let notes_html = if bin.notes.is_empty() {
                    String::new()
                } else {
                    format!(
                        " | Notes: <code>{}</code>",
                        escape_html(&bin.notes.join(", "))
                    )
                };
                format!(
                    "{} {} ({}-bit {}) | Entry: <code>{}</code> | Sections/Cmds: {} | Entropy: {:.2}{}",
                    escape_html(&bin.format),
                    escape_html(&bin.arch),
                    bin.bits,
                    escape_html(&bin.kind),
                    escape_html(bin.entry_point.as_deref().unwrap_or("-")),
                    bin.section_count,
                    pe.file_entropy,
                    notes_html
                )
            } else {
                format!("Non-PE | Entropy: {:.2}", pe.file_entropy)
            }
        }
        None => "N/A".to_string(),
    };

    let mut iat_section = String::new();
    if !report.decoded_commands.is_empty() {
        let mut items = String::new();
        for dc in &report.decoded_commands {
            items.push_str(&format!(
                "<li><strong>{}</strong>: <code>{}</code> &rarr; <code>{}</code></li>",
                escape_html(&dc.source),
                escape_html(&dc.encoded_preview),
                escape_html(&dc.decoded_text)
            ));
        }
        iat_section.push_str(&format!(
            "<h2>Çözülen Komutlar (Base64 / PowerShell) ({})</h2><div class='card'><ul>{items}</ul></div>",
            report.decoded_commands.len()
        ));
    }
    if !report.quarantined_artifacts.is_empty() {
        let mut rows = String::new();
        for qa in &report.quarantined_artifacts {
            rows.push_str(&format!(
                "<tr><td><strong>{}</strong></td><td>{} B</td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td></tr>",
                escape_html(&qa.file_name),
                qa.size_bytes,
                escape_html(&qa.guest_path),
                escape_html(&qa.sha256),
                escape_html(&qa.quarantine_rel_path),
            ));
        }
        iat_section.push_str(&format!(
            "<h2>Karantinaya Alınan Bırakılan Dosyalar ({})</h2><div class='card'><table><thead><tr><th>Dosya</th><th>Boyut</th><th>Guest Yolu</th><th>SHA-256</th><th>Karantina</th></tr></thead><tbody>{rows}</tbody></table></div>",
            report.quarantined_artifacts.len()
        ));
    }
    if let Some(pe) = &report.static_pe {
        if !pe.imports.is_empty() {
            let items = render_import_list(&pe.imports);
            iat_section.push_str(&format!(
                "<h2>PE İçe Aktarma Tablosu (IAT)</h2><div class='card'><ul>{items}</ul></div>"
            ));
        }
        if !pe.delay_imports.is_empty() {
            let items = render_import_list(&pe.delay_imports);
            iat_section.push_str(&format!(
                "<h2>PE Gecikmeli İçe Aktarma Tablosu (Delay-Load IAT)</h2><div class='card'><ul>{items}</ul></div>"
            ));
        }
        if !pe.exports.is_empty() {
            let preview: Vec<String> = pe
                .exports
                .iter()
                .take(40)
                .map(|e| format!("<code>{}</code>", escape_html(e)))
                .collect();
            let dll_hdr = pe
                .export_dll_name
                .as_deref()
                .map(escape_html)
                .unwrap_or_else(|| "module".to_string());
            let extra = if pe.exports.len() > 40 {
                format!(" <span class='muted'>(+{})</span>", pe.exports.len() - 40)
            } else {
                String::new()
            };
            iat_section.push_str(&format!(
                "<h2>PE Dışa Aktarma Tablosu (EAT)</h2><div class='card'><strong>{}</strong> ({}): {}{}</div>",
                dll_hdr,
                pe.exports.len(),
                preview.join(", "),
                extra
            ));
        }
        if !pe.forwarded_exports.is_empty() {
            let fwd_items: String = pe
                .forwarded_exports
                .iter()
                .take(32)
                .map(|f| format!("<li><code>{}</code></li>", escape_html(f)))
                .collect();
            iat_section.push_str(&format!(
                "<h2>PE Export Forwarder'lar ({})</h2><div class='card'><ul>{fwd_items}</ul></div>",
                pe.forwarded_exports.len()
            ));
        }
    }

    let console_section = if report.console_preview.is_empty() {
        String::new()
    } else {
        let items: String = report
            .console_preview
            .iter()
            .map(|line| format!("<li><code>{}</code></li>", escape_html(line)))
            .collect();
        format!(
            "<h2>Örnek Konsol Çıktısı (Stdout / Stderr) ({})</h2><div class='card'><ul>{items}</ul></div>",
            report.console_preview.len()
        )
    };

    let suite_section = match &report.suite_correlation {
        Some(corr) => {
            let asph_str = corr
                .asphdex_score
                .map_or_else(|| "N/A".to_string(), |s| format!("{s}/100"));
            let asph_verdict = corr.asphdex_verdict.as_deref().unwrap_or("N/A");
            let yara_str = if corr.asphdex_yara_hits.is_empty() {
                "0".to_string()
            } else {
                corr.asphdex_yara_hits.join(", ")
            };
            let cov_str = corr.asphdex_yara_coverage.as_deref().unwrap_or("-");
            let mitre_str = if corr.asphdex_mitre_techniques.is_empty() {
                String::new()
            } else {
                format!(
                    " · MITRE: <code>{}</code>",
                    escape_html(&corr.asphdex_mitre_techniques.join(", "))
                )
            };
            let beh_badge = if corr.asphdex_behavior_attached {
                "<span class='tag'>AsphDex --behavior: Bağlı</span>"
            } else {
                ""
            };
            let banshee_mode = if corr.banshee_behavior_mode {
                " (behavior v1)"
            } else {
                ""
            };
            let vespdex_str = match corr.vespdex_event_count {
                Some(total) => format!(
                    " · VespDex: <code>{total} olay</code> (ilişkisiz={})",
                    corr.vespdex_unattributed_events.unwrap_or(0)
                ),
                None => String::new(),
            };
            format!(
                "<div class='card'><div class='row'><span class='badge sev-med'>DEX SUITE KORELASYONU</span><strong>Birleşik Skor: {}/100 ({})</strong><span class='tag'>SHA-256 Eşleşme: {}</span><span class='tag'>YARA Kapsam: {}</span>{beh_badge}</div><ul><li>AsphDex Statik: <code>{}</code> ({}) · YARA: <code>{}</code>{}</li><li>Banshee Ağ IOC: <code>{}</code> gözlem{banshee_mode}{} · KineDex Dinamik: <code>{}/100</code></li></ul></div>",
                corr.combined_score,
                escape_html(&corr.combined_verdict),
                if corr.sha256_verified {
                    "Evet"
                } else {
                    "Hayır"
                },
                escape_html(cov_str),
                escape_html(&asph_str),
                escape_html(asph_verdict),
                escape_html(&yara_str),
                mitre_str,
                corr.banshee_ioc_count,
                vespdex_str,
                report.risk_score,
            )
        }
        None => String::new(),
    };

    let dynamic_profile_html = match &report.dynamic_profile {
        Some(dp) => format!(
            "<div><strong>Dinamik Profil:</strong> süre=<code>{}s</code> · max-bekleme=<code>{}s</code> · alt-süreç=<code>{}</code> · derinlik=<code>{}</code> · ETW=<code>{}</code> · Agent=<code>{}</code> · NetSink=<code>{}</code> · Sim=<code>{}</code></div>",
            dp.observed_span_secs,
            dp.max_idle_gap_secs,
            dp.child_process_count,
            dp.max_process_tree_depth,
            dp.etw_events,
            dp.agent_events,
            dp.net_sink_events,
            dp.sim_events,
        ),
        None => String::new(),
    };

    let protocol_breakdown_html = render_protocol_breakdown_html(&report.iocs);
    let screenshots_section = if report.screenshots.is_empty() {
        String::new()
    } else {
        let thumbs: String = report
            .screenshots
            .iter()
            .map(|rel| {
                let esc = escape_html(rel);
                format!(
                    "<a href='{esc}' target='_blank'><img src='{esc}' alt='VM Screenshot' style='max-width:340px;border:1px solid var(--line);border-radius:3px'></a>"
                )
            })
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            "<h2>VM Ekran Görüntüleri ({})</h2><div class='card'><div class='row'>{thumbs}</div></div>",
            report.screenshots.len()
        )
    };

    // SVG semicircle arc length = PI * 80 = 251.3
    let dash = ((report.risk_score.min(100) as f64) / 100.0) * 251.3;
    let defanged_json = embed_script_json(&render_defanged_iocs(report));
    let yara_json = embed_script_json(&render_yara_rule(report));
    let sigma_json = embed_script_json(&render_sigma_rule(report));
    let nav_json = embed_script_json(&render_attack_navigator_layer(report));
    let misp_json = embed_script_json(&render_misp_event(report));
    let iocs_json = embed_script_json(&render_iocs_json(report));
    let sarif_json = embed_script_json(&render_sarif_report(report));
    let capabilities_html = if report.capabilities.is_empty() {
        String::new()
    } else {
        let caps: String = report
            .capabilities
            .iter()
            .map(|c| format!("<span class='tag'>{}</span>", escape_html(c)))
            .collect::<Vec<_>>()
            .join(" ");
        format!("<div class='row' style='margin-top:8px'><strong>Yetenekler:</strong> {caps}</div>")
    };
    let tags_html = if report.tags.is_empty() {
        String::new()
    } else {
        let pills: String = report
            .tags
            .iter()
            .map(|tg| format!("<span class='tag'>{}</span>", escape_html(tg)))
            .collect::<Vec<_>>()
            .join(" ");
        format!("<div class='row' style='margin-top:8px'><strong>Etiketler:</strong> {pills}</div>")
    };
    let kill_chain_html = if report.kill_chain.is_empty() {
        String::new()
    } else {
        let stages: String = report
            .kill_chain
            .iter()
            .map(|st| {
                let cls = match st.max_severity {
                    Severity::Critical | Severity::High => "sev-high",
                    Severity::Medium => "sev-med",
                    _ => "sev-low",
                };
                format!(
                    "<span class='badge {cls}'>{} ({})</span>",
                    escape_html(&st.tactic),
                    st.finding_count
                )
            })
            .collect::<Vec<_>>()
            .join(" &rarr; ");
        format!(
            "<div class='row' style='margin-top:8px'><strong>Kill-Chain:</strong> {stages}</div>"
        )
    };
    let score_breakdown_section = if report.score_breakdown.is_empty() {
        String::new()
    } else {
        let rows: String = report
            .score_breakdown
            .iter()
            .map(|c| {
                let cls = match c.severity {
                    Severity::Critical | Severity::High => "sev-high",
                    Severity::Medium => "sev-med",
                    _ => "sev-low",
                };
                format!(
                    "<tr><td><code>{}</code></td><td>{}</td><td><span class='badge {cls}'>{}</span></td><td><strong>+{}</strong></td><td>{}</td></tr>",
                    escape_html(&c.rule_id),
                    escape_html(&c.category),
                    escape_html(c.severity.label()),
                    c.weight,
                    escape_html(&c.mitre_technique),
                )
            })
            .collect();
        format!(
            "<h2>Risk Skoru Dağılımı ({})</h2><div class='card'><table><thead><tr><th>Kural</th><th>Kategori</th><th>Şiddet</th><th>Ağırlık</th><th>MITRE ATT&amp;CK</th></tr></thead><tbody>{rows}</tbody></table></div>",
            report.score_breakdown.len()
        )
    };

    format!(
        r##"<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<title>KineDex Raporu — {case_id}</title>
<style>
  :root {{ --bg:#050806; --surface:#09100c; --line:#1b3324; --green:#28ff73; --text:#e5f4e9; --muted:#82998a; --red:#ff4867; --warn:#d9ff55; --info:#69b7ff; }}
  body {{ font-family: system-ui, 'Segoe UI', sans-serif; background:var(--bg); color:var(--text); margin:24px auto; max-width:1160px; padding:0 16px; }}
  h1, h2 {{ color:var(--green); font-weight:700; letter-spacing:0.02em; }}
  .grid {{ display:grid; grid-template-columns:260px 1fr; gap:14px; margin-bottom:16px; }}
  .card {{ background:var(--surface); border:1px solid var(--line); border-radius:3px; padding:14px 16px; margin-bottom:12px; }}
  .row {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; }}
  .badge {{ font-family:monospace; font-size:11px; padding:2px 8px; border-radius:2px; border:1px solid currentColor; }}
  .sev-high {{ color:var(--red); }} .sev-med {{ color:var(--warn); }} .sev-low {{ color:var(--info); }}
  .tag {{ background:#0d1611; border:1px solid var(--line); color:var(--info); padding:2px 8px; border-radius:2px; font-family:monospace; font-size:11px; }}
  .muted {{ color:var(--muted); }}
  .btn {{ margin-left:auto; background:#0d1611; color:var(--green); border:1px solid #2e6b40; padding:4px 10px; border-radius:2px; cursor:pointer; font-family:monospace; font-size:11px; }}
  .filter-row .btn {{ margin-left:0; }}
  .btn.active, .btn:hover {{ background:#1b3324; }}
  .search-input {{ background:#0d1611; color:var(--text); border:1px solid var(--line); padding:4px 10px; border-radius:2px; font-family:monospace; font-size:11.5px; min-width:210px; }}
  table {{ width:100%; border-collapse:collapse; margin-top:8px; }}
  th, td {{ border-bottom:1px solid var(--line); padding:8px; text-align:left; font-size:12.5px; }}
  code {{ font-family:Consolas, monospace; color:#9effbb; word-break:break-all; }}
  ul {{ margin:8px 0 0 18px; padding:0; }}
  @media print {{
    body {{ background:#ffffff; color:#111111; max-width:none; margin:0; }}
    .card {{ background:#ffffff; border-color:#cccccc; break-inside:avoid; }}
    h1, h2 {{ color:#0a6b32; }}
    code {{ color:#111111; }}
    .btn, .search-input {{ display:none; }}
  }}
</style>
</head>
<body>
  <h1>Kine<span style="color:#e5f4e9">Dex</span> Dinamik Analiz Raporu</h1>
  <div class="grid">
    <div class="card" style="text-align:center">
      <svg viewBox="0 0 200 120" width="210">
        <defs><linearGradient id="g" x1="0%" x2="100%"><stop offset="0%" stop-color="#24ff72"/><stop offset="55%" stop-color="#d7ff42"/><stop offset="100%" stop-color="#ff3d5e"/></linearGradient></defs>
        <path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="#17231c" stroke-width="12" stroke-linecap="round"/>
        <path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="url(#g)" stroke-width="12" stroke-linecap="round" stroke-dasharray="{dash:.1} 251.3"/>
        <text x="100" y="84" text-anchor="middle" fill="#e5f4e9" font-family="monospace" font-size="28" font-weight="bold">{score}</text>
        <text x="100" y="106" text-anchor="middle" fill="#82998a" font-size="11">/ 100</text>
      </svg>
      <div><strong>{verdict}</strong></div>
    </div>
    <div class="card">
      <div><strong>Case ID:</strong> <code>{case_id}</code></div>
      <div><strong>SHA-256:</strong> <code>{sha256}</code> ({size} bayt)</div>
      <div><strong>Statik PE:</strong> {pe_summary}</div>
      <div><strong>Toplam Olay:</strong> {total_events} · <strong>Bulgu:</strong> {finding_count}</div>
      {dynamic_profile_html}
      {tags_html}
      {capabilities_html}
      {kill_chain_html}
      <div class="row" style="margin-top:10px">
        <button class="btn" style="margin-left:0" onclick="downloadArtifact('kdx-defanged','iocs-defanged.txt')">Defanged IOC İndir</button>
        <button class="btn" style="margin-left:0" onclick="downloadArtifact('kdx-yara','rule.yar')">YARA İndir</button>
        <button class="btn" style="margin-left:0" onclick="downloadArtifact('kdx-sigma','sigma-rule.yml')">Sigma İndir</button>
        <button class="btn" style="margin-left:0" onclick="downloadArtifact('kdx-nav','attack-layer.json')">ATT&amp;CK Navigator</button>
        <button class="btn" style="margin-left:0" onclick="downloadArtifact('kdx-misp','misp-event.json')">MISP JSON</button>
        <button class="btn" style="margin-left:0" onclick="downloadArtifact('kdx-iocs-json','iocs.json')">IOC JSON</button>
        <button class="btn" style="margin-left:0" onclick="downloadArtifact('kdx-sarif','sarif-report.json')">SARIF 2.1</button>
      </div>
    </div>
  </div>
  {suite_section}
  {score_breakdown_section}
  {console_section}
  <h2>Bulgular ve MITRE ATT&amp;CK ({finding_count})</h2>
  <div class="row filter-row" style="margin-bottom:8px" id="kdx-sev-filters">
    <button class="btn active" onclick="filterSev('all', this)">Tümü</button>
    <button class="btn" onclick="filterSev('high', this)">CRITICAL / HIGH</button>
    <button class="btn" onclick="filterSev('medium', this)">MEDIUM</button>
    <button class="btn" onclick="filterSev('low', this)">LOW / INFO</button>
  </div>
  <div id="kdx-findings-list">{findings_html}</div>
  {screenshots_section}
  {iat_section}
  <h2>Process Ağacı</h2>
  <div class="card"><ul>{proc_items}</ul></div>
  <h2>IOC Özeti</h2>
  {protocol_breakdown_html}
  {ioc_sections}
  <h2>Telemetri Zaman Çizelgesi ({total_events})</h2>
  <div class="row filter-row" style="margin-bottom:8px" id="kdx-kind-filters">
    <button class="btn active" onclick="filterKind('all', this)">Tümü</button>
    <button class="btn" onclick="filterKind('process-start', this)">process-start</button>
    <button class="btn" onclick="filterKind('file-write', this)">file-write</button>
    <button class="btn" onclick="filterKind('registry-write', this)">registry-write</button>
    <button class="btn" onclick="filterKind('network-connection', this)">network-connection</button>
    <button class="btn" onclick="filterKind('dns-query', this)">dns-query</button>
    <input id="kdx-search" class="search-input" type="search" placeholder="Olaylarda ara..." oninput="applyTimelineFilter()">
  </div>
  <div class="row filter-row" style="margin-bottom:8px" id="kdx-origin-filters">
    <button class="btn active" onclick="filterOrigin('all', this)">Kaynak: Tümü</button>
    <button class="btn" onclick="filterOrigin('ETW', this)">ETW</button>
    <button class="btn" onclick="filterOrigin('HOOK', this)">HOOK</button>
    <button class="btn" onclick="filterOrigin('AGENT', this)">AGENT</button>
    <button class="btn" onclick="filterOrigin('NET', this)">NET</button>
    <button class="btn" onclick="filterOrigin('SIM', this)">SIM</button>
    <span id="kdx-proc-badge" style="margin-left:8px"></span>
  </div>
  <table>
    <thead><tr><th>Zaman</th><th>Kaynak</th><th>Tür</th><th>Detay</th></tr></thead>
    <tbody id="kdx-timeline-body">
      {rows_html}
    </tbody>
  </table>
<script type="application/json" id="kdx-defanged">{defanged_json}</script>
<script type="application/json" id="kdx-yara">{yara_json}</script>
<script type="application/json" id="kdx-sigma">{sigma_json}</script>
<script type="application/json" id="kdx-nav">{nav_json}</script>
<script type="application/json" id="kdx-misp">{misp_json}</script>
<script type="application/json" id="kdx-iocs-json">{iocs_json}</script>
<script type="application/json" id="kdx-sarif">{sarif_json}</script>
<script>
let activeKind = 'all';
let activeOrigin = 'all';
let activeProc = '';
let activeSubtree = false;
function collectProcSubtree(root) {{
  const children = {{}};
  document.querySelectorAll('button[data-guid][data-pguid]').forEach(btn => {{
    const g = btn.dataset.guid || '';
    const pg = btn.dataset.pguid || '';
    if (g && pg) (children[pg] = children[pg] || []).push(g);
  }});
  const set = new Set();
  const stack = [root];
  while (stack.length) {{
    const cur = stack.pop();
    if (!cur || set.has(cur)) continue;
    set.add(cur);
    for (const kid of (children[cur] || [])) stack.push(kid);
  }}
  return set;
}}
function filterSev(sev, btn) {{
  btn.parentElement.querySelectorAll('.btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('#kdx-findings-list .finding-card').forEach(c => {{
    c.style.display = (sev === 'all' || c.dataset.sev === sev) ? '' : 'none';
  }});
}}
function applyTimelineFilter() {{
  const input = document.getElementById('kdx-search');
  const q = input ? input.value.trim().toLowerCase() : '';
  const procSet = activeProc ? (activeSubtree ? collectProcSubtree(activeProc) : new Set([activeProc])) : null;
  document.querySelectorAll('#kdx-timeline-body tr').forEach(r => {{
    const kindOk = activeKind === 'all' || r.dataset.kind === activeKind;
    const originOk = activeOrigin === 'all' || r.dataset.origin === activeOrigin;
    const procOk = !procSet || procSet.has(r.dataset.guid || '');
    const textOk = !q || (r.textContent || '').toLowerCase().includes(q);
    r.style.display = (kindOk && originOk && procOk && textOk) ? '' : 'none';
  }});
}}
function filterProc(guid) {{
  activeProc = guid || '';
  if (!activeProc) activeSubtree = false;
  const badge = document.getElementById('kdx-proc-badge');
  if (badge) {{
    badge.innerHTML = '';
    if (activeProc) {{
      const span = document.createElement('span');
      span.className = 'tag';
      span.textContent = 'Süreç: ' + activeProc.slice(0, 8) + ' ';
      const lbl = document.createElement('label');
      lbl.style.margin = '0 6px';
      lbl.style.fontSize = '12px';
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = activeSubtree;
      cb.onchange = () => {{ activeSubtree = cb.checked; applyTimelineFilter(); }};
      lbl.appendChild(cb);
      lbl.appendChild(document.createTextNode(' Alt ağaç'));
      const clearBtn = document.createElement('button');
      clearBtn.className = 'btn';
      clearBtn.style.padding = '1px 6px';
      clearBtn.textContent = 'Temizle';
      clearBtn.onclick = () => filterProc('');
      badge.appendChild(span);
      badge.appendChild(lbl);
      badge.appendChild(clearBtn);
      const tl = document.getElementById('kdx-timeline-body');
      if (tl) tl.scrollIntoView({{ behavior: 'smooth', block: 'start' }});
    }}
  }}
  applyTimelineFilter();
}}
function filterKind(kind, btn) {{
  activeKind = kind;
  btn.parentElement.querySelectorAll('.btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  applyTimelineFilter();
}}
function filterOrigin(origin, btn) {{
  activeOrigin = origin;
  btn.parentElement.querySelectorAll('.btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  applyTimelineFilter();
}}
function copyText(btn) {{
  if (navigator.clipboard) navigator.clipboard.writeText(btn.dataset.copy || '');
  btn.textContent = 'Kopyalandı';
  setTimeout(() => btn.textContent = 'Kopyala', 1500);
}}
function downloadArtifact(elId, filename) {{
  const el = document.getElementById(elId);
  if (!el) return;
  const text = JSON.parse(el.textContent);
  const blob = new Blob([text], {{ type: 'text/plain;charset=utf-8' }});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}}
</script>
</body>
</html>
"##,
        case_id = escape_html(&report.case_id),
        sha256 = escape_html(&report.sample_sha256),
        size = report.sample_size_bytes,
        pe_summary = pe_summary,
        dash = dash,
        score = report.risk_score,
        verdict = escape_html(&report.verdict),
        finding_count = report.findings.len(),
        suite_section = suite_section,
        score_breakdown_section = score_breakdown_section,
        console_section = console_section,
        findings_html = findings_html,
        screenshots_section = screenshots_section,
        iat_section = iat_section,
        proc_items = proc_items,
        ioc_sections = ioc_sections,
        total_events = events.len(),
        rows_html = rows_html,
        tags_html = tags_html,
        capabilities_html = capabilities_html,
        kill_chain_html = kill_chain_html,
        dynamic_profile_html = dynamic_profile_html,
        defanged_json = defanged_json,
        yara_json = yara_json,
        sigma_json = sigma_json,
        nav_json = nav_json,
        misp_json = misp_json,
        iocs_json = iocs_json,
        sarif_json = sarif_json,
    )
}

fn embed_script_json(raw: &str) -> String {
    serde_json::to_string(raw)
        .unwrap_or_else(|_| "\"\"".to_string())
        .replace("</", "<\\/")
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BehavioralFinding, ExtractedIocs};
    use kinedex_protocol::EventKind;

    #[test]
    fn html_report_uses_scoped_timeline_selector_origins_and_console_section() {
        let rep = AnalysisReport {
            case_id: "case-html-v12".to_string(),
            sample_sha256: "a".repeat(64),
            sample_size_bytes: 128,
            risk_score: 40,
            verdict: "Orta".to_string(),
            static_pe: None,
            findings: vec![BehavioralFinding {
                rule_id: "KDX-DYN-001".to_string(),
                title: "PowerShell".to_string(),
                mitre_technique: "T1059.001".to_string(),
                severity: Severity::High,
                evidence: vec!["powershell -enc AAAA".to_string()],
            }],
            iocs: ExtractedIocs::default(),
            total_events: 1,
            suite_correlation: None,
            screenshots: Vec::new(),
            decoded_commands: Vec::new(),
            quarantined_artifacts: Vec::new(),
            tags: Vec::new(),
            kill_chain: Vec::new(),
            score_breakdown: Vec::new(),
            console_preview: vec!["[stdout] beacon ok".to_string()],
            capabilities: vec!["Process Injection & Native API".to_string()],
            static_lnk: None,
            non_pe_binary: None,
            dynamic_profile: None,
        };
        let events = vec![TelemetryEvent::new_now(
            EventKind::ProcessStart,
            "powershell -enc AAAA",
            TelemetrySource::GuestEtw,
        )];
        let html = render_html_report(&rep, &events);
        assert!(html.contains("<tbody id=\"kdx-timeline-body\">"));
        assert!(html.contains("#kdx-timeline-body tr"));
        assert!(html.contains("data-origin='ETW'"));
        assert!(html.contains("id=\"kdx-findings-list\""));
        assert!(html.contains("filterSev('high'"));
        assert!(html.contains("filterOrigin('HOOK'"));
        assert!(html.contains("id=\"kdx-search\""));
        assert!(html.contains(">ETW<"));
        assert!(html.contains("Örnek Konsol Çıktısı (Stdout / Stderr)"));
        assert!(html.contains("[stdout] beacon ok"));
        assert!(html.contains("id=\"kdx-sarif\""));
        assert!(html.contains("SARIF 2.1"));
        assert!(html.contains("Process Injection &amp; Native API"));

        let mut rep_lnk = rep.clone();
        rep_lnk.static_pe = Some(crate::PeMetadata {
            is_pe: false,
            arch: "non-pe".to_string(),
            is_dll: false,
            subsystem: "unknown".to_string(),
            file_entropy: 3.1,
            high_entropy_packed_hint: false,
            sections: Vec::new(),
            compile_timestamp: None,
            pdb_path: None,
            imports: Vec::new(),
            delay_imports: Vec::new(),
            import_hash: None,
            export_dll_name: None,
            exports: Vec::new(),
            has_authenticode: false,
            authenticode_signer: None,
            overlay_bytes: 0,
            overlay_entropy: 0.0,
            rich_hash: None,
            rich_entries: Vec::new(),
            has_tls_callbacks: false,
            packer_sections: Vec::new(),
            timestomp_hint: None,
            version_info: None,
            is_dotnet: false,
            mitigations: crate::PeSecurityMitigations::default(),
            ep_section: None,
            ep_outside_code_section: false,
            rwx_sections: Vec::new(),
            overlay_payload_type: None,
            truncated_sections: Vec::new(),
            masquerade_hint: None,
            forwarded_exports: Vec::new(),
            claimed_checksum: None,
            computed_checksum: None,
        });
        rep_lnk.static_lnk = Some(crate::LnkMetadata {
            is_lnk: true,
            target_path: Some(r"C:\Windows\System32\mshta.exe".to_string()),
            arguments: Some("https://evil.invalid/stage.hta".to_string()),
            show_command: Some("Hidden (SW_HIDE)".to_string()),
            ..Default::default()
        });
        rep_lnk.dynamic_profile = Some(crate::DynamicProfile {
            observed_span_secs: 18,
            max_idle_gap_secs: 5,
            child_process_count: 2,
            max_process_tree_depth: 3,
            etw_events: 4,
            agent_events: 2,
            hook_events: 0,
            net_sink_events: 1,
            sim_events: 0,
        });
        let html_lnk = render_html_report(&rep_lnk, &events);
        assert!(html_lnk.contains("Windows Kısayol (.lnk)"));
        assert!(html_lnk.contains("mshta.exe"));
        assert!(html_lnk.contains("Dinamik Profil:"));
        assert!(html_lnk.contains("derinlik=<code>3</code>"));
        assert!(html_lnk.contains("Protokol Dağılımı"));

        let mut tree_events = events.clone();
        let mut sub_ev = TelemetryEvent::new_now(
            EventKind::ProcessStart,
            "image-load: C:\\Temp\\injected.dll",
            TelemetrySource::GuestEtw,
        );
        sub_ev.process_guid = Some("proc-1".to_string());
        tree_events.push(sub_ev);
        let html_tree = render_html_report(&rep_lnk, &tree_events);
        let proc_section = html_tree
            .split("<h2>Process Ağacı</h2>")
            .nth(1)
            .and_then(|s| s.split("<h2>IOC Özeti</h2>").next())
            .unwrap();
        assert!(!proc_section.contains("image-load:"));
        assert!(html_tree.contains("filterProc("));
        assert!(html_tree.contains("data-guid='proc-1'"));
    }
}
