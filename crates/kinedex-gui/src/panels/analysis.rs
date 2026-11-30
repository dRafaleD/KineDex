use crate::app::{KineDexApp, severity_color};
use crate::i18n::t;
use crate::widgets::{card_frame, pill_badge};
use eframe::egui;
use kinedex_analyzer::{
    ExtractedIocs, Severity, classify_mitre_tactic, defang_indicator, format_pe_timestamp,
    render_attack_navigator_layer, render_defanged_iocs, render_iocs_json, render_markdown_summary,
    render_misp_event, render_sarif_report, render_sigma_rule, render_stix_bundle,
    render_yara_rule,
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ProtocolBreakdown {
    dns: usize,
    doh: usize,
    dot: usize,
    quic: usize,
    tls_ja3: usize,
    tls_ja4: usize,
    http: usize,
    http_auth_cookie: usize,
    ws_h2c: usize,
    rdp_smb_ssh: usize,
    socks_raw: usize,
}

fn summarize_network_protocols(iocs: &ExtractedIocs) -> ProtocolBreakdown {
    let mut pb = ProtocolBreakdown {
        dns: iocs.domains.len(),
        tls_ja3: iocs.ja3_hashes.len(),
        tls_ja4: iocs.ja4_hashes.len(),
        http: iocs.http_requests.len(),
        ..Default::default()
    };
    for req in &iocs.http_requests {
        let lower = req.to_ascii_lowercase();
        if lower.contains("; auth=") || lower.contains("; cookie=") || lower.contains("; hdr=") {
            pb.http_auth_cookie += 1;
        }
        if lower.contains("ws-upgrade:") || lower.contains("http2-preface:") {
            pb.ws_h2c += 1;
        }
    }
    for ep in &iocs.network_endpoints {
        let lower = ep.to_ascii_lowercase();
        if lower.starts_with("doh-query:") {
            pb.doh += 1;
        } else if lower.starts_with("dot-query:") {
            pb.dot += 1;
        } else if lower.starts_with("quic-initial:") || lower.starts_with("quic:") {
            pb.quic += 1;
        } else if lower.starts_with("ws-upgrade:") || lower.starts_with("http2-preface:") {
            pb.ws_h2c += 1;
        } else if lower.starts_with("rdp:")
            || lower.starts_with("smb:")
            || lower.starts_with("ssh:")
        {
            pb.rdp_smb_ssh += 1;
        } else if lower.starts_with("socks4:")
            || lower.starts_with("socks5:")
            || lower.starts_with("smtp:")
            || lower.starts_with("ftp:")
            || lower.starts_with("irc:")
            || lower.starts_with("bin:")
        {
            pb.socks_raw += 1;
        }
    }
    pb
}
use std::collections::BTreeMap;

pub fn render_findings(app: &mut KineDexApp, ui: &mut egui::Ui) {
    let pal = app.palette;
    let lang = app.lang;
    let Some((findings, decoded_commands)) = app
        .outcome
        .as_ref()
        .map(|o| (o.report.findings.clone(), o.report.decoded_commands.clone()))
    else {
        card_frame(pal).show(ui, |ui| {
            ui.label(
                egui::RichText::new(t(
                    lang,
                    "Bulgular analiz tamamlanınca görünür.",
                    "Findings appear once analysis completes.",
                ))
                .color(pal.muted),
            );
        });
        return;
    };

    if !decoded_commands.is_empty() {
        card_frame(pal).show(ui, |ui| {
            ui.strong(format!(
                "{} ({})",
                t(
                    lang,
                    "Çözülen Komutlar (Base64 / PowerShell)",
                    "Decoded Commands (Base64 / PowerShell)"
                ),
                decoded_commands.len()
            ));
            ui.add_space(6.0);
            for dec in &decoded_commands {
                ui.horizontal_wrapped(|ui| {
                    pill_badge(ui, &dec.source, pal.warn, pal.line_hot, pal.active);
                    ui.label(
                        egui::RichText::new(&dec.encoded_preview)
                            .monospace()
                            .size(11.0)
                            .color(pal.muted),
                    );
                    if ui.small_button(t(lang, "Kopyala", "Copy")).clicked() {
                        ui.ctx().copy_text(dec.decoded_text.clone());
                        app.status_toast = Some(
                            t(
                                lang,
                                "Çözülen komut panoya kopyalandı.",
                                "Decoded command copied to clipboard.",
                            )
                            .to_string(),
                        );
                    }
                });
                ui.label(
                    egui::RichText::new(&dec.decoded_text)
                        .monospace()
                        .size(12.0)
                        .color(pal.accent_soft),
                );
                ui.add_space(4.0);
            }
        });
        ui.add_space(6.0);
    }

    if findings.is_empty() {
        card_frame(pal).show(ui, |ui| {
            ui.label(
                egui::RichText::new(t(
                    lang,
                    "Davranışsal kural tetiklenmedi.",
                    "No behavioral rules triggered.",
                ))
                .color(pal.muted),
            );
        });
        return;
    }

    let mut tactic_stats: BTreeMap<&'static str, (usize, Severity)> = BTreeMap::new();
    for f in &findings {
        let tac = classify_mitre_tactic(&f.mitre_technique);
        let entry = tactic_stats.entry(tac).or_insert((0, f.severity));
        entry.0 += 1;
        if f.severity > entry.1 {
            entry.1 = f.severity;
        }
    }

    card_frame(pal).show(ui, |ui| {
        ui.strong(t(
            lang,
            "MITRE ATT&CK Taktik Matrisi & Filtreler",
            "MITRE ATT&CK Tactic Matrix & Filters",
        ));
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            for (tac, (count, max_sev)) in &tactic_stats {
                let selected = app.findings_tactic_filter.as_deref() == Some(*tac);
                let col = severity_color(*max_sev, pal);
                let label = format!("{tac} ({count})");
                if ui
                    .selectable_label(selected, egui::RichText::new(label).monospace().color(col))
                    .clicked()
                {
                    app.findings_tactic_filter = if selected {
                        None
                    } else {
                        Some((*tac).to_string())
                    };
                }
            }
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(t(lang, "Şiddet:", "Severity:"));
            if ui
                .selectable_label(
                    app.findings_severity_filter.is_none(),
                    t(lang, "TÜMÜ", "ALL"),
                )
                .clicked()
            {
                app.findings_severity_filter = None;
            }
            for (sev, lbl) in [
                (Severity::Critical, "CRITICAL"),
                (Severity::High, "HIGH"),
                (Severity::Medium, "MEDIUM"),
                (Severity::Low, "LOW"),
            ] {
                let sel = app.findings_severity_filter == Some(sev);
                if ui
                    .selectable_label(
                        sel,
                        egui::RichText::new(lbl)
                            .monospace()
                            .color(severity_color(sev, pal)),
                    )
                    .clicked()
                {
                    app.findings_severity_filter = if sel { None } else { Some(sev) };
                }
            }
            if (app.findings_severity_filter.is_some() || app.findings_tactic_filter.is_some())
                && ui
                    .small_button(t(lang, "Filtreyi Temizle", "Clear Filter"))
                    .clicked()
            {
                app.findings_severity_filter = None;
                app.findings_tactic_filter = None;
            }
        });
    });
    ui.add_space(6.0);

    let mut shown = 0usize;
    for f in &findings {
        if let Some(sev_filter) = app.findings_severity_filter
            && f.severity != sev_filter
        {
            continue;
        }
        if let Some(tac_filter) = &app.findings_tactic_filter
            && classify_mitre_tactic(&f.mitre_technique) != tac_filter.as_str()
        {
            continue;
        }
        shown += 1;
        card_frame(pal).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let sev_col = severity_color(f.severity, pal);
                pill_badge(
                    ui,
                    &format!("{} · {}", f.severity.label(), f.rule_id),
                    sev_col,
                    sev_col,
                    pal.active,
                );
                ui.strong(&f.title);
                pill_badge(ui, &f.mitre_technique, pal.info, pal.line_hot, pal.surface);
            });
            ui.add_space(4.0);
            for ev in &f.evidence {
                ui.label(
                    egui::RichText::new(format!("  • {ev}"))
                        .monospace()
                        .size(11.5)
                        .color(pal.accent_soft),
                );
            }
        });
        ui.add_space(6.0);
    }
    if shown == 0 {
        card_frame(pal).show(ui, |ui| {
            ui.label(
                egui::RichText::new(t(
                    lang,
                    "Seçili filtreyle eşleşen bulgu yok.",
                    "No findings match the active filter.",
                ))
                .color(pal.muted),
            );
        });
    }
}

fn save_ioc_artifact_dialog(
    app: &mut KineDexApp,
    default_name: &str,
    content: String,
    tr_label: &str,
    en_label: &str,
    err_prefix: &str,
) {
    if let Some(path) = rfd::FileDialog::new()
        .set_file_name(default_name)
        .save_file()
    {
        match std::fs::write(&path, content) {
            Ok(()) => {
                app.status_toast = Some(format!(
                    "{}: {}",
                    t(app.lang, tr_label, en_label),
                    path.display()
                ));
            }
            Err(err) => {
                app.last_error = Some(format!("{err_prefix}: {err}"));
            }
        }
    }
}

pub fn render_iocs(app: &mut KineDexApp, ui: &mut egui::Ui) {
    let pal = app.palette;
    let lang = app.lang;
    let Some(report) = app.outcome.as_ref().map(|o| o.report.clone()) else {
        card_frame(pal).show(ui, |ui| {
            ui.label(
                egui::RichText::new(t(
                    lang,
                    "IOC özeti analiz tamamlanınca görünür.",
                    "Extracted IOCs appear once analysis completes.",
                ))
                .color(pal.muted),
            );
        });
        return;
    };

    card_frame(pal).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.strong(t(
                lang,
                "Threat-Intel / SOC Dışa Aktarım:",
                "Threat-Intel / SOC Export:",
            ));
            if ui
                .button(t(lang, "STIX 2.1 Kaydet", "Save STIX 2.1"))
                .clicked()
            {
                save_ioc_artifact_dialog(
                    app,
                    "stix-bundle.json",
                    render_stix_bundle(&report),
                    "STIX 2.1 kaydedildi",
                    "STIX 2.1 saved",
                    "STIX error",
                );
            }
            if ui
                .button(t(lang, "Defanged IOC Kopyala", "Copy Defanged IOCs"))
                .clicked()
            {
                ui.ctx().copy_text(render_defanged_iocs(&report));
                app.status_toast = Some(
                    t(
                        lang,
                        "Defanged IOC metni panoya kopyalandı.",
                        "Defanged IOC text copied to clipboard.",
                    )
                    .to_string(),
                );
            }
            if ui
                .button(t(lang, "Markdown Özeti Kopyala", "Copy Markdown Summary"))
                .clicked()
            {
                ui.ctx().copy_text(render_markdown_summary(&report));
                app.status_toast = Some(
                    t(
                        lang,
                        "Markdown analiz özeti panoya kopyalandı.",
                        "Markdown analysis summary copied to clipboard.",
                    )
                    .to_string(),
                );
            }
            if ui
                .button(t(lang, "YARA Kuralı Kaydet", "Save YARA Rule"))
                .clicked()
            {
                save_ioc_artifact_dialog(
                    app,
                    "rule.yar",
                    render_yara_rule(&report),
                    "YARA kuralı kaydedildi",
                    "YARA rule saved",
                    "YARA error",
                );
            }
            if ui.button(t(lang, "YARA Kopyala", "Copy YARA")).clicked() {
                ui.ctx().copy_text(render_yara_rule(&report));
                app.status_toast = Some(
                    t(
                        lang,
                        "YARA kuralı panoya kopyalandı.",
                        "YARA rule copied to clipboard.",
                    )
                    .to_string(),
                );
            }
            if ui.button(t(lang, "Sigma Kopyala", "Copy Sigma")).clicked() {
                ui.ctx().copy_text(render_sigma_rule(&report));
                app.status_toast = Some(
                    t(
                        lang,
                        "Sigma YAML kuralı panoya kopyalandı.",
                        "Sigma YAML rule copied to clipboard.",
                    )
                    .to_string(),
                );
            }
            if ui
                .button(t(lang, "Önizle: YARA", "Preview: YARA"))
                .clicked()
            {
                app.artifact_preview = Some((
                    format!("rule.yar — {}", report.case_id),
                    render_yara_rule(&report),
                ));
            }
            if ui
                .button(t(lang, "Önizle: Sigma", "Preview: Sigma"))
                .clicked()
            {
                app.artifact_preview = Some((
                    format!("sigma-rule.yml — {}", report.case_id),
                    render_sigma_rule(&report),
                ));
            }
            if ui
                .button(t(lang, "ATT&CK Navigator Kaydet", "Save ATT&CK Navigator"))
                .clicked()
            {
                save_ioc_artifact_dialog(
                    app,
                    "attack-layer.json",
                    render_attack_navigator_layer(&report),
                    "ATT&CK Navigator kaydedildi",
                    "ATT&CK Navigator saved",
                    "Navigator error",
                );
            }
            if ui
                .button(t(lang, "MISP JSON Kaydet", "Save MISP JSON"))
                .clicked()
            {
                save_ioc_artifact_dialog(
                    app,
                    "misp-event.json",
                    render_misp_event(&report),
                    "MISP JSON kaydedildi",
                    "MISP JSON saved",
                    "MISP error",
                );
            }
            if ui
                .button(t(lang, "IOC JSON Kaydet", "Save IOC JSON"))
                .clicked()
            {
                save_ioc_artifact_dialog(
                    app,
                    "iocs.json",
                    render_iocs_json(&report),
                    "IOC JSON kaydedildi",
                    "IOC JSON saved",
                    "IOC JSON error",
                );
            }
            if ui
                .button(t(lang, "SARIF 2.1 Kaydet", "Save SARIF 2.1"))
                .clicked()
            {
                save_ioc_artifact_dialog(
                    app,
                    "sarif-report.json",
                    render_sarif_report(&report),
                    "SARIF 2.1 kaydedildi",
                    "SARIF 2.1 saved",
                    "SARIF error",
                );
            }
            if ui
                .button(t(
                    lang,
                    "Tüm SOC Paketini Kaydet (9 Dosya)",
                    "Export All SOC Formats (9 Files)",
                ))
                .clicked()
            {
                app.export_all_soc_artifacts();
            }
        });
    });
    ui.add_space(6.0);

    let iocs = &report.iocs;
    let pb = summarize_network_protocols(iocs);
    if pb.dns > 0
        || pb.doh > 0
        || pb.dot > 0
        || pb.quic > 0
        || pb.tls_ja3 > 0
        || pb.tls_ja4 > 0
        || pb.http > 0
        || pb.ws_h2c > 0
        || pb.rdp_smb_ssh > 0
        || pb.socks_raw > 0
    {
        card_frame(pal).show(ui, |ui| {
            ui.strong(t(
                lang,
                "Ağ Protokol Kırılımı (Sinkhole)",
                "Network Protocol Breakdown (Sinkhole)",
            ));
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                for (lbl, count, col) in [
                    ("DNS", pb.dns, pal.info),
                    ("DoH", pb.doh, pal.warn),
                    ("DoT", pb.dot, pal.warn),
                    ("QUIC", pb.quic, pal.warn),
                    ("TLS JA3", pb.tls_ja3, pal.accent_soft),
                    ("TLS JA4", pb.tls_ja4, pal.accent),
                    ("HTTP", pb.http, pal.info),
                    ("HTTP Auth/Cookie", pb.http_auth_cookie, pal.error),
                    ("WS/h2c", pb.ws_h2c, pal.warn),
                    ("RDP/SMB/SSH", pb.rdp_smb_ssh, pal.warn),
                    ("SOCKS/Raw", pb.socks_raw, pal.error),
                ] {
                    if count > 0 {
                        pill_badge(ui, &format!("{lbl}: {count}"), col, pal.line, pal.surface);
                    }
                }
            });
        });
        ui.add_space(6.0);
    }

    for (title, items) in [
        (
            t(lang, "DNS / Domain Sorguları", "DNS / Domain Queries"),
            &iocs.domains,
        ),
        (
            t(lang, "Ağ Bağlantıları", "Network Connections"),
            &iocs.network_endpoints,
        ),
        (
            t(lang, "HTTP İstekleri", "HTTP Requests"),
            &iocs.http_requests,
        ),
        (
            t(lang, "TLS JA3 Parmak İzleri", "TLS JA3 Fingerprints"),
            &iocs.ja3_hashes,
        ),
        (
            t(lang, "TLS JA4 Parmak İzleri", "TLS JA4 Fingerprints"),
            &iocs.ja4_hashes,
        ),
        (
            t(lang, "Mutex & Named Pipes", "Mutexes & Named Pipes"),
            &iocs.mutexes_and_pipes,
        ),
        (
            t(
                lang,
                "Yazılan / Bırakılan Dosyalar",
                "Written / Dropped Files",
            ),
            &iocs.dropped_files,
        ),
        (
            t(
                lang,
                "Registry Kalıcılık Anahtarları",
                "Registry Persistence Keys",
            ),
            &iocs.registry_keys,
        ),
        (
            t(lang, "Çalıştırılan Komutlar", "Executed Commands"),
            &iocs.commands,
        ),
    ] {
        card_frame(pal).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.strong(format!("{title} ({})", items.len()));
                if !items.is_empty() {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .small_button(t(lang, "Defang Kopyala", "Copy Defanged"))
                            .clicked()
                        {
                            let defanged: Vec<String> =
                                items.iter().map(|s| defang_indicator(s)).collect();
                            ui.ctx().copy_text(defanged.join("\n"));
                            app.status_toast = Some(
                                t(
                                    lang,
                                    "Defanged IOC listesi kopyalandı.",
                                    "Defanged IOC list copied.",
                                )
                                .to_string(),
                            );
                        }
                        if ui.small_button(t(lang, "Kopyala", "Copy")).clicked() {
                            ui.ctx().copy_text(items.join("\n"));
                            app.status_toast = Some(
                                t(lang, "IOC listesi kopyalandı.", "IOC list copied.").to_string(),
                            );
                        }
                    });
                }
            });
            if items.is_empty() {
                ui.label(
                    egui::RichText::new(t(lang, "  Kayıt yok", "  None"))
                        .monospace()
                        .color(pal.muted),
                );
            } else {
                for item in items {
                    ui.label(
                        egui::RichText::new(format!("  • {item}"))
                            .monospace()
                            .size(11.5)
                            .color(pal.text),
                    );
                }
            }
        });
        ui.add_space(6.0);
    }
}

pub fn render_pe_and_strings(app: &mut KineDexApp, ui: &mut egui::Ui) {
    let pal = app.palette;
    let lang = app.lang;
    let active_lnk = app.active_lnk().cloned();
    if app.static_pe.is_none() && app.static_indicators.is_none() && active_lnk.is_none() {
        card_frame(pal).show(ui, |ui| {
            ui.label(
                egui::RichText::new(t(
                    lang,
                    "Önce bir dosya seçin.",
                    "Select a sample file first.",
                ))
                .color(pal.muted),
            );
        });
        return;
    }

    if let Some(lnk) = &active_lnk {
        card_frame(pal).show(ui, |ui| {
            ui.strong(t(
                lang,
                "Windows Kısayol İncelemesi (MS-SHLLINK .lnk)",
                "Windows Shortcut Inspection (MS-SHLLINK .lnk)",
            ));
            ui.add_space(4.0);
            if let Some(target) = lnk.target_path.as_deref().or(lnk.relative_path.as_deref()) {
                ui.monospace(format!("Target   : {target}"));
            }
            if let Some(args) = &lnk.arguments {
                ui.colored_label(pal.warn, format!("Args     : {args}"));
            }
            if let Some(wd) = &lnk.working_dir {
                ui.monospace(format!("WorkDir  : {wd}"));
            }
            if let Some(icon) = &lnk.icon_location {
                ui.monospace(format!("Icon     : {icon}"));
            }
            if let Some(show) = &lnk.show_command {
                ui.monospace(format!("ShowCmd  : {show}"));
            }
        });
        ui.add_space(8.0);
    }

    if let Some(pe) = &app.static_pe {
        card_frame(pal).show(ui, |ui| {
            ui.strong(t(lang, "PE Başlık Özeti", "PE Header Summary"));
            ui.add_space(4.0);
            ui.monospace(format!("PE        : {}", pe.is_pe));
            ui.monospace(format!("Arch      : {}", pe.arch));
            ui.monospace(format!("DLL       : {}", pe.is_dll));
            ui.monospace(format!("Subsystem : {}", pe.subsystem));
            ui.monospace(format!("Entropy   : {:.3}", pe.file_entropy));
            if let Some(ts) = pe.compile_timestamp {
                ui.monospace(format!("Compile TS: {}", format_pe_timestamp(ts)));
            }
            if let Some(pdb) = &pe.pdb_path {
                ui.monospace(format!("PDB Path  : {pdb}"));
            }
            if let Some(imph) = &pe.import_hash {
                ui.monospace(format!("ImpHash   : {imph}"));
            }
            if let Some(rh) = &pe.rich_hash {
                ui.monospace(format!(
                    "RichHash  : {rh} ({} {})",
                    pe.rich_entries.len(),
                    t(lang, "girdi", "entries")
                ));
            }
            if pe.is_pe {
                let auth_text = if pe.has_authenticode {
                    match &pe.authenticode_signer {
                        Some(signer) => format!("{} ({signer})", t(lang, "İmzalı", "Signed")),
                        None => t(lang, "İmzalı", "Signed").to_string(),
                    }
                } else {
                    t(lang, "İmzasız", "Unsigned").to_string()
                };
                ui.monospace(format!(
                    "AuthCode  : {auth_text} | Exports: {} | Forwarded: {} | Delay-IAT: {} DLL",
                    pe.exports.len(),
                    pe.forwarded_exports.len(),
                    pe.delay_imports.len()
                ));
                if let Some(claimed) = pe.claimed_checksum {
                    match pe.computed_checksum {
                        Some(calc) if calc != claimed => {
                            ui.colored_label(
                                pal.warn,
                                format!(
                                    "CheckSum  : 0x{claimed:08x} (computed 0x{calc:08x} - MISMATCH)"
                                ),
                            );
                        }
                        _ => {
                            ui.monospace(format!("CheckSum  : 0x{claimed:08x} (valid)"));
                        }
                    }
                }
                if pe.overlay_bytes > 0 {
                    ui.monospace(format!(
                        "Overlay   : {} B (entropy={:.2})",
                        pe.overlay_bytes, pe.overlay_entropy
                    ));
                }
                if pe.has_tls_callbacks {
                    ui.monospace(format!(
                        "TLS Dir   : {}",
                        t(
                            lang,
                            "Mevcut (Data Directory [9])",
                            "Present (Data Directory [9])"
                        )
                    ));
                }
                if pe.is_dotnet {
                    ui.monospace("Runtime   : .NET CLR Managed Assembly");
                }
                ui.monospace(format!(
                    "Mitigate  : ASLR={} | DEP/NX={} | CFG={}",
                    if pe.mitigations.aslr { "ON" } else { "OFF" },
                    if pe.mitigations.dep_nx { "ON" } else { "OFF" },
                    if pe.mitigations.cfg { "ON" } else { "OFF" },
                ));
                if let Some(ep) = &pe.ep_section {
                    ui.monospace(format!(
                        "EntryPt   : {ep} (outside_code={})",
                        pe.ep_outside_code_section
                    ));
                }
                if !pe.rwx_sections.is_empty() {
                    ui.colored_label(
                        pal.warn,
                        format!("RWX Sec   : {}", pe.rwx_sections.join(", ")),
                    );
                }
                if pe.ep_outside_code_section {
                    ui.colored_label(
                        pal.warn,
                        t(
                            lang,
                            "Uyarı: Entry Point çalıştırılabilir kod bölümü dışında yer alıyor.",
                            "Warning: Entry Point is outside any executable section.",
                        ),
                    );
                }
            }
            if pe.high_entropy_packed_hint {
                ui.colored_label(
                    pal.warn,
                    t(
                        lang,
                        "Uyarı: Yüksek entropi veya RWX çalıştırılabilir section tespit edildi.",
                        "Warning: High entropy or RWX executable section detected.",
                    ),
                );
            }
            if pe.has_tls_callbacks
                && (pe.high_entropy_packed_hint
                    || !pe.packer_sections.is_empty()
                    || pe.timestomp_hint.is_some())
            {
                ui.colored_label(
                    pal.warn,
                    t(
                        lang,
                        "Uyarı: Pakelenmiş/anomalili PE içinde TLS Callback dizisi tespit edildi.",
                        "Warning: PE TLS Callbacks detected alongside packed/anomalous PE.",
                    ),
                );
            }
            if !pe.packer_sections.is_empty() {
                ui.colored_label(
                    pal.warn,
                    format!(
                        "{}: {}",
                        t(
                            lang,
                            "Bilinen Packer Section İsimleri",
                            "Known Packer Sections"
                        ),
                        pe.packer_sections.join(", ")
                    ),
                );
            }
            if let Some(hint) = &pe.timestomp_hint {
                ui.colored_label(
                    pal.warn,
                    format!(
                        "{}: {hint}",
                        t(lang, "Timestomp Şüphesi", "Timestomp Anomaly")
                    ),
                );
            }
            if let Some(ov_kind) = &pe.overlay_payload_type {
                ui.colored_label(
                    pal.warn,
                    format!(
                        "{}: {ov_kind} ({} B)",
                        t(lang, "Gömülü Overlay Yükü", "Embedded Overlay Payload"),
                        pe.overlay_bytes
                    ),
                );
            }
            if !pe.truncated_sections.is_empty() {
                ui.colored_label(
                    pal.warn,
                    format!(
                        "{}: {}",
                        t(lang, "EOF Dışı Kesik Bölümler", "Truncated PE Sections"),
                        pe.truncated_sections.join(", ")
                    ),
                );
            }
            if let Some(masq) = &pe.masquerade_hint {
                ui.colored_label(
                    pal.error,
                    format!(
                        "{}: {masq}",
                        t(lang, "Kimlik Taklidi Uyarısı", "Masquerading Alert")
                    ),
                );
            }
        });
        if let Some(vi) = &pe.version_info
            && !vi.is_empty()
        {
            ui.add_space(8.0);
            card_frame(pal).show(ui, |ui| {
                ui.strong(t(
                    lang,
                    "PE Sürüm Bilgisi (Version Info)",
                    "PE Version Info (VS_VERSION_INFO)",
                ));
                ui.add_space(4.0);
                if let Some(v) = &vi.company_name {
                    ui.monospace(format!("CompanyName      : {v}"));
                }
                if let Some(v) = &vi.original_filename {
                    ui.monospace(format!("OriginalFilename : {v}"));
                }
                if let Some(v) = &vi.file_description {
                    ui.monospace(format!("FileDescription  : {v}"));
                }
                if let Some(v) = &vi.product_name {
                    ui.monospace(format!("ProductName      : {v}"));
                }
                if let Some(v) = &vi.file_version {
                    ui.monospace(format!("FileVersion      : {v}"));
                }
            });
        }
        if !pe.rich_entries.is_empty() {
            ui.add_space(8.0);
            card_frame(pal).show(ui, |ui| {
                ui.strong(format!(
                    "{} ({})",
                    t(
                        lang,
                        "PE Rich Header (Derleyici Parmak İzi)",
                        "PE Rich Header (Compiler Toolchain Fingerprint)"
                    ),
                    pe.rich_entries.len()
                ));
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .id_salt("pe_rich_scroll")
                    .max_height(120.0)
                    .show(ui, |ui| {
                        for entry in &pe.rich_entries {
                            ui.monospace(format!(
                                "• prod_id=0x{:04x}  build={:<6}  count={}",
                                entry.prod_id, entry.build_id, entry.count
                            ));
                        }
                    });
            });
        }
        if !pe.exports.is_empty() {
            ui.add_space(8.0);
            card_frame(pal).show(ui, |ui| {
                let dll_lbl = pe.export_dll_name.as_deref().unwrap_or("module");
                ui.strong(format!(
                    "{} — {} ({})",
                    t(
                        lang,
                        "PE Dışa Aktarma Tablosu (EAT)",
                        "PE Export Table (EAT)"
                    ),
                    dll_lbl,
                    pe.exports.len()
                ));
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .id_salt("pe_eat_scroll")
                    .max_height(140.0)
                    .show(ui, |ui| {
                        ui.monospace(pe.exports.join(", "));
                        if !pe.forwarded_exports.is_empty() {
                            ui.add_space(4.0);
                            ui.colored_label(
                                pal.accent_soft,
                                format!("Forwarded: {}", pe.forwarded_exports.join(" | ")),
                            );
                        }
                    });
            });
        }
        if !pe.imports.is_empty() {
            ui.add_space(8.0);
            card_frame(pal).show(ui, |ui| {
                let total_fns: usize = pe.imports.iter().map(|d| d.functions.len()).sum();
                ui.strong(format!(
                    "{} ({} DLL / {} fn)",
                    t(
                        lang,
                        "PE İçe Aktarma Tablosu (IAT)",
                        "PE Import Table (IAT)"
                    ),
                    pe.imports.len(),
                    total_fns
                ));
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .id_salt("pe_iat_scroll")
                    .max_height(180.0)
                    .show(ui, |ui| {
                        for imp in &pe.imports {
                            let preview = if imp.functions.len() > 24 {
                                format!(
                                    "{}, ... (+{})",
                                    imp.functions[..24].join(", "),
                                    imp.functions.len() - 24
                                )
                            } else {
                                imp.functions.join(", ")
                            };
                            ui.monospace(format!(
                                "• {} ({}): {}",
                                imp.dll,
                                imp.functions.len(),
                                preview
                            ));
                        }
                    });
            });
        }
        if !pe.delay_imports.is_empty() {
            ui.add_space(8.0);
            card_frame(pal).show(ui, |ui| {
                let total_fns: usize = pe.delay_imports.iter().map(|d| d.functions.len()).sum();
                ui.strong(format!(
                    "{} ({} DLL / {} fn)",
                    t(
                        lang,
                        "PE Gecikmeli İçe Aktarma Tablosu (Delay-Load IAT)",
                        "PE Delay-Load Import Table"
                    ),
                    pe.delay_imports.len(),
                    total_fns
                ));
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .id_salt("pe_delay_iat_scroll")
                    .max_height(150.0)
                    .show(ui, |ui| {
                        for imp in &pe.delay_imports {
                            let preview = if imp.functions.len() > 24 {
                                format!(
                                    "{}, ... (+{})",
                                    imp.functions[..24].join(", "),
                                    imp.functions.len() - 24
                                )
                            } else {
                                imp.functions.join(", ")
                            };
                            ui.monospace(format!(
                                "• {} ({}): {}",
                                imp.dll,
                                imp.functions.len(),
                                preview
                            ));
                        }
                    });
            });
        }
        if !pe.sections.is_empty() {
            ui.add_space(8.0);
            card_frame(pal).show(ui, |ui| {
                ui.strong(format!(
                    "{} ({})",
                    t(lang, "PE Section Tablosu", "PE Section Table"),
                    pe.sections.len()
                ));
                ui.add_space(4.0);
                for sec in &pe.sections {
                    let flags = format!(
                        "{}{}",
                        if sec.executable { "X" } else { "-" },
                        if sec.writable { "W" } else { "-" }
                    );
                    ui.monospace(format!(
                        "{:<10} vsize={:<8} raw={:<8} entropy={:.2} flags={flags}",
                        sec.name, sec.virtual_size, sec.raw_size, sec.entropy
                    ));
                }
            });
        }
    }

    if let Some(ind) = &app.static_indicators {
        ui.add_space(8.0);
        card_frame(pal).show(ui, |ui| {
            ui.strong(format!(
                "{} ({}) & URL ({})",
                t(
                    lang,
                    "Şüpheli Win32 API İzleri",
                    "Suspicious Win32 API Indicators"
                ),
                ind.suspicious_apis.len(),
                ind.urls.len()
            ));
            ui.add_space(4.0);
            if !ind.suspicious_apis.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    for api in &ind.suspicious_apis {
                        pill_badge(ui, api, pal.warn, pal.line_hot, pal.active);
                    }
                });
            } else {
                ui.label(
                    egui::RichText::new(t(
                        lang,
                        "Şüpheli API dizesi yok.",
                        "No suspicious API strings found.",
                    ))
                    .color(pal.muted),
                );
            }
            for url in &ind.urls {
                ui.monospace(format!("URL: {url}"));
            }
            if !ind.crypto_constants.is_empty() {
                ui.add_space(4.0);
                for c in &ind.crypto_constants {
                    let col = if c == "SHA-256 Constants" {
                        pal.muted
                    } else {
                        pal.warn
                    };
                    ui.colored_label(
                        col,
                        format!("• {}: {c}", t(lang, "Kripto Sabiti", "Crypto Constant")),
                    );
                }
            }
            if !ind.mutex_and_pipe_hints.is_empty() {
                ui.add_space(4.0);
                for m in &ind.mutex_and_pipe_hints {
                    ui.monospace(format!("Mutex/Pipe: {m}"));
                }
            }
        });

        if !ind.decoded_payloads.is_empty() {
            ui.add_space(8.0);
            card_frame(pal).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.strong(format!(
                        "{} ({})",
                        t(
                            lang,
                            "Çözülen Statik Base64 Yükleri",
                            "Decoded Static Base64 Payloads"
                        ),
                        ind.decoded_payloads.len()
                    ));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button(t(lang, "Kopyala", "Copy")).clicked() {
                            ui.ctx().copy_text(ind.decoded_payloads.join("\n"));
                            app.status_toast = Some(
                                t(
                                    lang,
                                    "Statik çözülmüş Base64 yükleri panoya kopyalandı.",
                                    "Static decoded Base64 payloads copied to clipboard.",
                                )
                                .to_string(),
                            );
                        }
                    });
                });
                ui.add_space(4.0);
                for decoded in &ind.decoded_payloads {
                    ui.label(
                        egui::RichText::new(format!("• {decoded}"))
                            .monospace()
                            .size(11.5)
                            .color(pal.accent_soft),
                    );
                }
            });
        }

        ui.add_space(8.0);
        card_frame(pal).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.strong(format!(
                    "{} ({})",
                    t(lang, "Çıkarılan Stringler", "Extracted Strings"),
                    ind.notable_strings.len()
                ));
                ui.label(t(lang, "Ara:", "Search:"));
                ui.text_edit_singleline(&mut app.string_filter);
            });
            ui.add_space(4.0);
            let q = app.string_filter.to_ascii_lowercase();
            for s in &ind.notable_strings {
                if q.is_empty() || s.to_ascii_lowercase().contains(&q) {
                    ui.monospace(s);
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_breakdown_counts_doh_ja3_http_auth_rdp_and_socks() {
        let iocs = ExtractedIocs {
            domains: vec!["c2.example.invalid".to_string()],
            ja3_hashes: vec!["4d7a28d6f2263ed61de88ca66eb011e3".to_string()],
            ja4_hashes: vec!["t13d1516h2_8daaf6152771_e5627efa2ab1".to_string()],
            http_requests: vec![
                "http POST http://c2.example.invalid/checkin ; auth=Bearer; cookie=sid=1"
                    .to_string(),
                "http GET http://c2.example.invalid/ping".to_string(),
            ],
            network_endpoints: vec![
                "doh-query:dns.evil.test [type=16]".to_string(),
                "dot-query:dot.evil.test [type=1]".to_string(),
                "ws-upgrade: GET /ws HTTP/1.1 host=c2.example.invalid".to_string(),
                "rdp:connect user=admin".to_string(),
                "socks5:connect target=10.0.0.5:4444".to_string(),
            ],
            ..Default::default()
        };
        let pb = summarize_network_protocols(&iocs);
        assert_eq!(pb.dns, 1);
        assert_eq!(pb.doh, 1);
        assert_eq!(pb.dot, 1);
        assert_eq!(pb.tls_ja3, 1);
        assert_eq!(pb.tls_ja4, 1);
        assert_eq!(pb.http, 2);
        assert_eq!(pb.http_auth_cookie, 1);
        assert_eq!(pb.ws_h2c, 1);
        assert_eq!(pb.rdp_smb_ssh, 1);
        assert_eq!(pb.socks_raw, 1);
    }
}
