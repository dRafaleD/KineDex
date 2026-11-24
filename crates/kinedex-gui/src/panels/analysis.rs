use crate::app::{KineDexApp, severity_color};
use crate::i18n::t;
use crate::widgets::{card_frame, pill_badge};
use eframe::egui;
use kinedex_analyzer::{
    defang_indicator, format_pe_timestamp, render_defanged_iocs, render_markdown_summary,
    render_stix_bundle,
};

pub fn render_findings(app: &KineDexApp, ui: &mut egui::Ui) {
    let pal = app.palette;
    let lang = app.lang;
    let Some(outcome) = &app.outcome else {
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

    if outcome.report.findings.is_empty() {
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

    for f in &outcome.report.findings {
        card_frame(pal).show(ui, |ui| {
            ui.horizontal(|ui| {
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
                && let Some(path) = rfd::FileDialog::new()
                    .set_file_name("stix-bundle.json")
                    .save_file()
            {
                match std::fs::write(&path, render_stix_bundle(&report)) {
                    Ok(()) => {
                        app.status_toast = Some(format!(
                            "{}: {}",
                            t(lang, "STIX 2.1 kaydedildi", "STIX 2.1 saved"),
                            path.display()
                        ));
                    }
                    Err(err) => {
                        app.last_error = Some(format!("STIX error: {err}"));
                    }
                }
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
        });
    });
    ui.add_space(6.0);

    let iocs = &report.iocs;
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
    if app.static_pe.is_none() && app.static_indicators.is_none() {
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
        });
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
        });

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
