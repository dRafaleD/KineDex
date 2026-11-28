use crate::app::{KineDexApp, open_with_os, scan_run_history};
use crate::i18n::t;
use crate::widgets::{card_frame, pill_badge};
use eframe::egui;
use kinedex_analyzer::AnalysisReport;
use kinedex_analyzer::Severity;
use kinedex_analyzer::rules::{MatchGroup, RuleDefinition};
use kinedex_ecosystem::{
    generate_vespdex_behavior_report, launch_vespdex_gui, run_asphdex_static, run_banshee_behavior,
};
use kinedex_protocol::EventKind;
use kinedex_vm::VmBackendKind;
use std::collections::BTreeSet;
use std::path::Path;

pub fn render_reports(app: &mut KineDexApp, ui: &mut egui::Ui) {
    app.sync_screenshot_textures(ui.ctx());
    let pal = app.palette;
    let lang = app.lang;
    let Some(outcome) = app.outcome.clone() else {
        card_frame(pal).show(ui, |ui| {
            ui.label(
                egui::RichText::new(t(
                    lang,
                    "Analiz tamamlandığında VespDex v1 capture.json, AsphDex behavior.json ve report.html çıktıları burada açılır.",
                    "VespDex v1 capture.json, AsphDex behavior.json, and report.html appear here once analysis completes.",
                ))
                .color(pal.muted),
            );
        });
        return;
    };

    card_frame(pal).show(ui, |ui| {
        ui.strong(t(
            lang,
            "Üretilen Çıktı Dosyaları",
            "Generated Output Artifacts",
        ));
        ui.add_space(6.0);
        ui.monospace(format!(
            "VespDex Capture : {}",
            outcome.capture_path.display()
        ));
        ui.monospace(format!(
            "HTML Report     : {}",
            outcome.html_report_path.display()
        ));
        ui.monospace(format!(
            "JSON Report     : {}",
            outcome.report_json_path.display()
        ));
        if let Some(pcap) = &outcome.pcap_path {
            ui.monospace(format!("Network PCAP    : {}", pcap.display()));
        }
        if let Some(beh) = &outcome.vespdex_behavior_path {
            ui.colored_label(
                pal.accent,
                format!("AsphDex / VespDex behavior.json: {}", beh.display()),
            );
        }
        if let Some(ban) = &outcome.banshee_iocs_path {
            ui.colored_label(pal.info, format!("Banshee IOCs: {}", ban.display()));
        }
        if let Some(asph) = &outcome.asphdex_static_path {
            ui.colored_label(
                pal.accent_soft,
                format!("AsphDex Static: {}", asph.display()),
            );
        }
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(t(lang, "HTML Raporu Aç", "Open HTML Report"))
                .clicked()
            {
                open_with_os(&outcome.html_report_path);
            }
            if let Some(dir) = outcome.capture_path.parent()
                && ui
                    .button(t(lang, "Çıktı Klasörünü Aç", "Open Output Folder"))
                    .clicked()
            {
                open_with_os(dir);
            }
            if ui
                .add_enabled(
                    app.ecosystem.vespdex.is_some(),
                    egui::Button::new(t(lang, "VespDex GUI'de Aç ↗", "Open in VespDex GUI ↗")),
                )
                .clicked()
                && let Err(err) = launch_vespdex_gui(&outcome.capture_path)
            {
                app.last_error = Some(err.to_string());
            }
            if ui
                .add_enabled(
                    app.ecosystem.banshee.is_some() && app.ecosystem.vespdex.is_some(),
                    egui::Button::new(t(lang, "Banshee IOC Çıkar ↗", "Extract Banshee IOCs ↗")),
                )
                .clicked()
            {
                let run_dir = outcome
                    .capture_path
                    .parent()
                    .unwrap_or(&app.output_dir)
                    .to_path_buf();
                let beh_path = outcome
                    .vespdex_behavior_path
                    .clone()
                    .unwrap_or_else(|| run_dir.join("behavior.json"));
                let beh_ready = if beh_path.is_file() {
                    Ok(beh_path)
                } else {
                    generate_vespdex_behavior_report(&outcome.capture_path, &beh_path)
                };
                match beh_ready {
                    Ok(beh) => {
                        let ioc_out = run_dir.join("banshee-iocs.json");
                        match run_banshee_behavior(&beh, &ioc_out) {
                            Ok(sum) => {
                                if let Some(out_mut) = &mut app.outcome {
                                    out_mut.vespdex_behavior_path = Some(beh);
                                    out_mut.banshee_iocs_path = Some(ioc_out);
                                    out_mut.banshee_summary = Some(sum);
                                }
                                app.status_toast = Some(
                                    t(
                                        lang,
                                        "Banshee IOC çıkarımı tamamlandı.",
                                        "Banshee IOC extraction finished.",
                                    )
                                    .to_string(),
                                );
                            }
                            Err(err) => app.last_error = Some(err.to_string()),
                        }
                    }
                    Err(err) => app.last_error = Some(err.to_string()),
                }
            }
            let has_real_sample = app.sample_path.as_ref().is_some_and(|p| p.is_file());
            if ui
                .add_enabled(
                    app.ecosystem.asphdex_cli.is_some() && has_real_sample,
                    egui::Button::new(t(lang, "AsphDex Statik Tara ↗", "Run AsphDex Static ↗")),
                )
                .clicked()
                && let Some(sample) = &app.sample_path
            {
                let run_dir = outcome
                    .capture_path
                    .parent()
                    .unwrap_or(&app.output_dir)
                    .to_path_buf();
                let out_path = run_dir.join("asphdex-static.json");
                match run_asphdex_static(sample, &out_path) {
                    Ok(sum) => {
                        if let Some(out_mut) = &mut app.outcome {
                            out_mut.asphdex_static_path = Some(out_path);
                            out_mut.asphdex_summary = Some(sum);
                        }
                        app.status_toast = Some(
                            t(
                                lang,
                                "AsphDex statik korelasyonu tamamlandı.",
                                "AsphDex static correlation finished.",
                            )
                            .to_string(),
                        );
                    }
                    Err(err) => app.last_error = Some(err.to_string()),
                }
            }
        });
    });

    if let Some(ban) = &outcome.banshee_summary {
        ui.add_space(8.0);
        card_frame(pal).show(ui, |ui| {
            ui.strong(format!("Banshee Ağ Göstergeleri ({})", ban.iocs.len()));
            ui.add_space(4.0);
            if ban.iocs.is_empty() {
                ui.label(egui::RichText::new("  IOC bulunamadı.").color(pal.muted));
            } else {
                for ioc in &ban.iocs {
                    ui.monospace(format!(
                        "  • {} ({}, line={:?})",
                        ioc.value,
                        ioc.kind.as_deref().unwrap_or("observable"),
                        ioc.first_line
                    ));
                }
            }
        });
    }

    if let Some(asph) = &outcome.asphdex_summary {
        ui.add_space(8.0);
        card_frame(pal).show(ui, |ui| {
            ui.strong("AsphDex Statik Analiz Korelasyonu");
            ui.add_space(4.0);
            ui.monospace(format!("SHA-256 : {}", asph.sha256));
            ui.monospace(format!(
                "Skor    : {:?} | Verdict: {:?}",
                asph.score, asph.verdict
            ));
            if !asph.yara_hits.is_empty() {
                ui.monospace(format!("YARA    : {}", asph.yara_hits.join(", ")));
            }
        });
    }

    if !app.screenshot_textures.is_empty() {
        ui.add_space(8.0);
        card_frame(pal).show(ui, |ui| {
            ui.strong(format!(
                "{} ({})",
                t(lang, "VM Ekran Görüntüleri", "VM Screenshots"),
                app.screenshot_textures.len()
            ));
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                for (idx, (path, tex)) in app.screenshot_textures.iter().enumerate() {
                    ui.vertical(|ui| {
                        let resp = ui.add(
                            egui::Image::new(tex)
                                .fit_to_exact_size(egui::Vec2::new(240.0, 135.0))
                                .sense(egui::Sense::click()),
                        );
                        if resp.clicked() {
                            app.lightbox_screenshot_idx = Some(idx);
                        }
                        let name = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("frame.bmp");
                        if ui.small_button(format!("{name} ↗")).clicked() {
                            open_with_os(path);
                        }
                    });
                }
            });
        });
    }

    if !outcome.quarantined_artifacts.is_empty() {
        let artifacts_dir = outcome
            .capture_path
            .parent()
            .unwrap_or(&app.output_dir)
            .join("artifacts");
        ui.add_space(8.0);
        card_frame(pal).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.strong(format!(
                    "{} ({})",
                    t(
                        lang,
                        "Karantinaya Alınan Bırakılan Dosyalar",
                        "Quarantined Dropped Artifacts"
                    ),
                    outcome.quarantined_artifacts.len()
                ));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .small_button(t(lang, "Karantina Klasörünü Aç", "Open Quarantine Folder"))
                        .clicked()
                    {
                        open_with_os(&artifacts_dir);
                    }
                });
            });
            ui.add_space(6.0);
            for art in &outcome.quarantined_artifacts {
                ui.horizontal_wrapped(|ui| {
                    ui.strong(&art.file_name);
                    ui.label(
                        egui::RichText::new(format!("({} B)", art.size_bytes))
                            .monospace()
                            .color(pal.muted),
                    );
                    if ui
                        .small_button(t(lang, "SHA-256 Kopyala", "Copy SHA-256"))
                        .clicked()
                    {
                        ui.ctx().copy_text(art.sha256.clone());
                        app.status_toast = Some(
                            t(
                                lang,
                                "Artifact SHA-256 özeti panoya kopyalandı.",
                                "Artifact SHA-256 copied to clipboard.",
                            )
                            .to_string(),
                        );
                    }
                });
                ui.label(
                    egui::RichText::new(format!("  Guest Path : {}", art.guest_path))
                        .monospace()
                        .size(11.0)
                        .color(pal.muted),
                );
                ui.monospace(format!("  SHA-256    : {}", art.sha256));
                ui.label(
                    egui::RichText::new(format!("  Quarantine : {}", art.quarantine_rel_path))
                        .monospace()
                        .size(11.0)
                        .color(pal.accent_soft),
                );
                ui.add_space(4.0);
            }
        });
    }

    if outcome.console_log_path.is_some() || !outcome.report.console_preview.is_empty() {
        let preview_text = outcome.report.console_preview.join("\n");
        let log_path_opt = outcome.console_log_path.clone();
        ui.add_space(8.0);
        card_frame(pal).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.strong(t(
                    lang,
                    "Örnek Konsol Çıktısı (Stdout / Stderr)",
                    "Sample Console Output (Stdout / Stderr)",
                ));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if let Some(log_path) = &log_path_opt
                        && log_path.is_file()
                        && ui.small_button(t(lang, "Dosyayı Aç", "Open Log")).clicked()
                    {
                        open_with_os(log_path);
                    }
                    if !preview_text.is_empty()
                        && ui.small_button(t(lang, "Kopyala", "Copy")).clicked()
                    {
                        ui.ctx().copy_text(preview_text.clone());
                        app.status_toast = Some(
                            t(
                                lang,
                                "Konsol önizlemesi panoya kopyalandı.",
                                "Console preview copied to clipboard.",
                            )
                            .to_string(),
                        );
                    }
                });
            });
            if let Some(log_path) = &log_path_opt {
                ui.label(
                    egui::RichText::new(format!("{}", log_path.display()))
                        .monospace()
                        .size(11.0)
                        .color(pal.muted),
                );
            }
            if !preview_text.is_empty() {
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .id_salt("console_output_preview_scroll")
                    .max_height(180.0)
                    .show(ui, |ui| {
                        ui.monospace(&preview_text);
                    });
            }
        });
    }

    let notes_run_dir = outcome
        .capture_path
        .parent()
        .unwrap_or(&app.output_dir)
        .to_path_buf();
    let notes_path = notes_run_dir.join("analyst-notes.md");
    ui.add_space(8.0);
    card_frame(pal).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.strong(t(lang, "Analist Notları", "Analyst Notes"));
            ui.label(
                egui::RichText::new(format!("({})", notes_path.display()))
                    .monospace()
                    .size(11.0)
                    .color(pal.muted),
            );
        });
        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::multiline(&mut app.analyst_notes)
                .desired_rows(4)
                .desired_width(f32::INFINITY)
                .hint_text(t(
                    lang,
                    "Bu vaka için inceleme notlarınızı yazın (Markdown)...",
                    "Write case investigation notes (Markdown)...",
                )),
        );
        ui.add_space(6.0);
        if ui.button(t(lang, "Notu Kaydet", "Save Note")).clicked() {
            match std::fs::write(&notes_path, &app.analyst_notes) {
                Ok(()) => {
                    app.status_toast = Some(format!(
                        "{}: {}",
                        t(lang, "Analist notu kaydedildi", "Analyst note saved"),
                        notes_path.display()
                    ));
                }
                Err(err) => {
                    app.last_error = Some(format!("Analyst notes error: {err}"));
                }
            }
        }
    });

    ui.add_space(8.0);
    card_frame(pal).show(ui, |ui| {
        ui.strong(t(
            lang,
            "AsphDex & VespDex Entegrasyonu",
            "AsphDex & VespDex Integration",
        ));
        ui.add_space(4.0);
        ui.label(t(
            lang,
            "1. VespDex ile davranış raporu üretmek için:",
            "1. Generate a behavior report with VespDex:",
        ));
        ui.monospace(format!(
            "vespdex \"{}\" --output behavior.json",
            outcome.capture_path.display()
        ));
        ui.add_space(4.0);
        ui.label(t(
            lang,
            "2. Üretilen `behavior.json` (asphdex-behavior-report v1) dosyasını AsphDex içine aktararak SHA-256 eşleşmesiyle statik + dinamik analizi birleştirebilirsiniz.",
            "2. Import `behavior.json` (asphdex-behavior-report v1) into AsphDex to correlate static + dynamic findings by SHA-256.",
        ));
    });
}

fn added_in_b<'a>(a: &'a [String], b: &'a [String]) -> Vec<&'a str> {
    let set_a: BTreeSet<&str> = a.iter().map(String::as_str).collect();
    b.iter()
        .map(String::as_str)
        .filter(|item| !set_a.contains(item))
        .collect()
}

fn diff_summary_rows<'a>(
    lang: crate::i18n::Lang,
    rep_a: &'a AnalysisReport,
    rep_b: &'a AnalysisReport,
) -> Vec<(&'static str, Vec<&'a str>)> {
    vec![
        (
            t(lang, "B'deki Yeni Domainler", "New Domains in B"),
            added_in_b(&rep_a.iocs.domains, &rep_b.iocs.domains),
        ),
        (
            t(lang, "B'deki Yeni Dosyalar", "New Dropped Files in B"),
            added_in_b(&rep_a.iocs.dropped_files, &rep_b.iocs.dropped_files),
        ),
        (
            t(lang, "B'deki Yeni Etiketler", "New Tags in B"),
            added_in_b(&rep_a.tags, &rep_b.tags),
        ),
        (
            t(lang, "B'deki Yeni Kapasiteler", "New Capabilities in B"),
            added_in_b(&rep_a.capabilities, &rep_b.capabilities),
        ),
        (
            t(lang, "B'deki Yeni JA3", "New JA3 Hashes in B"),
            added_in_b(&rep_a.iocs.ja3_hashes, &rep_b.iocs.ja3_hashes),
        ),
        (
            t(lang, "B'deki Yeni HTTP İstekleri", "New HTTP Requests in B"),
            added_in_b(&rep_a.iocs.http_requests, &rep_b.iocs.http_requests),
        ),
        (
            t(lang, "B'deki Yeni Mutex/Pipe", "New Mutexes/Pipes in B"),
            added_in_b(&rep_a.iocs.mutexes_and_pipes, &rep_b.iocs.mutexes_and_pipes),
        ),
    ]
}

pub fn render_history(app: &mut KineDexApp, ui: &mut egui::Ui) {
    let pal = app.palette;
    let lang = app.lang;

    card_frame(pal).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.strong(format!(
                "{} ({})",
                t(lang, "Kaydedilmiş Analizler", "Saved Analyses"),
                app.history.len()
            ));
            if ui.button(t(lang, "Yenile", "Refresh")).clicked() {
                app.history = scan_run_history(&app.output_dir);
                app.compare_run_a = None;
                app.compare_run_b = None;
            }
        });
        ui.monospace(format!(
            "{}: {}",
            t(lang, "Klasör", "Folder"),
            app.output_dir.display()
        ));
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(t(lang, "Ara:", "Search:"));
            ui.add(
                egui::TextEdit::singleline(&mut app.history_search)
                    .desired_width(210.0)
                    .hint_text("case / sha / tag / mitre / imphash"),
            );
            if !app.history_search.is_empty() && ui.small_button("×").clicked() {
                app.history_search.clear();
            }
            ui.separator();
            for (code, tr_lbl, en_lbl) in [
                (0u8, "Tümü", "All"),
                (1u8, "Yüksek (≥70)", "High (≥70)"),
                (2u8, "Orta (35-69)", "Medium (35-69)"),
                (3u8, "Temiz (<35)", "Clean (<35)"),
            ] {
                if ui
                    .selectable_label(app.history_verdict_filter == code, t(lang, tr_lbl, en_lbl))
                    .clicked()
                {
                    app.history_verdict_filter = code;
                }
            }
        });
    });
    ui.add_space(6.0);

    if app.history.is_empty() {
        card_frame(pal).show(ui, |ui| {
            ui.label(
                egui::RichText::new(t(lang, "Henüz kayıtlı analiz yok.", "No saved runs yet."))
                    .color(pal.muted),
            );
        });
        return;
    }

    let entries = app.history.clone();

    if let (Some(a_idx), Some(b_idx)) = (app.compare_run_a, app.compare_run_b)
        && a_idx != b_idx
        && let (Some(entry_a), Some(entry_b)) = (entries.get(a_idx), entries.get(b_idx))
        && let (Ok(raw_a), Ok(raw_b)) = (
            std::fs::read_to_string(entry_a.run_dir.join("kinedex-report.json")),
            std::fs::read_to_string(entry_b.run_dir.join("kinedex-report.json")),
        )
        && let (Ok(rep_a), Ok(rep_b)) = (
            serde_json::from_str::<AnalysisReport>(&raw_a),
            serde_json::from_str::<AnalysisReport>(&raw_b),
        )
    {
        let delta = i16::from(rep_b.risk_score) - i16::from(rep_a.risk_score);
        let rules_a: BTreeSet<String> = rep_a
            .findings
            .iter()
            .map(|f| format!("{} ({})", f.rule_id, f.mitre_technique))
            .collect();
        let rules_b: BTreeSet<String> = rep_b
            .findings
            .iter()
            .map(|f| format!("{} ({})", f.rule_id, f.mitre_technique))
            .collect();
        let only_a: Vec<&String> = rules_a.difference(&rules_b).collect();
        let only_b: Vec<&String> = rules_b.difference(&rules_a).collect();
        let diff_rows = diff_summary_rows(lang, &rep_a, &rep_b);

        card_frame(pal).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.strong(t(
                    lang,
                    "Analiz Karşılaştırma (Run Diff)",
                    "Analysis Comparison (Run Diff)",
                ));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button(t(lang, "Temizle", "Clear")).clicked() {
                        app.compare_run_a = None;
                        app.compare_run_b = None;
                    }
                });
            });
            ui.monospace(format!(
                "A: {} ({}/100)  ->  B: {} ({}/100)  [Delta: {delta:+}]",
                rep_a.case_id, rep_a.risk_score, rep_b.case_id, rep_b.risk_score
            ));
            if let (Some(ha), Some(hb)) = (
                rep_a
                    .static_pe
                    .as_ref()
                    .and_then(|p| p.import_hash.as_deref()),
                rep_b
                    .static_pe
                    .as_ref()
                    .and_then(|p| p.import_hash.as_deref()),
            ) {
                let (tag, col) = if ha == hb {
                    (t(lang, "EŞLEŞİYOR", "MATCH"), pal.accent)
                } else {
                    (t(lang, "FARKLI", "MISMATCH"), pal.warn)
                };
                let a_short = &ha[..ha.len().min(16)];
                let b_short = &hb[..hb.len().min(16)];
                ui.colored_label(
                    col,
                    format!("ImpHash : [{tag}] A={a_short}... | B={b_short}..."),
                );
            }
            if !only_a.is_empty() {
                ui.colored_label(
                    pal.info,
                    format!(
                        "{}: {}",
                        t(lang, "Yalnız A'da", "Only in A"),
                        only_a.into_iter().cloned().collect::<Vec<_>>().join(", ")
                    ),
                );
            }
            if !only_b.is_empty() {
                ui.colored_label(
                    pal.warn,
                    format!(
                        "{}: {}",
                        t(lang, "Yalnız B'de (Yeni)", "Only in B (Added)"),
                        only_b.into_iter().cloned().collect::<Vec<_>>().join(", ")
                    ),
                );
            }
            for (label, items) in diff_rows {
                if !items.is_empty() {
                    ui.monospace(format!("{label}: {}", items.join(", ")));
                }
            }
        });
        ui.add_space(6.0);
    }

    let query = app.history_search.trim().to_ascii_lowercase();
    let mut shown = 0usize;
    for (idx, entry) in entries.into_iter().enumerate() {
        let risk = entry.risk_score;
        let verdict_ok = match app.history_verdict_filter {
            1 => risk >= 70,
            2 => (35..70).contains(&risk),
            3 => risk < 35,
            _ => true,
        };
        if !verdict_ok {
            continue;
        }
        let query_matches = query.is_empty()
            || entry.case_id.to_ascii_lowercase().contains(&query)
            || entry.verdict.to_ascii_lowercase().contains(&query)
            || entry.sample_sha256.to_ascii_lowercase().contains(&query)
            || entry
                .imphash
                .as_deref()
                .is_some_and(|h| h.to_ascii_lowercase().contains(&query))
            || entry
                .tags
                .iter()
                .any(|tg| tg.to_ascii_lowercase().contains(&query))
            || entry
                .mitre_ids
                .iter()
                .any(|id| id.to_ascii_lowercase().contains(&query))
            || entry
                .run_dir
                .display()
                .to_string()
                .to_ascii_lowercase()
                .contains(&query);
        if !query_matches {
            continue;
        }
        shown += 1;
        card_frame(pal).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let score_col = if risk >= 70 {
                    pal.error
                } else if risk >= 35 {
                    pal.warn
                } else {
                    pal.accent
                };
                pill_badge(ui, &format!("{risk}/100"), score_col, score_col, pal.active);
                ui.strong(&entry.case_id);
                ui.label(
                    egui::RichText::new(format!(
                        "{} {} · {}",
                        entry.event_count,
                        t(lang, "olay", "events"),
                        entry.verdict
                    ))
                    .color(pal.muted),
                );
                for tg in entry.tags.iter().take(5) {
                    pill_badge(ui, tg, pal.info, pal.line, pal.surface);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(t(lang, "İncele ↗", "Inspect ↗")).clicked() {
                        app.load_history_run(&entry.run_dir);
                    }
                    if ui.button(t(lang, "Klasör", "Folder")).clicked() {
                        crate::app::open_with_os(&entry.run_dir);
                    }
                    let sel_b = app.compare_run_b == Some(idx);
                    if ui.selectable_label(sel_b, "B").clicked() {
                        app.compare_run_b = if sel_b { None } else { Some(idx) };
                    }
                    let sel_a = app.compare_run_a == Some(idx);
                    if ui.selectable_label(sel_a, "A").clicked() {
                        app.compare_run_a = if sel_a { None } else { Some(idx) };
                    }
                });
            });
        });
        ui.add_space(4.0);
    }
    if shown == 0 {
        card_frame(pal).show(ui, |ui| {
            ui.label(
                egui::RichText::new(t(
                    lang,
                    "Filtreyle eşleşen geçmiş kaydı yok.",
                    "No archived runs match the filter.",
                ))
                .color(pal.muted),
            );
        });
    }
}

pub fn render_settings(app: &mut KineDexApp, ui: &mut egui::Ui) {
    let pal = app.palette;
    let lang = app.lang;

    card_frame(pal).show(ui, |ui| {
        ui.strong(t(
            lang,
            "VM & Çalışma Zamanı Ayarları",
            "VM & Runtime Settings",
        ));
        ui.add_space(6.0);
        let mut changed = false;
        ui.horizontal(|ui| {
            ui.label(t(lang, "Sanallaştırma:", "Hypervisor:"));
            egui::ComboBox::from_id_salt("settings_backend")
                .selected_text(app.backend.label())
                .show_ui(ui, |ui| {
                    for kind in [
                        VmBackendKind::DryRun,
                        VmBackendKind::HyperV,
                        VmBackendKind::Qemu,
                        VmBackendKind::VirtualBox,
                    ] {
                        if ui
                            .selectable_value(&mut app.backend, kind, kind.label())
                            .changed()
                        {
                            changed = true;
                        }
                    }
                });
        });
        ui.horizontal(|ui| {
            ui.label(t(lang, "VM Adı:", "VM Name:"));
            changed |= ui.text_edit_singleline(&mut app.vm_name).changed();
        });
        ui.horizontal(|ui| {
            ui.label("Snapshot:");
            changed |= ui.text_edit_singleline(&mut app.snapshot_name).changed();
        });
        ui.horizontal(|ui| {
            ui.label("QEMU Disk (.qcow2):");
            changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut app.qemu_disk_image)
                        .hint_text(r"C:\vms\win11-sandbox.qcow2"),
                )
                .changed();
        });
        ui.horizontal(|ui| {
            ui.label("QEMU QMP:");
            changed |= ui
                .add(egui::TextEdit::singleline(&mut app.qemu_qmp_addr).hint_text("127.0.0.1:4444"))
                .changed();
        });
        changed |= ui
            .checkbox(
                &mut app.qemu_ephemeral_overlay,
                t(
                    lang,
                    "QEMU Geçici Disk Overlay (-snapshot)",
                    "QEMU Ephemeral Disk Overlay (-snapshot)",
                ),
            )
            .changed();
        ui.horizontal(|ui| {
            ui.label("Host Listen (TCP):");
            changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut app.agent_listen_addr)
                        .hint_text("127.0.0.1:0 / 192.168.56.1:9440"),
                )
                .changed();
        });
        ui.horizontal(|ui| {
            ui.label("Sinkhole IP:");
            changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut app.sinkhole_ip)
                        .hint_text("192.168.56.1 (auto)"),
                )
                .changed();
        });
        changed |= ui
            .add(egui::Slider::new(&mut app.timeout_secs, 5..=300).text("Timeout (sn)"))
            .changed();
        changed |= ui
            .checkbox(
                &mut app.network_isolated,
                t(
                    lang,
                    "Host-Only DNS/HTTP Sinkhole Aktif",
                    "Host-Only DNS/HTTP Sinkhole Enabled",
                ),
            )
            .changed();
        changed |= ui
            .checkbox(
                &mut app.capture_screenshots,
                t(lang, "VM ekran görüntüsü yakala", "Capture VM screenshots"),
            )
            .changed();
        changed |= ui
            .add_enabled(
                app.ecosystem.vespdex.is_some(),
                egui::Checkbox::new(
                    &mut app.run_vespdex,
                    t(
                        lang,
                        "Otomatik VespDex behavior.json üret",
                        "Auto-generate VespDex behavior.json",
                    ),
                ),
            )
            .changed();
        changed |= ui
            .add_enabled(
                app.ecosystem.banshee.is_some(),
                egui::Checkbox::new(
                    &mut app.run_banshee,
                    t(
                        lang,
                        "Banshee ile ağ IOC çıkar",
                        "Extract network IOCs with Banshee",
                    ),
                ),
            )
            .changed();
        changed |= ui
            .add_enabled(
                app.ecosystem.asphdex_cli.is_some(),
                egui::Checkbox::new(
                    &mut app.run_asphdex_static,
                    t(
                        lang,
                        "AsphDex statik korelasyon çalıştır",
                        "Run AsphDex static correlation",
                    ),
                ),
            )
            .changed();
        ui.horizontal(|ui| {
            ui.label(t(lang, "Çıktı Klasörü:", "Output Folder:"));
            ui.monospace(app.output_dir.display().to_string());
            if ui.button(t(lang, "Değiştir", "Change")).clicked()
                && let Some(dir) = rfd::FileDialog::new().pick_folder()
            {
                app.output_dir = dir;
                app.history = scan_run_history(&app.output_dir);
                app.compare_run_a = None;
                app.compare_run_b = None;
                changed = true;
            }
        });
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(t(lang, "VM Ön-Kontrol Çalıştır", "Run VM Pre-Flight"))
                .clicked()
            {
                app.run_vm_preflight(ui.ctx());
            }
            if let Some(health) = &app.vm_preflight {
                let col = if health.available {
                    pal.accent
                } else {
                    pal.error
                };
                ui.colored_label(
                    col,
                    format!(
                        "[{}] {}",
                        if health.available { "OK" } else { "HATA" },
                        health.detail
                    ),
                );
            }
        });
        if changed {
            app.save_config();
        }
    });

    ui.add_space(8.0);
    card_frame(pal).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!(
                "{} ({})",
                t(lang, "MITRE ATT&CK Kuralları", "MITRE ATT&CK Rules"),
                app.loaded_rules.len()
            ));
            if ui
                .button(t(lang, "Kuralları Yenile", "Reload Rules"))
                .clicked()
            {
                app.reload_rules();
            }
            if ui
                .button(t(
                    lang,
                    "`rules/custom_rules.json` Aç",
                    "Open `rules/custom_rules.json`",
                ))
                .clicked()
            {
                let rules_dir = Path::new("rules");
                let _ = std::fs::create_dir_all(rules_dir);
                let custom_path = rules_dir.join("custom_rules.json");
                if !custom_path.exists() {
                    let _ = std::fs::write(&custom_path, "[]\n");
                }
                open_with_os(&custom_path);
            }
            if ui
                .button(t(lang, "+ Yeni Kural Ekle", "+ Add Rule"))
                .clicked()
            {
                app.show_rule_builder = !app.show_rule_builder;
            }
            if ui
                .add_enabled(
                    app.outcome.is_some(),
                    egui::Button::new(t(lang, "Aktif Olaylarda Test Et", "Re-Evaluate Active Run")),
                )
                .clicked()
            {
                app.reevaluate_loaded_rules();
            }
        });
        if app.show_rule_builder {
            ui.add_space(6.0);
            card_frame(pal).show(ui, |ui| {
                ui.strong(t(
                    lang,
                    "Özel MITRE ATT&CK Kural Oluşturucu",
                    "Custom MITRE ATT&CK Rule Builder",
                ));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("ID:");
                    ui.add(egui::TextEdit::singleline(&mut app.new_rule_id).desired_width(140.0));
                    ui.label("MITRE:");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.new_rule_mitre).desired_width(220.0),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label(t(lang, "Başlık:", "Title:"));
                    ui.add(
                        egui::TextEdit::singleline(&mut app.new_rule_title).desired_width(360.0),
                    );
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(t(lang, "Şiddet:", "Severity:"));
                    egui::ComboBox::from_id_salt("rule_builder_sev")
                        .selected_text(app.new_rule_severity.label())
                        .show_ui(ui, |ui| {
                            for sev in [
                                Severity::Critical,
                                Severity::High,
                                Severity::Medium,
                                Severity::Low,
                            ] {
                                ui.selectable_value(&mut app.new_rule_severity, sev, sev.label());
                            }
                        });
                    ui.label(t(lang, "Olay Türü:", "Event Kind:"));
                    egui::ComboBox::from_id_salt("rule_builder_kind")
                        .selected_text(app.new_rule_kind.as_str())
                        .show_ui(ui, |ui| {
                            for kind in [
                                EventKind::ProcessStart,
                                EventKind::FileWrite,
                                EventKind::RegistryWrite,
                                EventKind::NetworkConnection,
                                EventKind::DnsQuery,
                            ] {
                                ui.selectable_value(&mut app.new_rule_kind, kind, kind.as_str());
                            }
                        });
                });
                ui.horizontal(|ui| {
                    ui.label("ALL (,):");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.new_rule_all)
                            .desired_width(180.0)
                            .hint_text("powershell, -enc"),
                    );
                    ui.label("ANY (,):");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.new_rule_any)
                            .desired_width(180.0)
                            .hint_text("evil.dll, temp"),
                    );
                });
                ui.add_space(4.0);
                if ui
                    .button(t(lang, "Kaydet & Yükle", "Save & Reload"))
                    .clicked()
                {
                    let id = app.new_rule_id.trim().to_string();
                    let title = app.new_rule_title.trim().to_string();
                    let mitre = app.new_rule_mitre.trim().to_string();
                    let parse_kw = |raw: &str| -> Vec<String> {
                        raw.split(',')
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty())
                            .collect()
                    };
                    let all = parse_kw(&app.new_rule_all);
                    let any = parse_kw(&app.new_rule_any);
                    if id.is_empty() || title.is_empty() {
                        app.last_error = Some(
                            t(
                                lang,
                                "Kural ID ve Başlık boş olamaz.",
                                "Rule ID and Title cannot be empty.",
                            )
                            .to_string(),
                        );
                    } else if all.is_empty() && any.is_empty() {
                        app.last_error = Some(
                            t(
                                lang,
                                "En az bir ALL veya ANY anahtar kelimesi girin.",
                                "Enter at least one ALL or ANY keyword.",
                            )
                            .to_string(),
                        );
                    } else {
                        let def = RuleDefinition {
                            id: id.clone(),
                            title,
                            mitre_technique: if mitre.is_empty() {
                                "T1059".to_string()
                            } else {
                                mitre
                            },
                            severity: app.new_rule_severity,
                            event_kinds: vec![app.new_rule_kind],
                            match_groups: vec![MatchGroup { all, any }],
                        };
                        let rules_dir = Path::new("rules");
                        let custom_path = rules_dir.join("custom_rules.json");
                        let mut existing: Vec<RuleDefinition> = if custom_path.is_file() {
                            std::fs::read_to_string(&custom_path)
                                .ok()
                                .and_then(|s| serde_json::from_str::<Vec<RuleDefinition>>(&s).ok())
                                .unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        if let Some(slot) = existing.iter_mut().find(|r| r.id == def.id) {
                            *slot = def;
                        } else {
                            existing.push(def);
                        }
                        match std::fs::create_dir_all(rules_dir).and_then(|()| {
                            let body = serde_json::to_string_pretty(&existing)
                                .unwrap_or_else(|_| "[]".to_string())
                                + "\n";
                            std::fs::write(&custom_path, body)
                        }) {
                            Ok(()) => {
                                app.reload_rules();
                                app.new_rule_title.clear();
                                app.new_rule_all.clear();
                                app.new_rule_any.clear();
                                app.show_rule_builder = false;
                                app.status_toast = Some(format!(
                                    "{}: {id}",
                                    t(lang, "Özel kural kaydedildi", "Custom rule saved")
                                ));
                            }
                            Err(err) => {
                                app.last_error = Some(err.to_string());
                            }
                        }
                    }
                }
            });
        }
        ui.add_space(4.0);
        egui::ScrollArea::vertical()
            .id_salt("settings_rules_scroll")
            .max_height(190.0)
            .show(ui, |ui| {
                for rule in &app.loaded_rules {
                    ui.monospace(format!(
                        "[{}] {:<12} · {} — {}",
                        rule.severity.label(),
                        rule.id,
                        rule.mitre_technique,
                        rule.title
                    ));
                }
            });
    });

    ui.add_space(8.0);
    card_frame(pal).show(ui, |ui| {
        ui.strong(t(lang, "Algılanan Hypervisor'lar", "Detected Hypervisors"));
        ui.add_space(4.0);
        if app.hypervisors.is_empty() {
            ui.label(egui::RichText::new(t(lang, "Taranıyor...", "Probing...")).color(pal.muted));
        }
        for h in &app.hypervisors {
            let col = if h.available { pal.accent } else { pal.muted };
            ui.colored_label(col, format!("• {}: {}", h.backend.slug(), h.detail));
        }
    });
}

pub fn render_guide_modal(app: &mut KineDexApp, ctx: &egui::Context) {
    let lang = app.lang;
    egui::Window::new(t(lang, "KineDex Kullanım Rehberi", "KineDex User Guide"))
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.label(t(
                lang,
                "1. Güvenlik: Seçilen veya sürüklenen örnekler Host'ta asla çalıştırılmaz; yalnızca SHA-256, PE & string analizi yapılır.",
                "1. Safety: Selected or dropped samples are never executed on the Host; only SHA-256, PE & string inspection run locally.",
            ));
            ui.label(t(
                lang,
                "2. DryRun Modu: VM kurmadan protokolü, DNS sinkhole'u ve VespDex aktarımını güvenle test eder.",
                "2. DryRun Mode: Safely tests the IPC protocol, DNS sinkhole, and VespDex export without a VM.",
            ));
            ui.label(t(
                lang,
                "3. Gerçek VM (Hyper-V): docs/VM_SETUP.md adımlarıyla izole switch + clean-base snapshot kurup kinedex-agent.exe çalıştırın.",
                "3. Real VM (Hyper-V): Follow docs/VM_SETUP.md for an isolated switch + clean-base snapshot running kinedex-agent.exe.",
            ));
            ui.label(t(
                lang,
                "4. Kısayollar: Ctrl+O (Dosya seç), Ctrl+F (Olay ara), F1 (Rehber).",
                "4. Shortcuts: Ctrl+O (Pick file), Ctrl+F (Search events), F1 (Guide).",
            ));
            ui.add_space(8.0);
            if ui.button(t(lang, "Kapat", "Close")).clicked() {
                app.show_guide = false;
            }
        });
}

pub fn render_screenshot_lightbox(app: &mut KineDexApp, ctx: &egui::Context) {
    let lang = app.lang;
    let total = app.screenshot_textures.len();
    let Some(mut idx) = app.lightbox_screenshot_idx else {
        return;
    };
    if total == 0 || idx >= total || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        app.lightbox_screenshot_idx = None;
        return;
    }

    let (path, tex) = app.screenshot_textures[idx].clone();
    let tex_size = tex.size_vec2();
    let scale = (880.0 / tex_size.x.max(1.0)).min(500.0 / tex_size.y.max(1.0));
    let display_size = tex_size * scale.clamp(0.1, 4.0);
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("frame.bmp");

    let mut close = false;
    egui::Window::new(t(
        lang,
        "VM Ekran Görüntüsü Önizleme",
        "VM Screenshot Preview",
    ))
    .collapsible(false)
    .resizable(true)
    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
    .show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.monospace(format!("{fname}  ({} / {total})", idx + 1));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button(t(lang, "Kapat", "Close")).clicked() {
                    close = true;
                }
                if ui.button(t(lang, "OS ile Aç ↗", "Open via OS ↗")).clicked() {
                    open_with_os(&path);
                }
                if ui
                    .add_enabled(
                        idx + 1 < total,
                        egui::Button::new(t(lang, "Sonraki ▶", "Next ▶")),
                    )
                    .clicked()
                {
                    idx += 1;
                }
                if ui
                    .add_enabled(idx > 0, egui::Button::new(t(lang, "◀ Önceki", "◀ Prev")))
                    .clicked()
                {
                    idx = idx.saturating_sub(1);
                }
            });
        });
        ui.add_space(6.0);
        ui.add(egui::Image::new(&tex).fit_to_exact_size(display_size));
    });

    app.lightbox_screenshot_idx = if close { None } else { Some(idx) };
}

pub fn render_artifact_preview_modal(app: &mut KineDexApp, ctx: &egui::Context) {
    let lang = app.lang;
    let Some((title, content)) = app.artifact_preview.clone() else {
        return;
    };
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        app.artifact_preview = None;
        return;
    }

    let mut close = false;
    egui::Window::new(title)
        .collapsible(false)
        .resizable(true)
        .default_size([760.0, 480.0])
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                if ui
                    .button(t(lang, "Panoya Kopyala", "Copy to Clipboard"))
                    .clicked()
                {
                    ui.ctx().copy_text(content.clone());
                    app.status_toast = Some(
                        t(
                            lang,
                            "İçerik panoya kopyalandı.",
                            "Content copied to clipboard.",
                        )
                        .to_string(),
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(t(lang, "Kapat", "Close")).clicked() {
                        close = true;
                    }
                });
            });
            ui.add_space(6.0);
            egui::ScrollArea::both()
                .id_salt("artifact_preview_scroll")
                .max_height(420.0)
                .show(ui, |ui| {
                    ui.monospace(&content);
                });
        });

    if close {
        app.artifact_preview = None;
    }
}
