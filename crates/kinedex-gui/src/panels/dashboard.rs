use crate::app::{KineDexApp, NavPanel, open_with_os, severity_color};
use crate::i18n::{t, verdict_label};
use crate::widgets::{card_frame, draw_threat_gauge, pill_badge};
use eframe::egui;
use kinedex_analyzer::{
    classify_mitre_tactic, render_attack_navigator_layer, render_defanged_iocs, render_iocs_json,
    render_sarif_report, render_stix_bundle,
};
use std::collections::BTreeSet;

fn save_dashboard_artifact(
    app: &mut KineDexApp,
    run_dir: &std::path::Path,
    file_name: &str,
    content: String,
    tr_label: &str,
    en_label: &str,
) {
    let target_path = run_dir.join(file_name);
    match std::fs::write(&target_path, content) {
        Ok(()) => {
            app.status_toast = Some(format!(
                "{}: {}",
                t(app.lang, tr_label, en_label),
                target_path.display()
            ));
        }
        Err(err) => {
            app.last_error = Some(err.to_string());
        }
    }
}

pub fn render(app: &mut KineDexApp, ui: &mut egui::Ui) {
    let pal = app.palette;
    let lang = app.lang;

    let Some(outcome) = app.outcome.clone() else {
        card_frame(pal).show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(16.0);
                ui.add(
                    egui::Image::new(&app.mask_tex)
                        .fit_to_exact_size(egui::Vec2::new(84.0, 104.0))
                        .tint(pal.accent),
                );
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(t(lang, "ANALİZ BEKLENİYOR", "AWAITING ANALYSIS"))
                        .monospace()
                        .color(pal.muted),
                );
                ui.add_space(16.0);
            });
        });
        return;
    };

    ui.columns(2, |cols| {
        card_frame(pal).show(&mut cols[0], |ui| {
            ui.strong(t(lang, "Tehdit Skoru", "Threat Score"));
            ui.vertical_centered(|ui| {
                draw_threat_gauge(
                    ui,
                    outcome.report.risk_score,
                    verdict_label(lang, outcome.report.risk_score),
                    pal,
                );
            });
        });

        card_frame(pal).show(&mut cols[1], |ui| {
            ui.strong(t(lang, "Karar & Olay Özeti", "Verdict & Event Summary"));
            ui.add_space(8.0);
            ui.label(format!("Case ID: {}", outcome.case_id));
            ui.label(format!(
                "{}: {}",
                t(lang, "Toplam Telemetri Olayı", "Total Telemetry Events"),
                outcome.event_count
            ));
            ui.label(format!(
                "{}: {}",
                t(lang, "Tetiklenen Kural", "Triggered Rules"),
                outcome.report.findings.len()
            ));
            ui.label(format!("Domain IOC: {}", outcome.report.iocs.domains.len()));
            ui.label(format!(
                "{}: {}",
                t(lang, "Bırakılan Dosya", "Dropped Files"),
                outcome.report.iocs.dropped_files.len()
            ));
            ui.label(format!(
                "{}: {}",
                t(lang, "Registry Yazımı", "Registry Writes"),
                outcome.report.iocs.registry_keys.len()
            ));
            ui.label(format!(
                "{}: {} | {}: {}",
                t(lang, "Çözülen Base64", "Decoded B64"),
                outcome.report.decoded_commands.len(),
                t(lang, "Karantina", "Quarantined"),
                outcome.quarantined_artifacts.len()
            ));
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button(t(lang, "Bulguları Gör", "View Findings"))
                    .clicked()
                {
                    app.active_panel = NavPanel::Findings;
                }
                if ui
                    .button(t(lang, "Process Ağacı", "Process Tree"))
                    .clicked()
                {
                    app.active_panel = NavPanel::ProcessTree;
                }
                if ui
                    .button(t(lang, "HTML Raporu Aç", "Open HTML Report"))
                    .clicked()
                {
                    open_with_os(&outcome.html_report_path);
                }
                if ui.button("STIX 2.1").clicked() {
                    let run_dir = outcome.html_report_path.parent().map_or_else(
                        || app.output_dir.join(&outcome.case_id),
                        std::path::Path::to_path_buf,
                    );
                    save_dashboard_artifact(
                        app,
                        &run_dir,
                        "stix-bundle.json",
                        render_stix_bundle(&outcome.report),
                        "STIX 2.1 kaydedildi",
                        "Saved STIX 2.1",
                    );
                }
                if ui
                    .button(t(lang, "Defanged Kopyala", "Defanged Copy"))
                    .clicked()
                {
                    ui.ctx().copy_text(render_defanged_iocs(&outcome.report));
                    app.status_toast = Some(
                        t(
                            lang,
                            "Defanged IOC'ler panoya kopyalandı.",
                            "Defanged IOCs copied to clipboard.",
                        )
                        .to_string(),
                    );
                }
                if ui.button("ATT&CK Navigator").clicked() {
                    let run_dir = outcome.html_report_path.parent().map_or_else(
                        || app.output_dir.join(&outcome.case_id),
                        std::path::Path::to_path_buf,
                    );
                    save_dashboard_artifact(
                        app,
                        &run_dir,
                        "attack-layer.json",
                        render_attack_navigator_layer(&outcome.report),
                        "ATT&CK Navigator katmanı kaydedildi",
                        "Saved ATT&CK Navigator layer",
                    );
                }
                if ui.button("IOC JSON").clicked() {
                    let run_dir = outcome.html_report_path.parent().map_or_else(
                        || app.output_dir.join(&outcome.case_id),
                        std::path::Path::to_path_buf,
                    );
                    save_dashboard_artifact(
                        app,
                        &run_dir,
                        "iocs.json",
                        render_iocs_json(&outcome.report),
                        "IOC JSON kaydedildi",
                        "Saved IOC JSON",
                    );
                }
                if ui.button("SARIF 2.1").clicked() {
                    let run_dir = outcome.html_report_path.parent().map_or_else(
                        || app.output_dir.join(&outcome.case_id),
                        std::path::Path::to_path_buf,
                    );
                    save_dashboard_artifact(
                        app,
                        &run_dir,
                        "sarif-report.json",
                        render_sarif_report(&outcome.report),
                        "SARIF 2.1 kaydedildi",
                        "Saved SARIF 2.1",
                    );
                }
                if ui
                    .button(t(lang, "Önizle: SARIF", "Preview: SARIF"))
                    .clicked()
                {
                    app.artifact_preview = Some((
                        format!("sarif-report.json — {}", outcome.case_id),
                        render_sarif_report(&outcome.report),
                    ));
                }
                if ui.button(t(lang, "Klasör Aç", "Open Folder")).clicked() {
                    if let Some(dir) = outcome.html_report_path.parent() {
                        open_with_os(dir);
                    } else {
                        open_with_os(&app.output_dir);
                    }
                }
            });
        });
    });

    if !outcome.report.tags.is_empty() {
        ui.add_space(10.0);
        card_frame(pal).show(ui, |ui| {
            ui.strong(t(
                lang,
                "Davranışsal Yetenek Etiketleri",
                "Behavioral Capability Tags",
            ));
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                for tag in &outcome.report.tags {
                    pill_badge(ui, tag, pal.warn, pal.line_hot, pal.active);
                }
            });
        });
    }

    if !outcome.report.capabilities.is_empty() {
        ui.add_space(10.0);
        card_frame(pal).show(ui, |ui| {
            ui.strong(t(
                lang,
                "Tespit Edilen Kapasite Matrisi",
                "Detected Capability Matrix",
            ));
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                for cap in &outcome.report.capabilities {
                    pill_badge(ui, cap, pal.info, pal.line_hot, pal.active);
                }
            });
        });
    }

    let mut jump_to_tactic: Option<String> = None;
    if !outcome.report.kill_chain.is_empty() {
        ui.add_space(10.0);
        card_frame(pal).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.strong(t(
                    lang,
                    "MITRE ATT&CK Kill-Chain Özeti",
                    "MITRE ATT&CK Kill-Chain Summary",
                ));
                ui.label(
                    egui::RichText::new(t(
                        lang,
                        "· filtrelemek için taktiğe tıklayın",
                        "· click a stage to filter findings",
                    ))
                    .size(11.0)
                    .color(pal.muted),
                );
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                for (idx, stage) in outcome.report.kill_chain.iter().enumerate() {
                    if idx > 0 {
                        ui.label(egui::RichText::new("→").monospace().color(pal.muted));
                    }
                    let col = severity_color(stage.max_severity, pal);
                    let lbl = format!("{} ({})", stage.tactic, stage.finding_count);
                    if ui
                        .selectable_label(false, egui::RichText::new(lbl).monospace().color(col))
                        .on_hover_text(t(
                            lang,
                            "Bulgular sekmesinde bu taktiğe atla",
                            "Jump to Findings filtered by this tactic",
                        ))
                        .clicked()
                    {
                        jump_to_tactic = Some(stage.tactic.clone());
                    }
                }
            });
        });
    }

    if !outcome.report.score_breakdown.is_empty() {
        ui.add_space(10.0);
        card_frame(pal).show(ui, |ui| {
            ui.strong(t(
                lang,
                "Risk Skoru Dağılımı (Kural Katkısı)",
                "Risk Score Breakdown (Rule Contributions)",
            ));
            ui.add_space(4.0);
            for item in &outcome.report.score_breakdown {
                let col = severity_color(item.severity, pal);
                ui.horizontal_wrapped(|ui| {
                    pill_badge(ui, &format!("+{}", item.weight), col, col, pal.active);
                    ui.monospace(format!(
                        "{:<12} | {:<7} | {}",
                        item.rule_id, item.category, item.mitre_technique
                    ));
                });
            }
        });
    }

    let techniques: BTreeSet<&str> = outcome
        .report
        .findings
        .iter()
        .filter_map(|f| f.mitre_technique.split_whitespace().next())
        .collect();
    if !techniques.is_empty() {
        ui.add_space(10.0);
        card_frame(pal).show(ui, |ui| {
            ui.strong(t(
                lang,
                "Tespit Edilen MITRE ATT&CK Teknikleri",
                "Detected MITRE ATT&CK Techniques",
            ));
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                for tech in techniques {
                    let tactic = classify_mitre_tactic(tech);
                    if ui
                        .selectable_label(
                            false,
                            egui::RichText::new(tech).monospace().color(pal.accent_soft),
                        )
                        .on_hover_text(format!(
                            "{}: {tactic}",
                            t(lang, "Taktik filtresini aç", "Open tactic filter")
                        ))
                        .clicked()
                    {
                        jump_to_tactic = Some(tactic.to_string());
                    }
                }
            });
        });
    }

    if let Some(tac) = jump_to_tactic {
        app.findings_tactic_filter = Some(tac);
        app.active_panel = NavPanel::Findings;
    }

    if let Some(dp) = &outcome.report.dynamic_profile {
        ui.add_space(10.0);
        card_frame(pal).show(ui, |ui| {
            ui.strong(t(
                lang,
                "Canlı Çalışma Profili (Dynamic Execution Profile)",
                "Dynamic Execution Profile",
            ));
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                pill_badge(
                    ui,
                    &format!("{} {}s", t(lang, "Süre", "Span"), dp.observed_span_secs),
                    pal.info,
                    pal.line,
                    pal.surface,
                );
                let gap_col = if dp.max_idle_gap_secs >= 15 {
                    pal.warn
                } else {
                    pal.muted
                };
                pill_badge(
                    ui,
                    &format!(
                        "{} {}s",
                        t(lang, "Max Bekleme", "Max Gap"),
                        dp.max_idle_gap_secs
                    ),
                    gap_col,
                    pal.line,
                    pal.surface,
                );
                pill_badge(
                    ui,
                    &format!(
                        "{} {}",
                        t(lang, "Alt Süreç", "Children"),
                        dp.child_process_count
                    ),
                    pal.accent_soft,
                    pal.line,
                    pal.surface,
                );
                pill_badge(
                    ui,
                    &format!(
                        "{} {}",
                        t(lang, "Derinlik", "Depth"),
                        dp.max_process_tree_depth
                    ),
                    pal.accent_soft,
                    pal.line,
                    pal.surface,
                );
                for (lbl, cnt) in [
                    ("ETW", dp.etw_events),
                    ("Agent", dp.agent_events),
                    ("Hook", dp.hook_events),
                    ("NetSink", dp.net_sink_events),
                    ("Sim", dp.sim_events),
                ] {
                    if cnt > 0 {
                        pill_badge(
                            ui,
                            &format!("{lbl}: {cnt}"),
                            pal.muted,
                            pal.line,
                            pal.surface,
                        );
                    }
                }
            });
        });
    }

    ui.add_space(10.0);
    card_frame(pal).show(ui, |ui| {
        ui.strong(t(
            lang,
            "Örnek Kimliği ve Statik Ön-Bilgi",
            "Sample Identity & Static Info",
        ));
        ui.add_space(6.0);
        ui.monospace(format!("SHA-256 : {}", outcome.sample_sha256));
        ui.monospace(format!(
            "{}   : {} {}",
            t(lang, "Boyut", "Size"),
            outcome.sample_size_bytes,
            t(lang, "bayt", "bytes")
        ));
        if let Some(pe) = &outcome.report.static_pe {
            ui.monospace(format!(
                "PE      : is_pe={} | arch={} | subsystem={} | entropy={:.2}",
                pe.is_pe, pe.arch, pe.subsystem, pe.file_entropy
            ));
            if let Some(imph) = &pe.import_hash {
                ui.monospace(format!("ImpHash : {imph}"));
            }
        }
    });

    if outcome.vespdex_summary.is_some()
        || outcome.asphdex_summary.is_some()
        || outcome.banshee_summary.is_some()
    {
        ui.add_space(10.0);
        card_frame(pal).show(ui, |ui| {
            ui.strong(t(
                lang,
                "Dex Ekosistemi Korelasyonu (VespDex, AsphDex & Banshee)",
                "Dex Ecosystem Correlation (VespDex, AsphDex & Banshee)",
            ));
            ui.add_space(4.0);
            if let Some(vsum) = &outcome.vespdex_summary {
                ui.monospace(format!(
                    "VespDex : events={} | processes={} | unattributed={}",
                    vsum.event_count, vsum.process_count, vsum.unattributed_events
                ));
            }
            if let Some(asph) = &outcome.asphdex_summary {
                let hash_match = asph.sha256.eq_ignore_ascii_case(&outcome.sample_sha256);
                ui.monospace(format!(
                    "AsphDex : sha256_match={} | score={:?} | verdict={:?} | yara_hits={} | coverage={} | behavior_attached={}",
                    hash_match,
                    asph.score,
                    asph.verdict,
                    asph.yara_hits.len(),
                    asph.yara_coverage.as_deref().unwrap_or("-"),
                    asph.behavior_attached
                ));
                if !asph.mitre_techniques.is_empty() {
                    ui.monospace(format!(
                        "          mitre={}",
                        asph.mitre_techniques.join(", ")
                    ));
                }
            }
            if let Some(ban) = &outcome.banshee_summary {
                let mode_tag = outcome
                    .report
                    .suite_correlation
                    .as_ref()
                    .filter(|c| c.banshee_behavior_mode)
                    .map_or("extract", |_| "behavior v1");
                ui.monospace(format!(
                    "Banshee : event_count={} | network_iocs={} | mode={mode_tag}",
                    ban.event_count,
                    ban.iocs.len()
                ));
            }
            if let Some(corr) = &outcome.report.suite_correlation {
                ui.colored_label(
                    pal.accent,
                    format!(
                        "Suite   : {}/100 ({})",
                        corr.combined_score, corr.combined_verdict
                    ),
                );
            }
        });
    }
}
