use crate::app::{KineDexApp, NavPanel, open_with_os};
use crate::i18n::{t, verdict_label};
use crate::widgets::{card_frame, draw_threat_gauge};
use eframe::egui;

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
            ui.add_space(10.0);
            ui.horizontal(|ui| {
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
            });
        });
    });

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
        }
    });

    if outcome.asphdex_summary.is_some() || outcome.banshee_summary.is_some() {
        ui.add_space(10.0);
        card_frame(pal).show(ui, |ui| {
            ui.strong(t(
                lang,
                "Dex Ekosistemi Korelasyonu (AsphDex & Banshee)",
                "Dex Ecosystem Correlation (AsphDex & Banshee)",
            ));
            ui.add_space(4.0);
            if let Some(asph) = &outcome.asphdex_summary {
                let hash_match = asph.sha256.eq_ignore_ascii_case(&outcome.sample_sha256);
                ui.monospace(format!(
                    "AsphDex : sha256_match={} | score={:?} | verdict={:?} | yara_hits={}",
                    hash_match,
                    asph.score,
                    asph.verdict,
                    asph.yara_hits.len()
                ));
            }
            if let Some(ban) = &outcome.banshee_summary {
                ui.monospace(format!(
                    "Banshee : event_count={} | network_iocs={}",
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
