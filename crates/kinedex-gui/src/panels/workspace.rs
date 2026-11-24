use crate::app::{KineDexApp, open_with_os, scan_run_history};
use crate::i18n::t;
use crate::widgets::{card_frame, pill_badge};
use eframe::egui;
use kinedex_vm::VmBackendKind;
use std::path::PathBuf;

pub fn render_reports(app: &KineDexApp, ui: &mut egui::Ui) {
    let pal = app.palette;
    let lang = app.lang;
    let Some(outcome) = &app.outcome else {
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
        if let Some(beh) = &outcome.vespdex_behavior_path {
            ui.colored_label(
                pal.accent,
                format!("AsphDex / VespDex behavior.json: {}", beh.display()),
            );
        }
        ui.add_space(10.0);
        ui.horizontal(|ui| {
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
        });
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
            }
        });
        ui.monospace(format!(
            "{}: {}",
            t(lang, "Klasör", "Folder"),
            app.output_dir.display()
        ));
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

    let entries: Vec<(String, u8, String, usize, PathBuf)> = app
        .history
        .iter()
        .map(|h| {
            (
                h.case_id.clone(),
                h.risk_score,
                h.verdict.clone(),
                h.event_count,
                h.run_dir.clone(),
            )
        })
        .collect();

    for (case_id, risk, verdict, ev_count, dir) in entries {
        card_frame(pal).show(ui, |ui| {
            ui.horizontal(|ui| {
                let score_col = if risk >= 70 {
                    pal.error
                } else if risk >= 35 {
                    pal.warn
                } else {
                    pal.accent
                };
                pill_badge(ui, &format!("{risk}/100"), score_col, score_col, pal.active);
                ui.strong(&case_id);
                ui.label(
                    egui::RichText::new(format!(
                        "{ev_count} {} · {verdict}",
                        t(lang, "olay", "events")
                    ))
                    .color(pal.muted),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(t(lang, "İncele ↗", "Inspect ↗")).clicked() {
                        app.load_history_run(&dir);
                    }
                });
            });
        });
        ui.add_space(4.0);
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
                        ui.selectable_value(&mut app.backend, kind, kind.label());
                    }
                });
        });
        ui.horizontal(|ui| {
            ui.label(t(lang, "VM Adı:", "VM Name:"));
            ui.text_edit_singleline(&mut app.vm_name);
        });
        ui.horizontal(|ui| {
            ui.label("Snapshot:");
            ui.text_edit_singleline(&mut app.snapshot_name);
        });
        ui.add(egui::Slider::new(&mut app.timeout_secs, 5..=300).text("Timeout (sn)"));
        ui.checkbox(
            &mut app.network_isolated,
            t(
                lang,
                "Host-Only DNS/HTTP Sinkhole Aktif",
                "Host-Only DNS/HTTP Sinkhole Enabled",
            ),
        );
        ui.add_enabled(
            app.vespdex_available,
            egui::Checkbox::new(
                &mut app.run_vespdex,
                t(
                    lang,
                    "Otomatik VespDex behavior.json üret",
                    "Auto-generate VespDex behavior.json",
                ),
            ),
        );
        ui.horizontal(|ui| {
            ui.label(t(lang, "Çıktı Klasörü:", "Output Folder:"));
            ui.monospace(app.output_dir.display().to_string());
            if ui.button(t(lang, "Değiştir", "Change")).clicked()
                && let Some(dir) = rfd::FileDialog::new().pick_folder()
            {
                app.output_dir = dir;
                app.history = scan_run_history(&app.output_dir);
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
