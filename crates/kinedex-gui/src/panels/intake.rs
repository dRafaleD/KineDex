use crate::app::{KineDexApp, NavPanel};
use crate::i18n::{Lang, t, verdict_label};
use crate::widgets::{card_frame, draw_dropzone_border, pill_badge};
use eframe::egui;
use kinedex_vm::{SandboxPreset, VmBackendKind};

pub fn render(app: &mut KineDexApp, ui: &mut egui::Ui, ctx: &egui::Context, hovering: bool) {
    let pal = app.palette;
    let lang = app.lang;

    ui.add_space(6.0);
    ui.heading(
        egui::RichText::new(t(lang, "Yeni dinamik inceleme", "New dynamic inspection"))
            .size(22.0)
            .color(pal.text),
    );
    ui.label(
        egui::RichText::new(t(
            lang,
            "Örnek dosya Host üzerinde asla çalıştırılmaz. Yalnızca izole VM içinde veya DryRun simülatöründe yürütülür.",
            "Samples are never executed on the Host. Execution happens strictly inside an isolated VM or the DryRun simulator.",
        ))
        .color(pal.muted),
    );
    ui.add_space(10.0);

    let drop_resp = card_frame(pal).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.vertical_centered(|ui| {
            ui.add_space(10.0);
            ui.add(
                egui::Image::new(&app.mask_tex)
                    .fit_to_exact_size(egui::Vec2::new(92.0, 114.0))
                    .tint(pal.accent),
            );
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(t(
                    lang,
                    "Dosya yükle veya buraya sürükle",
                    "Load a file or drop it here",
                ))
                .size(18.0)
                .strong()
                .color(pal.text),
            );
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(t(
                    lang,
                    "Sürükle bırak · Ctrl+O · PE / EXE / DLL / Script",
                    "Drag & drop · Ctrl+O · PE / EXE / DLL / Script",
                ))
                .monospace()
                .size(11.5)
                .color(pal.muted),
            );
            ui.add_space(14.0);

            ui.horizontal_wrapped(|ui| {
                let select_btn = egui::Button::new(
                    egui::RichText::new(t(
                        lang,
                        "DOSYA SEÇ VE ANALİZ ET ↗",
                        "SELECT FILE & ANALYZE ↗",
                    ))
                    .monospace()
                    .strong()
                    .color(pal.bg),
                )
                .fill(pal.accent)
                .min_size(egui::Vec2::new(230.0, 38.0));

                if ui.add_enabled(!app.running, select_btn).clicked() {
                    app.pick_and_analyze(ctx);
                }

                if ui
                    .button(t(lang, "ÇOKLU DOSYA EKLE", "ADD MULTIPLE FILES"))
                    .clicked()
                    && let Some(files) = rfd::FileDialog::new().pick_files()
                {
                    app.enqueue_files(files, ctx);
                }

                if ui
                    .add_enabled(
                        !app.running && app.sample_path.is_some(),
                        egui::Button::new(t(lang, "SEÇİLİ DOSYAYI ÇALIŞTIR", "RUN SELECTED FILE"))
                            .min_size(egui::Vec2::new(180.0, 38.0)),
                    )
                    .clicked()
                {
                    app.start_analysis(ctx);
                }

                if ui
                    .add_enabled(
                        !app.running && !app.is_replay_running(),
                        egui::Button::new(t(
                            lang,
                            "CAPTURE.JSON REPLAY (VM-SİZ) ↻",
                            "REPLAY CAPTURE.JSON (NO VM) ↻",
                        ))
                        .min_size(egui::Vec2::new(210.0, 38.0)),
                    )
                    .on_hover_text(t(
                        lang,
                        "VM başlatmadan kayıtlı bir capture.json dosyasını analiz edip görüntüle",
                        "Analyze and inspect a saved capture.json file without starting a VM",
                    ))
                    .clicked()
                    && let Some(cap_path) = rfd::FileDialog::new()
                        .add_filter("VespDex capture.json", &["json"])
                        .pick_file()
                {
                    app.replay_capture_file_async(cap_path, ctx);
                }
            });
            if !app.sample_queue.is_empty() {
                ui.add_space(8.0);
                let next_name = app
                    .sample_queue
                    .front()
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    .unwrap_or("...")
                    .to_string();
                let queue_len = app.sample_queue.len();
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "{}: {} | {}: {}",
                            t(lang, "Kuyruk", "Queue"),
                            queue_len,
                            t(lang, "Sıradaki", "Next"),
                            next_name
                        ))
                        .monospace()
                        .size(11.5)
                        .color(pal.accent_soft),
                    );
                    if ui
                        .small_button(t(lang, "KUYRUĞU TEMİZLE", "CLEAR QUEUE"))
                        .clicked()
                    {
                        app.sample_queue.clear();
                    }
                });
            }
            ui.add_space(12.0);
        });
    });
    draw_dropzone_border(ui, drop_resp.response.rect, hovering, pal);

    if let Some(tri) = app.static_triage.clone() {
        ui.add_space(10.0);
        card_frame(pal).show(ui, |ui| {
            let score_col = if tri.risk_score >= 70 {
                pal.error
            } else if tri.risk_score >= 35 {
                pal.warn
            } else {
                pal.accent
            };
            ui.horizontal_wrapped(|ui| {
                pill_badge(
                    ui,
                    &format!("{} {}/100", t(lang, "STATİK", "STATIC"), tri.risk_score),
                    score_col,
                    score_col,
                    pal.active,
                );
                ui.strong(&tri.sample_name);
                ui.label(
                    egui::RichText::new(verdict_label(lang, tri.risk_score))
                        .size(12.0)
                        .color(pal.muted),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .small_button(t(lang, "PE & Stringler ↗", "PE & Strings ↗"))
                        .clicked()
                    {
                        app.active_panel = NavPanel::PeAndStrings;
                    }
                });
            });
            ui.add_space(4.0);
            let pe_line = if tri.pe.is_pe {
                format!(
                    "PE: {} | {} | ASLR={} DEP={} CFG={} | IAT={} | Delay-IAT={} | {}: {}",
                    tri.pe.arch,
                    tri.pe.subsystem,
                    tri.pe.mitigations.aslr,
                    tri.pe.mitigations.dep_nx,
                    tri.pe.mitigations.cfg,
                    tri.pe.imports.len(),
                    tri.pe.delay_imports.len(),
                    t(lang, "Statik Bulgu", "Static Findings"),
                    tri.findings.len()
                )
            } else if let Some(lnk) = &tri.lnk {
                format!(
                    "LNK Shortcut | {} | {}: {}",
                    lnk.target_path
                        .as_deref()
                        .or(lnk.relative_path.as_deref())
                        .unwrap_or("-"),
                    t(lang, "Statik Bulgu", "Static Findings"),
                    tri.findings.len()
                )
            } else {
                format!(
                    "non-pe | entropy={:.2} | {}: {}",
                    tri.pe.file_entropy,
                    t(lang, "Statik Bulgu", "Static Findings"),
                    tri.findings.len()
                )
            };
            ui.monospace(pe_line);
            if let Some(args) = tri.lnk.as_ref().and_then(|l| l.arguments.as_deref()) {
                ui.colored_label(pal.warn, format!("LNK Args: {args}"));
            }
            if let Some(masq) = &tri.pe.masquerade_hint {
                ui.colored_label(pal.error, format!("! {masq}"));
            }
            if let Some(ov_kind) = &tri.pe.overlay_payload_type {
                ui.colored_label(
                    pal.warn,
                    format!("Overlay: {ov_kind} ({} B)", tri.pe.overlay_bytes),
                );
            }
            if !tri.capabilities.is_empty() {
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    for cap in &tri.capabilities {
                        pill_badge(ui, cap, pal.info, pal.line_hot, pal.surface);
                    }
                });
            }
        });
    }

    ui.add_space(12.0);
    ui.columns(2, |cols| {
        card_frame(pal).show(&mut cols[0], |ui| {
            ui.strong(
                egui::RichText::new(t(
                    lang,
                    "Örnekle Dene (Güvenli Simülasyon)",
                    "Try a Sample (Safe Simulation)",
                ))
                .color(pal.accent_soft),
            );
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(t(
                    lang,
                    "Gerçek zararlı kullanmadan tam protokolü, DNS sinkhole'u, MITRE kurallarını ve VespDex aktarımını dene.",
                    "Test the full IPC protocol, DNS sinkhole, MITRE rules, and VespDex export without executing real malware.",
                ))
                .size(12.0)
                .color(pal.muted),
            );
            ui.add_space(10.0);
            if ui
                .add_enabled(
                    !app.running,
                    egui::Button::new(t(
                        lang,
                        "ŞÜPHELİ SİMÜLASYON BAŞLAT",
                        "START SUSPICIOUS SIMULATION",
                    )),
                )
                .clicked()
            {
                app.run_demo_simulation(ctx);
            }
        });

        card_frame(pal).show(&mut cols[1], |ui| {
            ui.strong(
                egui::RichText::new(t(lang, "Aktif Sandbox Ortamı", "Active Sandbox Backend"))
                    .color(pal.accent_soft),
            );
            ui.add_space(4.0);
            let mut changed = false;
            egui::ComboBox::from_id_salt("intake_backend")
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
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(t(lang, "Analiz Profili:", "Analysis Preset:"))
                    .size(11.5)
                    .color(pal.muted),
            );
            ui.horizontal_wrapped(|ui| {
                for preset in [
                    SandboxPreset::QuickTriage,
                    SandboxPreset::Standard,
                    SandboxPreset::DeepAnalysis,
                    SandboxPreset::OfflineStatic,
                ] {
                    let label = match lang {
                        Lang::Tr => preset.label_tr(),
                        Lang::En => preset.label_en(),
                    };
                    if ui
                        .selectable_label(app.active_preset == Some(preset), label)
                        .clicked()
                    {
                        app.apply_preset(preset);
                    }
                }
            });
            ui.add_space(6.0);
            changed |= ui
                .checkbox(
                    &mut app.network_isolated,
                    t(
                        lang,
                        "İzole DNS/HTTP Sinkhole aktif",
                        "Isolated DNS/HTTP Sinkhole enabled",
                    ),
                )
                .changed();
            changed |= ui
                .checkbox(
                    &mut app.capture_screenshots,
                    t(
                        lang,
                        "VM ekran görüntüsü yakala",
                        "Capture VM screenshots",
                    ),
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
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(t(lang, "Argümanlar:", "Args:"));
                ui.add(
                    egui::TextEdit::singleline(&mut app.sample_args)
                        .desired_width(180.0)
                        .hint_text("/silent --stage2"),
                );
            });
            if changed {
                app.save_config();
            }
        });
    });

    if app.backend != VmBackendKind::DryRun {
        ui.add_space(10.0);
        card_frame(pal).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.strong(
                    egui::RichText::new(t(
                        lang,
                        "VM Ön-Kontrol Uyarısı (Canlı Sandbox)",
                        "VM Pre-Flight Check (Live Sandbox)",
                    ))
                    .color(pal.warn),
                );
                if ui
                    .button(t(lang, "Ön-Kontrol Çalıştır", "Run Pre-Flight"))
                    .clicked()
                {
                    app.run_vm_preflight(ctx);
                }
            });
            ui.add_space(4.0);
            let sinkhole_txt = if app.network_isolated {
                t(lang, "aktif (izole)", "enabled (isolated)")
            } else {
                t(lang, "kapalı", "disabled")
            };
            ui.monospace(format!(
                "Backend={} | VM={} | Snapshot={} | Sinkhole={}",
                app.backend.label(),
                app.vm_name,
                app.snapshot_name,
                sinkhole_txt
            ));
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
            ui.label(
                egui::RichText::new(t(
                    lang,
                    "Canlı çalıştırmadan önce hedef VM snapshot'ının mevcut ve guest agent bağlantısının erişilebilir olduğundan emin olun.",
                    "Before launching live analysis, ensure the target VM snapshot exists and the guest agent endpoint is reachable.",
                ))
                .size(12.0)
                .color(pal.muted),
            );
        });
    }
}
