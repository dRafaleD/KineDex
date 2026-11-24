use crate::app::KineDexApp;
use crate::i18n::t;
use crate::widgets::{card_frame, draw_dropzone_border};
use eframe::egui;
use kinedex_vm::VmBackendKind;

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

            ui.horizontal(|ui| {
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
                    .add_enabled(
                        !app.running && app.sample_path.is_some(),
                        egui::Button::new(t(lang, "SEÇİLİ DOSYAYI ÇALIŞTIR", "RUN SELECTED FILE"))
                            .min_size(egui::Vec2::new(180.0, 38.0)),
                    )
                    .clicked()
                {
                    app.start_analysis(ctx);
                }
            });
            ui.add_space(12.0);
        });
    });
    draw_dropzone_border(ui, drop_resp.response.rect, hovering, pal);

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
            egui::ComboBox::from_id_salt("intake_backend")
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
            ui.add_space(6.0);
            ui.checkbox(
                &mut app.network_isolated,
                t(
                    lang,
                    "İzole DNS/HTTP Sinkhole aktif",
                    "Isolated DNS/HTTP Sinkhole enabled",
                ),
            );
            ui.add_enabled(
                app.ecosystem.vespdex.is_some(),
                egui::Checkbox::new(
                    &mut app.run_vespdex,
                    t(
                        lang,
                        "Otomatik VespDex behavior.json üret",
                        "Auto-generate VespDex behavior.json",
                    ),
                ),
            );
            ui.add_enabled(
                app.ecosystem.banshee.is_some(),
                egui::Checkbox::new(
                    &mut app.run_banshee,
                    t(lang, "Banshee ile ağ IOC çıkar", "Extract network IOCs with Banshee"),
                ),
            );
            ui.add_enabled(
                app.ecosystem.asphdex_cli.is_some(),
                egui::Checkbox::new(
                    &mut app.run_asphdex_static,
                    t(lang, "AsphDex statik korelasyon çalıştır", "Run AsphDex static correlation"),
                ),
            );
        });
    });
}
