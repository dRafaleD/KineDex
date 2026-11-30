use crate::app::{KineDexApp, kind_color};
use crate::i18n::t;
use crate::widgets::{card_frame, pill_badge};
use eframe::egui;
use kinedex_protocol::{EventKind, TelemetrySource};

fn origin_badge(
    origin: TelemetrySource,
    pal: crate::theme::Palette,
) -> (&'static str, egui::Color32) {
    match origin {
        TelemetrySource::GuestEtw => ("[ETW]", pal.error),
        TelemetrySource::GuestHook => ("[HOOK]", pal.warn),
        TelemetrySource::GuestAgent => ("[AGENT]", pal.accent_soft),
        TelemetrySource::HostNetworkSink => ("[NET]", pal.info),
        TelemetrySource::Simulator => ("[SIM]", pal.muted),
    }
}

use std::collections::{BTreeMap, HashSet};

fn collect_subtree_guids(
    events: &[kinedex_protocol::TelemetryEvent],
    root_guid: &str,
) -> HashSet<String> {
    let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for ev in events.iter().filter(|e| e.is_plain_process_start()) {
        if let (Some(g), Some(pg)) = (
            ev.process_guid.as_deref(),
            ev.parent_process_guid.as_deref(),
        ) {
            children.entry(pg).or_default().push(g);
        }
    }
    let mut tree = HashSet::new();
    let mut stack = vec![root_guid];
    while let Some(curr) = stack.pop() {
        if !tree.insert(curr.to_string()) {
            continue;
        }
        if let Some(kids) = children.get(curr) {
            for &kid in kids {
                if !tree.contains(kid) {
                    stack.push(kid);
                }
            }
        }
    }
    tree
}

pub fn render(app: &mut KineDexApp, ui: &mut egui::Ui) {
    let pal = app.palette;
    let lang = app.lang;

    let query = app.filter_text.to_ascii_lowercase();
    let subtree_guids = app
        .filter_process_guid
        .as_deref()
        .filter(|_| app.filter_process_subtree)
        .map(|root| collect_subtree_guids(&app.events, root));
    let filtered_indices: Vec<usize> = app
        .events
        .iter()
        .enumerate()
        .filter(|(_, ev)| {
            if let Some(kind) = app.filter_kind
                && ev.kind != kind
            {
                return false;
            }
            if let Some(origin) = app.filter_origin
                && ev.origin != origin
            {
                return false;
            }
            match (&subtree_guids, &app.filter_process_guid) {
                (Some(tree), _) => {
                    if !ev.process_guid.as_deref().is_some_and(|g| tree.contains(g)) {
                        return false;
                    }
                }
                (None, Some(pguid)) => {
                    if ev.process_guid.as_deref() != Some(pguid.as_str()) {
                        return false;
                    }
                }
                (None, None) => {}
            }
            if !query.is_empty() && !ev.detail.to_ascii_lowercase().contains(&query) {
                return false;
            }
            true
        })
        .map(|(i, _)| i)
        .collect();

    card_frame(pal).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(t(lang, "Filtre:", "Filter:"));
            let search_resp = ui.text_edit_singleline(&mut app.filter_text);
            if app.focus_search {
                search_resp.request_focus();
                app.focus_search = false;
            }
            if ui
                .selectable_label(app.filter_kind.is_none(), t(lang, "Tümü", "All"))
                .clicked()
            {
                app.filter_kind = None;
            }
            for kind in [
                EventKind::ProcessStart,
                EventKind::FileWrite,
                EventKind::RegistryWrite,
                EventKind::NetworkConnection,
                EventKind::DnsQuery,
            ] {
                if ui
                    .selectable_label(app.filter_kind == Some(kind), kind.as_str())
                    .clicked()
                {
                    app.filter_kind = Some(kind);
                }
            }
            pill_badge(
                ui,
                &format!(
                    "{}: {} / {}",
                    t(lang, "Görünen", "Showing"),
                    filtered_indices.len(),
                    app.events.len()
                ),
                pal.accent_soft,
                pal.line,
                pal.active,
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(
                        !app.events.is_empty(),
                        egui::Button::new(t(lang, "CSV Kaydet", "Export CSV")),
                    )
                    .clicked()
                {
                    app.export_visible_csv();
                }
            });
        });

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(t(lang, "Kaynak:", "Origin:"));
            if ui
                .selectable_label(app.filter_origin.is_none(), t(lang, "Tümü", "All"))
                .clicked()
            {
                app.filter_origin = None;
            }
            for src in [
                TelemetrySource::GuestEtw,
                TelemetrySource::GuestHook,
                TelemetrySource::GuestAgent,
                TelemetrySource::HostNetworkSink,
                TelemetrySource::Simulator,
            ] {
                let (lbl, col) = origin_badge(src, pal);
                if ui
                    .selectable_label(
                        app.filter_origin == Some(src),
                        egui::RichText::new(lbl).monospace().color(col),
                    )
                    .clicked()
                {
                    app.filter_origin = if app.filter_origin == Some(src) {
                        None
                    } else {
                        Some(src)
                    };
                }
            }
        });

        if let Some(pguid) = app.filter_process_guid.clone() {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                pill_badge(
                    ui,
                    &format!("{}: {}", t(lang, "Süreç Filtresi", "Process Filter"), pguid),
                    pal.accent_soft,
                    pal.line_hot,
                    pal.active,
                );
                ui.checkbox(
                    &mut app.filter_process_subtree,
                    t(lang, "Alt ağaç", "Subtree"),
                );
                if ui
                    .button(t(lang, "× Filtreyi Kaldır", "× Clear Filter"))
                    .clicked()
                {
                    app.filter_process_guid = None;
                    app.filter_process_subtree = false;
                }
            });
        }
    });
    ui.add_space(6.0);

    card_frame(pal).show(ui, |ui| {
        if filtered_indices.is_empty() {
            ui.label(
                egui::RichText::new(if app.events.is_empty() {
                    t(
                        lang,
                        "Henüz olay kaydedilmedi.",
                        "No telemetry events recorded yet.",
                    )
                } else {
                    t(
                        lang,
                        "Filtreyle eşleşen olay bulunamadı.",
                        "No telemetry events match current filter.",
                    )
                })
                .color(pal.muted),
            );
            return;
        }
        egui::ScrollArea::vertical()
            .id_salt("timeline_rows")
            .max_height(420.0)
            .show_rows(ui, 22.0, filtered_indices.len(), |ui, row_range| {
                for pos in row_range {
                    let idx = filtered_indices[pos];
                    let ev = &app.events[idx];
                    let is_sel = app.selected_event == Some(idx);
                    let row_fill = if is_sel {
                        pal.active
                    } else {
                        egui::Color32::TRANSPARENT
                    };
                    let (orig_label, orig_col) = origin_badge(ev.origin, pal);
                    let resp = egui::Frame::new()
                        .fill(row_fill)
                        .corner_radius(2.0)
                        .inner_margin(egui::Margin::symmetric(4, 2))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(&ev.timestamp)
                                        .monospace()
                                        .size(11.0)
                                        .color(pal.muted),
                                );
                                ui.label(
                                    egui::RichText::new(orig_label)
                                        .monospace()
                                        .size(11.0)
                                        .color(orig_col),
                                );
                                ui.label(
                                    egui::RichText::new(format!("[{}]", ev.kind.as_str()))
                                        .monospace()
                                        .size(11.0)
                                        .color(kind_color(ev.kind, pal)),
                                );
                                ui.label(
                                    egui::RichText::new(&ev.detail)
                                        .monospace()
                                        .size(12.0)
                                        .color(pal.text),
                                );
                            });
                        })
                        .response
                        .interact(egui::Sense::click());
                    if resp.clicked() {
                        app.selected_event = Some(idx);
                    }
                }
            });
    });

    if let Some(idx) = app.selected_event
        && let Some(ev) = app.events.get(idx).cloned()
    {
        ui.add_space(8.0);
        card_frame(pal).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.strong(t(lang, "Seçili Olay Ayrıntısı", "Selected Event Details"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .button(t(lang, "Detayı Kopyala", "Copy Detail"))
                        .clicked()
                    {
                        ui.ctx().copy_text(ev.detail.clone());
                        app.status_toast = Some(
                            t(
                                lang,
                                "Olay detayı panoya kopyalandı.",
                                "Event detail copied to clipboard.",
                            )
                            .to_string(),
                        );
                    }
                });
            });
            ui.add_space(4.0);
            ui.monospace(format!("{}  : {}", t(lang, "Zaman", "Time"), ev.timestamp));
            ui.monospace(format!(
                "{}    : {}",
                t(lang, "Tür", "Kind"),
                ev.kind.as_str()
            ));
            ui.monospace(format!("{} : {:?}", t(lang, "Kaynak", "Origin"), ev.origin));
            if let Some(pid) = ev.pid {
                ui.monospace(format!("PID    : {pid} (PPID: {:?})", ev.ppid));
            }
            if let Some(guid) = &ev.process_guid {
                ui.monospace(format!("GUID   : {guid}"));
            }
            if let Some(pguid) = &ev.parent_process_guid {
                ui.monospace(format!("Parent : {pguid}"));
            }
            ui.monospace(format!("{}  : {}", t(lang, "Detay", "Detail"), ev.detail));
        });
    }
}
