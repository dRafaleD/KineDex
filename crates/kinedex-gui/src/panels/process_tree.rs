use crate::app::{KineDexApp, NavPanel};
use crate::i18n::t;
use crate::widgets::{card_frame, pill_badge};
use eframe::egui;
use kinedex_protocol::{EventKind, TelemetryEvent};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Default)]
struct KindCounters {
    proc: usize,
    file: usize,
    reg: usize,
    net: usize,
    dns: usize,
}

#[derive(Debug, Clone)]
struct ProcessNode {
    guid: String,
    parent_guid: Option<String>,
    command: String,
    pid: Option<u32>,
    event_count: usize,
    kinds: KindCounters,
}

struct ProcessTreeData {
    roots: Vec<String>,
    children: BTreeMap<String, Vec<String>>,
    nodes: HashMap<String, ProcessNode>,
}

/// Build parent -> children map and list of root GUIDs from telemetry events.
fn build_tree(events: &[TelemetryEvent]) -> ProcessTreeData {
    let mut nodes: HashMap<String, ProcessNode> = HashMap::new();
    let mut event_counts: HashMap<String, usize> = HashMap::new();
    let mut kind_counts: HashMap<String, KindCounters> = HashMap::new();

    for ev in events {
        if let Some(guid) = &ev.process_guid {
            *event_counts.entry(guid.clone()).or_insert(0) += 1;
            let kc = kind_counts.entry(guid.clone()).or_default();
            match ev.kind {
                EventKind::ProcessStart => kc.proc += 1,
                EventKind::FileWrite => kc.file += 1,
                EventKind::RegistryWrite => kc.reg += 1,
                EventKind::NetworkConnection => kc.net += 1,
                EventKind::DnsQuery => kc.dns += 1,
            }
        }
        if ev.is_plain_process_start()
            && let Some(guid) = &ev.process_guid
        {
            nodes.entry(guid.clone()).or_insert_with(|| ProcessNode {
                guid: guid.clone(),
                parent_guid: ev.parent_process_guid.clone(),
                command: ev.detail.clone(),
                pid: ev.pid,
                event_count: 0,
                kinds: KindCounters::default(),
            });
        }
    }

    // Create fallback process nodes only for GUIDs whose actual process-start event was missed.
    for ev in events {
        if let Some(guid) = &ev.process_guid {
            nodes.entry(guid.clone()).or_insert_with(|| ProcessNode {
                guid: guid.clone(),
                parent_guid: ev.parent_process_guid.clone(),
                command: format!("(unrecorded start) {guid}"),
                pid: ev.pid,
                event_count: 0,
                kinds: KindCounters::default(),
            });
        }
    }

    for (guid, node) in &mut nodes {
        node.event_count = *event_counts.get(guid).unwrap_or(&1);
        if let Some(kc) = kind_counts.remove(guid) {
            node.kinds = kc;
        }
    }

    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut roots = Vec::new();
    let mut sorted_guids: Vec<String> = nodes.keys().cloned().collect();
    sorted_guids.sort();

    for guid in sorted_guids {
        let parent = nodes.get(&guid).and_then(|n| n.parent_guid.clone());
        match parent {
            Some(p) if p != guid && nodes.contains_key(&p) => {
                children.entry(p).or_default().push(guid);
            }
            _ => roots.push(guid),
        }
    }

    ProcessTreeData {
        roots,
        children,
        nodes,
    }
}

pub fn render(app: &mut KineDexApp, ui: &mut egui::Ui) {
    let pal = app.palette;
    let lang = app.lang;
    let ProcessTreeData {
        roots,
        children,
        nodes,
    } = build_tree(&app.events);

    card_frame(pal).show(ui, |ui| {
        if nodes.is_empty() {
            ui.label(
                egui::RichText::new(t(
                    lang,
                    "Henüz process-start olayı kaydedilmedi.",
                    "No process-start events recorded yet.",
                ))
                .color(pal.muted),
            );
            return;
        }

        ui.horizontal(|ui| {
            ui.strong(format!(
                "{} ({})",
                t(
                    lang,
                    "Çok Seviyeli Process Ağacı",
                    "Multi-Level Process Tree"
                ),
                nodes.len()
            ));
            ui.label(
                egui::RichText::new(t(
                    lang,
                    "· Bir sürecin olaylarını görmek için Olayları Filtrele'ye tıklayın",
                    "· Click Filter Events to inspect events for a process",
                ))
                .size(11.5)
                .color(pal.muted),
            );
        });
        ui.add_space(6.0);

        let mut visited = HashSet::new();
        let mut jump_to_guid: Option<String> = None;

        for (idx, root) in roots.iter().enumerate() {
            let is_last = idx + 1 == roots.len();
            render_node(
                ui,
                root,
                "",
                is_last,
                true,
                &children,
                &nodes,
                &mut visited,
                &mut jump_to_guid,
                app,
            );
        }

        if let Some(guid) = jump_to_guid {
            app.filter_process_guid = Some(guid);
            app.active_panel = NavPanel::Timeline;
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn render_node(
    ui: &mut egui::Ui,
    guid: &str,
    prefix: &str,
    is_last: bool,
    is_root: bool,
    children: &BTreeMap<String, Vec<String>>,
    nodes: &HashMap<String, ProcessNode>,
    visited: &mut HashSet<String>,
    jump_to_guid: &mut Option<String>,
    app: &KineDexApp,
) {
    if !visited.insert(guid.to_string()) {
        return;
    }
    let Some(node) = nodes.get(guid) else {
        return;
    };
    let pal = app.palette;
    let lang = app.lang;

    let branch = if is_root {
        "● "
    } else if is_last {
        "└─ "
    } else {
        "├─ "
    };
    let line_color = if is_root { pal.accent } else { pal.accent_soft };

    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(format!("{prefix}{branch}"))
                .monospace()
                .color(line_color),
        );
        ui.label(
            egui::RichText::new(&node.command)
                .monospace()
                .color(pal.text),
        );
        if let Some(pid) = node.pid {
            pill_badge(ui, &format!("PID {pid}"), pal.info, pal.line, pal.surface);
        }
        pill_badge(
            ui,
            &format!("{} {}", node.event_count, t(lang, "olay", "events")),
            pal.accent_soft,
            pal.line_hot,
            pal.active,
        );
        for (tag, count, col) in [
            ("P", node.kinds.proc, pal.info),
            ("F", node.kinds.file, pal.warn),
            ("R", node.kinds.reg, pal.warn),
            ("N", node.kinds.net, pal.error),
            ("D", node.kinds.dns, pal.error),
        ] {
            if count > 0 {
                pill_badge(ui, &format!("{tag}:{count}"), col, pal.line, pal.surface);
            }
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .button(t(lang, "Olayları Filtrele ↗", "Filter Events ↗"))
                .clicked()
            {
                *jump_to_guid = Some(node.guid.clone());
            }
            ui.label(
                egui::RichText::new(format!("[{}]", &node.guid[..node.guid.len().min(8)]))
                    .monospace()
                    .size(11.0)
                    .color(pal.muted),
            );
        });
    });

    if let Some(kids) = children.get(guid) {
        let next_prefix = if is_root {
            "  ".to_string()
        } else if is_last {
            format!("{prefix}   ")
        } else {
            format!("{prefix}│  ")
        };
        for (idx, child) in kids.iter().enumerate() {
            let child_last = idx + 1 == kids.len();
            render_node(
                ui,
                child,
                &next_prefix,
                child_last,
                false,
                children,
                nodes,
                visited,
                jump_to_guid,
                app,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kinedex_protocol::TelemetrySource;

    #[test]
    fn builds_multi_level_tree_with_orphan_fallback() {
        let mut root = TelemetryEvent::new_now(
            EventKind::ProcessStart,
            "sample.exe",
            TelemetrySource::Simulator,
        );
        root.process_guid = Some("g-root".into());
        root.parent_process_guid = Some("g-missing-explorer".into());

        let mut child = TelemetryEvent::new_now(
            EventKind::ProcessStart,
            "powershell.exe",
            TelemetrySource::Simulator,
        );
        child.process_guid = Some("g-child".into());
        child.parent_process_guid = Some("g-root".into());

        let mut grandchild = TelemetryEvent::new_now(
            EventKind::ProcessStart,
            "whoami.exe",
            TelemetrySource::Simulator,
        );
        grandchild.process_guid = Some("g-grand".into());
        grandchild.parent_process_guid = Some("g-child".into());

        let mut write =
            TelemetryEvent::new_now(EventKind::FileWrite, "out.txt", TelemetrySource::Simulator);
        write.process_guid = Some("g-child".into());

        let mut img_load = TelemetryEvent::new_now(
            EventKind::ProcessStart,
            "image-load: C:\\Temp\\evil.dll",
            TelemetrySource::GuestEtw,
        );
        img_load.process_guid = Some("g-root".into());

        let ProcessTreeData {
            roots,
            children,
            nodes,
        } = build_tree(&[img_load, root, child, grandchild, write]);
        assert_eq!(roots, vec!["g-root".to_string()]);
        assert_eq!(nodes.get("g-root").unwrap().command, "sample.exe");
        assert_eq!(
            children.get("g-root").unwrap(),
            &vec!["g-child".to_string()]
        );
        assert_eq!(
            children.get("g-child").unwrap(),
            &vec!["g-grand".to_string()]
        );
        assert_eq!(nodes.get("g-child").unwrap().event_count, 2);
        assert_eq!(nodes.get("g-child").unwrap().kinds.proc, 1);
        assert_eq!(nodes.get("g-child").unwrap().kinds.file, 1);
        assert_eq!(nodes.get("g-child").unwrap().kinds.reg, 0);
    }
}
