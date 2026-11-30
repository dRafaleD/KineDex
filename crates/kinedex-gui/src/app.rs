use crate::config::AppConfig;
use crate::i18n::{Lang, stage_label, t};
use crate::panels;
use crate::theme::{Palette, Theme};
use crate::widgets::{card_frame, load_bmp_texture, pill_badge};
use eframe::egui;
use kinedex_analyzer::rules::{RuleDefinition, load_rules};
use kinedex_analyzer::{
    AnalysisReport, PeMetadata, Severity, StaticIndicators, StaticTriageSummary, reevaluate_report,
    render_all_soc_artifacts, render_html_report, triage_sample,
};
use kinedex_ecosystem::{
    AsphDexStaticSummary, BansheeSummary, EcosystemTools, VespDexBehaviorSummary, VespDexCaptureV1,
    discover_ecosystem_tools, finalize_banshee_summary, generate_vespdex_behavior_report,
    inspect_vespdex_behavior_summary, parse_asphdex_static_summary, parse_banshee_summary,
    run_asphdex_static_with_behavior, run_banshee_behavior,
};
use kinedex_network::{NetworkMode, SinkholeConfig};
use kinedex_orchestrator::{
    AnalysisOutcome, AnalysisRequest, AnalysisStage, CancellationHandle, Orchestrator,
    OrchestratorEvent, apply_suite_correlation_with_context, cancellation_pair,
    persist_report_files, replay_capture_file,
};
use kinedex_protocol::{EventKind, ExecutionPolicy, TelemetryEvent, TelemetrySource};
use kinedex_vm::{
    SandboxPreset, VmBackendKind, VmConfig, VmHealth, probe_hypervisors, verify_vm_prerequisites,
};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::runtime::Runtime;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavPanel {
    Intake,
    Dashboard,
    Timeline,
    ProcessTree,
    Findings,
    Iocs,
    PeAndStrings,
    Reports,
    History,
    Settings,
}

impl NavPanel {
    pub fn group_title(self, lang: Lang) -> &'static str {
        match self {
            Self::Intake | Self::Dashboard => t(lang, "Analiz", "Analysis"),
            Self::Timeline | Self::ProcessTree | Self::Findings | Self::Iocs => {
                t(lang, "Dinamik İzleme", "Dynamic Monitor")
            }
            Self::PeAndStrings | Self::Reports => t(lang, "Statik & Rapor", "Static & Report"),
            Self::History | Self::Settings => t(lang, "Çalışma Alanı", "Workspace"),
        }
    }

    pub fn code_and_label(self, lang: Lang) -> (&'static str, &'static str) {
        match self {
            Self::Intake => ("00", t(lang, "Başlangıç", "Intake")),
            Self::Dashboard => ("01", t(lang, "Özet", "Overview")),
            Self::Timeline => ("02", t(lang, "Canlı Olaylar", "Live Events")),
            Self::ProcessTree => ("03", t(lang, "Process Ağacı", "Process Tree")),
            Self::Findings => ("04", t(lang, "Bulgular & MITRE", "Findings & MITRE")),
            Self::Iocs => ("05", t(lang, "Ağ & IOC'ler", "Net & IOCs")),
            Self::PeAndStrings => ("06", t(lang, "PE & Stringler", "PE & Strings")),
            Self::Reports => ("07", t(lang, "Rapor & Ekosistem", "Reports & Ecosystem")),
            Self::History => ("08", t(lang, "Tarama Geçmişi", "Scan History")),
            Self::Settings => ("09", t(lang, "VM & Ayarlar", "VM & Settings")),
        }
    }
}

#[derive(Clone)]
pub struct HistoryEntry {
    pub case_id: String,
    pub sample_sha256: String,
    pub risk_score: u8,
    pub verdict: String,
    pub event_count: usize,
    pub run_dir: PathBuf,
    pub tags: Vec<String>,
    pub imphash: Option<String>,
    pub mitre_ids: Vec<String>,
}

enum ManualSuiteTaskOutput {
    Banshee {
        run_dir: PathBuf,
        beh_path: PathBuf,
        vespdex_summary: Option<VespDexBehaviorSummary>,
        banshee_path: PathBuf,
        summary: BansheeSummary,
    },
    AsphDex {
        run_dir: PathBuf,
        asph_path: PathBuf,
        summary: AsphDexStaticSummary,
    },
}

type ReplayTaskResult = Result<(PathBuf, AnalysisReport, VespDexCaptureV1), String>;

pub struct KineDexApp {
    pub runtime: Arc<Runtime>,
    pub lang: Lang,
    pub theme: Theme,
    pub palette: Palette,
    pub mask_tex: egui::TextureHandle,
    pub header_mask_tex: egui::TextureHandle,
    pub active_panel: NavPanel,
    pub show_guide: bool,
    pub focus_search: bool,

    pub sample_path: Option<PathBuf>,
    pub sample_sha256: Option<String>,
    pub sample_size: Option<usize>,
    pub static_pe: Option<PeMetadata>,
    pub static_indicators: Option<StaticIndicators>,
    pub static_triage: Option<StaticTriageSummary>,
    pub string_filter: String,
    _demo_tempfile: Option<tempfile::NamedTempFile>,

    pub backend: VmBackendKind,
    pub vm_name: String,
    pub snapshot_name: String,
    pub qemu_disk_image: String,
    pub qemu_qmp_addr: String,
    pub qemu_ephemeral_overlay: bool,
    pub agent_listen_addr: String,
    pub sinkhole_ip: String,
    pub timeout_secs: u64,
    pub smart_idle_secs: u64,
    pub network_isolated: bool,
    pub capture_screenshots: bool,
    pub active_preset: Option<SandboxPreset>,
    pub vm_preflight: Option<VmHealth>,
    preflight_rx: Option<tokio::sync::oneshot::Receiver<VmHealth>>,
    pub run_vespdex: bool,
    pub run_banshee: bool,
    pub run_asphdex_static: bool,
    pub ecosystem: EcosystemTools,
    pub output_dir: PathBuf,

    pub running: bool,
    pub started_at: Option<Instant>,
    pub stage: Option<AnalysisStage>,
    pub agent_info: Option<String>,
    pub events: Vec<TelemetryEvent>,
    pub selected_event: Option<usize>,
    pub outcome: Option<AnalysisOutcome>,
    pub last_error: Option<String>,
    pub status_toast: Option<String>,

    pub filter_text: String,
    pub filter_kind: Option<EventKind>,
    pub filter_origin: Option<TelemetrySource>,
    pub filter_process_guid: Option<String>,
    pub filter_process_subtree: bool,

    cancel_handle: Option<CancellationHandle>,
    rx: Option<broadcast::Receiver<OrchestratorEvent>>,
    hypervisor_rx: Option<tokio::sync::oneshot::Receiver<(Vec<VmHealth>, EcosystemTools)>>,
    suite_task_rx: Option<tokio::sync::oneshot::Receiver<Result<ManualSuiteTaskOutput, String>>>,
    replay_task_rx: Option<tokio::sync::oneshot::Receiver<ReplayTaskResult>>,
    pub hypervisors: Vec<VmHealth>,
    pub history: Vec<HistoryEntry>,
    pub sample_queue: VecDeque<PathBuf>,
    pub loaded_rules: Vec<RuleDefinition>,
    pub compare_run_a: Option<usize>,
    pub compare_run_b: Option<usize>,
    pub screenshot_textures: Vec<(PathBuf, egui::TextureHandle)>,
    pub lightbox_screenshot_idx: Option<usize>,
    pub artifact_preview: Option<(String, String)>,
    pub findings_severity_filter: Option<Severity>,
    pub findings_tactic_filter: Option<String>,
    pub history_search: String,
    pub history_verdict_filter: u8,
    pub sample_args: String,
    pub show_rule_builder: bool,
    pub new_rule_id: String,
    pub new_rule_title: String,
    pub new_rule_mitre: String,
    pub new_rule_severity: Severity,
    pub new_rule_kind: EventKind,
    pub new_rule_all: String,
    pub new_rule_any: String,
    pub analyst_notes: String,
}

impl KineDexApp {
    pub fn new(
        runtime: Arc<Runtime>,
        theme: Theme,
        ctx: &egui::Context,
        mask_tex: egui::TextureHandle,
        header_mask_tex: egui::TextureHandle,
    ) -> Self {
        let (hv_tx, hv_rx) = tokio::sync::oneshot::channel();
        let ctx_clone = ctx.clone();
        runtime.spawn(async move {
            let probed = probe_hypervisors().await;
            let tools = tokio::task::spawn_blocking(discover_ecosystem_tools)
                .await
                .unwrap_or_default();
            let _ = hv_tx.send((probed, tools));
            ctx_clone.request_repaint();
        });
        let cfg = AppConfig::load();
        let history = scan_run_history(&cfg.output_dir);
        let rules_dir = Path::new("rules");
        let loaded_rules = load_rules(rules_dir.is_dir().then_some(rules_dir));
        Self {
            runtime,
            lang: cfg.lang,
            theme,
            palette: theme.palette(),
            mask_tex,
            header_mask_tex,
            active_panel: NavPanel::Intake,
            show_guide: false,
            focus_search: false,
            sample_path: None,
            sample_sha256: None,
            sample_size: None,
            static_pe: None,
            static_indicators: None,
            static_triage: None,
            string_filter: String::new(),
            _demo_tempfile: None,
            backend: cfg.backend,
            vm_name: cfg.vm_name,
            snapshot_name: cfg.snapshot_name,
            qemu_disk_image: cfg.qemu_disk_image,
            qemu_qmp_addr: cfg.qemu_qmp_addr,
            qemu_ephemeral_overlay: cfg.qemu_ephemeral_overlay,
            agent_listen_addr: cfg.agent_listen_addr,
            sinkhole_ip: cfg.sinkhole_ip,
            timeout_secs: cfg.timeout_secs,
            smart_idle_secs: cfg.smart_idle_secs,
            network_isolated: cfg.network_isolated,
            capture_screenshots: cfg.capture_screenshots,
            active_preset: None,
            vm_preflight: None,
            preflight_rx: None,
            run_vespdex: cfg.run_vespdex,
            run_banshee: cfg.run_banshee,
            run_asphdex_static: cfg.run_asphdex_static,
            ecosystem: EcosystemTools::default(),
            output_dir: cfg.output_dir,
            running: false,
            started_at: None,
            stage: None,
            agent_info: None,
            events: Vec::new(),
            selected_event: None,
            outcome: None,
            last_error: None,
            status_toast: None,
            filter_text: String::new(),
            filter_kind: None,
            filter_origin: None,
            filter_process_guid: None,
            filter_process_subtree: false,
            cancel_handle: None,
            rx: None,
            hypervisor_rx: Some(hv_rx),
            suite_task_rx: None,
            replay_task_rx: None,
            hypervisors: Vec::new(),
            history,
            sample_queue: VecDeque::new(),
            loaded_rules,
            compare_run_a: None,
            compare_run_b: None,
            screenshot_textures: Vec::new(),
            lightbox_screenshot_idx: None,
            artifact_preview: None,
            findings_severity_filter: None,
            findings_tactic_filter: None,
            history_search: String::new(),
            history_verdict_filter: 0,
            sample_args: String::new(),
            show_rule_builder: false,
            new_rule_id: "KDX-CUSTOM-001".to_string(),
            new_rule_title: String::new(),
            new_rule_mitre: "T1059 (Command and Scripting Interpreter)".to_string(),
            new_rule_severity: Severity::High,
            new_rule_kind: EventKind::ProcessStart,
            new_rule_all: String::new(),
            new_rule_any: String::new(),
            analyst_notes: String::new(),
        }
    }

    pub fn sync_screenshot_textures(&mut self, ctx: &egui::Context) {
        let Some(outcome) = &self.outcome else {
            self.screenshot_textures.clear();
            return;
        };
        let same = self.screenshot_textures.len() == outcome.screenshots.len()
            && self
                .screenshot_textures
                .iter()
                .zip(outcome.screenshots.iter())
                .all(|((p, _), target)| p == target);
        if same {
            return;
        }
        self.screenshot_textures.clear();
        for (idx, path) in outcome.screenshots.iter().enumerate() {
            let tex_id = format!("kinedex-screen-{idx}-{}", path.display());
            if let Some(tex) = load_bmp_texture(ctx, path, &tex_id) {
                self.screenshot_textures.push((path.clone(), tex));
            }
        }
    }

    pub fn reload_rules(&mut self) {
        let rules_dir = Path::new("rules");
        self.loaded_rules = load_rules(rules_dir.is_dir().then_some(rules_dir));
        self.status_toast = Some(format!(
            "{}: {}",
            t(
                self.lang,
                "MITRE kuralları yenilendi",
                "MITRE rules reloaded"
            ),
            self.loaded_rules.len()
        ));
    }

    pub fn reevaluate_loaded_rules(&mut self) {
        self.reload_rules();
        let Some(outcome) = &mut self.outcome else {
            return;
        };
        let updated = reevaluate_report(&outcome.report, &self.events);
        outcome.report = updated;
        if let Ok(json) = serde_json::to_string_pretty(&outcome.report) {
            let _ = std::fs::write(&outcome.report_json_path, format!("{json}\n"));
        }
        let html = render_html_report(&outcome.report, &self.events);
        let _ = std::fs::write(&outcome.html_report_path, html);
        let findings_cnt = outcome.report.findings.len();
        let score = outcome.report.risk_score;
        self.history = scan_run_history(&self.output_dir);
        self.status_toast = Some(format!(
            "{}: {} {} ({}/100)",
            t(
                self.lang,
                "Aktif olaylarda kurallar yeniden değerlendirildi",
                "Re-evaluated rules on active events"
            ),
            findings_cnt,
            t(self.lang, "bulgu", "findings"),
            score
        ));
    }

    pub fn export_all_soc_artifacts(&mut self) {
        let Some(outcome) = &self.outcome else {
            return;
        };
        let run_dir = outcome.html_report_path.parent().map_or_else(
            || self.output_dir.join(&outcome.case_id),
            std::path::Path::to_path_buf,
        );
        let artifacts = render_all_soc_artifacts(&outcome.report);
        if let Err(err) = std::fs::create_dir_all(&run_dir) {
            self.last_error = Some(err.to_string());
            return;
        }
        for (name, body) in artifacts {
            if let Err(err) = std::fs::write(run_dir.join(name), body) {
                self.last_error = Some(err.to_string());
                return;
            }
        }
        self.status_toast = Some(format!(
            "{}: {}",
            t(
                self.lang,
                "Tüm SOC paketi (10 dosya) kaydedildi",
                "Saved full SOC bundle (10 files)"
            ),
            run_dir.display()
        ));
    }

    pub fn save_config(&self) {
        AppConfig {
            lang: self.lang,
            backend: self.backend,
            vm_name: self.vm_name.clone(),
            snapshot_name: self.snapshot_name.clone(),
            timeout_secs: self.timeout_secs,
            smart_idle_secs: self.smart_idle_secs,
            network_isolated: self.network_isolated,
            capture_screenshots: self.capture_screenshots,
            run_vespdex: self.run_vespdex,
            run_banshee: self.run_banshee,
            run_asphdex_static: self.run_asphdex_static,
            output_dir: self.output_dir.clone(),
            qemu_disk_image: self.qemu_disk_image.clone(),
            qemu_qmp_addr: self.qemu_qmp_addr.clone(),
            qemu_ephemeral_overlay: self.qemu_ephemeral_overlay,
            agent_listen_addr: self.agent_listen_addr.clone(),
            sinkhole_ip: self.sinkhole_ip.clone(),
        }
        .save();
    }

    pub fn build_vm_config(&self) -> VmConfig {
        let opt = |raw: &str| {
            let trimmed = raw.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        };
        VmConfig {
            vm_name: self.vm_name.clone(),
            snapshot_name: self.snapshot_name.clone(),
            qemu_disk_image: opt(&self.qemu_disk_image),
            qemu_qmp_addr: opt(&self.qemu_qmp_addr),
            qemu_ephemeral_overlay: self.qemu_ephemeral_overlay,
            ..Default::default()
        }
    }

    pub fn apply_preset(&mut self, preset: SandboxPreset) {
        self.active_preset = Some(preset);
        self.timeout_secs = preset.timeout_secs();
        self.network_isolated = preset.network_isolated();
        self.capture_screenshots = preset.capture_screenshots();
        self.save_config();
        let label = match self.lang {
            Lang::Tr => preset.label_tr(),
            Lang::En => preset.label_en(),
        };
        self.status_toast = Some(format!(
            "{}: {label}",
            t(
                self.lang,
                "Analiz profili uygulandı",
                "Analysis preset applied"
            )
        ));
    }

    pub fn run_vm_preflight(&mut self, ctx: &egui::Context) {
        let kind = self.backend;
        let cfg = self.build_vm_config();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.preflight_rx = Some(rx);
        let ctx_clone = ctx.clone();
        self.runtime.spawn(async move {
            let health = verify_vm_prerequisites(kind, &cfg).await;
            let _ = tx.send(health);
            ctx_clone.request_repaint();
        });
    }

    pub fn enqueue_files(&mut self, paths: Vec<PathBuf>, ctx: &egui::Context) {
        for p in paths {
            self.sample_queue.push_back(p);
        }
        if !self.running
            && let Some(next) = self.sample_queue.pop_front()
        {
            self.set_sample(next);
            if self.last_error.is_none() {
                self.start_analysis(ctx);
            }
        }
    }

    pub fn set_sample(&mut self, path: PathBuf) {
        self.last_error = None;
        self.status_toast = None;
        match std::fs::read(&path) {
            Ok(bytes) => {
                let sample_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("sample.bin");
                let triage = triage_sample(sample_name, &bytes);
                self.sample_sha256 = Some(triage.sample_sha256.clone());
                self.sample_size = Some(triage.sample_size_bytes);
                self.static_pe = Some(triage.pe.clone());
                self.static_indicators = Some(triage.indicators.clone());
                self.static_triage = Some(triage);
                self.sample_path = Some(path);
            }
            Err(err) => {
                self.last_error = Some(format!("Dosya okunamadı: {err}"));
            }
        }
    }

    pub fn run_demo_simulation(&mut self, ctx: &egui::Context) {
        let Ok(mut tmp) = tempfile::Builder::new()
            .prefix("kinedex-demo-")
            .suffix(".exe")
            .tempfile()
        else {
            self.last_error = Some("Geçici demo dosyası oluşturulamadı.".to_string());
            return;
        };

        let mut pe = vec![0u8; 512];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
        pe[0x98 + 68..0x98 + 70].copy_from_slice(&2u16.to_le_bytes());
        let sec = 0x98 + 0xf0;
        pe[sec..sec + 5].copy_from_slice(b".text");
        pe[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        let marker = b"VirtualAllocEx\0WriteProcessMemory\0https://tele.kinedex.local/beacon\0";
        pe.extend_from_slice(marker);

        if std::io::Write::write_all(&mut tmp, &pe).is_err() {
            self.last_error = Some("Demo dosyasına yazılamadı.".to_string());
            return;
        }
        let path = tmp.path().to_path_buf();
        self._demo_tempfile = Some(tmp);
        self.backend = VmBackendKind::DryRun;
        self.set_sample(path);
        self.start_analysis(ctx);
    }

    pub fn start_analysis(&mut self, ctx: &egui::Context) {
        let Some(sample_path) = self.sample_path.clone() else {
            self.last_error = Some(
                t(
                    self.lang,
                    "Önce bir örnek dosya seçin.",
                    "Select a sample file first.",
                )
                .to_string(),
            );
            return;
        };

        self.running = true;
        self.started_at = Some(Instant::now());
        self.events.clear();
        self.screenshot_textures.clear();
        self.selected_event = None;
        self.filter_origin = None;
        self.filter_process_guid = None;
        self.outcome = None;
        self.analyst_notes.clear();
        self.last_error = None;
        self.status_toast = None;
        self.agent_info = None;
        self.stage = Some(AnalysisStage::HashingSample);

        let (tx, rx) = broadcast::channel(256);
        let (cancel_handle, cancel_rx) = cancellation_pair();
        self.rx = Some(rx);
        self.cancel_handle = Some(cancel_handle);

        let parsed_listen = self
            .agent_listen_addr
            .trim()
            .parse::<SocketAddr>()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0)));
        let network_mode = if self.network_isolated {
            NetworkMode::HostOnlySinkhole
        } else {
            NetworkMode::Disabled
        };
        let sinkhole_config = self
            .sinkhole_ip
            .trim()
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|ip| !ip.is_unspecified())
            .map(|ip| SinkholeConfig {
                mode: network_mode,
                dns_bind_addr: if ip.is_loopback() {
                    SocketAddr::from((ip, 0))
                } else {
                    SocketAddr::from((ip, 53))
                },
                http_bind_addr: if ip.is_loopback() {
                    SocketAddr::from((ip, 0))
                } else {
                    SocketAddr::from((ip, 80))
                },
                tls_bind_addr: (!ip.is_loopback()).then(|| SocketAddr::from((ip, 443))),
                dot_bind_addr: None,
                udp_quic_bind_addr: (!ip.is_loopback()).then(|| SocketAddr::from((ip, 443))),
                sinkhole_ip: ip,
                pcap_path: None,
            });

        let req = AnalysisRequest {
            sample_path,
            case_id: None,
            backend: self.backend,
            vm_config: self.build_vm_config(),
            network_mode,
            agent_listen_addr: parsed_listen,
            agent_connect_timeout_secs: 30,
            execution_policy: ExecutionPolicy {
                timeout_secs: self.timeout_secs,
                args: self
                    .sample_args
                    .split_whitespace()
                    .map(str::to_string)
                    .collect(),
                capture_screenshots: self.capture_screenshots,
                collect_artifacts: self
                    .active_preset
                    .is_none_or(SandboxPreset::collect_artifacts),
            },
            output_dir: self.output_dir.clone(),
            sinkhole_config,
            smart_idle_secs: (self.smart_idle_secs > 0).then_some(self.smart_idle_secs),
            run_vespdex: self.run_vespdex && self.ecosystem.vespdex.is_some(),
            run_banshee: self.run_banshee && self.ecosystem.banshee.is_some(),
            run_asphdex_static: self.run_asphdex_static && self.ecosystem.asphdex_cli.is_some(),
        };

        let ctx_clone = ctx.clone();
        self.runtime.spawn(async move {
            let _ = Orchestrator::run_cancellable(req, Some(tx), Some(cancel_rx)).await;
            ctx_clone.request_repaint();
        });
    }

    pub fn cancel_analysis(&mut self) {
        if let Some(handle) = &self.cancel_handle {
            handle.cancel();
            self.status_toast = Some(
                t(
                    self.lang,
                    "İptal isteği gönderildi; VM kapatılıyor ve snapshot geri yükleniyor...",
                    "Cancellation requested; stopping VM and restoring clean snapshot...",
                )
                .to_string(),
            );
        }
    }

    pub fn pick_and_analyze(&mut self, ctx: &egui::Context) {
        if let Some(path) = rfd::FileDialog::new().pick_file() {
            self.set_sample(path);
            self.start_analysis(ctx);
        }
    }

    pub fn load_history_run(&mut self, run_dir: &Path) {
        let report_path = run_dir.join("kinedex-report.json");
        let capture_path = run_dir.join("capture.json");
        let Ok(rep_raw) = std::fs::read_to_string(&report_path) else {
            self.last_error = Some(format!("Rapor okunamadı: {}", report_path.display()));
            return;
        };
        let Ok(cap_raw) = std::fs::read_to_string(&capture_path) else {
            self.last_error = Some(format!("Capture okunamadı: {}", capture_path.display()));
            return;
        };
        let Ok(report) = serde_json::from_str::<AnalysisReport>(&rep_raw) else {
            self.last_error = Some("kinedex-report.json ayrıştırılamadı.".to_string());
            return;
        };
        let Ok(capture) = serde_json::from_str::<VespDexCaptureV1>(&cap_raw) else {
            self.last_error = Some("capture.json ayrıştırılamadı.".to_string());
            return;
        };

        self.events = capture
            .events
            .iter()
            .map(|e| TelemetryEvent {
                timestamp: e.timestamp.clone(),
                kind: e.kind,
                detail: e.detail.clone(),
                process_guid: e.process_guid.clone(),
                parent_process_guid: e.parent_process_guid.clone(),
                pid: None,
                ppid: None,
                origin: TelemetrySource::GuestAgent,
            })
            .collect();
        self.selected_event = None;
        self.filter_origin = None;
        self.filter_process_guid = None;
        self.sample_sha256 = Some(report.sample_sha256.clone());
        self.sample_size = Some(report.sample_size_bytes);
        self.static_pe = report.static_pe.clone();
        self.static_indicators = None;
        self.static_triage = None;
        self.sample_path = None;
        let beh_path = run_dir.join("behavior.json");
        let vespdex_summary = beh_path
            .is_file()
            .then(|| inspect_vespdex_behavior_summary(&beh_path).ok())
            .flatten();
        let banshee_path = run_dir.join("banshee-iocs.json");
        let mut banshee_summary = std::fs::read_to_string(&banshee_path)
            .ok()
            .and_then(|s| parse_banshee_summary(&s).ok());
        if let Some(summary) = &mut banshee_summary {
            finalize_banshee_summary(summary, &report.sample_sha256, self.events.len());
        }
        let asph_path = run_dir.join("asphdex-static.json");
        let asphdex_summary = std::fs::read_to_string(&asph_path)
            .ok()
            .and_then(|s| parse_asphdex_static_summary(&s).ok());
        let mut screenshots: Vec<PathBuf> = std::fs::read_dir(run_dir.join("screenshots"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("bmp"))
            })
            .collect();
        screenshots.sort();

        self.screenshot_textures.clear();
        self.lightbox_screenshot_idx = None;
        self.findings_severity_filter = None;
        self.findings_tactic_filter = None;
        self.analyst_notes =
            std::fs::read_to_string(run_dir.join("analyst-notes.md")).unwrap_or_default();
        self.outcome = Some(AnalysisOutcome {
            case_id: report.case_id.clone(),
            sample_sha256: report.sample_sha256.clone(),
            sample_size_bytes: report.sample_size_bytes,
            event_count: self.events.len(),
            capture_path,
            html_report_path: run_dir.join("report.html"),
            report_json_path: report_path,
            vespdex_behavior_path: beh_path.is_file().then_some(beh_path),
            vespdex_summary,
            banshee_iocs_path: banshee_path.is_file().then_some(banshee_path),
            banshee_summary,
            asphdex_static_path: asph_path.is_file().then_some(asph_path),
            asphdex_summary,
            pcap_path: run_dir
                .join("network.pcap")
                .is_file()
                .then(|| run_dir.join("network.pcap")),
            screenshots,
            quarantined_artifacts: report.quarantined_artifacts.clone(),
            console_log_path: run_dir
                .join("console-output.log")
                .is_file()
                .then(|| run_dir.join("console-output.log")),
            capture,
            report,
            timed_out: false,
            exit_code: None,
        });
        self.active_panel = NavPanel::Dashboard;
        self.status_toast = Some(
            t(
                self.lang,
                "Geçmiş analiz kaydı yüklendi.",
                "Loaded archived analysis run.",
            )
            .to_string(),
        );
    }

    pub fn export_visible_csv(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("CSV", &["csv"])
            .set_file_name("kinedex-events.csv")
            .save_file()
        else {
            return;
        };
        let query = self.filter_text.to_ascii_lowercase();
        let mut csv = String::from("timestamp,kind,detail,processGuid,parentProcessGuid\n");
        for ev in &self.events {
            if let Some(kind) = self.filter_kind
                && ev.kind != kind
            {
                continue;
            }
            if let Some(origin) = self.filter_origin
                && ev.origin != origin
            {
                continue;
            }
            if let Some(pguid) = &self.filter_process_guid
                && ev.process_guid.as_deref() != Some(pguid.as_str())
            {
                continue;
            }
            if !query.is_empty() && !ev.detail.to_ascii_lowercase().contains(&query) {
                continue;
            }
            csv.push_str(&format!(
                "{},{},{},{},{}\n",
                csv_escape(&ev.timestamp),
                csv_escape(ev.kind.as_str()),
                csv_escape(&ev.detail),
                csv_escape(ev.process_guid.as_deref().unwrap_or("")),
                csv_escape(ev.parent_process_guid.as_deref().unwrap_or("")),
            ));
        }
        match std::fs::write(&path, csv) {
            Ok(()) => {
                self.status_toast = Some(format!(
                    "{}: {}",
                    t(self.lang, "CSV kaydedildi", "CSV saved"),
                    path.display()
                ));
            }
            Err(err) => {
                self.last_error = Some(format!("CSV error: {err}"));
            }
        }
    }

    pub fn is_suite_task_running(&self) -> bool {
        self.suite_task_rx.is_some()
    }

    pub fn is_replay_running(&self) -> bool {
        self.replay_task_rx.is_some()
    }

    pub fn replay_capture_file_async(&mut self, path: PathBuf, ctx: &egui::Context) {
        if self.replay_task_rx.is_some() || self.running {
            return;
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.replay_task_rx = Some(rx);
        self.last_error = None;
        self.status_toast = Some(
            t(
                self.lang,
                "capture.json VM-siz yeniden analiz ediliyor...",
                "Replaying capture.json without starting a VM...",
            )
            .to_string(),
        );
        let ctx_clone = ctx.clone();
        self.runtime.spawn(async move {
            let res = tokio::task::spawn_blocking(move || -> ReplayTaskResult {
                let raw = std::fs::read_to_string(&path)
                    .map_err(|e| format!("capture.json okunamadı: {e}"))?;
                let capture: VespDexCaptureV1 = serde_json::from_str(&raw)
                    .map_err(|e| format!("capture.json geçersiz: {e}"))?;
                let report = replay_capture_file(&path, None, None)
                    .map_err(|e| format!("Replay hatası: {e}"))?;
                Ok((path, report, capture))
            })
            .await
            .map_err(|e| format!("Task join error: {e}"))
            .and_then(|inner| inner);
            let _ = tx.send(res);
            ctx_clone.request_repaint();
        });
    }

    fn apply_replay_result(
        &mut self,
        capture_path: PathBuf,
        report: AnalysisReport,
        capture: VespDexCaptureV1,
    ) {
        let run_dir = capture_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.output_dir.join(&report.case_id));
        self.events = capture
            .events
            .iter()
            .map(|e| TelemetryEvent {
                timestamp: e.timestamp.clone(),
                kind: e.kind,
                detail: e.detail.clone(),
                process_guid: e.process_guid.clone(),
                parent_process_guid: e.parent_process_guid.clone(),
                pid: None,
                ppid: None,
                origin: TelemetrySource::GuestAgent,
            })
            .collect();
        self.selected_event = None;
        self.filter_origin = None;
        self.filter_process_guid = None;
        self.sample_sha256 = Some(report.sample_sha256.clone());
        self.sample_size = Some(report.sample_size_bytes);
        self.static_pe = report.static_pe.clone();
        self.static_indicators = None;
        self.static_triage = None;
        self.sample_path = None;
        self.screenshot_textures.clear();
        self.lightbox_screenshot_idx = None;
        self.findings_severity_filter = None;
        self.findings_tactic_filter = None;
        self.analyst_notes = String::new();
        let score = report.risk_score;
        let case_id = report.case_id.clone();
        self.outcome = Some(AnalysisOutcome {
            case_id: case_id.clone(),
            sample_sha256: report.sample_sha256.clone(),
            sample_size_bytes: report.sample_size_bytes,
            event_count: self.events.len(),
            capture_path,
            html_report_path: run_dir.join("report.html"),
            report_json_path: run_dir.join("kinedex-report.json"),
            vespdex_behavior_path: None,
            vespdex_summary: None,
            banshee_iocs_path: None,
            banshee_summary: None,
            asphdex_static_path: None,
            asphdex_summary: None,
            pcap_path: None,
            screenshots: Vec::new(),
            quarantined_artifacts: report.quarantined_artifacts.clone(),
            console_log_path: None,
            capture,
            report,
            timed_out: false,
            exit_code: None,
        });
        self.active_panel = NavPanel::Dashboard;
        self.status_toast = Some(format!(
            "{}: {case_id} ({score}/100)",
            t(
                self.lang,
                "VM-siz capture.json replay tamamlandı",
                "Offline capture.json replay completed"
            )
        ));
    }

    pub fn active_lnk(&self) -> Option<&kinedex_analyzer::LnkMetadata> {
        self.outcome
            .as_ref()
            .and_then(|o| o.report.static_lnk.as_ref())
            .or_else(|| self.static_triage.as_ref().and_then(|t| t.lnk.as_ref()))
    }

    pub fn trigger_banshee_extraction(&mut self, ctx: &egui::Context) {
        if self.suite_task_rx.is_some() {
            return;
        }
        let Some(outcome) = &self.outcome else {
            return;
        };
        let capture_path = outcome.capture_path.clone();
        let Some(run_dir) = capture_path.parent().map(Path::to_path_buf) else {
            return;
        };
        let beh_path = run_dir.join("behavior.json");
        let banshee_path = run_dir.join("banshee-iocs.json");
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.suite_task_rx = Some(rx);
        self.last_error = None;
        self.status_toast = Some(
            t(
                self.lang,
                "Banshee IOC çıkarımı arka planda çalışıyor...",
                "Running Banshee IOC extraction in background...",
            )
            .to_string(),
        );
        let ctx_clone = ctx.clone();
        self.runtime.spawn(async move {
            let res =
                tokio::task::spawn_blocking(move || -> Result<ManualSuiteTaskOutput, String> {
                    if !beh_path.is_file() {
                        generate_vespdex_behavior_report(&capture_path, &beh_path)
                            .map_err(|e| format!("VespDex: {e}"))?;
                    }
                    let vespdex_summary = inspect_vespdex_behavior_summary(&beh_path).ok();
                    let summary = run_banshee_behavior(&beh_path, &banshee_path)
                        .map_err(|e| format!("Banshee: {e}"))?;
                    Ok(ManualSuiteTaskOutput::Banshee {
                        run_dir,
                        beh_path,
                        vespdex_summary,
                        banshee_path,
                        summary,
                    })
                })
                .await
                .map_err(|e| format!("Task join error: {e}"))
                .and_then(|inner| inner);
            let _ = tx.send(res);
            ctx_clone.request_repaint();
        });
    }

    pub fn trigger_asphdex_static(&mut self, ctx: &egui::Context) {
        if self.suite_task_rx.is_some() {
            return;
        }
        let (Some(outcome), Some(sample)) = (&self.outcome, &self.sample_path) else {
            return;
        };
        let Some(run_dir) = outcome.capture_path.parent().map(Path::to_path_buf) else {
            return;
        };
        let sample_path = sample.clone();
        let asph_path = run_dir.join("asphdex-static.json");
        let beh_path = run_dir.join("behavior.json");
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.suite_task_rx = Some(rx);
        self.last_error = None;
        self.status_toast = Some(
            t(
                self.lang,
                "AsphDex statik tarama arka planda çalışıyor...",
                "Running AsphDex static scan in background...",
            )
            .to_string(),
        );
        let ctx_clone = ctx.clone();
        self.runtime.spawn(async move {
            let res =
                tokio::task::spawn_blocking(move || -> Result<ManualSuiteTaskOutput, String> {
                    let beh_opt = beh_path.is_file().then_some(beh_path.as_path());
                    let summary =
                        run_asphdex_static_with_behavior(&sample_path, &asph_path, beh_opt)
                            .map_err(|e| format!("AsphDex: {e}"))?;
                    Ok(ManualSuiteTaskOutput::AsphDex {
                        run_dir,
                        asph_path,
                        summary,
                    })
                })
                .await
                .map_err(|e| format!("Task join error: {e}"))
                .and_then(|inner| inner);
            let _ = tx.send(res);
            ctx_clone.request_repaint();
        });
    }

    fn handle_suite_task_output(&mut self, output: ManualSuiteTaskOutput) {
        let lang = self.lang;
        let Some(outcome) = &mut self.outcome else {
            return;
        };
        let (expected_run_dir, toast) = match output {
            ManualSuiteTaskOutput::Banshee {
                run_dir,
                beh_path,
                vespdex_summary,
                banshee_path,
                summary,
            } => {
                let count = summary.iocs.len();
                if outcome.capture_path.parent() == Some(run_dir.as_path()) {
                    outcome.vespdex_behavior_path = Some(beh_path);
                    outcome.vespdex_summary = vespdex_summary;
                    outcome.banshee_iocs_path = Some(banshee_path);
                    outcome.banshee_summary = Some(summary);
                }
                (
                    run_dir,
                    format!(
                        "{}: {count}",
                        t(lang, "Banshee IOC'ler çıkarıldı", "Extracted Banshee IOCs")
                    ),
                )
            }
            ManualSuiteTaskOutput::AsphDex {
                run_dir,
                asph_path,
                summary,
            } => {
                let msg = format!(
                    "{}: {}",
                    t(
                        lang,
                        "AsphDex statik tarama tamamlandı",
                        "AsphDex static scan completed"
                    ),
                    summary.verdict.as_deref().unwrap_or("ok")
                );
                if outcome.capture_path.parent() == Some(run_dir.as_path()) {
                    outcome.asphdex_static_path = Some(asph_path);
                    outcome.asphdex_summary = Some(summary);
                }
                (run_dir, msg)
            }
        };

        if outcome.capture_path.parent() == Some(expected_run_dir.as_path())
            && apply_suite_correlation_with_context(
                &mut outcome.report,
                &outcome.sample_sha256,
                outcome.vespdex_summary.as_ref(),
                outcome.banshee_summary.as_ref(),
                self.ecosystem.banshee_supports_behavior,
                outcome.asphdex_summary.as_ref(),
            )
            && let Err(err) = persist_report_files(
                &outcome.report,
                &self.events,
                &outcome.report_json_path,
                &outcome.html_report_path,
            )
        {
            self.last_error = Some(err.to_string());
            return;
        }
        self.status_toast = Some(toast);
    }

    fn poll_events(&mut self, ctx: &egui::Context) {
        if let Some(hv_rx) = &mut self.hypervisor_rx {
            match hv_rx.try_recv() {
                Ok((probed, tools)) => {
                    self.hypervisors = probed;
                    self.ecosystem = tools;
                    self.hypervisor_rx = None;
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    self.hypervisor_rx = None;
                }
            }
        }
        if let Some(pf_rx) = &mut self.preflight_rx {
            match pf_rx.try_recv() {
                Ok(health) => {
                    self.vm_preflight = Some(health);
                    self.preflight_rx = None;
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    self.preflight_rx = None;
                }
            }
        }
        if let Some(st_rx) = &mut self.suite_task_rx {
            match st_rx.try_recv() {
                Ok(Ok(output)) => {
                    self.suite_task_rx = None;
                    self.handle_suite_task_output(output);
                }
                Ok(Err(err)) => {
                    self.suite_task_rx = None;
                    self.last_error = Some(err);
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    self.suite_task_rx = None;
                }
            }
        }
        if let Some(rp_rx) = &mut self.replay_task_rx {
            match rp_rx.try_recv() {
                Ok(Ok((path, report, capture))) => {
                    self.replay_task_rx = None;
                    self.apply_replay_result(path, report, capture);
                }
                Ok(Err(err)) => {
                    self.replay_task_rx = None;
                    self.last_error = Some(err);
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    self.replay_task_rx = None;
                }
            }
        }
        let Some(rx) = &mut self.rx else {
            if self.suite_task_rx.is_some()
                || self.replay_task_rx.is_some()
                || self.hypervisor_rx.is_some()
                || self.preflight_rx.is_some()
            {
                ctx.request_repaint_after(std::time::Duration::from_millis(80));
            }
            return;
        };
        let mut received_any = false;
        let mut advance_queue = false;
        let mut sync_screens = false;
        loop {
            match rx.try_recv() {
                Ok(ev) => {
                    received_any = true;
                    match ev {
                        OrchestratorEvent::StageChanged(stage) => self.stage = Some(stage),
                        OrchestratorEvent::SampleHashed {
                            sha256,
                            size_bytes,
                            static_pe,
                            ..
                        } => {
                            self.sample_sha256 = Some(sha256);
                            self.sample_size = Some(size_bytes);
                            self.static_pe = Some(*static_pe);
                        }
                        OrchestratorEvent::AgentConnected { hostname, os_arch } => {
                            self.agent_info = Some(format!("{hostname} ({os_arch})"));
                        }
                        OrchestratorEvent::TelemetryReceived(t) => {
                            self.events.push(t);
                        }
                        OrchestratorEvent::Completed(outcome) => {
                            let notes_path = outcome
                                .html_report_path
                                .parent()
                                .map(|d| d.join("analyst-notes.md"));
                            self.analyst_notes = notes_path
                                .and_then(|p| std::fs::read_to_string(p).ok())
                                .unwrap_or_default();
                            self.outcome = Some(*outcome);
                            self.running = false;
                            self.cancel_handle = None;
                            self.active_panel = NavPanel::Dashboard;
                            self.history = scan_run_history(&self.output_dir);
                            self.compare_run_a = None;
                            self.compare_run_b = None;
                            advance_queue = true;
                            sync_screens = true;
                        }
                        OrchestratorEvent::Cancelled => {
                            self.running = false;
                            self.cancel_handle = None;
                            self.sample_queue.clear();
                            advance_queue = false;
                            self.status_toast = Some(
                                t(
                                    self.lang,
                                    "Analiz kullanıcı tarafından iptal edildi; VM temizlendi.",
                                    "Analysis cancelled by user; VM reverted cleanly.",
                                )
                                .to_string(),
                            );
                        }
                        OrchestratorEvent::Failed(err) => {
                            self.last_error = Some(err);
                            self.running = false;
                            self.cancel_handle = None;
                            advance_queue = true;
                        }
                    }
                }
                Err(broadcast::error::TryRecvError::Empty) => break,
                Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                Err(broadcast::error::TryRecvError::Closed) => {
                    self.running = false;
                    self.cancel_handle = None;
                    break;
                }
            }
        }
        if sync_screens {
            self.sync_screenshot_textures(ctx);
        }
        if advance_queue
            && !self.running
            && let Some(next) = self.sample_queue.pop_front()
        {
            self.set_sample(next);
            if self.last_error.is_none() {
                self.start_analysis(ctx);
            }
        }
        if received_any || self.running || self.suite_task_rx.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }
    }
}

impl eframe::App for KineDexApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_events(ctx);

        if ctx.input(|i| i.key_pressed(egui::Key::F1)) {
            self.show_guide = !self.show_guide;
        }
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::O)) && !self.running {
            self.pick_and_analyze(ctx);
        }
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::F)) {
            self.active_panel = NavPanel::Timeline;
            self.focus_search = true;
        }

        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        let dropped_paths: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if dropped_paths.len() > 1 {
            self.enqueue_files(dropped_paths, ctx);
        } else if let Some(path) = dropped_paths.into_iter().next() {
            self.set_sample(path);
        }

        let pal = self.palette;
        let lang = self.lang;

        // 1. AsphDex-style Brand Header with Mask Emblem & TR | EN switcher
        egui::TopBottomPanel::top("asphdex_header")
            .exact_height(54.0)
            .show(ctx, |ui| {
                ui.add_space(7.0);
                ui.horizontal(|ui| {
                    ui.add_space(4.0);
                    ui.add(
                        egui::Image::new(&self.header_mask_tex)
                            .fit_to_exact_size(egui::Vec2::new(30.0, 37.0))
                            .tint(pal.accent),
                    );
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        ui.label(
                            egui::RichText::new("Kine")
                                .size(20.0)
                                .strong()
                                .color(pal.text),
                        );
                        ui.label(
                            egui::RichText::new("Dex")
                                .size(20.0)
                                .strong()
                                .color(pal.accent),
                        );
                    });
                    ui.add_space(12.0);

                    let backend_label = format!("ENGINE: {}", self.backend.slug().to_uppercase());
                    pill_badge(
                        ui,
                        &backend_label,
                        pal.accent_soft,
                        pal.line_hot,
                        pal.active,
                    );

                    if !self.sample_queue.is_empty() {
                        let q_label = format!(
                            "{}: {}",
                            t(lang, "KUYRUK", "QUEUE"),
                            self.sample_queue.len()
                        );
                        pill_badge(ui, &q_label, pal.warn, pal.warn, pal.surface);
                    }

                    if let Some(stage) = self.stage {
                        let color = if self.running { pal.info } else { pal.accent };
                        pill_badge(ui, stage_label(lang, stage), color, pal.line, pal.surface);
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(6.0);
                        pill_badge(
                            ui,
                            concat!("v", env!("CARGO_PKG_VERSION")),
                            pal.muted,
                            pal.line,
                            pal.surface,
                        );
                        if ui.selectable_label(self.lang == Lang::En, "EN").clicked() {
                            self.lang = Lang::En;
                            self.save_config();
                        }
                        if ui.selectable_label(self.lang == Lang::Tr, "TR").clicked() {
                            self.lang = Lang::Tr;
                            self.save_config();
                        }
                        if ui.button(t(lang, "Rehber (F1)", "Guide (F1)")).clicked() {
                            self.show_guide = !self.show_guide;
                        }
                        egui::ComboBox::from_id_salt("theme_picker")
                            .width(126.0)
                            .selected_text(self.theme.label())
                            .show_ui(ui, |ui| {
                                for candidate in Theme::ALL {
                                    if ui
                                        .selectable_value(
                                            &mut self.theme,
                                            candidate,
                                            candidate.label(),
                                        )
                                        .changed()
                                    {
                                        self.palette = self.theme.palette();
                                        self.palette.apply(ctx);
                                        let _ = self.theme.save();
                                    }
                                }
                            });
                    });
                });
            });

        // 2. AsphDex-style Left Command Dock
        egui::SidePanel::left("command_dock")
            .exact_width(228.0)
            .resizable(false)
            .show(ctx, |ui| {
                ui.add_space(8.0);
                egui::ScrollArea::vertical().show(ui, |ui| {
                    self.render_nav_group(
                        ui,
                        t(lang, "ANALİZ", "ANALYSIS"),
                        &[NavPanel::Intake, NavPanel::Dashboard],
                    );
                    self.render_nav_group(
                        ui,
                        t(lang, "DİNAMİK İZLEME", "DYNAMIC MONITOR"),
                        &[
                            NavPanel::Timeline,
                            NavPanel::ProcessTree,
                            NavPanel::Findings,
                            NavPanel::Iocs,
                        ],
                    );
                    self.render_nav_group(
                        ui,
                        t(lang, "STATİK & RAPOR", "STATIC & REPORT"),
                        &[NavPanel::PeAndStrings, NavPanel::Reports],
                    );
                    self.render_nav_group(
                        ui,
                        t(lang, "ÇALIŞMA ALANI", "WORKSPACE"),
                        &[NavPanel::History, NavPanel::Settings],
                    );

                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(t(lang, "EKOSİSTEM", "ECOSYSTEM"))
                            .monospace()
                            .size(10.5)
                            .color(pal.muted),
                    );
                    ui.add_space(4.0);
                    for (name, ready) in [
                        ("VespDex", self.ecosystem.vespdex.is_some()),
                        ("Banshee", self.ecosystem.banshee.is_some()),
                        ("AsphDex", self.ecosystem.asphdex_cli.is_some()),
                    ] {
                        let status = if ready {
                            t(lang, "HAZIR", "READY")
                        } else {
                            t(lang, "Yok", "Missing")
                        };
                        let col = if ready { pal.accent } else { pal.muted };
                        ui.label(
                            egui::RichText::new(format!("{name}: {status}"))
                                .monospace()
                                .size(11.0)
                                .color(col),
                        );
                    }
                    if let Some(agent) = &self.agent_info {
                        ui.label(
                            egui::RichText::new(format!("VM: {agent}"))
                                .monospace()
                                .size(11.0)
                                .color(pal.accent_soft),
                        );
                    }
                });
            });

        // 3. Central Workspace
        egui::CentralPanel::default().show(ctx, |ui| {
            self.render_context_bar(ui);
            ui.add_space(6.0);

            if self.running {
                self.render_running_terminal(ui);
                ui.add_space(8.0);
            }

            let mut clear_error = false;
            if let Some(err) = &self.last_error {
                card_frame(pal).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.colored_label(pal.error, format!("{}: {err}", t(lang, "Hata", "Error")));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("×").clicked() {
                                clear_error = true;
                            }
                        });
                    });
                });
                ui.add_space(6.0);
            }
            if clear_error {
                self.last_error = None;
            }

            let mut clear_toast = false;
            if let Some(toast) = &self.status_toast {
                card_frame(pal).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.colored_label(pal.accent_soft, toast);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("×").clicked() {
                                clear_toast = true;
                            }
                        });
                    });
                });
                ui.add_space(6.0);
            }
            if clear_toast {
                self.status_toast = None;
            }

            egui::ScrollArea::vertical().show(ui, |ui| match self.active_panel {
                NavPanel::Intake => panels::intake::render(self, ui, ctx, hovering),
                NavPanel::Dashboard => panels::dashboard::render(self, ui),
                NavPanel::Timeline => panels::timeline::render(self, ui),
                NavPanel::ProcessTree => panels::process_tree::render(self, ui),
                NavPanel::Findings => panels::analysis::render_findings(self, ui),
                NavPanel::Iocs => panels::analysis::render_iocs(self, ui),
                NavPanel::PeAndStrings => panels::analysis::render_pe_and_strings(self, ui),
                NavPanel::Reports => panels::workspace::render_reports(self, ui),
                NavPanel::History => panels::workspace::render_history(self, ui),
                NavPanel::Settings => panels::workspace::render_settings(self, ui),
            });
        });

        if self.show_guide {
            panels::workspace::render_guide_modal(self, ctx);
        }
        if self.active_panel == NavPanel::Reports && self.lightbox_screenshot_idx.is_some() {
            panels::workspace::render_screenshot_lightbox(self, ctx);
        }
        if self.artifact_preview.is_some() {
            panels::workspace::render_artifact_preview_modal(self, ctx);
        }
    }
}

impl KineDexApp {
    fn render_nav_group(&mut self, ui: &mut egui::Ui, heading: &str, items: &[NavPanel]) {
        let pal = self.palette;
        let lang = self.lang;
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new(heading)
                .monospace()
                .size(10.5)
                .color(pal.muted),
        );
        ui.add_space(4.0);
        for &panel in items {
            let (code, label) = panel.code_and_label(lang);
            let selected = self.active_panel == panel;
            let fill = if selected {
                pal.active
            } else {
                egui::Color32::TRANSPARENT
            };
            let stroke = if selected {
                egui::Stroke::new(1.0_f32, pal.line_hot)
            } else {
                egui::Stroke::NONE
            };
            let text_color = if selected { pal.accent_soft } else { pal.text };
            let resp = egui::Frame::new()
                .fill(fill)
                .stroke(stroke)
                .corner_radius(2.0)
                .inner_margin(egui::Margin::symmetric(8, 6))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(code)
                                .monospace()
                                .size(11.0)
                                .color(if selected { pal.accent } else { pal.muted }),
                        );
                        ui.label(egui::RichText::new(label).size(13.0).color(text_color));
                        if panel == NavPanel::Timeline && !self.events.is_empty() {
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        egui::RichText::new(format!("{}", self.events.len()))
                                            .monospace()
                                            .size(10.5)
                                            .color(pal.muted),
                                    );
                                },
                            );
                        } else if panel == NavPanel::Findings
                            && let Some(out) = &self.outcome
                            && !out.report.findings.is_empty()
                        {
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "{}",
                                            out.report.findings.len()
                                        ))
                                        .monospace()
                                        .size(10.5)
                                        .color(pal.warn),
                                    );
                                },
                            );
                        } else if panel == NavPanel::History && !self.history.is_empty() {
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        egui::RichText::new(format!("{}", self.history.len()))
                                            .monospace()
                                            .size(10.5)
                                            .color(pal.muted),
                                    );
                                },
                            );
                        }
                    });
                })
                .response
                .interact(egui::Sense::click());
            if resp.clicked() {
                if panel == NavPanel::History {
                    self.history = scan_run_history(&self.output_dir);
                }
                self.active_panel = panel;
            }
        }
    }

    fn render_context_bar(&mut self, ui: &mut egui::Ui) {
        let pal = self.palette;
        let lang = self.lang;
        let (_, panel_title) = self.active_panel.code_and_label(lang);
        card_frame(pal).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("{} › ", self.active_panel.group_title(lang)))
                        .monospace()
                        .size(11.5)
                        .color(pal.muted),
                );
                ui.label(
                    egui::RichText::new(panel_title)
                        .strong()
                        .size(13.5)
                        .color(pal.text),
                );

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if let Some(sha) = &self.sample_sha256
                        && ui
                            .button(t(lang, "SHA-256 Kopyala", "Copy SHA-256"))
                            .clicked()
                    {
                        ui.ctx().copy_text(sha.clone());
                        self.status_toast = Some(
                            t(
                                lang,
                                "SHA-256 panoya kopyalandı.",
                                "SHA-256 copied to clipboard.",
                            )
                            .to_string(),
                        );
                    }
                    let file_label = self
                        .sample_path
                        .as_ref()
                        .and_then(|p| p.file_name())
                        .and_then(|s| s.to_str())
                        .unwrap_or_else(|| t(lang, "Henüz dosya yok", "No file selected"));
                    ui.label(
                        egui::RichText::new(file_label)
                            .monospace()
                            .size(12.0)
                            .color(pal.accent_soft),
                    );
                    ui.label(
                        egui::RichText::new(t(lang, "SEÇİLİ DOSYA:", "SELECTED FILE:"))
                            .monospace()
                            .size(10.5)
                            .color(pal.muted),
                    );
                });
            });
        });
    }

    fn render_running_terminal(&mut self, ui: &mut egui::Ui) {
        let pal = self.palette;
        let lang = self.lang;
        let stage_idx = match self.stage {
            Some(AnalysisStage::HashingSample) => 1,
            Some(AnalysisStage::RestoringSnapshot) => 2,
            Some(AnalysisStage::StartingNetworkSink) => 3,
            Some(AnalysisStage::StartingVm) => 4,
            Some(AnalysisStage::WaitingForAgent) => 5,
            Some(AnalysisStage::ExecutingSample) => 6,
            Some(AnalysisStage::StoppingVm) => 7,
            Some(AnalysisStage::ExportingCapture) => 8,
            Some(AnalysisStage::Completed) | None => 9,
        };
        let progress = (stage_idx as f32) / 9.0;
        let elapsed = self.started_at.map_or(0, |t| t.elapsed().as_secs());

        card_frame(pal).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add(
                    egui::Image::new(&self.header_mask_tex)
                        .fit_to_exact_size(egui::Vec2::new(36.0, 44.0))
                        .tint(pal.accent),
                );
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.strong(
                            egui::RichText::new(t(
                                lang,
                                "Dinamik analiz yürütülüyor...",
                                "Running dynamic analysis...",
                            ))
                            .color(pal.accent_soft),
                        );
                        ui.label(
                            egui::RichText::new(format!("{:02}:{:02}", elapsed / 60, elapsed % 60))
                                .monospace()
                                .color(pal.muted),
                        );
                    });
                    if let Some(st) = self.stage {
                        ui.label(
                            egui::RichText::new(stage_label(lang, st))
                                .monospace()
                                .color(pal.text),
                        );
                    }
                    ui.add(
                        egui::ProgressBar::new(progress)
                            .fill(pal.accent)
                            .desired_width(420.0),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let cancel_btn = egui::Button::new(
                        egui::RichText::new(t(lang, "İPTAL", "CANCEL"))
                            .monospace()
                            .color(pal.error),
                    );
                    if ui.button_or_cancel(cancel_btn).clicked() {
                        self.cancel_analysis();
                    }
                });
            });
        });
    }
}

trait UiExt {
    fn button_or_cancel(&mut self, btn: egui::Button<'_>) -> egui::Response;
}

impl UiExt for egui::Ui {
    fn button_or_cancel(&mut self, btn: egui::Button<'_>) -> egui::Response {
        self.add(btn)
    }
}

pub fn scan_run_history(output_dir: &Path) -> Vec<HistoryEntry> {
    let Ok(entries) = std::fs::read_dir(output_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let report_path = dir.join("kinedex-report.json");
        let Ok(raw) = std::fs::read_to_string(&report_path) else {
            continue;
        };
        if let Ok(rep) = serde_json::from_str::<AnalysisReport>(&raw) {
            let mut mitre_set = std::collections::BTreeSet::new();
            for f in &rep.findings {
                if let Some(code) = f.mitre_technique.split_whitespace().next()
                    && !code.is_empty()
                {
                    mitre_set.insert(code.to_string());
                }
            }
            let imphash = rep.static_pe.as_ref().and_then(|pe| pe.import_hash.clone());
            out.push(HistoryEntry {
                case_id: rep.case_id,
                sample_sha256: rep.sample_sha256,
                risk_score: rep.risk_score,
                verdict: rep.verdict,
                event_count: rep.total_events,
                run_dir: dir,
                tags: rep.tags,
                imphash,
                mitre_ids: mitre_set.into_iter().collect(),
            });
        }
    }
    out.sort_by(|a, b| a.case_id.cmp(&b.case_id));
    out
}

fn csv_escape(val: &str) -> String {
    if val.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", val.replace('"', "\"\""))
    } else {
        val.to_string()
    }
}

pub fn open_with_os(path: &Path) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", &path.display().to_string()])
            .spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = std::process::Command::new("xdg-open").arg(path).spawn();
    }
}

pub fn kind_color(kind: EventKind, pal: Palette) -> egui::Color32 {
    match kind {
        EventKind::ProcessStart => pal.accent,
        EventKind::FileWrite => pal.warn,
        EventKind::RegistryWrite => pal.orange,
        EventKind::NetworkConnection => pal.info,
        EventKind::DnsQuery => pal.accent_soft,
    }
}

pub fn severity_color(sev: Severity, pal: Palette) -> egui::Color32 {
    match sev {
        Severity::Critical | Severity::High => pal.error,
        Severity::Medium => pal.warn,
        Severity::Low => pal.info,
        Severity::Info => pal.muted,
    }
}
