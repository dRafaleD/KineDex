#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod theme;
mod widgets;

use eframe::egui;
use kinedex_analyzer::{
    AnalysisReport, PeMetadata, Severity, StaticIndicators, extract_static_indicators,
    inspect_pe_bytes,
};
use kinedex_ecosystem::{VespDexCaptureV1, find_vespdex_binary};
use kinedex_network::NetworkMode;
use kinedex_orchestrator::{
    AnalysisOutcome, AnalysisRequest, AnalysisStage, Orchestrator, OrchestratorEvent,
    compute_sha256_hex,
};
use kinedex_protocol::{EventKind, ExecutionPolicy, TelemetryEvent, TelemetrySource};
use kinedex_vm::{VmBackendKind, VmConfig, VmHealth, probe_hypervisors};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use theme::{Palette, Theme};
use tokio::runtime::Runtime;
use tokio::sync::broadcast;
use widgets::{card_frame, draw_dropzone_border, draw_threat_gauge, pill_badge};

const RAW_MASK_PNG: &[u8] = include_bytes!("../../../assets/kinedex-mask.png");

fn main() -> eframe::Result<()> {
    let runtime = Arc::new(
        Runtime::new().expect("failed to initialize Tokio runtime for KineDex GUI"),
    );

    let raw_mask = eframe::icon_data::from_png_bytes(RAW_MASK_PNG)
        .expect("embedded assets/kinedex-mask.png must be valid PNG");
    let window_icon = window_icon_from_mask(&raw_mask);

    let mut setup = eframe::egui_wgpu::WgpuSetupCreateNew::default();
    setup.instance_descriptor.backends = wgpu::Backends::DX12;
    setup
        .instance_descriptor
        .backend_options
        .dx12
        .shader_compiler = wgpu::Dx12Compiler::Fxc;
    setup.native_adapter_selector = Some(Arc::new(|adapters, surface| {
        let adapter = adapters
            .iter()
            .filter(|adapter| surface.is_none_or(|surface| adapter.is_surface_supported(surface)))
            .min_by_key(|adapter| match adapter.get_info().device_type {
                wgpu::DeviceType::DiscreteGpu => 0,
                wgpu::DeviceType::IntegratedGpu => 1,
                wgpu::DeviceType::VirtualGpu => 2,
                wgpu::DeviceType::Cpu => 4,
                _ => 3,
            })
            .ok_or_else(|| {
                "No Direct3D 12 hardware or software adapter supports the KineDex window."
                    .to_owned()
            })?;
        Ok(adapter.clone())
    }));

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1340.0, 860.0])
            .with_min_inner_size([980.0, 640.0])
            .with_title("KineDex — Dinamik Analiz Çalışma Alanı")
            .with_icon(Arc::new(window_icon)),
        renderer: eframe::Renderer::Wgpu,
        wgpu_options: eframe::egui_wgpu::WgpuConfiguration {
            wgpu_setup: setup.into(),
            ..Default::default()
        },
        ..Default::default()
    };

    let result = eframe::run_native(
        "KineDex",
        options,
        Box::new(move |cc| {
            let theme = Theme::load();
            theme.palette().apply(&cc.egui_ctx);

            let full_mask_tex = cc.egui_ctx.load_texture(
                "kinedex-mask",
                full_mask_image(&raw_mask),
                egui::TextureOptions::LINEAR,
            );
            let header_mask_tex = cc.egui_ctx.load_texture(
                "kinedex-header-mask",
                header_mask_image(&raw_mask),
                egui::TextureOptions::LINEAR,
            );

            Ok(Box::new(KineDexApp::new(
                runtime,
                theme,
                &cc.egui_ctx,
                full_mask_tex,
                header_mask_tex,
            )))
        }),
    );

    if let Err(ref err) = result {
        write_startup_error(&err.to_string());
    }
    result
}

fn write_startup_error(msg: &str) {
    eprintln!("KineDex GUI startup error: {msg}");
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let dir = PathBuf::from(local).join("KineDex");
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join("startup-error.log"), msg);
    }
}

/// Convert the raw green-on-black mask PNG into a theme-tintable white-alpha image.
fn full_mask_image(mask: &egui::IconData) -> egui::ColorImage {
    let [left, top, right, bottom] = [51usize, 23, 250, 268];
    let width = right.saturating_sub(left).max(1);
    let height = bottom.saturating_sub(top).max(1);
    let stride = mask.width as usize * 4;
    let mut image = egui::ColorImage::new([width, height], egui::Color32::TRANSPARENT);
    for y in 0..height {
        let sy = (top + y).min(mask.height as usize - 1);
        for x in 0..width {
            let sx = (left + x).min(mask.width as usize - 1);
            let green = mask.rgba[sy * stride + sx * 4 + 1];
            image.pixels[y * width + x] = egui::Color32::from_white_alpha(green);
        }
    }
    image
}

/// Downsample the mask figure with max-pooling so header emblem dots stay razor-sharp.
fn header_mask_image(mask: &egui::IconData) -> egui::ColorImage {
    let [left, top, right, bottom] = [51usize, 23, 250, 268];
    let [width, height] = [30usize, 37];
    let stride = mask.width as usize * 4;
    let mut image = egui::ColorImage::new([width, height], egui::Color32::TRANSPARENT);
    for y in 0..height {
        let sy0 = top + y * (bottom - top) / height;
        let sy1 = (top + (y + 1) * (bottom - top) / height).min(mask.height as usize);
        for x in 0..width {
            let sx0 = left + x * (right - left) / width;
            let sx1 = (left + (x + 1) * (right - left) / width).min(mask.width as usize);
            let mut green = 0u8;
            for row in sy0..sy1 {
                for col in sx0..sx1 {
                    green = green.max(mask.rgba[row * stride + col * 4 + 1]);
                }
            }
            image.pixels[y * width + x] = egui::Color32::from_white_alpha(green);
        }
    }
    image
}

/// Produce a crisp square 256x256 RGBA taskbar/window icon from the cropped mask figure.
fn window_icon_from_mask(mask: &egui::IconData) -> egui::IconData {
    let [left, top, right, bottom] = [51usize, 23, 250, 268];
    let crop_w = right - left;
    let crop_h = bottom - top;
    let out_size = 256usize;
    let mut rgba = vec![0u8; out_size * out_size * 4];
    for chunk in rgba.as_chunks_mut::<4>().0 {
        chunk[0] = 0x05;
        chunk[1] = 0x08;
        chunk[2] = 0x06;
        chunk[3] = 0xff;
    }

    let pad_y = 14usize;
    let target_h = out_size - pad_y * 2;
    let target_w = target_h * crop_w / crop_h;
    let pad_x = (out_size - target_w) / 2;
    let stride = mask.width as usize * 4;

    for y in 0..target_h {
        let sy0 = top + y * crop_h / target_h;
        let sy1 = (top + (y + 1) * crop_h / target_h).max(sy0 + 1).min(bottom);
        for x in 0..target_w {
            let sx0 = left + x * crop_w / target_w;
            let sx1 = (left + (x + 1) * crop_w / target_w).max(sx0 + 1).min(right);
            let mut max_g = 0u8;
            let mut max_r = 0u8;
            let mut max_b = 0u8;
            for row in sy0..sy1 {
                for col in sx0..sx1 {
                    let off = row * stride + col * 4;
                    if mask.rgba[off + 1] > max_g {
                        max_r = mask.rgba[off];
                        max_g = mask.rgba[off + 1];
                        max_b = mask.rgba[off + 2];
                    }
                }
            }
            if max_g > 20 {
                let dst_off = ((pad_y + y) * out_size + (pad_x + x)) * 4;
                rgba[dst_off] = max_r;
                rgba[dst_off + 1] = max_g;
                rgba[dst_off + 2] = max_b;
                rgba[dst_off + 3] = 0xff;
            }
        }
    }

    egui::IconData {
        rgba,
        width: out_size as u32,
        height: out_size as u32,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavPanel {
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
    fn group_title(self) -> &'static str {
        match self {
            Self::Intake | Self::Dashboard => "Analiz",
            Self::Timeline | Self::ProcessTree | Self::Findings | Self::Iocs => "Dinamik İzleme",
            Self::PeAndStrings | Self::Reports => "Statik & Rapor",
            Self::History | Self::Settings => "Çalışma Alanı",
        }
    }

    fn code_and_label(self) -> (&'static str, &'static str) {
        match self {
            Self::Intake => ("00", "Başlangıç"),
            Self::Dashboard => ("01", "Özet"),
            Self::Timeline => ("02", "Canlı Olaylar"),
            Self::ProcessTree => ("03", "Process Ağacı"),
            Self::Findings => ("04", "Bulgular & MITRE"),
            Self::Iocs => ("05", "Ağ & IOC'ler"),
            Self::PeAndStrings => ("06", "PE & Stringler"),
            Self::Reports => ("07", "Rapor & Ekosistem"),
            Self::History => ("08", "Tarama Geçmişi"),
            Self::Settings => ("09", "VM & Ayarlar"),
        }
    }
}

struct HistoryEntry {
    case_id: String,
    risk_score: u8,
    verdict: String,
    event_count: usize,
    run_dir: PathBuf,
}

struct KineDexApp {
    runtime: Arc<Runtime>,
    theme: Theme,
    palette: Palette,
    mask_tex: egui::TextureHandle,
    header_mask_tex: egui::TextureHandle,
    active_panel: NavPanel,
    show_guide: bool,
    focus_search: bool,

    sample_path: Option<PathBuf>,
    sample_sha256: Option<String>,
    sample_size: Option<usize>,
    static_pe: Option<PeMetadata>,
    static_indicators: Option<StaticIndicators>,
    string_filter: String,
    _demo_tempfile: Option<tempfile::NamedTempFile>,

    backend: VmBackendKind,
    vm_name: String,
    snapshot_name: String,
    timeout_secs: u64,
    network_isolated: bool,
    run_vespdex: bool,
    vespdex_available: bool,
    output_dir: PathBuf,

    running: bool,
    started_at: Option<Instant>,
    stage: Option<AnalysisStage>,
    agent_info: Option<String>,
    events: Vec<TelemetryEvent>,
    selected_event: Option<usize>,
    outcome: Option<AnalysisOutcome>,
    last_error: Option<String>,
    status_toast: Option<String>,

    filter_text: String,
    filter_kind: Option<EventKind>,
    rx: Option<broadcast::Receiver<OrchestratorEvent>>,
    hypervisor_rx: Option<tokio::sync::oneshot::Receiver<Vec<VmHealth>>>,
    hypervisors: Vec<VmHealth>,
    history: Vec<HistoryEntry>,
}

impl KineDexApp {
    fn new(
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
            let _ = hv_tx.send(probed);
            ctx_clone.request_repaint();
        });
        let vespdex_available = find_vespdex_binary().is_some();
        let output_dir = default_output_dir();
        let history = scan_run_history(&output_dir);
        Self {
            runtime,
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
            string_filter: String::new(),
            _demo_tempfile: None,
            backend: VmBackendKind::DryRun,
            vm_name: "kinedex-win11-sandbox".to_string(),
            snapshot_name: "clean-base".to_string(),
            timeout_secs: 30,
            network_isolated: true,
            run_vespdex: vespdex_available,
            vespdex_available,
            output_dir,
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
            rx: None,
            hypervisor_rx: Some(hv_rx),
            hypervisors: Vec::new(),
            history,
        }
    }

    fn set_sample(&mut self, path: PathBuf) {
        self.last_error = None;
        self.status_toast = None;
        match std::fs::read(&path) {
            Ok(bytes) => {
                self.sample_sha256 = Some(compute_sha256_hex(&bytes));
                self.sample_size = Some(bytes.len());
                self.static_pe = Some(inspect_pe_bytes(&bytes));
                self.static_indicators = Some(extract_static_indicators(&bytes));
                self.sample_path = Some(path);
            }
            Err(err) => {
                self.last_error = Some(format!("Dosya okunamadı: {err}"));
            }
        }
    }

    fn run_demo_simulation(&mut self, ctx: &egui::Context) {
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

    fn start_analysis(&mut self, ctx: &egui::Context) {
        let Some(sample_path) = self.sample_path.clone() else {
            self.last_error = Some("Önce bir örnek dosya seçin.".to_string());
            return;
        };

        self.running = true;
        self.started_at = Some(Instant::now());
        self.events.clear();
        self.selected_event = None;
        self.outcome = None;
        self.last_error = None;
        self.status_toast = None;
        self.agent_info = None;
        self.stage = Some(AnalysisStage::HashingSample);

        let (tx, rx) = broadcast::channel(256);
        self.rx = Some(rx);

        let req = AnalysisRequest {
            sample_path,
            case_id: None,
            backend: self.backend,
            vm_config: VmConfig {
                vm_name: self.vm_name.clone(),
                snapshot_name: self.snapshot_name.clone(),
                ..Default::default()
            },
            network_mode: if self.network_isolated {
                NetworkMode::HostOnlySinkhole
            } else {
                NetworkMode::Disabled
            },
            agent_listen_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            agent_connect_timeout_secs: 30,
            execution_policy: ExecutionPolicy {
                timeout_secs: self.timeout_secs,
                args: Vec::new(),
                capture_screenshots: false,
            },
            output_dir: self.output_dir.clone(),
            run_vespdex: self.run_vespdex,
        };

        let ctx_clone = ctx.clone();
        self.runtime.spawn(async move {
            let _ = Orchestrator::run(req, Some(tx)).await;
            ctx_clone.request_repaint();
        });
    }

    fn poll_events(&mut self, ctx: &egui::Context) {
        if let Some(hv_rx) = &mut self.hypervisor_rx {
            match hv_rx.try_recv() {
                Ok(probed) => {
                    self.hypervisors = probed;
                    self.hypervisor_rx = None;
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    self.hypervisor_rx = None;
                }
            }
        }
        let Some(rx) = &mut self.rx else { return; };
        let mut received_any = false;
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
                            self.static_pe = Some(static_pe);
                        }
                        OrchestratorEvent::AgentConnected { hostname, os_arch } => {
                            self.agent_info = Some(format!("{hostname} ({os_arch})"));
                        }
                        OrchestratorEvent::TelemetryReceived(t) => {
                            self.events.push(t);
                        }
                        OrchestratorEvent::Completed(outcome) => {
                            self.outcome = Some(*outcome);
                            self.running = false;
                            self.active_panel = NavPanel::Dashboard;
                            self.history = scan_run_history(&self.output_dir);
                        }
                        OrchestratorEvent::Failed(err) => {
                            self.last_error = Some(err);
                            self.running = false;
                        }
                    }
                }
                Err(broadcast::error::TryRecvError::Empty) => break,
                Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                Err(broadcast::error::TryRecvError::Closed) => {
                    self.running = false;
                    break;
                }
            }
        }
        if received_any || self.running {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }
    }

    fn pick_and_analyze(&mut self, ctx: &egui::Context) {
        if let Some(path) = rfd::FileDialog::new().pick_file() {
            self.set_sample(path);
            self.start_analysis(ctx);
        }
    }

    fn load_history_run(&mut self, run_dir: &Path) {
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
        self.sample_sha256 = Some(report.sample_sha256.clone());
        self.sample_size = Some(report.sample_size_bytes);
        self.static_pe = report.static_pe.clone();
        self.sample_path = Some(run_dir.to_path_buf());
        let beh_path = run_dir.join("behavior.json");
        self.outcome = Some(AnalysisOutcome {
            case_id: report.case_id.clone(),
            sample_sha256: report.sample_sha256.clone(),
            sample_size_bytes: report.sample_size_bytes,
            event_count: self.events.len(),
            capture_path,
            html_report_path: run_dir.join("report.html"),
            report_json_path: report_path,
            vespdex_behavior_path: beh_path.is_file().then_some(beh_path),
            capture,
            report,
            timed_out: false,
            exit_code: None,
        });
        self.active_panel = NavPanel::Dashboard;
        self.status_toast = Some("Geçmiş analiz kaydı yüklendi.".to_string());
    }

    fn export_visible_csv(&mut self) {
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
                self.status_toast = Some(format!("CSV kaydedildi: {}", path.display()));
            }
            Err(err) => {
                self.last_error = Some(format!("CSV yazılamadı: {err}"));
            }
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
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if let Some(file) = dropped.first()
            && let Some(path) = &file.path
        {
            self.set_sample(path.clone());
        }

        let pal = self.palette;

        // 1. AsphDex-style Brand Header with custom Mask Emblem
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
                    pill_badge(ui, &backend_label, pal.accent_soft, pal.line_hot, pal.active);

                    if let Some(stage) = self.stage {
                        let color = if self.running { pal.info } else { pal.accent };
                        pill_badge(ui, stage.label(), color, pal.line, pal.surface);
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
                        if ui.button("Rehber (F1)").clicked() {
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
                        "ANALİZ",
                        &[NavPanel::Intake, NavPanel::Dashboard],
                    );
                    self.render_nav_group(
                        ui,
                        "DİNAMİK İZLEME",
                        &[
                            NavPanel::Timeline,
                            NavPanel::ProcessTree,
                            NavPanel::Findings,
                            NavPanel::Iocs,
                        ],
                    );
                    self.render_nav_group(
                        ui,
                        "STATİK & RAPOR",
                        &[NavPanel::PeAndStrings, NavPanel::Reports],
                    );
                    self.render_nav_group(
                        ui,
                        "ÇALIŞMA ALANI",
                        &[NavPanel::History, NavPanel::Settings],
                    );

                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new("EKOSİSTEM")
                            .monospace()
                            .size(10.5)
                            .color(pal.muted),
                    );
                    ui.add_space(4.0);
                    let v_text = if self.vespdex_available {
                        "VespDex: HAZIR"
                    } else {
                        "VespDex: PATH'te yok"
                    };
                    let v_color = if self.vespdex_available {
                        pal.accent
                    } else {
                        pal.muted
                    };
                    ui.label(egui::RichText::new(v_text).monospace().size(11.0).color(v_color));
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

            if let Some(err) = &self.last_error {
                card_frame(pal).show(ui, |ui| {
                    ui.colored_label(pal.error, format!("Hata: {err}"));
                });
                ui.add_space(6.0);
            }

            if let Some(toast) = &self.status_toast {
                card_frame(pal).show(ui, |ui| {
                    ui.colored_label(pal.accent_soft, toast);
                });
                ui.add_space(6.0);
            }

            egui::ScrollArea::vertical().show(ui, |ui| match self.active_panel {
                NavPanel::Intake => self.render_intake_panel(ui, ctx, hovering),
                NavPanel::Dashboard => self.render_dashboard_panel(ui),
                NavPanel::Timeline => self.render_timeline_panel(ui),
                NavPanel::ProcessTree => self.render_process_tree_panel(ui),
                NavPanel::Findings => self.render_findings_panel(ui),
                NavPanel::Iocs => self.render_iocs_panel(ui),
                NavPanel::PeAndStrings => self.render_pe_and_strings_panel(ui),
                NavPanel::Reports => self.render_reports_panel(ui),
                NavPanel::History => self.render_history_panel(ui),
                NavPanel::Settings => self.render_settings_panel(ui),
            });
        });

        if self.show_guide {
            self.render_guide_modal(ctx);
        }
    }
}

impl KineDexApp {
    fn render_nav_group(&mut self, ui: &mut egui::Ui, heading: &str, items: &[NavPanel]) {
        let pal = self.palette;
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new(heading)
                .monospace()
                .size(10.5)
                .color(pal.muted),
        );
        ui.add_space(4.0);
        for &panel in items {
            let (code, label) = panel.code_and_label();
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
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(
                                    egui::RichText::new(format!("{}", self.events.len()))
                                        .monospace()
                                        .size(10.5)
                                        .color(pal.muted),
                                );
                            });
                        } else if panel == NavPanel::Findings
                            && let Some(out) = &self.outcome
                            && !out.report.findings.is_empty()
                        {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(
                                    egui::RichText::new(format!("{}", out.report.findings.len()))
                                        .monospace()
                                        .size(10.5)
                                        .color(pal.warn),
                                );
                            });
                        } else if panel == NavPanel::History && !self.history.is_empty() {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(
                                    egui::RichText::new(format!("{}", self.history.len()))
                                        .monospace()
                                        .size(10.5)
                                        .color(pal.muted),
                                );
                            });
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
        let (_, panel_title) = self.active_panel.code_and_label();
        card_frame(pal).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("{} › ", self.active_panel.group_title()))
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
                        && ui.button("SHA-256 Kopyala").clicked()
                    {
                        ui.ctx().copy_text(sha.clone());
                        self.status_toast = Some("SHA-256 panoya kopyalandı.".to_string());
                    }
                    let file_label = self
                        .sample_path
                        .as_ref()
                        .and_then(|p| p.file_name())
                        .and_then(|s| s.to_str())
                        .unwrap_or("Henüz dosya yok");
                    ui.label(
                        egui::RichText::new(file_label)
                            .monospace()
                            .size(12.0)
                            .color(pal.accent_soft),
                    );
                    ui.label(
                        egui::RichText::new("SEÇİLİ DOSYA:")
                            .monospace()
                            .size(10.5)
                            .color(pal.muted),
                    );
                });
            });
        });
    }

    fn render_running_terminal(&self, ui: &mut egui::Ui) {
        let pal = self.palette;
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
                            egui::RichText::new("Dinamik analiz yürütülüyor...")
                                .color(pal.accent_soft),
                        );
                        ui.label(
                            egui::RichText::new(format!("{:02}:{:02}", elapsed / 60, elapsed % 60))
                                .monospace()
                                .color(pal.muted),
                        );
                    });
                    if let Some(st) = self.stage {
                        ui.label(egui::RichText::new(st.label()).monospace().color(pal.text));
                    }
                    ui.add(
                        egui::ProgressBar::new(progress)
                            .fill(pal.accent)
                            .desired_width(420.0),
                    );
                });
            });
        });
    }

    fn render_intake_panel(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, hovering: bool) {
        let pal = self.palette;
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.heading(egui::RichText::new("Yeni dinamik inceleme").size(22.0).color(pal.text));
                ui.label(
                    egui::RichText::new(
                        "Örnek dosya Host üzerinde asla çalıştırılmaz. Yalnızca izole VM içinde veya DryRun simülatöründe yürütülür.",
                    )
                    .color(pal.muted),
                );
            });
        });
        ui.add_space(10.0);

        let drop_resp = card_frame(pal).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.add_space(10.0);
                ui.add(
                    egui::Image::new(&self.mask_tex)
                        .fit_to_exact_size(egui::Vec2::new(92.0, 114.0))
                        .tint(pal.accent),
                );
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new("Dosya yükle veya buraya sürükle")
                        .size(18.0)
                        .strong()
                        .color(pal.text),
                );
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new("Sürükle bırak · Ctrl+O · PE / EXE / DLL / Script")
                        .monospace()
                        .size(11.5)
                        .color(pal.muted),
                );
                ui.add_space(14.0);

                ui.horizontal(|ui| {
                    let select_btn = egui::Button::new(
                        egui::RichText::new("DOSYA SEÇ VE ANALİZ ET ↗")
                            .monospace()
                            .strong()
                            .color(pal.bg),
                    )
                    .fill(pal.accent)
                    .min_size(egui::Vec2::new(230.0, 38.0));

                    if ui.add_enabled(!self.running, select_btn).clicked() {
                        self.pick_and_analyze(ctx);
                    }

                    if ui
                        .add_enabled(
                            !self.running && self.sample_path.is_some(),
                            egui::Button::new("SEÇİLİ DOSYAYI ÇALIŞTIR")
                                .min_size(egui::Vec2::new(180.0, 38.0)),
                        )
                        .clicked()
                    {
                        self.start_analysis(ctx);
                    }
                });
                ui.add_space(12.0);
            });
        });
        draw_dropzone_border(ui, drop_resp.response.rect, hovering, pal);

        ui.add_space(12.0);
        ui.columns(2, |cols| {
            card_frame(pal).show(&mut cols[0], |ui| {
                ui.strong(egui::RichText::new("Örnekle Dene (Güvenli Simülasyon)").color(pal.accent_soft));
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(
                        "Gerçek zararlı kullanmadan tam protokolü, DNS sinkhole'u, MITRE kurallarını ve VespDex aktarımını dene.",
                    )
                    .size(12.0)
                    .color(pal.muted),
                );
                ui.add_space(10.0);
                if ui
                    .add_enabled(!self.running, egui::Button::new("ŞÜPHELİ SİMÜLASYON BAŞLAT"))
                    .clicked()
                {
                    self.run_demo_simulation(ctx);
                }
            });

            card_frame(pal).show(&mut cols[1], |ui| {
                ui.strong(egui::RichText::new("Aktif Sandbox Ortamı").color(pal.accent_soft));
                ui.add_space(4.0);
                egui::ComboBox::from_id_salt("intake_backend")
                    .selected_text(self.backend.label())
                    .show_ui(ui, |ui| {
                        for kind in [
                            VmBackendKind::DryRun,
                            VmBackendKind::HyperV,
                            VmBackendKind::Qemu,
                            VmBackendKind::VirtualBox,
                        ] {
                            ui.selectable_value(&mut self.backend, kind, kind.label());
                        }
                    });
                ui.add_space(6.0);
                ui.checkbox(&mut self.network_isolated, "İzole DNS/HTTP Sinkhole aktif");
                ui.add_enabled(
                    self.vespdex_available,
                    egui::Checkbox::new(&mut self.run_vespdex, "Otomatik VespDex behavior.json üret"),
                );
            });
        });
    }

    fn render_dashboard_panel(&mut self, ui: &mut egui::Ui) {
        let pal = self.palette;
        let Some(outcome) = &self.outcome else {
            card_frame(pal).show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(16.0);
                    ui.add(
                        egui::Image::new(&self.mask_tex)
                            .fit_to_exact_size(egui::Vec2::new(84.0, 104.0))
                            .tint(pal.accent),
                    );
                    ui.add_space(8.0);
                    ui.label(egui::RichText::new("ANALİZ BEKLENİYOR").monospace().color(pal.muted));
                    ui.add_space(16.0);
                });
            });
            return;
        };

        ui.columns(2, |cols| {
            card_frame(pal).show(&mut cols[0], |ui| {
                ui.strong("Tehdit Skoru");
                ui.vertical_centered(|ui| {
                    draw_threat_gauge(ui, outcome.report.risk_score, &outcome.report.verdict, pal);
                });
            });

            card_frame(pal).show(&mut cols[1], |ui| {
                ui.strong("Karar & Olay Özeti");
                ui.add_space(8.0);
                ui.label(format!("Case ID: {}", outcome.case_id));
                ui.label(format!("Toplam Telemetri Olayı: {}", outcome.event_count));
                ui.label(format!("Tetiklenen Kural: {}", outcome.report.findings.len()));
                ui.label(format!("Domain IOC: {}", outcome.report.iocs.domains.len()));
                ui.label(format!("Bırakılan Dosya: {}", outcome.report.iocs.dropped_files.len()));
                ui.label(format!("Registry Yazımı: {}", outcome.report.iocs.registry_keys.len()));
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.button("Bulguları Gör").clicked() {
                        self.active_panel = NavPanel::Findings;
                    }
                    if ui.button("HTML Raporu Aç").clicked() {
                        open_with_os(&outcome.html_report_path);
                    }
                });
            });
        });

        ui.add_space(10.0);
        card_frame(pal).show(ui, |ui| {
            ui.strong("Örnek Kimliği ve Statik Ön-Bilgi");
            ui.add_space(6.0);
            ui.monospace(format!("SHA-256 : {}", outcome.sample_sha256));
            ui.monospace(format!("Boyut   : {} bayt", outcome.sample_size_bytes));
            if let Some(pe) = &outcome.report.static_pe {
                ui.monospace(format!(
                    "PE Yapı : is_pe={} | arch={} | subsystem={} | entropy={:.2}",
                    pe.is_pe, pe.arch, pe.subsystem, pe.file_entropy
                ));
            }
        });
    }

    fn render_timeline_panel(&mut self, ui: &mut egui::Ui) {
        let pal = self.palette;
        card_frame(pal).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("Filtre:");
                let search_resp = ui.text_edit_singleline(&mut self.filter_text);
                if self.focus_search {
                    search_resp.request_focus();
                    self.focus_search = false;
                }
                if ui.selectable_label(self.filter_kind.is_none(), "Tümü").clicked() {
                    self.filter_kind = None;
                }
                for kind in [
                    EventKind::ProcessStart,
                    EventKind::FileWrite,
                    EventKind::RegistryWrite,
                    EventKind::NetworkConnection,
                    EventKind::DnsQuery,
                ] {
                    if ui
                        .selectable_label(self.filter_kind == Some(kind), kind.as_str())
                        .clicked()
                    {
                        self.filter_kind = Some(kind);
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(!self.events.is_empty(), egui::Button::new("CSV Kaydet"))
                        .clicked()
                    {
                        self.export_visible_csv();
                    }
                });
            });
        });
        ui.add_space(6.0);

        let query = self.filter_text.to_ascii_lowercase();
        card_frame(pal).show(ui, |ui| {
            if self.events.is_empty() {
                ui.label(egui::RichText::new("Henüz olay kaydedilmedi.").color(pal.muted));
                return;
            }
            for (idx, ev) in self.events.iter().enumerate() {
                if let Some(kind) = self.filter_kind
                    && ev.kind != kind
                {
                    continue;
                }
                if !query.is_empty() && !ev.detail.to_ascii_lowercase().contains(&query) {
                    continue;
                }
                let is_sel = self.selected_event == Some(idx);
                let row_fill = if is_sel {
                    pal.active
                } else {
                    egui::Color32::TRANSPARENT
                };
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
                                    .size(11.5)
                                    .color(pal.muted),
                            );
                            ui.label(
                                egui::RichText::new(format!("[{}]", ev.kind.as_str()))
                                    .monospace()
                                    .size(11.5)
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
                    self.selected_event = Some(idx);
                }
            }
        });

        if let Some(idx) = self.selected_event
            && let Some(ev) = self.events.get(idx).cloned()
        {
            ui.add_space(8.0);
            card_frame(pal).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.strong("Seçili Olay Ayrıntısı");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Detayı Kopyala").clicked() {
                            ui.ctx().copy_text(ev.detail.clone());
                            self.status_toast = Some("Olay detayı panoya kopyalandı.".to_string());
                        }
                    });
                });
                ui.add_space(4.0);
                ui.monospace(format!("Zaman  : {}", ev.timestamp));
                ui.monospace(format!("Tür    : {}", ev.kind.as_str()));
                ui.monospace(format!("Kaynak : {:?}", ev.origin));
                if let Some(pid) = ev.pid {
                    ui.monospace(format!("PID    : {pid} (PPID: {:?})", ev.ppid));
                }
                if let Some(guid) = &ev.process_guid {
                    ui.monospace(format!("GUID   : {guid}"));
                }
                if let Some(pguid) = &ev.parent_process_guid {
                    ui.monospace(format!("Parent : {pguid}"));
                }
                ui.monospace(format!("Detay  : {}", ev.detail));
            });
        }
    }

    fn render_process_tree_panel(&self, ui: &mut egui::Ui) {
        let pal = self.palette;
        let mut procs = BTreeMap::<String, (Option<String>, String)>::new();
        for ev in &self.events {
            if ev.kind == EventKind::ProcessStart
                && let Some(guid) = &ev.process_guid
            {
                procs.insert(
                    guid.clone(),
                    (ev.parent_process_guid.clone(), ev.detail.clone()),
                );
            }
        }
        card_frame(pal).show(ui, |ui| {
            if procs.is_empty() {
                ui.label(egui::RichText::new("Henüz process-start olayı yok.").color(pal.muted));
                return;
            }
            for (guid, (parent, cmd)) in &procs {
                let prefix = if parent.is_some() { "  └─ " } else { "● " };
                let color = if parent.is_some() {
                    pal.accent_soft
                } else {
                    pal.accent
                };
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(prefix).monospace().color(color));
                    ui.label(egui::RichText::new(cmd).monospace().color(pal.text));
                    ui.label(
                        egui::RichText::new(format!("[{guid}]"))
                            .monospace()
                            .size(11.0)
                            .color(pal.muted),
                    );
                });
            }
        });
    }

    fn render_findings_panel(&self, ui: &mut egui::Ui) {
        let pal = self.palette;
        let Some(outcome) = &self.outcome else {
            card_frame(pal).show(ui, |ui| {
                ui.label(
                    egui::RichText::new("Bulgular analiz tamamlanınca görünür.").color(pal.muted),
                );
            });
            return;
        };

        if outcome.report.findings.is_empty() {
            card_frame(pal).show(ui, |ui| {
                ui.label(egui::RichText::new("Davranışsal kural tetiklenmedi.").color(pal.muted));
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

    fn render_iocs_panel(&self, ui: &mut egui::Ui) {
        let pal = self.palette;
        let Some(outcome) = &self.outcome else {
            card_frame(pal).show(ui, |ui| {
                ui.label(
                    egui::RichText::new("IOC özeti analiz tamamlanınca görünür.").color(pal.muted),
                );
            });
            return;
        };
        let iocs = &outcome.report.iocs;
        for (title, items) in [
            ("DNS / Domain Sorguları", &iocs.domains),
            ("Ağ Bağlantıları", &iocs.network_endpoints),
            ("Yazılan / Bırakılan Dosyalar", &iocs.dropped_files),
            ("Registry Kalıcılık Anahtarları", &iocs.registry_keys),
            ("Çalıştırılan Komutlar", &iocs.commands),
        ] {
            card_frame(pal).show(ui, |ui| {
                ui.strong(format!("{title} ({})", items.len()));
                if items.is_empty() {
                    ui.label(egui::RichText::new("  Kayıt yok").monospace().color(pal.muted));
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

    fn render_pe_and_strings_panel(&mut self, ui: &mut egui::Ui) {
        let pal = self.palette;
        if self.static_pe.is_none() && self.static_indicators.is_none() {
            card_frame(pal).show(ui, |ui| {
                ui.label(egui::RichText::new("Önce bir dosya seçin.").color(pal.muted));
            });
            return;
        }
        if let Some(pe) = &self.static_pe {
            card_frame(pal).show(ui, |ui| {
                ui.strong("PE Başlık Özeti");
                ui.add_space(4.0);
                ui.monospace(format!("PE Dosyası : {}", pe.is_pe));
                ui.monospace(format!("Mimari     : {}", pe.arch));
                ui.monospace(format!("DLL        : {}", pe.is_dll));
                ui.monospace(format!("Subsystem  : {}", pe.subsystem));
                ui.monospace(format!("Entropi    : {:.3}", pe.file_entropy));
                if pe.high_entropy_packed_hint {
                    ui.colored_label(
                        pal.warn,
                        "Uyarı: Yüksek entropi veya RWX çalıştırılabilir section tespit edildi.",
                    );
                }
            });
            if !pe.sections.is_empty() {
                ui.add_space(8.0);
                card_frame(pal).show(ui, |ui| {
                    ui.strong(format!("PE Section Tablosu ({})", pe.sections.len()));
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

        if let Some(ind) = &self.static_indicators {
            ui.add_space(8.0);
            card_frame(pal).show(ui, |ui| {
                ui.strong(format!(
                    "Şüpheli Win32 API İzleri ({}) & URL'ler ({})",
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
                    ui.label(egui::RichText::new("Şüpheli API dizesi yok.").color(pal.muted));
                }
                for url in &ind.urls {
                    ui.monospace(format!("URL: {url}"));
                }
            });

            ui.add_space(8.0);
            card_frame(pal).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.strong(format!("Çıkarılan Stringler ({})", ind.notable_strings.len()));
                    ui.label("Ara:");
                    ui.text_edit_singleline(&mut self.string_filter);
                });
                ui.add_space(4.0);
                let q = self.string_filter.to_ascii_lowercase();
                for s in &ind.notable_strings {
                    if q.is_empty() || s.to_ascii_lowercase().contains(&q) {
                        ui.monospace(s);
                    }
                }
            });
        }
    }

    fn render_reports_panel(&self, ui: &mut egui::Ui) {
        let pal = self.palette;
        let Some(outcome) = &self.outcome else {
            card_frame(pal).show(ui, |ui| {
                ui.label(
                    egui::RichText::new(
                        "Analiz tamamlandığında VespDex v1 capture.json, AsphDex behavior.json ve report.html çıktıları burada açılır.",
                    )
                    .color(pal.muted),
                );
            });
            return;
        };

        card_frame(pal).show(ui, |ui| {
            ui.strong("Üretilen Çıktı Dosyaları");
            ui.add_space(6.0);
            ui.monospace(format!("VespDex Capture : {}", outcome.capture_path.display()));
            ui.monospace(format!("HTML Rapor      : {}", outcome.html_report_path.display()));
            ui.monospace(format!("JSON Rapor      : {}", outcome.report_json_path.display()));
            if let Some(beh) = &outcome.vespdex_behavior_path {
                ui.colored_label(
                    pal.accent,
                    format!("AsphDex / VespDex behavior.json: {}", beh.display()),
                );
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("HTML Raporu Aç").clicked() {
                    open_with_os(&outcome.html_report_path);
                }
                if let Some(dir) = outcome.capture_path.parent()
                    && ui.button("Çıktı Klasörünü Aç").clicked()
                {
                    open_with_os(dir);
                }
            });
        });

        ui.add_space(8.0);
        card_frame(pal).show(ui, |ui| {
            ui.strong("AsphDex & VespDex Entegrasyonu");
            ui.add_space(4.0);
            ui.label("1. VespDex ile davranış raporu üretmek için:");
            ui.monospace(format!(
                "vespdex \"{}\" --output behavior.json",
                outcome.capture_path.display()
            ));
            ui.add_space(4.0);
            ui.label(
                "2. Üretilen `behavior.json` (asphdex-behavior-report v1) dosyasını AsphDex içine aktararak SHA-256 eşleşmesiyle statik + dinamik analizi birleştirebilirsiniz.",
            );
        });
    }

    fn render_history_panel(&mut self, ui: &mut egui::Ui) {
        let pal = self.palette;
        card_frame(pal).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.strong(format!("Kaydedilmiş Analizler ({})", self.history.len()));
                if ui.button("Yenile").clicked() {
                    self.history = scan_run_history(&self.output_dir);
                }
            });
            ui.monospace(format!("Klasör: {}", self.output_dir.display()));
        });
        ui.add_space(6.0);

        if self.history.is_empty() {
            card_frame(pal).show(ui, |ui| {
                ui.label(egui::RichText::new("Henüz kayıtlı analiz yok.").color(pal.muted));
            });
            return;
        }

        let entries: Vec<(String, u8, String, usize, PathBuf)> = self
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
                    pill_badge(
                        ui,
                        &format!("{risk}/100"),
                        score_col,
                        score_col,
                        pal.active,
                    );
                    ui.strong(&case_id);
                    ui.label(egui::RichText::new(format!("{ev_count} olay · {verdict}")).color(pal.muted));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("İncele ↗").clicked() {
                            self.load_history_run(&dir);
                        }
                    });
                });
            });
            ui.add_space(4.0);
        }
    }

    fn render_settings_panel(&mut self, ui: &mut egui::Ui) {
        let pal = self.palette;
        card_frame(pal).show(ui, |ui| {
            ui.strong("VM & Çalışma Zamanı Ayarları");
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label("Sanallaştırma:");
                egui::ComboBox::from_id_salt("settings_backend")
                    .selected_text(self.backend.label())
                    .show_ui(ui, |ui| {
                        for kind in [
                            VmBackendKind::DryRun,
                            VmBackendKind::HyperV,
                            VmBackendKind::Qemu,
                            VmBackendKind::VirtualBox,
                        ] {
                            ui.selectable_value(&mut self.backend, kind, kind.label());
                        }
                    });
            });
            ui.horizontal(|ui| {
                ui.label("VM Adı:");
                ui.text_edit_singleline(&mut self.vm_name);
            });
            ui.horizontal(|ui| {
                ui.label("Snapshot:");
                ui.text_edit_singleline(&mut self.snapshot_name);
            });
            ui.add(egui::Slider::new(&mut self.timeout_secs, 5..=300).text("Timeout (sn)"));
            ui.checkbox(&mut self.network_isolated, "Host-Only DNS/HTTP Sinkhole Aktif");
            ui.add_enabled(
                self.vespdex_available,
                egui::Checkbox::new(&mut self.run_vespdex, "Otomatik VespDex behavior.json üret"),
            );
            ui.horizontal(|ui| {
                ui.label("Çıktı Klasörü:");
                ui.monospace(self.output_dir.display().to_string());
                if ui.button("Değiştir").clicked()
                    && let Some(dir) = rfd::FileDialog::new().pick_folder()
                {
                    self.output_dir = dir;
                    self.history = scan_run_history(&self.output_dir);
                }
            });
        });

        ui.add_space(8.0);
        card_frame(pal).show(ui, |ui| {
            ui.strong("Algılanan Hypervisor'lar");
            ui.add_space(4.0);
            if self.hypervisors.is_empty() {
                ui.label(egui::RichText::new("Taranıyor...").color(pal.muted));
            }
            for h in &self.hypervisors {
                let col = if h.available { pal.accent } else { pal.muted };
                ui.colored_label(col, format!("• {}: {}", h.backend.slug(), h.detail));
            }
        });
    }

    fn render_guide_modal(&mut self, ctx: &egui::Context) {
        egui::Window::new("KineDex Kullanım Rehberi")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label("1. Güvenlik: Seçilen veya sürüklenen örnekler Host'ta asla çalıştırılmaz; yalnızca SHA-256, PE & string analizi yapılır.");
                ui.label("2. DryRun Modu: VM kurmadan protokolü, DNS sinkhole'u ve VespDex aktarımını güvenle test eder.");
                ui.label("3. Gerçek VM (Hyper-V): docs/VM_SETUP.md adımlarıyla izole switch + clean-base snapshot kurup kinedex-agent.exe çalıştırın.");
                ui.label("4. Kısayollar: Ctrl+O (Dosya seç), Ctrl+F (Olay ara), F1 (Rehber).");
                ui.add_space(8.0);
                if ui.button("Kapat").clicked() {
                    self.show_guide = false;
                }
            });
    }
}

fn scan_run_history(output_dir: &Path) -> Vec<HistoryEntry> {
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
            out.push(HistoryEntry {
                case_id: rep.case_id,
                risk_score: rep.risk_score,
                verdict: rep.verdict,
                event_count: rep.total_events,
                run_dir: dir,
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

fn default_output_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let dir_str = dir.to_string_lossy().to_ascii_lowercase();
        if !dir_str.contains("\\windows\\") {
            return dir.join("runs");
        }
    }
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local).join("KineDex").join("runs");
    }
    PathBuf::from("./runs")
}

fn open_with_os(path: &Path) {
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

fn kind_color(kind: EventKind, pal: Palette) -> egui::Color32 {
    match kind {
        EventKind::ProcessStart => pal.accent,
        EventKind::FileWrite => pal.warn,
        EventKind::RegistryWrite => pal.orange,
        EventKind::NetworkConnection => pal.info,
        EventKind::DnsQuery => pal.accent_soft,
    }
}

fn severity_color(sev: Severity, pal: Palette) -> egui::Color32 {
    match sev {
        Severity::Critical | Severity::High => pal.error,
        Severity::Medium => pal.warn,
        Severity::Low => pal.info,
        Severity::Info => pal.muted,
    }
}
