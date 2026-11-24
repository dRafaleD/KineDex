use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use kinedex_analyzer::{
    AnalysisReport, render_defanged_iocs, render_markdown_summary, render_stix_bundle,
};
use kinedex_ecosystem::{VespDexCaptureV1, discover_ecosystem_tools, validate_vespdex_capture};
use kinedex_network::NetworkMode;
use kinedex_orchestrator::{AnalysisRequest, Orchestrator, OrchestratorEvent};
use kinedex_protocol::ExecutionPolicy;
use kinedex_vm::{VmBackendKind, VmConfig, probe_hypervisors};
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::sync::broadcast;

#[derive(Debug, Parser)]
#[command(
    name = "kinedex",
    version,
    about = "KineDex dynamic malware sandbox orchestrator (VespDex & AsphDex compatible)"
)]
struct Cli {
    /// Launch the KineDex desktop GUI executable
    #[arg(long)]
    gui: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum BackendArg {
    DryRun,
    Hyperv,
    Qemu,
    Vbox,
}

impl From<BackendArg> for VmBackendKind {
    fn from(val: BackendArg) -> Self {
        match val {
            BackendArg::DryRun => VmBackendKind::DryRun,
            BackendArg::Hyperv => VmBackendKind::HyperV,
            BackendArg::Qemu => VmBackendKind::Qemu,
            BackendArg::Vbox => VmBackendKind::VirtualBox,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Analyze a sample inside an isolated VM (defaults to safe dry-run simulator)
    Analyze {
        /// Path to target sample (bytes are only hashed & transferred, never run on host)
        sample: PathBuf,
        #[arg(long, value_enum, default_value_t = BackendArg::DryRun)]
        backend: BackendArg,
        #[arg(long, default_value = "kinedex-win11-sandbox")]
        vm: String,
        #[arg(long, default_value = "clean-base")]
        snapshot: String,
        #[arg(long, default_value_t = 30)]
        timeout: u64,
        #[arg(long, default_value = "./runs")]
        out: PathBuf,
        #[arg(long)]
        case_id: Option<String>,
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: SocketAddr,
        #[arg(long)]
        no_network: bool,
        /// Automatically invoke VespDex (if installed) to generate behavior.json
        #[arg(long)]
        vespdex: bool,
        /// Run full Dex Suite correlation (VespDex + Banshee + AsphDex static)
        #[arg(long)]
        suite: bool,
    },
    /// Probe hypervisors and sibling Dex ecosystem tools (AsphDex, VespDex, Banshee)
    Doctor,
    /// Validate a VespDex v1 capture.json file
    Validate { capture_file: PathBuf },
    /// Export an analysis run as STIX 2.1 bundle, defanged IOCs, or Markdown summary
    Export {
        /// Run output directory (containing kinedex-report.json) or direct JSON report path
        run_dir: PathBuf,
        #[arg(long, value_enum, default_value_t = ExportFormat::Stix)]
        format: ExportFormat,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExportFormat {
    Stix,
    Defanged,
    Markdown,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();

    let cli = Cli::parse();
    if cli.gui || cli.command.is_none() {
        let gui_exe = if cfg!(windows) {
            "kinedex-gui.exe"
        } else {
            "kinedex-gui"
        };
        let sibling = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join(gui_exe)))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from(gui_exe));
        let spawned = std::process::Command::new(&sibling).spawn();
        match spawned {
            Ok(_) => return Ok(()),
            Err(err) if cli.gui => {
                anyhow::bail!("failed to launch {}: {err}", sibling.display());
            }
            Err(_) => {
                println!("Kullanım için `kinedex --help` çalıştırın veya `kinedex-gui` başlatın.");
                return Ok(());
            }
        }
    }

    match cli.command.expect("checked above") {
        Commands::Analyze {
            sample,
            backend,
            vm,
            snapshot,
            timeout,
            out,
            case_id,
            listen,
            no_network,
            vespdex,
            suite,
        } => {
            let req = AnalysisRequest {
                sample_path: sample,
                case_id,
                backend: backend.into(),
                vm_config: VmConfig {
                    vm_name: vm,
                    snapshot_name: snapshot,
                    ..Default::default()
                },
                network_mode: if no_network {
                    NetworkMode::Disabled
                } else {
                    NetworkMode::HostOnlySinkhole
                },
                agent_listen_addr: listen,
                agent_connect_timeout_secs: 30,
                execution_policy: ExecutionPolicy {
                    timeout_secs: timeout,
                    args: Vec::new(),
                    capture_screenshots: false,
                },
                output_dir: out,
                run_vespdex: vespdex || suite,
                run_banshee: suite,
                run_asphdex_static: suite,
            };

            let (tx, mut rx) = broadcast::channel(128);
            let printer = tokio::spawn(async move {
                while let Ok(ev) = rx.recv().await {
                    match ev {
                        OrchestratorEvent::StageChanged(stage) => {
                            println!("[STAGE] {}", stage.label());
                        }
                        OrchestratorEvent::SampleHashed {
                            case_id,
                            sha256,
                            size_bytes,
                            static_pe,
                        } => {
                            println!(
                                "[SAMPLE] case={case_id} sha256={sha256} size={size_bytes}B pe={} arch={} entropy={:.2}",
                                static_pe.is_pe, static_pe.arch, static_pe.file_entropy
                            );
                        }
                        OrchestratorEvent::AgentConnected { hostname, os_arch } => {
                            println!("[AGENT] connected host={hostname} arch={os_arch}");
                        }
                        OrchestratorEvent::TelemetryReceived(ev) => {
                            println!(
                                "[EVENT] {} | {} | {}",
                                ev.timestamp,
                                ev.kind.as_str(),
                                ev.detail
                            );
                        }
                        OrchestratorEvent::Completed(outcome) => {
                            println!(
                                "[DONE] {} events | risk={}/100 ({}) | html={}",
                                outcome.event_count,
                                outcome.report.risk_score,
                                outcome.report.verdict,
                                outcome.html_report_path.display()
                            );
                        }
                        OrchestratorEvent::Cancelled => {
                            println!("[CANCELLED] Analiz kullanıcı tarafından iptal edildi");
                        }
                        OrchestratorEvent::Failed(err) => {
                            eprintln!("[ERROR] {err}");
                        }
                    }
                }
            });

            let outcome = Orchestrator::run(req, Some(tx)).await?;
            let _ = printer.await;
            if !outcome.report.findings.is_empty() {
                println!("\n=== Tespit Edilen Davranışsal Bulgular ===");
                for f in &outcome.report.findings {
                    println!(
                        "- [{}] {} ({}) -> {}",
                        f.severity.label(),
                        f.title,
                        f.rule_id,
                        f.mitre_technique
                    );
                }
            }
            if let Some(beh) = &outcome.vespdex_behavior_path {
                println!("\nVespDex AsphDex Raporu : {}", beh.display());
            } else {
                println!(
                    "\nVespDex ile analiz etmek için:\n  vespdex \"{}\" --output behavior.json",
                    outcome.capture_path.display()
                );
            }
            if let Some(bsum) = &outcome.banshee_summary {
                println!(
                    "Banshee Ağ IOC'leri    : {} gözlem ({})",
                    bsum.iocs.len(),
                    outcome
                        .banshee_iocs_path
                        .as_ref()
                        .map_or_else(String::new, |p| p.display().to_string())
                );
            }
            if let Some(asum) = &outcome.asphdex_summary {
                println!(
                    "AsphDex Statik Özeti   : skor={:?} verdict={:?} yara={} ({})",
                    asum.score,
                    asum.verdict,
                    asum.yara_hits.len(),
                    outcome
                        .asphdex_static_path
                        .as_ref()
                        .map_or_else(String::new, |p| p.display().to_string())
                );
            }
        }
        Commands::Doctor => {
            println!("=== KineDex Ortam & Hypervisor Kontrolü ===");
            for health in probe_hypervisors().await {
                let status = if health.available { "OK" } else { "YOK" };
                println!(
                    "[{status:3}] {:<34} - {}",
                    health.backend.label(),
                    health.detail
                );
            }
            println!("\n=== Dex Ekosistemi (Kardeş Araçlar) ===");
            let tools = discover_ecosystem_tools();
            if let Some(vbin) = &tools.vespdex {
                println!("[HAZIR  ] VespDex CLI        : {}", vbin.display());
            } else {
                println!("[YOK    ] VespDex CLI");
            }
            if let Some(bbin) = &tools.banshee {
                println!("[HAZIR  ] Banshee behavior   : {}", bbin.display());
            } else {
                println!("[YOK    ] Banshee behavior alt komutu bulunamadı");
            }
            for stale in &tools.banshee_stale_candidates {
                println!("[ESKİ   ] Banshee (behavior yok): {}", stale.display());
            }
            if let (Some(node), Some(asph)) = (&tools.node_bin, &tools.asphdex_cli) {
                println!(
                    "[HAZIR  ] AsphDex CLI        : {} {}",
                    node.display(),
                    asph.display()
                );
            } else {
                println!("[YOK    ] AsphDex CLI (Node + bin/asphdex.js)");
            }
        }
        Commands::Validate { capture_file } => {
            let raw = std::fs::read_to_string(&capture_file)
                .with_context(|| format!("failed to read {}", capture_file.display()))?;
            let doc: VespDexCaptureV1 = serde_json::from_str(&raw)
                .with_context(|| "invalid VespDex capture JSON structure")?;
            validate_vespdex_capture(&doc)?;
            println!(
                "VALID: caseId={} events={} sha256={}",
                doc.case_id,
                doc.events.len(),
                doc.sample_sha256
            );
        }
        Commands::Export {
            run_dir,
            format,
            out,
        } => {
            let report_path = if run_dir.is_dir() {
                run_dir.join("kinedex-report.json")
            } else {
                run_dir.clone()
            };
            let raw = std::fs::read_to_string(&report_path)
                .with_context(|| format!("failed to read {}", report_path.display()))?;
            let report: AnalysisReport = serde_json::from_str(&raw).with_context(|| {
                format!("invalid AnalysisReport JSON in {}", report_path.display())
            })?;

            let (default_name, rendered) = match format {
                ExportFormat::Stix => ("stix-bundle.json", render_stix_bundle(&report)),
                ExportFormat::Defanged => ("iocs-defanged.txt", render_defanged_iocs(&report)),
                ExportFormat::Markdown => ("summary.md", render_markdown_summary(&report)),
            };
            let target_dir = if run_dir.is_dir() {
                run_dir
            } else {
                report_path
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new("."))
                    .to_path_buf()
            };
            let out_path = out.unwrap_or_else(|| target_dir.join(default_name));
            std::fs::write(&out_path, rendered)
                .with_context(|| format!("failed to write {}", out_path.display()))?;
            println!("EXPORTED: {}", out_path.display());
        }
    }

    Ok(())
}
