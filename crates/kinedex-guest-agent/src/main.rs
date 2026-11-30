mod etw_monitor;
mod screenshot;
mod win_monitor;

use anyhow::{Context, Result, bail};
use clap::Parser;
use kinedex_protocol::{
    EventKind, ExecutionPolicy, MAX_ARTIFACT_BYTES, MAX_ARTIFACTS_PER_RUN,
    MAX_CONSOLE_BYTES_PER_RUN, MAX_CONSOLE_CHUNK_BYTES, TelemetryEvent, TelemetrySource,
    WireMessage, decode_hex, encode_hex, read_frame, write_frame,
};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::mpsc;
use win_monitor::{
    DirectoryWriteTracker, JobContainment, NamedPipeTracker, ProcessTreeTracker,
    RegistryRunTracker, ServiceTracker, SocketTracker, TaskTracker, default_watch_dirs,
    snapshot_processes,
};

#[derive(Debug, Parser)]
#[command(
    name = "kinedex-agent",
    about = "KineDex isolated guest VM execution & telemetry agent"
)]
struct Args {
    /// Host orchestrator TCP address (e.g. 192.168.56.1:9440)
    #[arg(long, default_value = "127.0.0.1:9440")]
    host: String,

    /// Staging directory inside the guest VM
    #[arg(long)]
    staging_dir: Option<PathBuf>,

    /// Explicit safety acknowledgement required before executing samples
    #[arg(long)]
    i_am_inside_isolated_vm: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();

    let args = Args::parse();
    if !args.i_am_inside_isolated_vm {
        bail!(
            "Refusing to start kinedex-agent without --i-am-inside-isolated-vm. \
             Only run this agent inside a snapshotted, network-isolated analysis VM."
        );
    }

    let stream = TcpStream::connect(&args.host)
        .await
        .with_context(|| format!("failed to connect to host orchestrator at {}", args.host))?;

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "kinedex-guest".to_string());

    write_frame(
        &mut write_half,
        &WireMessage::AgentHello {
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            os_arch: std::env::consts::ARCH.to_string(),
            hostname,
        },
    )
    .await?;

    let _ack = read_frame(&mut reader).await?;
    let exec_msg = read_frame(&mut reader).await?;

    let (file_name, expected_sha, payload_hex, policy) = match exec_msg {
        WireMessage::ExecuteSample {
            file_name,
            sample_sha256,
            payload_hex,
            policy,
            ..
        } => (file_name, sample_sha256, payload_hex, policy),
        other => bail!("expected ExecuteSample, received {other:?}"),
    };

    let bytes = decode_hex(&payload_hex)?;
    let actual_sha = sha256_hex(&bytes);
    if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
        write_frame(
            &mut write_half,
            &WireMessage::ExecutionFinished {
                exit_code: None,
                timed_out: false,
                error: Some("sample SHA-256 mismatch".to_string()),
            },
        )
        .await?;
        bail!("sample SHA-256 mismatch");
    }

    let safe_name = sanitize_filename(&file_name);
    let staging_dir = args
        .staging_dir
        .unwrap_or_else(|| std::env::temp_dir().join("kinedex-staging"));
    tokio::fs::create_dir_all(&staging_dir).await?;
    let sample_path = staging_dir.join(&safe_name);
    tokio::fs::write(&sample_path, &bytes).await?;

    let (ev_tx, mut ev_rx) = mpsc::channel::<TelemetryEvent>(512);
    let (frame_tx, mut frame_rx) = mpsc::channel::<WireMessage>(16);
    let root_guid = uuid::Uuid::new_v4().to_string();

    let exec_task = execute_staged_sample(
        &sample_path,
        &staging_dir,
        &policy,
        &root_guid,
        ev_tx,
        frame_tx,
        &mut reader,
    );

    // Stream telemetry batches and screenshot frames live to the Host while the sample runs.
    let ((exit_code, timed_out, error), _) = tokio::join!(exec_task, async {
        let mut ev_open = true;
        let mut frame_open = true;
        while ev_open || frame_open {
            tokio::select! {
                res = ev_rx.recv(), if ev_open => {
                    match res {
                        Some(first) => {
                            let mut batch = vec![first];
                            while let Ok(more) = ev_rx.try_recv() {
                                batch.push(more);
                                if batch.len() >= 64 {
                                    break;
                                }
                            }
                            if write_frame(
                                &mut write_half,
                                &WireMessage::TelemetryBatch { events: batch },
                            )
                            .await
                            .is_err()
                            {
                                break;
                            }
                        }
                        None => ev_open = false,
                    }
                }
                res = frame_rx.recv(), if frame_open => {
                    match res {
                        Some(msg) => {
                            if write_frame(&mut write_half, &msg).await.is_err() {
                                break;
                            }
                        }
                        None => frame_open = false,
                    }
                }
            }
        }
    });

    write_frame(
        &mut write_half,
        &WireMessage::ExecutionFinished {
            exit_code,
            timed_out,
            error,
        },
    )
    .await?;

    Ok(())
}

async fn execute_staged_sample(
    sample_path: &Path,
    staging_dir: &Path,
    policy: &ExecutionPolicy,
    root_guid: &str,
    ev_tx: mpsc::Sender<TelemetryEvent>,
    frame_tx: mpsc::Sender<WireMessage>,
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> (Option<i32>, bool, Option<String>) {
    let (mut cmd, display_cmdline) = build_guest_sample_command(sample_path, &policy.args);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return (None, false, Some(format!("spawn failed: {err}")));
        }
    };

    let console_budget = Arc::new(Mutex::new(0usize));
    let stdout_task = child.stdout.take().map(|out| {
        spawn_console_reader(out, "stdout", frame_tx.clone(), Arc::clone(&console_budget))
    });
    let stderr_task = child.stderr.take().map(|err| {
        spawn_console_reader(err, "stderr", frame_tx.clone(), Arc::clone(&console_budget))
    });

    let root_pid = child.id().unwrap_or(0);
    let job = if root_pid != 0 {
        JobContainment::attach_pid(root_pid)
    } else {
        None
    };

    let mut monitors = GuestMonitors {
        proc_tracker: ProcessTreeTracker::new(root_pid, root_guid.to_string()),
        dir_tracker: DirectoryWriteTracker::new(default_watch_dirs(staging_dir)),
        reg_tracker: RegistryRunTracker::new(),
        pipe_tracker: NamedPipeTracker::new(),
        socket_tracker: SocketTracker::new(),
        service_tracker: ServiceTracker::new(),
        task_tracker: TaskTracker::new(),
    };
    let tracked_pids = Arc::new(Mutex::new(if root_pid != 0 {
        HashSet::from([root_pid])
    } else {
        HashSet::new()
    }));
    let session_name = format!("KineDex-ETW-{root_pid}");
    let _etw_session: Option<etw_monitor::EtwSessionHandle> =
        etw_monitor::start_etw_monitor(&session_name, Arc::clone(&tracked_pids), ev_tx.clone());

    let mut start_ev = TelemetryEvent::new_now(
        EventKind::ProcessStart,
        display_cmdline,
        TelemetrySource::GuestAgent,
    );
    start_ev.process_guid = Some(root_guid.to_string());
    start_ev.pid = child.id();
    let _ = ev_tx.send(start_ev).await;

    let timeout = tokio::time::sleep(std::time::Duration::from_secs(policy.timeout_secs));
    tokio::pin!(timeout);
    let mut poll_tick = tokio::time::interval(std::time::Duration::from_millis(200));
    let mut screen_tick = tokio::time::interval(std::time::Duration::from_secs(3));
    let mut screenshot_seq = 0u32;
    let mut artifacts_sent = 0usize;

    loop {
        tokio::select! {
            status = child.wait() => {
                // Drain remaining console output (bounded wait in case a grandchild inherited pipes).
                drain_console_tasks(stdout_task, stderr_task).await;
                // Capture final flush of process/file/registry/pipe writes after exit.
                let sink = policy.collect_artifacts.then_some((&frame_tx, &mut artifacts_sent));
                flush_monitors(&mut monitors, &tracked_pids, &ev_tx, sink).await;
                if policy.capture_screenshots && screenshot_seq == 0 {
                    send_desktop_screenshot(&frame_tx, &mut screenshot_seq).await;
                }
                break match status {
                    Ok(s) => (s.code(), false, None),
                    Err(e) => (None, false, Some(e.to_string())),
                };
            }
            _ = poll_tick.tick() => {
                let sink = policy.collect_artifacts.then_some((&frame_tx, &mut artifacts_sent));
                flush_monitors(&mut monitors, &tracked_pids, &ev_tx, sink).await;
            }
            _ = screen_tick.tick(), if policy.capture_screenshots && screenshot_seq < 6 => {
                send_desktop_screenshot(&frame_tx, &mut screenshot_seq).await;
            }
            _ = &mut timeout => {
                if let Some(j) = &job {
                    j.terminate_tree();
                }
                let _ = child.kill().await;
                drain_console_tasks(stdout_task, stderr_task).await;
                let sink = policy.collect_artifacts.then_some((&frame_tx, &mut artifacts_sent));
                flush_monitors(&mut monitors, &tracked_pids, &ev_tx, sink).await;
                break (None, true, None);
            }
            frame = read_frame(reader) => {
                if matches!(frame, Ok(WireMessage::TerminateExecution)) {
                    if let Some(j) = &job {
                        j.terminate_tree();
                    }
                    let _ = child.kill().await;
                    drain_console_tasks(stdout_task, stderr_task).await;
                    break (None, true, Some("terminated by host".to_string()));
                }
            }
        }
    }
}

fn sanitize_console_line(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c == '\r' || c == '\n' || c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= max_bytes {
        trimmed.to_string()
    } else {
        let mut end = max_bytes;
        while !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        trimmed[..end].trim_end().to_string()
    }
}

fn spawn_console_reader<R: AsyncRead + Unpin + Send + 'static>(
    pipe: R,
    stream_name: &'static str,
    frame_tx: mpsc::Sender<WireMessage>,
    budget: Arc<Mutex<usize>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut lines = BufReader::new(pipe).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let clean = sanitize_console_line(&line, MAX_CONSOLE_CHUNK_BYTES);
            if clean.is_empty() {
                continue;
            }
            let allowed = if let Ok(mut used) = budget.lock() {
                if *used + clean.len() > MAX_CONSOLE_BYTES_PER_RUN {
                    false
                } else {
                    *used += clean.len();
                    true
                }
            } else {
                false
            };
            if !allowed {
                break;
            }
            if frame_tx
                .send(WireMessage::ConsoleOutput {
                    stream: stream_name.to_string(),
                    text: clean,
                })
                .await
                .is_err()
            {
                break;
            }
        }
    })
}

async fn drain_console_tasks(
    stdout_task: Option<tokio::task::JoinHandle<()>>,
    stderr_task: Option<tokio::task::JoinHandle<()>>,
) {
    let timeout_dur = std::time::Duration::from_millis(400);
    for handle in [stdout_task, stderr_task].into_iter().flatten() {
        if tokio::time::timeout(timeout_dur, handle).await.is_err() {
            // Bounded drain ensures detached grandchildren holding stdout never stall shutdown.
        }
    }
}

async fn send_desktop_screenshot(frame_tx: &mpsc::Sender<WireMessage>, seq: &mut u32) {
    let captured = tokio::task::spawn_blocking(|| screenshot::capture_desktop_bmp(640, 360))
        .await
        .ok()
        .flatten();
    if let Some((width, height, bmp)) = captured {
        *seq += 1;
        let timestamp = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        let _ = frame_tx
            .send(WireMessage::ScreenshotFrame {
                sequence: *seq,
                timestamp,
                width,
                height,
                mime_type: "image/bmp".to_string(),
                data_hex: encode_hex(&bmp),
            })
            .await;
    }
}

struct GuestMonitors {
    proc_tracker: ProcessTreeTracker,
    dir_tracker: DirectoryWriteTracker,
    reg_tracker: RegistryRunTracker,
    pipe_tracker: NamedPipeTracker,
    socket_tracker: SocketTracker,
    service_tracker: ServiceTracker,
    task_tracker: TaskTracker,
}

async fn flush_monitors(
    monitors: &mut GuestMonitors,
    tracked_pids: &Arc<Mutex<HashSet<u32>>>,
    ev_tx: &mpsc::Sender<TelemetryEvent>,
    artifact_tx: Option<(&mpsc::Sender<WireMessage>, &mut usize)>,
) {
    let procs = snapshot_processes();
    for ev in monitors.proc_tracker.ingest_snapshot(&procs) {
        if let Some(pid) = ev.pid
            && let Ok(mut set) = tracked_pids.lock()
        {
            set.insert(pid);
        }
        let _ = ev_tx.send(ev).await;
    }
    let remaining = artifact_tx
        .as_ref()
        .map_or(0, |(_, sent)| MAX_ARTIFACTS_PER_RUN.saturating_sub(**sent));
    let (dir_events, dropped_artifacts) = monitors.dir_tracker.poll_changes_with_artifacts(
        remaining > 0,
        MAX_ARTIFACT_BYTES,
        remaining,
    );
    for ev in dir_events {
        let _ = ev_tx.send(ev).await;
    }
    if let Some((tx, sent)) = artifact_tx {
        for art in dropped_artifacts {
            if *sent >= MAX_ARTIFACTS_PER_RUN {
                break;
            }
            let msg = WireMessage::DroppedArtifact {
                file_name: art.file_name,
                guest_path: art.guest_path,
                sha256: art.sha256,
                size_bytes: art.bytes.len() as u64,
                data_hex: encode_hex(&art.bytes),
            };
            if tx.send(msg).await.is_ok() {
                *sent += 1;
            }
        }
    }
    for ev in monitors.reg_tracker.poll_changes() {
        let _ = ev_tx.send(ev).await;
    }
    for ev in monitors.pipe_tracker.poll_changes() {
        let _ = ev_tx.send(ev).await;
    }
    for ev in monitors.socket_tracker.poll_changes() {
        let _ = ev_tx.send(ev).await;
    }
    for ev in monitors.service_tracker.poll_changes() {
        let _ = ev_tx.send(ev).await;
    }
    for ev in monitors.task_tracker.poll_changes() {
        let _ = ev_tx.send(ev).await;
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    encode_hex(&hasher.finalize())
}

fn sanitize_filename(raw: &str) -> String {
    let name = PathBuf::from(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("sample.bin")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect::<String>();
    if name.is_empty() {
        "sample.bin".to_string()
    } else {
        name
    }
}

/// Build the Windows sandbox execution command supporting `.exe`, scripts (`.ps1`, `.bat`, `.vbs`, `.js`, `.hta`), `.msi`, and `.dll`.
fn build_guest_sample_command(sample_path: &Path, extra_args: &[String]) -> (Command, String) {
    let ext = sample_path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let sample_str = sample_path.display().to_string();

    let (program, mut args): (&str, Vec<String>) = match ext.as_str() {
        "ps1" => (
            "powershell.exe",
            vec![
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-ExecutionPolicy".to_string(),
                "Bypass".to_string(),
                "-File".to_string(),
                sample_str,
            ],
        ),
        "bat" | "cmd" | "lnk" => ("cmd.exe", vec!["/C".to_string(), sample_str]),
        "reg" => ("reg.exe", vec!["import".to_string(), sample_str]),
        "inf" => (
            "rundll32.exe",
            vec![
                "setupapi.dll,InstallHinfSection".to_string(),
                "DefaultInstall".to_string(),
                "132".to_string(),
                sample_str,
            ],
        ),
        "vbs" | "vbe" | "js" | "jse" | "wsf" => (
            "wscript.exe",
            vec!["//B".to_string(), "//Nologo".to_string(), sample_str],
        ),
        "hta" => ("mshta.exe", vec![sample_str]),
        "msi" => (
            "msiexec.exe",
            vec!["/i".to_string(), sample_str, "/qn".to_string()],
        ),
        "cpl" => ("control.exe", vec![sample_str]),
        "dll" => {
            let export_fn = extra_args
                .first()
                .map(String::as_str)
                .unwrap_or("DllRegisterServer");
            let target = format!("{sample_str},{export_fn}");
            let mut cmd = Command::new("rundll32.exe");
            cmd.arg(&target);
            if extra_args.len() > 1 {
                cmd.args(&extra_args[1..]);
            }
            let display = if extra_args.len() > 1 {
                format!("rundll32.exe {target} {}", extra_args[1..].join(" "))
            } else {
                format!("rundll32.exe {target}")
            };
            return (cmd, display);
        }
        _ => {
            let mut cmd = Command::new(sample_path);
            cmd.args(extra_args);
            let display = if extra_args.is_empty() {
                sample_str
            } else {
                format!("{sample_str} {}", extra_args.join(" "))
            };
            return (cmd, display);
        }
    };

    args.extend(extra_args.iter().cloned());
    let mut cmd = Command::new(program);
    cmd.args(&args);
    let display = format!("{program} {}", args.join(" "));
    (cmd, display)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_command_builder_dispatches_scripts_msi_dll_and_exe() {
        let (ps_cmd, ps_line) =
            build_guest_sample_command(Path::new(r"C:\Sandbox\stager.ps1"), &["/q".to_string()]);
        assert_eq!(ps_cmd.as_std().get_program(), "powershell.exe");
        assert!(ps_line.contains("-ExecutionPolicy Bypass -File"));
        assert!(ps_line.ends_with("/q"));

        let (bat_cmd, bat_line) = build_guest_sample_command(Path::new(r"C:\Sandbox\run.bat"), &[]);
        assert_eq!(bat_cmd.as_std().get_program(), "cmd.exe");
        assert!(bat_line.starts_with("cmd.exe /C"));

        let (vbs_cmd, _) = build_guest_sample_command(Path::new(r"C:\Sandbox\drop.vbs"), &[]);
        assert_eq!(vbs_cmd.as_std().get_program(), "wscript.exe");

        let (hta_cmd, _) = build_guest_sample_command(Path::new(r"C:\Sandbox\x.hta"), &[]);
        assert_eq!(hta_cmd.as_std().get_program(), "mshta.exe");

        let (msi_cmd, msi_line) = build_guest_sample_command(Path::new(r"C:\Sandbox\p.msi"), &[]);
        assert_eq!(msi_cmd.as_std().get_program(), "msiexec.exe");
        assert!(msi_line.contains("/i"));

        let (dll_cmd, dll_line) = build_guest_sample_command(Path::new(r"C:\Sandbox\p.dll"), &[]);
        assert_eq!(dll_cmd.as_std().get_program(), "rundll32.exe");
        assert!(dll_line.contains(",DllRegisterServer"));

        let (cpl_cmd, cpl_line) =
            build_guest_sample_command(Path::new(r"C:\Sandbox\applet.cpl"), &[]);
        assert_eq!(cpl_cmd.as_std().get_program(), "control.exe");
        assert!(cpl_line.contains("applet.cpl"));

        let (lnk_cmd, lnk_line) =
            build_guest_sample_command(Path::new(r"C:\Sandbox\invoice.lnk"), &[]);
        assert_eq!(lnk_cmd.as_std().get_program(), "cmd.exe");
        assert!(lnk_line.contains("invoice.lnk"));

        let (reg_cmd, reg_line) =
            build_guest_sample_command(Path::new(r"C:\Sandbox\persist.reg"), &[]);
        assert_eq!(reg_cmd.as_std().get_program(), "reg.exe");
        assert!(reg_line.contains("import"));

        let (inf_cmd, inf_line) =
            build_guest_sample_command(Path::new(r"C:\Sandbox\install.inf"), &[]);
        assert_eq!(inf_cmd.as_std().get_program(), "rundll32.exe");
        assert!(inf_line.contains("InstallHinfSection"));

        let (exe_cmd, exe_line) =
            build_guest_sample_command(Path::new(r"C:\Sandbox\app.exe"), &["--fast".to_string()]);
        assert_eq!(exe_cmd.as_std().get_program(), r"C:\Sandbox\app.exe");
        assert_eq!(exe_line, r"C:\Sandbox\app.exe --fast");

        assert_eq!(
            sanitize_console_line("  hello\r\nworld\x00! ", 64),
            "hello  world !"
        );
        assert_eq!(sanitize_console_line("abcdef", 4), "abcd");
    }
}
