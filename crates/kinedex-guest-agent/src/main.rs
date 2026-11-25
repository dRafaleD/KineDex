mod etw_monitor;
mod screenshot;
mod win_monitor;

use anyhow::{Context, Result, bail};
use clap::Parser;
use kinedex_protocol::{
    EventKind, ExecutionPolicy, MAX_ARTIFACT_BYTES, MAX_ARTIFACTS_PER_RUN, TelemetryEvent,
    TelemetrySource, WireMessage, decode_hex, encode_hex, read_frame, write_frame,
};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use tokio::io::BufReader;
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::mpsc;
use win_monitor::{
    DirectoryWriteTracker, JobContainment, ProcessTreeTracker, RegistryRunTracker,
    default_watch_dirs, snapshot_processes,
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
    sample_path: &PathBuf,
    staging_dir: &Path,
    policy: &ExecutionPolicy,
    root_guid: &str,
    ev_tx: mpsc::Sender<TelemetryEvent>,
    frame_tx: mpsc::Sender<WireMessage>,
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> (Option<i32>, bool, Option<String>) {
    let mut dir_tracker = DirectoryWriteTracker::new(default_watch_dirs(staging_dir));
    let mut reg_tracker = RegistryRunTracker::new();

    let mut cmd = Command::new(sample_path);
    cmd.args(&policy.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return (None, false, Some(format!("spawn failed: {err}")));
        }
    };

    let root_pid = child.id().unwrap_or(0);
    let job = if root_pid != 0 {
        JobContainment::attach_pid(root_pid)
    } else {
        None
    };

    let mut proc_tracker = ProcessTreeTracker::new(root_pid, root_guid.to_string());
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
        sample_path.display().to_string(),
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
                // Capture final flush of process/file/registry writes after exit.
                let sink = policy.collect_artifacts.then_some((&frame_tx, &mut artifacts_sent));
                flush_monitors(&mut proc_tracker, &mut dir_tracker, &mut reg_tracker, &tracked_pids, &ev_tx, sink).await;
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
                flush_monitors(&mut proc_tracker, &mut dir_tracker, &mut reg_tracker, &tracked_pids, &ev_tx, sink).await;
            }
            _ = screen_tick.tick(), if policy.capture_screenshots && screenshot_seq < 6 => {
                send_desktop_screenshot(&frame_tx, &mut screenshot_seq).await;
            }
            _ = &mut timeout => {
                if let Some(j) = &job {
                    j.terminate_tree();
                }
                let _ = child.kill().await;
                let sink = policy.collect_artifacts.then_some((&frame_tx, &mut artifacts_sent));
                flush_monitors(&mut proc_tracker, &mut dir_tracker, &mut reg_tracker, &tracked_pids, &ev_tx, sink).await;
                break (None, true, None);
            }
            frame = read_frame(reader) => {
                if matches!(frame, Ok(WireMessage::TerminateExecution)) {
                    if let Some(j) = &job {
                        j.terminate_tree();
                    }
                    let _ = child.kill().await;
                    break (None, true, Some("terminated by host".to_string()));
                }
            }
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

async fn flush_monitors(
    proc_tracker: &mut ProcessTreeTracker,
    dir_tracker: &mut DirectoryWriteTracker,
    reg_tracker: &mut RegistryRunTracker,
    tracked_pids: &Arc<Mutex<HashSet<u32>>>,
    ev_tx: &mpsc::Sender<TelemetryEvent>,
    artifact_tx: Option<(&mpsc::Sender<WireMessage>, &mut usize)>,
) {
    let procs = snapshot_processes();
    for ev in proc_tracker.ingest_snapshot(&procs) {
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
    let (dir_events, dropped_artifacts) =
        dir_tracker.poll_changes_with_artifacts(remaining > 0, MAX_ARTIFACT_BYTES, remaining);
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
    for ev in reg_tracker.poll_changes() {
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
