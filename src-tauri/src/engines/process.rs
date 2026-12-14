//! Safe subprocess execution for scanner adapters (PRD §6.10, §12).
//!
//! Rules enforced here, once, for every tool:
//! * argument arrays only — no shell, no string concatenation,
//! * stdin closed, stdout/stderr captured with hard byte caps,
//! * timeout + cooperative cancellation (watch flag) with child kill,
//! * output summaries are secret-redacted before persistence,
//! * the recorded argv has secret-looking argument values masked.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::watch;

use crate::engines::ExecutionRecord;
use crate::error::{AppError, AppResult};
use crate::redact;

pub const MAX_STDOUT_BYTES: usize = 8 * 1024 * 1024;
/// Lines streamed from a child process are capped here so a runaway tool
/// (e.g. a crawler with no page budget) cannot flood the log tail/DB.
pub const MAX_STDOUT_LINES: usize = 5000;
pub const MAX_STDERR_BYTES: usize = 1024 * 1024;
pub const SUMMARY_CHARS: usize = 4000;

/// Locate an executable by name in PATH (plus an optional extra dir first).
/// Returns the resolved absolute path if found and executable.
pub fn find_binary(name: &str, extra_dir: Option<&Path>) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(dir) = extra_dir {
        candidates.push(dir.join(name));
        #[cfg(windows)]
        candidates.push(dir.join(format!("{name}.exe")));
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            candidates.push(dir.join(name));
            #[cfg(windows)]
            candidates.push(dir.join(format!("{name}.exe")));
        }
    }
    candidates.into_iter().find(|p| is_executable(p))
}

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match std::fs::metadata(path) {
            Ok(md) => md.is_file() && md.permissions().mode() & 0o111 != 0,
            Err(_) => false,
        }
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

/// Mask secret-looking values in an argv for safe persistence/logging.
pub fn sanitize_argv(argv: &[String], extra_secrets: &[String]) -> Vec<String> {
    argv.iter()
        .map(|arg| {
            let mut a = arg.clone();
            // --flag=value where flag looks secret-bearing.
            if let Some((flag, _value)) = a.split_once('=') {
                let f = flag.trim_start_matches('-').to_ascii_lowercase();
                if f.contains("token")
                    || f.contains("secret")
                    || f.contains("password")
                    || f.contains("api-key")
                    || f.contains("apikey")
                    || f.contains("auth")
                {
                    return format!("{flag}={}", redact::REDACTED);
                }
            }
            // Previous-arg-is-a-secret-flag pattern is handled by callers via
            // extra_secrets; literal configured secrets are scrubbed anyway.
            for secret in extra_secrets {
                if !secret.is_empty() && a.contains(secret.as_str()) {
                    a = a.replace(secret.as_str(), redact::REDACTED);
                }
            }
            let (scrubbed, _) = redact::redact_text(&a);
            scrubbed
        })
        .collect()
}

pub struct ProcessOutput {
    pub record: ExecutionRecord,
    pub stdout: String,
    pub stderr: String,
}

/// Run `binary` with `args` (argument array). Honours timeout and the
/// cancellation watch flag. Never spawns a shell.
pub async fn run_process(
    adapter_id: &str,
    binary: &Path,
    args: &[String],
    timeout: Duration,
    cancel: &watch::Receiver<bool>,
    extra_secrets: &[String],
) -> AppResult<ProcessOutput> {
    let mut cmd = Command::new(binary);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let started = Instant::now();
    let mut child = cmd.spawn().map_err(|e| {
        AppError::Internal(format!(
            "failed to start {adapter_id} ({}): {e}",
            binary.display()
        ))
    })?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe.take() {
            let mut chunk = [0u8; 8192];
            loop {
                match pipe.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if buf.len() + n <= MAX_STDOUT_BYTES {
                            buf.extend_from_slice(&chunk[..n]);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        buf
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe.take() {
            let mut chunk = [0u8; 8192];
            loop {
                match pipe.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if buf.len() + n <= MAX_STDERR_BYTES {
                            buf.extend_from_slice(&chunk[..n]);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        buf
    });

    let mut cancel_rx = cancel.clone();

    let (status, timed_out, cancelled) = tokio::select! {
        biased;
        _ = cancel_rx.changed() => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            (None, false, true)
        }
        _ = tokio::time::sleep(timeout) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            (None, true, false)
        }
        s = child.wait() => {
            match s {
                Ok(st) => (Some(st), false, false),
                Err(_) => (None, false, false),
            }
        }
    };

    let stdout_bytes = stdout_task.await.unwrap_or_default();
    let stderr_bytes = stderr_task.await.unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes).to_string();
    let stderr = String::from_utf8_lossy(&stderr_bytes).to_string();
    let duration_ms = started.elapsed().as_millis() as i64;

    let (stdout_summary, _) = redact::summarize(&stdout, SUMMARY_CHARS, extra_secrets);
    let (stderr_summary, _) = redact::summarize(&stderr, SUMMARY_CHARS, extra_secrets);

    Ok(ProcessOutput {
        record: ExecutionRecord {
            adapter_id: adapter_id.to_string(),
            argv: sanitize_argv(
                &std::iter::once(binary.display().to_string())
                    .chain(args.iter().cloned())
                    .collect::<Vec<_>>(),
                extra_secrets,
            ),
            exit_code: status.and_then(|s| s.code()),
            duration_ms,
            stdout_summary,
            stderr_summary,
            timed_out,
            cancelled,
        },
        stdout,
        stderr,
    })
}

/// Probe `--version`-style flags for a binary, returning the first line.
pub async fn probe_version(binary: &Path, flag: &str, timeout: Duration) -> Option<String> {
    let (_, rx) = watch::channel(false);
    let out = run_process(
        "version-probe",
        binary,
        &[flag.to_string()],
        timeout,
        &rx,
        &[],
    )
    .await
    .ok()?;
    let text = if !out.stdout.trim().is_empty() {
        out.stdout.trim()
    } else {
        out.stderr.trim()
    };
    let first = text.lines().next()?.trim().to_string();
    if first.is_empty() {
        None
    } else {
        Some(redact::truncate_chars(&first, 200))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_argv_masks_secret_flags() {
        let argv = vec![
            "tool".into(),
            "--api-key=supersecretvalue".into(),
            "-t".into(),
            "https://example.com".into(),
        ];
        let out = sanitize_argv(&argv, &[]);
        assert_eq!(out[1], format!("--api-key={}", redact::REDACTED));
        assert_eq!(out[3], "https://example.com");
    }

    #[test]
    fn find_binary_locates_cat() {
        assert!(find_binary("cat", None).is_some() || find_binary("cmd", None).is_some());
    }
}
