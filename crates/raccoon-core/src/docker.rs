//! Docker's reclaimable space, reported for the user, never removed.
//!
//! Docker keeps its data inside a VM disk image or a daemon-owned
//! directory, so it cannot be cleaned as paths. raccoon reads what
//! `docker system df` reports and shows the command the user can run.
//! Only a local daemon is asked: a remote one is a network call and is not
//! this machine's disk.

use std::path::Path;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::process::{self, Limits, RunError};
use crate::util::sanitize_display;

/// `docker system df` asks the daemon, which can be slow to answer.
const TIMEOUT: Duration = Duration::from_secs(10);
/// Docker's error text can be long; the first line, shortened, is enough.
const MAX_REASON: usize = 200;
/// The type `docker system prune` leaves alone.
const VOLUMES: &str = "Local Volumes";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DockerUsage {
    Ok {
        /// At most what `command` frees: Docker's reclaimable estimate
        /// without volumes, which the command keeps.
        reclaimable_bytes: u64,
        /// Every type `docker system df` reports, volumes included.
        by_type: Vec<DockerType>,
        command: &'static str,
        note: &'static str,
    },
    /// Not asked or no usable answer: the daemon is remote or stopped, or
    /// its output was not understood.
    Unavailable { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DockerType {
    /// `Images`, `Containers`, `Local Volumes` or `Build Cache`.
    #[serde(rename = "type")]
    pub kind: String,
    pub size_bytes: u64,
    pub reclaimable_bytes: u64,
}

/// One line of `docker system df --format '{{json .}}'`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Row {
    #[serde(rename = "Type")]
    kind: String,
    size: String,
    reclaimable: String,
}

/// The local daemon's usage, or `None` when docker is not installed.
pub fn usage(cancel: &AtomicBool) -> Option<DockerUsage> {
    let host = std::env::var("DOCKER_HOST").ok();
    usage_with(Path::new("docker"), host.as_deref(), cancel)
}

/// Runs `scan` and, if given, the Docker `probe` at the same time, so the
/// answer adds no time to a scan.
pub fn alongside<T: Send>(
    probe: Option<impl FnOnce() -> Option<DockerUsage> + Send>,
    scan: impl FnOnce() -> T + Send,
) -> (T, Option<DockerUsage>) {
    std::thread::scope(|s| {
        let docker = probe.map(|probe| s.spawn(probe));
        let report = scan();
        (report, docker.and_then(|t| t.join().ok().flatten()))
    })
}

/// [`usage`] with an explicit program and `DOCKER_HOST` value.
pub fn usage_with(
    program: &Path,
    docker_host: Option<&str>,
    cancel: &AtomicBool,
) -> Option<DockerUsage> {
    // docker treats an empty DOCKER_HOST as unset and follows the context.
    let docker_host = docker_host.filter(|h| !h.is_empty());
    let unavailable = |reason: String| Some(DockerUsage::Unavailable { reason });
    if let Some(host) = docker_host.filter(|h| !h.starts_with("unix://")) {
        let scheme = host.split("://").next().unwrap_or("?");
        return unavailable(format!(
            "DOCKER_HOST points at a {} daemon; raccoon only asks a local one",
            sanitize_display(scheme)
        ));
    }
    if docker_host.is_none() {
        // The current context decides where docker connects; reading it is
        // local.
        let endpoint = match run(
            program,
            &[
                "context",
                "inspect",
                "--format",
                "{{.Endpoints.docker.Host}}",
            ],
            cancel,
        )? {
            Ok(out) => out,
            Err(reason) => return unavailable(reason),
        };
        let endpoint = endpoint.trim();
        if !endpoint.starts_with("unix://") {
            let scheme = endpoint.split("://").next().unwrap_or("?");
            return unavailable(format!(
                "the docker context points at a {} daemon; raccoon only asks a local one",
                sanitize_display(scheme)
            ));
        }
    }
    let out = match run(program, &["system", "df", "--format", "{{json .}}"], cancel)? {
        Ok(out) => out,
        Err(reason) => return unavailable(reason),
    };
    let mut by_type = Vec::new();
    for line in out.lines().filter(|l| !l.trim().is_empty()) {
        match parse_row(line) {
            Some(t) => by_type.push(t),
            None => return unavailable("unexpected `docker system df` output".to_owned()),
        }
    }
    Some(DockerUsage::Ok {
        reclaimable_bytes: by_type
            .iter()
            .filter(|t| t.kind != VOLUMES)
            .fold(0, |sum, t| sum.saturating_add(t.reclaimable_bytes)),
        by_type,
        command: "docker system prune",
        note: "advice for the user, who decides: the command removes stopped containers, unused networks, dangling images and build cache, and keeps volumes; raccoon only reads `docker system df`",
    })
}

/// Runs docker; `None` when it is not installed, else its stdout or why
/// it gave none.
fn run(program: &Path, args: &[&str], cancel: &AtomicBool) -> Option<Result<String, String>> {
    let mut cmd = Command::new(program);
    cmd.args(args).env("LC_ALL", "C");
    let limits = Limits {
        cancel: Some(cancel),
        ..Limits::timeout(TIMEOUT)
    };
    Some(match process::run_with(cmd, None, limits) {
        Err(RunError::Spawn { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            return None;
        }
        Err(e) => Err(short(&e.to_string())),
        Ok(out) if !out.status.success() => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            Err(short(stderr.lines().next().unwrap_or("docker failed")))
        }
        Ok(out) => Ok(String::from_utf8_lossy(&out.stdout).into_owned()),
    })
}

fn short(text: &str) -> String {
    sanitize_display(text.trim())
        .chars()
        .take(MAX_REASON)
        .collect()
}

fn parse_row(line: &str) -> Option<DockerType> {
    let row: Row = serde_json::from_str(line).ok()?;
    let size_bytes = parse_size(&row.size)?;
    // "1.2GB (50%)"
    let reclaimable_bytes = parse_size(row.reclaimable.split(' ').next()?)?;
    (reclaimable_bytes <= size_bytes).then(|| DockerType {
        kind: sanitize_display(&row.kind),
        size_bytes,
        reclaimable_bytes,
    })
}

/// Parses Docker's decimal sizes: `0B`, `12.5kB`, `800MB`, `1.2GB`, `3TB`.
fn parse_size(raw: &str) -> Option<u64> {
    let raw = raw.trim();
    let split = raw.find(|c: char| c.is_ascii_alphabetic())?;
    let (number, unit) = raw.split_at(split);
    let factor: f64 = match unit {
        "B" => 1.0,
        "kB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        "TB" => 1e12,
        "PB" => 1e15,
        _ => return None,
    };
    let value: f64 = number.trim().parse().ok()?;
    let bytes = value * factor;
    // Larger than any disk: not an answer to trust.
    if !bytes.is_finite() || !(0.0..1e18).contains(&bytes) {
        return None;
    }
    // Rounded to whole bytes; Docker already rounded the value it printed.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Some(bytes.round() as u64)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use std::path::PathBuf;

    use super::*;

    fn fake(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("docker");
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// A local context, then `df` output.
    fn local(df: &str) -> String {
        format!(
            "case \"$*\" in 'context inspect'*) echo unix:///var/run/docker.sock;; *) printf '%s\\n' {df};; esac"
        )
    }

    fn no_cancel() -> AtomicBool {
        AtomicBool::new(false)
    }

    #[test]
    fn sizes_parse_like_docker_prints_them() {
        assert_eq!(parse_size("0B"), Some(0));
        assert_eq!(parse_size("12.5kB"), Some(12_500));
        assert_eq!(parse_size("800MB"), Some(800_000_000));
        assert_eq!(parse_size("1.234GB"), Some(1_234_000_000));
        assert_eq!(parse_size("1GiB"), None);
        assert_eq!(parse_size("-1GB"), None);
        assert_eq!(parse_size("NaNGB"), None);
        assert_eq!(parse_size("99999999PB"), None);
        assert_eq!(parse_size("GB"), None);
    }

    #[test]
    fn the_headline_leaves_out_volumes_which_prune_keeps() {
        let dir = tempfile::tempdir().unwrap();
        let docker = fake(
            dir.path(),
            &local(
                r#"'{"Reclaimable":"1.2GB (50%)","Size":"2.4GB","Type":"Images"}' '{"Reclaimable":"800MB (100%)","Size":"800MB","Type":"Build Cache"}' '{"Reclaimable":"3GB (100%)","Size":"3GB","Type":"Local Volumes"}'"#,
            ),
        );
        let Some(DockerUsage::Ok {
            reclaimable_bytes,
            by_type,
            command,
            ..
        }) = usage_with(&docker, None, &no_cancel())
        else {
            panic!("expected a report");
        };
        assert_eq!(reclaimable_bytes, 2_000_000_000);
        assert_eq!(by_type.len(), 3, "volumes are still listed");
        assert_eq!(command, "docker system prune");
    }

    #[test]
    fn remote_daemons_are_not_asked() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("calls");
        let docker = fake(
            dir.path(),
            &format!(
                "echo \"$*\" >> {}\ncase \"$*\" in 'context inspect'*) echo ssh://build-box;; *) echo '{{}}';; esac",
                log.display()
            ),
        );
        let reason = |usage| match usage {
            Some(DockerUsage::Unavailable { reason }) => reason,
            other => panic!("{other:?}"),
        };
        assert!(
            reason(usage_with(
                &docker,
                Some("tcp://10.0.0.5:2376"),
                &no_cancel()
            ))
            .contains("tcp")
        );
        assert!(
            !log.exists(),
            "DOCKER_HOST alone decides; docker is not run"
        );
        assert!(reason(usage_with(&docker, None, &no_cancel())).contains("ssh"));
        assert!(
            reason(usage_with(&docker, Some(""), &no_cancel())).contains("ssh"),
            "an empty DOCKER_HOST means the context decides"
        );
        let calls = fs::read_to_string(&log).unwrap();
        assert_eq!(
            calls.lines().collect::<Vec<_>>(),
            ["context inspect --format {{.Endpoints.docker.Host}}"; 2],
            "only the context is read, never `system df`"
        );
    }

    #[test]
    fn a_stopped_daemon_or_odd_output_is_unavailable_and_missing_docker_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let down = fake(
            dir.path(),
            "case \"$*\" in 'context inspect'*) echo unix:///x;; *) echo 'Cannot connect to the Docker daemon' >&2; exit 1;; esac",
        );
        let usage = usage_with(&down, None, &no_cancel());
        assert!(
            matches!(&usage, Some(DockerUsage::Unavailable { reason }) if reason.contains("Cannot connect")),
            "{usage:?}"
        );
        let dir = tempfile::tempdir().unwrap();
        let odd = fake(dir.path(), &local("'not json'"));
        assert!(matches!(
            usage_with(&odd, None, &no_cancel()),
            Some(DockerUsage::Unavailable { .. })
        ));
        let dir = tempfile::tempdir().unwrap();
        let inconsistent = fake(
            dir.path(),
            &local(r#"'{"Reclaimable":"9GB (900%)","Size":"1GB","Type":"Images"}'"#),
        );
        assert!(matches!(
            usage_with(&inconsistent, None, &no_cancel()),
            Some(DockerUsage::Unavailable { .. })
        ));
        assert_eq!(
            usage_with(Path::new("/nonexistent/docker"), None, &no_cancel()),
            None
        );
    }

    #[test]
    fn a_cancelled_probe_stops_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let slow = fake(dir.path(), "sleep 30");
        let started = std::time::Instant::now();
        let usage = usage_with(&slow, Some("unix:///x"), &AtomicBool::new(true));
        assert!(matches!(usage, Some(DockerUsage::Unavailable { .. })));
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
