//! Running external programs with a deadline and without a shell.

use std::io::{self, Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("failed to start {program}: {source}")]
    Spawn { program: String, source: io::Error },
    #[error("{program} did not finish within {timeout:?}")]
    Timeout { program: String, timeout: Duration },
    #[error("{program} was cancelled")]
    Cancelled { program: String },
    #[error("{program} wrote more than {limit} bytes of output")]
    TooMuchOutput { program: String, limit: usize },
    #[error("{program} left a background process holding its output open")]
    HeldOpen { program: String },
    #[error("i/o error talking to {program}: {source}")]
    Io { program: String, source: io::Error },
}

/// Bounds for one external program run.
#[derive(Debug, Clone, Copy)]
pub struct Limits<'a> {
    pub timeout: Duration,
    /// Per stream; more output is an error.
    pub max_output: usize,
    /// Set from another thread to stop the program early.
    pub cancel: Option<&'a AtomicBool>,
}

impl Limits<'_> {
    pub const fn timeout(timeout: Duration) -> Self {
        Self {
            timeout,
            max_output: 16 * 1024 * 1024,
            cancel: None,
        }
    }
}

/// Runs `cmd` to completion, feeding `stdin`, and kills it after `timeout`.
pub fn run(cmd: Command, stdin: Option<&[u8]>, timeout: Duration) -> Result<Output, RunError> {
    run_with(cmd, stdin, Limits::timeout(timeout))
}

/// Runs `cmd` in its own process group within `limits`.
///
/// Output is captured on helper threads so a chatty child cannot deadlock on
/// a full pipe. When the program exits, times out or is cancelled, its
/// whole process group is killed, so helpers it started cannot keep the
/// pipes (and this call) open.
pub fn run_with(
    mut cmd: Command,
    stdin: Option<&[u8]>,
    limits: Limits<'_>,
) -> Result<Output, RunError> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .process_group(0);
    let mut child = spawn(&mut cmd).map_err(|source| RunError::Spawn {
        program: program.clone(),
        source,
    })?;
    let group = child.id();

    let io_err = |source| RunError::Io {
        program: program.clone(),
        source,
    };
    let writer = match (stdin, child.stdin.take()) {
        (Some(data), Some(mut pipe)) => {
            let data = data.to_vec();
            Some(thread::spawn(move || pipe.write_all(&data)))
        }
        _ => None,
    };
    let stdout = child.stdout.take().map(|r| drain(r, limits.max_output));
    let stderr = child.stderr.take().map(|r| drain(r, limits.max_output));

    let deadline = Instant::now() + limits.timeout;
    let stopped = loop {
        if let Some(status) = child.try_wait().map_err(io_err)? {
            break Ok(status);
        }
        if limits.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            break Err(RunError::Cancelled {
                program: program.clone(),
            });
        }
        if Instant::now() >= deadline {
            break Err(RunError::Timeout {
                program: program.clone(),
                timeout: limits.timeout,
            });
        }
        thread::sleep(Duration::from_millis(10));
    };
    kill_group(group);
    let _ = child.wait();
    let status = stopped?;

    if let Some(writer) = writer {
        // A child that exits without reading stdin closes the pipe; that is
        // its choice, not our error.
        match writer.join() {
            Ok(Ok(())) | Err(_) => {}
            Ok(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe => {}
            Ok(Err(e)) => return Err(io_err(e)),
        }
    }
    // The group is dead, so the pipes close at once unless a helper escaped
    // the group (setsid) and still holds them; do not wait for that.
    let collect = |rx: Option<Receiver<io::Result<Drained>>>| -> Result<Vec<u8>, RunError> {
        let Some(rx) = rx else { return Ok(Vec::new()) };
        match rx.recv_timeout(READER_GRACE) {
            Ok(Ok(Drained {
                data,
                overflow: false,
            })) => Ok(data),
            Ok(Ok(Drained { overflow: true, .. })) => Err(RunError::TooMuchOutput {
                program: program.clone(),
                limit: limits.max_output,
            }),
            Ok(Err(e)) => Err(io_err(e)),
            Err(_) => Err(RunError::HeldOpen {
                program: program.clone(),
            }),
        }
    };
    Ok(Output {
        status,
        stdout: collect(stdout)?,
        stderr: collect(stderr)?,
    })
}

/// Starts `cmd`, retrying briefly while the executable is busy: on Linux a
/// file that was just written can still be open for writing in a child
/// another thread is forking, which makes `exec` fail with ETXTBSY.
fn spawn(cmd: &mut Command) -> io::Result<std::process::Child> {
    let mut tries = 0;
    loop {
        match cmd.spawn() {
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && tries < 5 => {
                tries += 1;
                thread::sleep(Duration::from_millis(20));
            }
            result => return result,
        }
    }
}

/// Kills every process in the group led by `pid`; it is gone already when
/// the program and its helpers exited on their own.
#[allow(unsafe_code)]
fn kill_group(pid: u32) {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return;
    };
    // SAFETY: kill(2) has no memory-safety preconditions; a negative pid
    // addresses the process group created for this child by
    // `process_group(0)`, so no unrelated process is signalled.
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
}

/// How long output readers may take after the program's group was killed.
const READER_GRACE: Duration = Duration::from_secs(2);

struct Drained {
    data: Vec<u8>,
    overflow: bool,
}

/// Reads a stream to its end on a helper thread, keeping at most `limit`
/// bytes. The result arrives on the returned channel; a reader stuck on a
/// pipe held open elsewhere is abandoned rather than joined.
fn drain<R: Read + Send + 'static>(mut reader: R, limit: usize) -> Receiver<io::Result<Drained>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(read_capped(&mut reader, limit));
    });
    rx
}

fn read_capped(reader: &mut impl Read, limit: usize) -> io::Result<Drained> {
    let mut data = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let mut overflow = false;
    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if data.len() + n > limit {
            overflow = true;
        } else {
            data.extend_from_slice(&chunk[..n]);
        }
    }
    Ok(Drained { data, overflow })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_output_and_feeds_stdin() {
        let out = run(Command::new("cat"), Some(b"hello"), Duration::from_secs(5)).unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"hello");
    }

    #[test]
    fn times_out_and_kills() {
        let mut cmd = Command::new("sleep");
        cmd.arg("5");
        let started = Instant::now();
        let err = run(cmd, None, Duration::from_millis(100)).unwrap_err();
        assert!(matches!(err, RunError::Timeout { .. }));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn missing_program_is_a_spawn_error() {
        let err = run(
            Command::new("raccoon-no-such-program"),
            None,
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(matches!(err, RunError::Spawn { .. }));
    }

    #[test]
    fn helpers_holding_the_pipe_do_not_outlive_the_call() {
        // The shell exits at once but leaves a sleeping helper holding stdout.
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 30 & echo started"]);
        let started = Instant::now();
        let out = run(cmd, None, Duration::from_secs(20)).unwrap();
        assert_eq!(out.stdout, b"started\n");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn output_is_capped() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "head -c 200000 /dev/zero"]);
        let limits = Limits {
            max_output: 1000,
            ..Limits::timeout(Duration::from_secs(5))
        };
        assert!(matches!(
            run_with(cmd, None, limits),
            Err(RunError::TooMuchOutput { .. })
        ));
    }

    #[test]
    fn cancel_stops_the_program() {
        let cancel = AtomicBool::new(true);
        let mut cmd = Command::new("sleep");
        cmd.arg("30");
        let limits = Limits {
            cancel: Some(&cancel),
            ..Limits::timeout(Duration::from_secs(20))
        };
        let started = Instant::now();
        assert!(matches!(
            run_with(cmd, None, limits),
            Err(RunError::Cancelled { .. })
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn helpers_that_escape_the_group_cannot_hang_the_call() {
        // perl's setsid() moves the helper out of the process group, so the
        // group kill misses it and it keeps stdout open.
        let mut cmd = Command::new("perl");
        cmd.args([
            "-e",
            "use POSIX; if (fork() == 0) { POSIX::setsid(); sleep 5; exit } print \"x\"",
        ]);
        let started = Instant::now();
        let err = run(cmd, None, Duration::from_secs(20)).unwrap_err();
        assert!(matches!(err, RunError::HeldOpen { .. }), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }
}
