//! Running external programs with a deadline and without a shell.

use std::io::{self, Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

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
/// a full pipe. Stdin is written without blocking the process wait loop.
/// On exit, timeout or cancellation, the runner closes stdin and kills the
/// process group. Output still held open elsewhere gets a bounded wait.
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
    let mut input = stdin.unwrap_or_default();
    let mut writer = child.stdin.take().filter(|_| !input.is_empty());
    let stdout = child.stdout.take().map(|r| drain(r, limits.max_output));
    let stderr = child.stderr.take().map(|r| drain(r, limits.max_output));

    let deadline = Instant::now() + limits.timeout;
    let stopped = (|| {
        if let Some(pipe) = &writer {
            nonblocking(pipe).map_err(io_err)?;
        }
        loop {
            if let Some(status) = child.try_wait().map_err(io_err)? {
                return Ok(status);
            }
            if limits.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(RunError::Cancelled {
                    program: program.clone(),
                });
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(RunError::Timeout {
                    program: program.clone(),
                    timeout: limits.timeout,
                });
            }
            if !feed_stdin(&mut writer, &mut input).map_err(io_err)? {
                thread::sleep(remaining.min(Duration::from_millis(10)));
            }
        }
    })();
    drop(writer);
    kill_group(group);
    let _ = child.wait();
    let status = stopped?;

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

fn nonblocking(fd: impl std::os::fd::AsFd) -> io::Result<()> {
    fcntl_setfl(&fd, fcntl_getfl(&fd)? | OFlags::NONBLOCK)?;
    Ok(())
}

/// Makes one bounded write, returning whether the runner should immediately
/// check the child and deadline again. Completion closes stdin to send EOF.
fn feed_stdin(writer: &mut Option<impl Write>, input: &mut &[u8]) -> io::Result<bool> {
    let Some(pipe) = writer else {
        return Ok(false);
    };
    match pipe.write(&input[..input.len().min(64 * 1024)]) {
        Ok(0) => Err(io::ErrorKind::WriteZero.into()),
        Ok(written) => {
            *input = &input[written..];
            if input.is_empty() {
                *writer = None;
            }
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(true),
        // A child may close stdin without consuming the whole payload.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
            *writer = None;
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Starts `cmd`, retrying briefly while the executable is busy: on Linux a
/// file that was just written can still be open for writing in a child
/// another thread is forking, which makes `exec` fail with ETXTBSY.
fn spawn(cmd: &mut Command) -> io::Result<std::process::Child> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    preserve_exec_errors(cmd);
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

/// User-mode x86 emulators can turn `posix_spawn` `ENOENT` into exit 127.
/// Force the standard fork/exec error pipe without reclassifying real exits.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[allow(unsafe_code)]
fn preserve_exec_errors(cmd: &mut Command) {
    // SAFETY: this callback does nothing before exec: no allocation, locks,
    // syscalls, captured references or unwinding. Command handles the error pipe.
    unsafe {
        cmd.pre_exec(|| Ok(()));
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
    fn full_stdin_pipe_does_not_block_and_can_be_closed() {
        let (mut reader, writer) = io::pipe().unwrap();
        nonblocking(&writer).unwrap();
        let mut writer = Some(writer);
        let data = vec![42; 8 * 1024 * 1024];
        let mut remaining = data.as_slice();
        while feed_stdin(&mut writer, &mut remaining).unwrap() {}
        assert_ne!(remaining.len(), 0);
        assert!(remaining.len() < data.len());
        assert!(writer.is_some(), "backpressure does not close stdin");
        drop(writer);
        let mut received = Vec::new();
        reader.read_to_end(&mut received).unwrap();
        assert_eq!(received.as_slice(), &data[..data.len() - remaining.len()]);
    }

    #[test]
    fn feeds_large_and_empty_input_then_sends_eof() {
        let data: Vec<u8> = (0..=255).cycle().take(1024 * 1024).collect();
        for input in [Some(data.as_slice()), Some(&[][..]), None] {
            let out = run(Command::new("cat"), input, Duration::from_secs(5)).unwrap();
            assert!(out.status.success());
            assert_eq!(out.stdout, input.unwrap_or_default());
        }
    }

    #[test]
    fn early_exit_with_large_unread_input_is_successful() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "exec 0<&-; printf done"]);
        let data = vec![42; 8 * 1024 * 1024];
        let out = run(cmd, Some(&data), Duration::from_secs(5)).unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"done");
    }

    #[test]
    fn times_out_and_kills() {
        let mut cmd = Command::new("sleep");
        cmd.arg("5");
        let started = Instant::now();
        let data = vec![42; 8 * 1024 * 1024];
        let err = run(cmd, Some(&data), Duration::from_millis(200)).unwrap_err();
        assert!(matches!(err, RunError::Timeout { .. }));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn missing_program_is_a_spawn_error() {
        for program in ["raccoon-no-such-program", "/nonexistent/raccoon"] {
            let err = run(Command::new(program), None, Duration::from_secs(1)).unwrap_err();
            assert!(
                matches!(err, RunError::Spawn {source, ..} if source.kind() == io::ErrorKind::NotFound)
            );
        }
    }

    #[test]
    fn a_real_exit_127_remains_a_program_result() {
        let mut command = Command::new("sh");
        command.args(["-c", "exit 127"]);
        let result = run(command, None, Duration::from_secs(1)).unwrap();
        assert_eq!(result.status.code(), Some(127));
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
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("read");
        let cancel = AtomicBool::new(false);
        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            "IFS= read -r line && : > \"$1\" && exec sleep 10",
            "sh",
        ])
        .arg(&marker);
        let limits = Limits {
            cancel: Some(&cancel),
            ..Limits::timeout(Duration::from_secs(7))
        };
        let mut data = vec![42; 8 * 1024 * 1024];
        data[0] = b'\n';
        thread::scope(|scope| {
            let watcher = scope.spawn(|| {
                let deadline = Instant::now() + Duration::from_secs(5);
                while !marker.exists() && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(5));
                }
                let read_input = marker.exists();
                cancel.store(true, Ordering::Relaxed);
                read_input
            });
            let result = run_with(cmd, Some(&data), limits);
            assert!(watcher.join().unwrap(), "child did not read stdin");
            assert!(
                matches!(result, Err(RunError::Cancelled { .. })),
                "{result:?}"
            );
        });
    }

    #[test]
    fn helpers_that_escape_the_group_cannot_hang_the_call() {
        // perl's setsid() moves the helper out of the process group, so the
        // group kill misses it and it keeps stdout open.
        let mut cmd = Command::new("perl");
        cmd.args([
            "-e",
            r#"
                use POSIX;
                pipe(my $reader, my $writer) or die "pipe: $!";
                my $pid = fork();
                defined $pid or die "fork: $!";
                if ($pid == 0) {
                    close $reader;
                    POSIX::setsid() >= 0 or die "setsid: $!";
                    syswrite($writer, "1") == 1 or die "signal ready: $!";
                    close $writer;
                    sleep 5;
                    exit;
                }
                close $writer;
                sysread($reader, my $ready, 1) == 1 or die "helper did not escape";
                print "x";
            "#,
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
