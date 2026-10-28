//! Running external programs with a deadline and without a shell.

use std::io::{self, Read, Write};
use std::process::{Command, ExitStatus, Stdio};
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
    #[error("i/o error talking to {program}: {source}")]
    Io { program: String, source: io::Error },
}

/// Runs `cmd` to completion, feeding `stdin`, and kills it after `timeout`.
///
/// Output is captured on helper threads so a chatty child cannot deadlock on
/// a full pipe.
pub fn run(mut cmd: Command, stdin: Option<&[u8]>, timeout: Duration) -> Result<Output, RunError> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|source| RunError::Spawn {
        program: program.clone(),
        source,
    })?;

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
    let stdout = child.stdout.take().map(drain);
    let stderr = child.stderr.take().map(drain);

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait().map_err(io_err)? {
            break status;
        }
        if Instant::now() >= deadline {
            // Best effort: the child may have exited between the checks.
            let _ = child.kill();
            let _ = child.wait();
            return Err(RunError::Timeout { program, timeout });
        }
        thread::sleep(Duration::from_millis(10));
    };

    if let Some(writer) = writer {
        // A child that exits without reading stdin closes the pipe; that is
        // its choice, not our error.
        match writer.join() {
            Ok(Ok(())) | Err(_) => {}
            Ok(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe => {}
            Ok(Err(e)) => return Err(io_err(e)),
        }
    }
    let collect =
        |h: Option<thread::JoinHandle<io::Result<Vec<u8>>>>| -> Result<Vec<u8>, RunError> {
            match h {
                Some(h) => h.join().unwrap_or_else(|_| Ok(Vec::new())).map_err(io_err),
                None => Ok(Vec::new()),
            }
        };
    Ok(Output {
        status,
        stdout: collect(stdout)?,
        stderr: collect(stderr)?,
    })
}

fn drain<R: Read + Send + 'static>(mut reader: R) -> thread::JoinHandle<io::Result<Vec<u8>>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf)?;
        Ok(buf)
    })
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
}
