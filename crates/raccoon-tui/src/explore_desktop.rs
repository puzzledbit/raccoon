use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use crate::app::{App, View};

pub struct InspectJob {
    path: PathBuf,
    receiver: Receiver<Option<u64>>,
}

pub fn poll_inspector(app: &mut App, active: &mut Option<InspectJob>) {
    let state = &mut app.explore;
    let selected = (app.view == View::Explore && state.inspector.visible())
        .then(|| state.entries.get(state.cursor))
        .flatten()
        .filter(|entry| !entry.is_dir)
        .map(|entry| &entry.path);
    if let Some(job) = active {
        match job.receiver.try_recv() {
            Err(TryRecvError::Empty) => return,
            result => {
                if selected == Some(&job.path) {
                    state.logical_size = Some((job.path.clone(), result.ok().flatten()));
                }
                *active = None;
            }
        }
    }
    if let Some(path) = selected
        && state
            .logical_size
            .as_ref()
            .is_none_or(|(known, _)| known != path)
    {
        let (sender, receiver) = mpsc::channel();
        let target = path.clone();
        thread::spawn(move || {
            let _ = sender.send(
                raccoon_core::explore::logical_file_size(&target)
                    .ok()
                    .flatten(),
            );
        });
        *active = Some(InspectJob {
            path: path.clone(),
            receiver,
        });
    }
}

pub fn start(path: PathBuf, copy: bool) -> Receiver<String> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let result = if copy {
            copy_path(&path)
        } else {
            reveal_path(&path)
        };
        let message = match (copy, result) {
            (true, Ok(())) => "Path copied.".to_owned(),
            (false, Ok(())) => "Opened in file manager.".to_owned(),
            (true, Err(error)) => format!("Cannot copy path: {error}"),
            (false, Err(error)) => format!("Cannot open file manager: {error}"),
        };
        let _ = sender.send(message);
    });
    receiver
}

pub fn copy_export(text: String) -> Receiver<String> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let message = match copy_bytes(text.as_bytes()) {
            Ok(()) => "Duplicate paths copied as JSON.".to_owned(),
            Err(error) => format!("Cannot copy duplicate paths: {error}"),
        };
        let _ = sender.send(message);
    });
    receiver
}

fn copy_path(path: &Path) -> io::Result<()> {
    copy_bytes(path.as_os_str().as_bytes())
}

fn copy_bytes(bytes: &[u8]) -> io::Result<()> {
    let mut command = if cfg!(target_os = "macos") {
        Command::new("pbcopy")
    } else if std::env::var_os("WAYLAND_DISPLAY").is_some() {
        Command::new("wl-copy")
    } else {
        let mut command = Command::new("xclip");
        command.args(["-selection", "clipboard"]);
        command
    };
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let written = child
        .stdin
        .take()
        .expect("piped clipboard stdin")
        .write_all(bytes);
    let status = child.wait()?;
    written?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("clipboard helper failed"))
    }
}

fn reveal_path(path: &Path) -> io::Result<()> {
    let status = if cfg!(target_os = "macos") {
        Command::new("open")
            .arg("-R")
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
    } else {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("missing parent directory"))?;
        Command::new("xdg-open")
            .arg(parent)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
    };
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("file manager helper failed"))
    }
}
