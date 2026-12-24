//! Explicit local desktop actions. Arguments are passed literally, never to a shell.
use crate::{fsat::Target, scan::Identity};
use std::{io, path::Path, process::Command};

/// Finder launches the bundle's native executable without CLI arguments.
/// Human authority still requires `confirm_launch`; this is only entry routing.
pub fn is_bundle_executable(path: &Path) -> bool {
    path.ends_with(Path::new("Contents/MacOS/raccoon"))
}

pub fn preview(path: &Path, expected: &Identity) -> io::Result<()> {
    let target = Target::open(path, expected)?;
    let extension = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(
        extension.as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "heic"
            | "gif"
            | "webp"
            | "tiff"
            | "bmp"
            | "mp4"
            | "mov"
            | "m4v"
            | "mkv"
            | "webm"
            | "mp3"
            | "m4a"
            | "wav"
            | "flac"
            | "pdf"
    ) || !path.is_file()
        || !target.is_at(path)
    {
        return Err(io::Error::other(
            "Preview supports local images, videos, audio and PDF files only",
        ));
    }
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut c = Command::new("/usr/bin/qlmanage");
        c.arg("-p");
        c
    };
    #[cfg(not(target_os = "macos"))]
    let mut command = Command::new("/usr/bin/xdg-open");
    let mut child = command
        .arg(path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

pub fn reveal(path: &Path, expected: &Identity) -> io::Result<()> {
    let target = Target::open(path, expected)?;
    if !target.is_at(path) {
        return Err(crate::fsat::replaced());
    }
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut c = Command::new("/usr/bin/open");
        c.arg("-R").arg(path);
        c
    };
    #[cfg(not(target_os = "macos"))]
    let mut command = {
        let mut c = Command::new("/usr/bin/xdg-open");
        c.arg(path.parent().ok_or_else(|| io::Error::other("no parent"))?);
        c
    };
    if command.status()?.success() {
        Ok(())
    } else {
        Err(io::Error::other("Could not open the file manager"))
    }
}

/// A native human confirmation replaces the terminal requirement for a launcher.
/// Cancellation or an unavailable dialog fails closed; no server is started.
pub fn confirm_launch() -> io::Result<bool> {
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut c = Command::new("/usr/bin/osascript");
        c.args(["-e", "display dialog \"Open Raccoon? The local browser can review files and perform cleanup with your authority. Nothing is removed without a review.\" with title \"Raccoon\" buttons {\"Cancel\", \"Open Raccoon\"} default button \"Open Raccoon\" cancel button \"Cancel\""]);
        c
    };
    #[cfg(not(target_os = "macos"))]
    let mut command = {
        let mut c = Command::new("/usr/bin/zenity");
        c.args(["--question", "--title=Raccoon", "--text=Open Raccoon? The local browser can review files and perform cleanup with your authority. Nothing is removed without a review.", "--ok-label=Open Raccoon", "--cancel-label=Cancel"]);
        c
    };
    Ok(command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .status()?
        .success())
}

#[cfg(test)]
mod tests {
    #[test]
    fn preview_refuses_installers_and_symlinks_without_launching_apps() {
        let temp = tempfile::tempdir().unwrap();
        let installer = temp.path().join("Setup.dmg");
        std::fs::write(&installer, b"fixture").unwrap();
        let identity = crate::scan::Identity::of(&installer).unwrap();
        assert!(super::preview(&installer, &identity).is_err());
        let link = temp.path().join("picture.png");
        std::os::unix::fs::symlink(&installer, &link).unwrap();
        assert!(super::preview(&link, &identity).is_err());
    }
}
