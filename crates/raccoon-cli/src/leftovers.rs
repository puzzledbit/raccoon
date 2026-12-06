use crate::{Exit, args::LeftoversAction, commands::Ctx};

#[cfg(not(target_os = "macos"))]
pub fn run(_: &Ctx, _: LeftoversAction) -> anyhow::Result<Exit> {
    anyhow::bail!("leftovers is available on macOS only")
}

#[cfg(target_os = "macos")]
pub use macos::run;

#[cfg(target_os = "macos")]
mod macos {
    use std::fs::{self, OpenOptions};
    use std::io::{self, Write};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::{Component, Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use anyhow::{Context, ensure};
    use raccoon_core::process::{Limits, run_with};
    use raccoon_core::size::{Progress, measure};
    use raccoon_core::util::{human_bytes, now, read_regular_bounded, sanitize_display};
    use serde::{Deserialize, Serialize};

    use super::{Ctx, Exit, LeftoversAction};
    use crate::output::Table;

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Record {
        version: u8,
        bundle: PathBuf,
        identifier: String,
        recorded_at: i64,
    }

    fn valid_identifier(id: &str) -> bool {
        id.len() <= 255
            && id.contains('.')
            && id.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
    }

    fn app_path(path: &Path) -> bool {
        path.is_absolute()
            && path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
            && !path.components().any(|part| part == Component::ParentDir)
    }

    fn bundle_id(bundle: &Path) -> anyhow::Result<String> {
        ensure!(app_path(bundle), "expected a macOS .app directory");
        let info = bundle.join("Contents/Info.plist");
        ensure!(
            info.canonicalize()? == info,
            "the bundle metadata path contains a symlink"
        );
        let input = read_regular_bounded(&info, 1024 * 1024)?;
        let mut command = Command::new("/usr/bin/plutil");
        command.args([
            "-extract",
            "CFBundleIdentifier",
            "raw",
            "-expect",
            "string",
            "-o",
            "-",
            "--",
            "-",
        ]);
        let result = run_with(
            command,
            Some(&input),
            Limits {
                timeout: Duration::from_secs(5),
                max_output: 4096,
                cancel: None,
            },
        )?;
        ensure!(
            result.status.success(),
            "could not read CFBundleIdentifier from Info.plist"
        );
        let identifier = std::str::from_utf8(&result.stdout)?.trim_end_matches('\n');
        ensure!(valid_identifier(identifier), "invalid CFBundleIdentifier");
        Ok(identifier.to_owned())
    }

    fn record(ctx: &Ctx, app: &Path, output: &Path) -> anyhow::Result<Exit> {
        let bundle = ctx.resolve(app)?;
        let identifier = bundle_id(&bundle)?;
        let record = Record {
            version: 1,
            bundle,
            identifier,
            recorded_at: now(),
        };
        let bytes = serde_json::to_vec_pretty(&record)?;
        let mut target = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(output)?;
        target.write_all(&bytes)?;
        target.sync_all()?;
        println!("Recorded {} at {}.", record.identifier, display(output));
        Ok(Exit::Ok)
    }

    fn display(path: &Path) -> String {
        sanitize_display(&path.display().to_string())
    }

    fn path_exists(path: &Path) -> io::Result<bool> {
        match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn report(ctx: &Ctx, source: &Path) -> anyhow::Result<Exit> {
        let record: Record = serde_json::from_slice(&read_regular_bounded(source, 16 * 1024)?)
            .context("invalid app record")?;
        ensure!(
            record.version == 1 && app_path(&record.bundle) && valid_identifier(&record.identifier),
            "invalid app record"
        );
        println!(
            "{} · recorded bundle {}",
            record.identifier,
            display(&record.bundle)
        );
        if path_exists(&record.bundle)? {
            println!("The recorded bundle path still exists.");
            return Ok(Exit::Ok);
        }
        let bundle_name = record.bundle.file_name().context("missing bundle name")?;
        for applications in [
            PathBuf::from("/Applications"),
            ctx.env().home.join("Applications"),
        ] {
            if path_exists(&applications.join(bundle_name))? {
                println!(
                    "A bundle with this name exists in {}.",
                    display(&applications)
                );
                return Ok(Exit::Ok);
            }
        }
        let mut table = Table::new(&["ALLOCATED", "STATUS", "PATH"]).right_align(&[0]);
        let mut count = 0;
        let mut partial = false;
        for directory in ["Library/Caches", "Library/Logs"] {
            let path = ctx.env().home.join(directory).join(&record.identifier);
            if !path_exists(&path)? {
                continue;
            }
            count += 1;
            if let Err(reason) = raccoon_core::protect::check(ctx.env(), &path, true) {
                table.row([
                    "—".to_owned(),
                    format!("Protected ({reason})"),
                    display(&path),
                ]);
                continue;
            }
            let usage = measure(&path, &Progress::default(), &AtomicBool::new(false));
            let incomplete = usage.unreadable > 0 || usage.foreign_mounts > 0;
            partial |= incomplete;
            let status = if incomplete {
                "Partial estimate"
            } else {
                "Review"
            };
            table.row([human_bytes(usage.bytes), status.to_owned(), display(&path)]);
        }
        if count == 0 {
            println!("No exact bundle-ID cache or log paths found.");
        } else {
            table.print();
            println!("Exact bundle-ID matches. Another copy of the app may still use them.");
        }
        Ok(if partial { Exit::Partial } else { Exit::Ok })
    }

    pub fn run(ctx: &Ctx, action: LeftoversAction) -> anyhow::Result<Exit> {
        if ctx.json() {
            crate::output::error("usage", "leftovers uses text output")?;
            return Ok(Exit::Usage);
        }
        match action {
            LeftoversAction::Record { app, output } => record(ctx, &app, &output),
            LeftoversAction::Report { record } => report(ctx, &record),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn rejects_name_only_shared_and_traversal_identifiers() {
            assert!(valid_identifier("com.example.App-2"));
            for invalid in [
                "Example",
                "../com.example",
                "com..example",
                "com.example/App",
            ] {
                assert!(!valid_identifier(invalid), "{invalid}");
            }
            assert!(!app_path(Path::new("/Applications/../Example.app")));
        }
    }
}
