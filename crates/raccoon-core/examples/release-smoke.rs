//! Opt-in OS acceptance checks. Only files generated in this invocation are used.
use raccoon_core::{
    Env, Session,
    exec::Actor,
    journal::OutcomeKind,
    plan::{Plan, Selection},
    scan::ScanOptions,
};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

fn pdf(size: usize) -> Vec<u8> {
    let content = format!(
        "BT /F1 24 Tf 50 750 Td (Raccoon release fixture) Tj ET\n{}",
        " ".repeat(size)
    );
    let objects=["<< /Type /Catalog /Pages 2 0 R >>".to_owned(),"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_owned(),"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>".to_owned(),"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_owned(),format!("<< /Length {} >>\nstream\n{content}\nendstream",content.len())];
    let mut document = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::new();
    for (index, object) in objects.iter().enumerate() {
        offsets.push(document.len());
        document.extend_from_slice(format!("{} 0 obj\n{object}\nendobj\n", index + 1).as_bytes());
    }
    let xref = document.len();
    document.extend_from_slice(b"xref\n0 6\n0000000000 65535 f \n");
    for offset in offsets {
        document.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    document.extend_from_slice(
        format!("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").as_bytes(),
    );
    document
}

#[derive(Default)]
struct Options {
    system: bool,
    disconnect: Option<PathBuf>,
    handshake: Option<PathBuf>,
    destination: Option<PathBuf>,
}
impl Options {
    fn read() -> Result<Self, Box<dyn std::error::Error>> {
        let mut options = Self::default();
        let mut args = std::env::args().skip(1);
        while let Some(argument) = args.next() {
            match argument.as_str() {
                "--system-trash" => options.system = true,
                "--full-destination" => {
                    options.destination =
                        Some(args.next().ok_or("Missing full destination")?.into());
                }
                "--disconnect-destination" => {
                    options.disconnect =
                        Some(args.next().ok_or("Missing disconnect destination")?.into());
                }
                "--handshake" => {
                    options.handshake =
                        Some(args.next().ok_or("Missing handshake directory")?.into());
                }
                _ => return Err("Unknown smoke-test argument".into()),
            }
        }
        if options.disconnect.is_some() != options.handshake.is_some()
            || (options.destination.is_some() && options.disconnect.is_some())
        {
            return Err(
                "Choose a full destination, or a disconnect destination with handshake".into(),
            );
        }
        Ok(options)
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let Options {
        system,
        disconnect,
        handshake,
        destination,
    } = Options::read()?;
    let config = tempfile::tempdir()?;
    let (mut env, fixture) = if system {
        if std::env::var_os("RACCOON_HOME").is_some() {
            return Err("Unset RACCOON_HOME for a system-Trash acceptance check".into());
        }
        let env = Env::from_process()?;
        let fixture = tempfile::Builder::new()
            .prefix("RaccoonReleaseSmoke-")
            .tempdir_in(&env.home)?;
        (env, fixture)
    } else {
        let fixture = tempfile::tempdir()?;
        let mut env = Env::with_home(fixture.path())?;
        env.isolated = true;
        (env, fixture)
    };
    env.config_dir = config.path().join("config");
    env.state_dir = config.path().join("state");
    let session = Session::load(env)?;
    let fixture_root = fixture.path().canonicalize()?;
    let source = fixture_root.join("Raccoon test document.pdf");
    let data = pdf(8 * 1024 * 1024);
    fs::write(&source, &data)?;
    let scan = session.scan(&ScanOptions {
        roots: vec![fixture_root.clone()],
        ..ScanOptions::default()
    });
    let item = scan
        .items
        .iter()
        .find(|item| item.path == source)
        .ok_or("Fixture was not discovered")?;
    if let Some(destination) = disconnect {
        disconnected_check(
            &session,
            &source,
            &data,
            &destination,
            handshake.as_deref().ok_or("Missing handshake directory")?,
        )?;
        return Ok(());
    }
    if let Some(destination) = destination {
        full_check(&session, &source, &data, &destination)?;
        return Ok(());
    }
    let plan = Plan::build(
        &session.env,
        &session.config,
        &session.policy()?,
        &scan.items,
        &Selection::Ids(vec![item.id.clone()]),
        raccoon_core::util::now(),
    )?;
    let report = session.apply(&plan, &Actor::Human, false, raccoon_core::util::now())?;
    assert_eq!(report.count(OutcomeKind::Trashed), 1, "{report:?}");
    assert!(!source.exists());
    let restored = session.restore(
        report.op_id.as_deref(),
        &Actor::Human,
        raccoon_core::util::now(),
    )?;
    assert!(restored.results.iter().any(|result| result.path == source));
    assert_eq!(fs::read(&source)?, data);
    let missing = fixture_root.join("disconnected-drive");
    assert!(
        raccoon_core::workflows::archive(
            &session,
            std::slice::from_ref(&source),
            &missing,
            &Actor::Human
        )
        .is_err()
    );
    assert_eq!(fs::read(&source)?, data);
    permission_check(&session, &fixture_root)?;
    println!(
        "{}",
        serde_json::json!({"system_trash":system,"trash_and_restore":true,"missing_destination_preserved_source":true,"permission_failure_reported":true})
    );
    Ok(())
}

fn full_check(
    session: &Session,
    source: &Path,
    data: &[u8],
    destination: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    if !destination.join(".raccoon-release-test-volume").is_file() {
        return Err("Disk-full check requires a marked disposable test volume".into());
    }
    let failure =
        raccoon_core::workflows::archive(session, &[source.to_owned()], destination, &Actor::Human)
            .expect_err("The disposable destination should be full");
    if failure.raw_os_error() != Some(libc::ENOSPC) {
        return Err(format!("Expected disk-full refusal, got {failure}").into());
    }
    assert_eq!(fs::read(source)?, data);
    println!("{}", serde_json::json!({"disk_full_preserved_source":true}));
    Ok(())
}

fn disconnected_check(
    session: &Session,
    source: &Path,
    data: &[u8],
    destination: &Path,
    handshake: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    if !destination.join(".raccoon-release-test-volume").is_file()
        || !handshake.join(".raccoon-release-handshake").is_file()
    {
        return Err(
            "Disconnect check requires a generated marked volume and handshake directory".into(),
        );
    }
    let archive = raccoon_core::workflows::archive(
        session,
        &[source.to_owned()],
        destination,
        &Actor::Human,
    )?;
    fs::write(
        handshake.join("ready"),
        b"Copy verified; detach the generated volume",
    )?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !handshake.join("detached").is_file() {
        if std::time::Instant::now() >= deadline {
            return Err("Timed out waiting for disposable-volume detach".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(
        session
            .trash_verified(&archive.copies, &Actor::Human, raccoon_core::util::now())
            .is_err()
    );
    assert_eq!(fs::read(source)?, data);
    println!(
        "{}",
        serde_json::json!({"disconnected_copy_preserved_source":true})
    );
    Ok(())
}

fn permission_check(session: &Session, root: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let restricted = root.join("Restricted");
    fs::create_dir(&restricted)?;
    fs::set_permissions(&restricted, fs::Permissions::from_mode(0o0))?;
    let report = session.scan(&ScanOptions {
        roots: vec![root.to_owned()],
        ..ScanOptions::default()
    });
    fs::set_permissions(&restricted, fs::Permissions::from_mode(0o700))?;
    if report.warnings.is_empty() {
        return Err(io::Error::other(
            "Permission-denied fixture did not produce a partial-scan warning",
        ));
    }
    Ok(())
}
