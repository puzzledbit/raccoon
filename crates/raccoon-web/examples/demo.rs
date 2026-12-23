//! Isolated, synthetic UI fixture. Never accepts a real home as input.
use std::fs;
use std::time::Duration;

fn main() -> std::io::Result<()> {
    let directory = tempfile::tempdir()?;
    let mut env = raccoon_core::Env::with_home(directory.path()).map_err(std::io::Error::other)?;
    env.isolated = true;
    eprintln!("Synthetic home: {}", env.home.display());
    for (path, size) in [
        ("Downloads/Conference recording.mp4", 2_400_000),
        ("Downloads/Setup.dmg", 1_800_000),
        ("Documents/Annual report.pdf", 1_200_000),
        ("Desktop/Screenshot 2026-12-23.png", 1_100_000),
        (
            "Pictures/Photos.photoslibrary/originals/image.heic",
            2_800_000,
        ),
        (".npm/_cacache/data", 3_600_000),
        ("Library/Caches/go-build/data", 2_000_000),
    ] {
        let target = env.home.join(path);
        fs::create_dir_all(target.parent().unwrap())?;
        fs::write(target, vec![42; size])?;
    }
    fs::copy(
        env.home.join("Documents/Annual report.pdf"),
        env.home.join("Downloads/Annual report copy.pdf"),
    )?;
    fs::create_dir(env.home.join("ArchiveDrive"))?;
    let old = std::time::SystemTime::now() - Duration::from_secs(45 * 86400);
    for entry in fs::read_dir(env.home.join("Downloads"))? {
        fs::File::open(entry?.path())?.set_times(fs::FileTimes::new().set_modified(old))?;
    }
    fs::create_dir_all(&env.config_dir)?;
    fs::write(
        env.config_file(),
        "[policy]\nrecent_window = \"0s\"\n[ai]\nbackend = \"none\"\n",
    )?;
    raccoon_web::serve(
        env,
        &raccoon_web::Options {
            port: 0,
            open: false,
            idle: Duration::from_secs(3600),
        },
    )
}
