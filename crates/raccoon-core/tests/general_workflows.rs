use raccoon_core::{
    Env, Session,
    exec::Actor,
    insights::{ExclusionKind, History, Preferences},
    journal::OutcomeKind,
    plan::{Plan, Selection},
    scan::ScanOptions,
    workflows::{self, CopyProof},
};
use std::{fs, path::PathBuf};

struct Fixture {
    _temp: tempfile::TempDir,
    session: Session,
    source: PathBuf,
    keeper: PathBuf,
}

#[test]
fn cancelled_archive_never_removes_originals_or_returns_verification() {
    let f = Fixture::new();
    let drive = tempfile::tempdir().unwrap();
    let cancel = std::sync::atomic::AtomicBool::new(true);
    let progress = raccoon_core::transfer::Progress::default();
    let error = workflows::archive_with_progress(
        &f.session,
        std::slice::from_ref(&f.source),
        drive.path(),
        &Actor::Human,
        &cancel,
        &progress,
    )
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
    assert!(f.source.exists());
    assert_eq!(fs::read_dir(drive.path()).unwrap().count(), 0);
}

#[test]
fn archive_progress_counts_copy_and_verification_work() {
    let f = Fixture::new();
    let drive = tempfile::tempdir().unwrap();
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let progress = raccoon_core::transfer::Progress::default();
    workflows::archive_with_progress(
        &f.session,
        std::slice::from_ref(&f.source),
        drive.path(),
        &Actor::Human,
        &cancel,
        &progress,
    )
    .unwrap();
    let snapshot = progress.snapshot();
    assert_eq!(snapshot.files, 1);
    assert_eq!(snapshot.phase, "complete");
    assert_eq!(snapshot.bytes, fs::metadata(&f.source).unwrap().len());
    assert!(snapshot.verified_bytes >= snapshot.bytes * 2);
    assert!(f.source.exists());
}

#[test]
fn legacy_snooze_preserves_its_restrictive_effect_but_not_plan_authority() {
    let f = Fixture::new();
    let scan = f.scan();
    let item = scan
        .items
        .iter()
        .find(|item| item.path == f.source)
        .unwrap();
    let now = raccoon_core::util::now();
    let mut preferences = Preferences::default();
    preferences.set(item, ExclusionKind::Snooze, now);
    preferences.exclusions[0].identity.as_mut().unwrap().kind = None;
    let preferences: Preferences =
        serde_json::from_slice(&serde_json::to_vec(&preferences).unwrap()).unwrap();
    assert!(preferences.reason(item, now).is_some());
    preferences.save(&f.session.env, &Actor::Human).unwrap();
    assert_eq!(
        f.session.policy().unwrap().decide(item, now).action,
        raccoon_core::config::Action::Never
    );
    let legacy = preferences.exclusions[0].identity.unwrap();
    assert!(!legacy.same_object(&item.identity));
    assert!(f.source.exists());
}
impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let mut env = Env::with_home(temp.path()).unwrap();
        env.isolated = true;
        fs::create_dir_all(env.home.join("Downloads")).unwrap();
        let source = env.home.join("Downloads/report.pdf");
        let keeper = env.home.join("Downloads/copy.pdf");
        fs::write(&source, vec![42; 1024 * 1024 + 16]).unwrap();
        fs::copy(&source, &keeper).unwrap();
        let session = Session::load(env).unwrap();
        Self {
            _temp: temp,
            session,
            source,
            keeper,
        }
    }
    fn scan(&self) -> raccoon_core::scan::ScanReport {
        self.session.scan(&ScanOptions {
            roots: vec![self.session.env.home.join("Downloads")],
            ..ScanOptions::default()
        })
    }
    fn proof(&self) -> CopyProof {
        CopyProof {
            source: self.source.clone(),
            source_identity: raccoon_core::scan::Identity::of(&self.source).unwrap(),
            copy: self.keeper.clone(),
            copy_identity: raccoon_core::scan::Identity::of(&self.keeper).unwrap(),
        }
    }
    fn plan(&self) -> Plan {
        let scan = self.scan();
        Plan::build(
            &self.session.env,
            &self.session.config,
            &self.session.policy().unwrap(),
            &scan.items,
            &Selection::All,
            raccoon_core::util::now(),
        )
        .unwrap()
    }
}

#[test]
fn trash_is_reported_separately_from_disk_savings_and_is_restorable() {
    let f = Fixture::new();
    let report = f
        .session
        .trash_verified(&[f.proof()], &Actor::Human, raccoon_core::util::now())
        .unwrap();
    assert_eq!(report.count(OutcomeKind::Trashed), 1);
    assert_eq!(report.space.deleted_bytes, 0);
    assert!(report.space.trashed_bytes > 0);
    assert_eq!(report.freed_bytes, report.space.trashed_bytes);
    assert!(!f.source.exists());
    assert!(f.keeper.exists());
    f.session
        .restore(
            report.op_id.as_deref(),
            &Actor::Human,
            raccoon_core::util::now(),
        )
        .unwrap();
    assert!(f.source.exists());
}
#[test]
fn dry_run_does_not_claim_space_changes() {
    let f = Fixture::new();
    let report = f
        .session
        .apply(&f.plan(), &Actor::Human, true, raccoon_core::util::now())
        .unwrap();
    assert_eq!(report.space, raccoon_core::exec::SpaceChange::default());
    assert!(f.source.exists());
}
#[test]
fn changed_keeper_prevents_any_removal() {
    let f = Fixture::new();
    let proof = f.proof();
    fs::write(&f.keeper, b"different").unwrap();
    assert!(
        f.session
            .trash_verified(&[proof], &Actor::Human, raccoon_core::util::now())
            .is_err()
    );
    assert!(f.source.exists());
}
#[test]
fn human_authority_and_distinct_keeper_are_required() {
    let f = Fixture::new();
    assert!(
        f.session
            .trash_verified(&[f.proof()], &Actor::agent("test"), 0)
            .is_err()
    );
    let mut proof = f.proof();
    proof.copy = proof.source.clone();
    proof.copy_identity = proof.source_identity;
    assert!(
        f.session
            .trash_verified(&[proof], &Actor::Human, 0)
            .is_err()
    );
    assert!(f.source.exists());
}
#[test]
fn verified_archive_leaves_originals_until_separate_review() {
    let f = Fixture::new();
    let drive = tempfile::tempdir().unwrap();
    let archive = workflows::archive(
        &f.session,
        std::slice::from_ref(&f.source),
        drive.path(),
        &Actor::Human,
    )
    .unwrap();
    assert!(f.source.exists());
    assert!(archive.directory.join("raccoon-manifest.json").exists());
    assert_eq!(
        fs::read(&archive.copies[0].copy).unwrap(),
        fs::read(&f.source).unwrap()
    );
    let report = f
        .session
        .trash_verified(&archive.copies, &Actor::Human, raccoon_core::util::now())
        .unwrap();
    assert_eq!(report.count(OutcomeKind::Trashed), 1);
    assert!(archive.copies[0].copy.exists());
}
#[test]
fn archive_failure_never_removes_sources() {
    let f = Fixture::new();
    assert!(
        workflows::archive(
            &f.session,
            std::slice::from_ref(&f.source),
            &f.session.env.home.join("missing"),
            &Actor::Human
        )
        .is_err()
    );
    assert!(f.source.exists());
}

#[test]
fn archive_preserves_dates_and_attributes_and_different_metadata_blocks_duplicates() {
    let f = Fixture::new();
    let original = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&f.source)
        .unwrap();
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    original.set_modified(time).unwrap();
    #[cfg(target_os = "macos")]
    let name = "com.raccoon.archive-test";
    #[cfg(not(target_os = "macos"))]
    let name = "user.raccoon.archive-test";
    rustix::fs::fsetxattr(
        &original,
        name,
        b"preserve this metadata",
        rustix::fs::XattrFlags::empty(),
    )
    .unwrap();
    assert!(
        f.session
            .trash_verified(&[f.proof()], &Actor::Human, raccoon_core::util::now())
            .is_err()
    );
    assert!(f.source.exists());
    let drive = tempfile::tempdir().unwrap();
    let archive = workflows::archive(
        &f.session,
        std::slice::from_ref(&f.source),
        drive.path(),
        &Actor::Human,
    )
    .unwrap();
    let copy = fs::File::open(&archive.copies[0].copy).unwrap();
    assert_eq!(copy.metadata().unwrap().modified().unwrap(), time);
    let mut value = [0; 128];
    let length = rustix::fs::fgetxattr(&copy, name, &mut value[..]).unwrap();
    assert_eq!(&value[..length], b"preserve this metadata");
    let report = f
        .session
        .trash_verified(&archive.copies, &Actor::Human, raccoon_core::util::now())
        .unwrap();
    assert_eq!(report.count(OutcomeKind::Trashed), 1);
}
#[test]
fn protected_files_cannot_be_archived_or_removed_as_duplicates() {
    let mut f = Fixture::new();
    let ssh = f.session.env.home.join(".ssh");
    fs::create_dir(&ssh).unwrap();
    f.source = ssh.join("secret.pdf");
    fs::copy(&f.keeper, &f.source).unwrap();
    let drive = tempfile::tempdir().unwrap();
    assert!(
        workflows::archive(
            &f.session,
            std::slice::from_ref(&f.source),
            drive.path(),
            &Actor::Human
        )
        .is_err()
    );
    assert!(
        f.session
            .trash_verified(&[f.proof()], &Actor::Human, 0)
            .is_err()
    );
    assert!(f.source.exists());
}
#[test]
fn keep_blocks_old_plans_and_agents_cannot_save_preferences() {
    let f = Fixture::new();
    let plan = f.plan();
    let scan = f.scan();
    let mut preferences = Preferences::default();
    for item in &scan.items {
        preferences.set(item, ExclusionKind::Keep, 0);
    }
    assert!(
        preferences
            .save(&f.session.env, &Actor::agent("test"))
            .is_err()
    );
    preferences.save(&f.session.env, &Actor::Human).unwrap();
    let report = f
        .session
        .apply(&plan, &Actor::Human, false, raccoon_core::util::now())
        .unwrap();
    assert_eq!(report.count(OutcomeKind::Refused), 2);
    assert!(f.source.exists());
}
#[test]
fn snooze_expires_and_edited_files_return() {
    let f = Fixture::new();
    let scan = f.scan();
    let item = scan.items.iter().find(|i| i.path == f.source).unwrap();
    let mut prefs = Preferences::default();
    prefs.set(item, ExclusionKind::Snooze, 10);
    assert!(prefs.reason(item, 11).is_some());
    assert!(prefs.reason(item, 10 + 30 * 86400).is_none());
    fs::write(&f.source, b"changed").unwrap();
    assert!(prefs.reason(item, 11).is_none());
}
#[test]
fn growth_uses_only_complete_comparable_baselines() {
    let f = Fixture::new();
    let scan = f.scan();
    History::record(&f.session, &scan, 10).unwrap();
    let mut second = scan.clone();
    second.items[0].bytes += 4096;
    History::record(&f.session, &second, 20).unwrap();
    assert_eq!(
        History::load(&f.session.env)
            .unwrap()
            .growth()
            .allocation_change,
        Some(4096)
    );
    second.cancelled = true;
    History::record(&f.session, &second, 30).unwrap();
    assert_eq!(History::load(&f.session.env).unwrap().samples.len(), 2);
    second.cancelled = false;
    second.roots.push(f.session.env.home.join("Documents"));
    History::record(&f.session, &second, 40).unwrap();
    assert_eq!(
        History::load(&f.session.env)
            .unwrap()
            .growth()
            .allocation_change,
        None
    );
}
#[test]
fn dashboard_keeps_managed_usage_out_of_actionable_totals() {
    let f = Fixture::new();
    let mut scan = f.scan();
    scan.items[0].category = raccoon_core::Category::PhotoLibraries;
    scan.items[0].risk = raccoon_core::Risk::Protected;
    let dashboard = raccoon_core::dashboard::Dashboard::read(
        &f.session,
        Some(&scan),
        raccoon_core::util::now(),
    )
    .unwrap();
    assert_eq!(dashboard.managed.count, 1);
    assert_eq!(dashboard.review.count, 1);
    assert_eq!(dashboard.ready.count, 0);
    assert!(dashboard.volume.is_some());
}
