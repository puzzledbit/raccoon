//! Human-reviewed removal of personal files that have a verified second copy.
use crate::{
    Session,
    exec::{Actor, ApplyReport},
    fsat::Target,
    plan::{Plan, Selection},
    remove::Remover,
    scan::{self, Identity, Item},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

fn failure(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

fn personal(session: &Session, path: &Path) -> io::Result<Item> {
    let rule = session
        .catalog
        .rules()
        .iter()
        .find(|r| r.is_personal_file() && r.matches_path(&session.env, path))
        .ok_or_else(|| failure("Only visible personal files inside home can be reviewed here"))?;
    crate::protect::check_rule(&session.env, path, rule).map_err(failure)?;
    let item = scan::inspect(rule, path, &AtomicBool::new(false))?;
    if session
        .policy()
        .map_err(failure)?
        .decide(&item, crate::util::now())
        .action
        == crate::config::Action::Never
    {
        return Err(failure("Your policy keeps this file"));
    }
    Ok(item)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyProof {
    pub source: PathBuf,
    pub source_identity: Identity,
    pub copy: PathBuf,
    pub copy_identity: Identity,
}

struct VerifiedRemover<'a> {
    inner: &'a dyn Remover,
    proofs: BTreeMap<PathBuf, CopyProof>,
}
impl Remover for VerifiedRemover<'_> {
    fn delete(&self, _: &Path, _: &Identity) -> io::Result<()> {
        Err(failure("Verified personal copies are Trash-only"))
    }
    fn trash(&self, path: &Path, expected: &Identity) -> io::Result<Option<PathBuf>> {
        let proof = self
            .proofs
            .get(path)
            .ok_or_else(|| failure("No verified second copy"))?;
        if proof.source_identity != *expected {
            return Err(crate::fsat::replaced());
        }
        crate::duplicates::verify_copy(path, expected, &proof.copy, &proof.copy_identity)?;
        self.inner.trash(path, expected)
    }
    fn untrash(&self, _: &Path, _: &Path) -> io::Result<()> {
        Err(failure("Use History to restore"))
    }
}

impl Session {
    pub fn trash_verified(
        &self,
        proofs: &[CopyProof],
        actor: &Actor,
        now: i64,
    ) -> io::Result<ApplyReport> {
        if !actor.is_human() {
            return Err(failure("Reviewing copies requires a human"));
        }
        if proofs.is_empty() || proofs.len() > 1000 {
            return Err(failure("Choose between 1 and 1000 copies"));
        }
        let sources: std::collections::HashSet<_> = proofs.iter().map(|p| &p.source).collect();
        if sources.len() != proofs.len() || proofs.iter().any(|p| sources.contains(&p.copy)) {
            return Err(failure(
                "Every selected source must have a keeper outside the removal set",
            ));
        }
        let mut items = Vec::new();
        for proof in proofs {
            let item = personal(self, &proof.source)?;
            if item.identity != proof.source_identity {
                return Err(crate::fsat::replaced());
            }
            crate::duplicates::verify_copy(
                &proof.source,
                &proof.source_identity,
                &proof.copy,
                &proof.copy_identity,
            )?;
            items.push(item);
        }
        let plan = Plan::build(
            &self.env,
            &self.config,
            &self.policy().map_err(failure)?,
            &items,
            &Selection::All,
            now,
        )
        .map_err(failure)?;
        let inner = self.remover();
        let remover = VerifiedRemover {
            inner: inner.as_ref(),
            proofs: proofs
                .iter()
                .map(|p| (p.source.clone(), p.clone()))
                .collect(),
        };
        self.apply_with_remover(&plan, actor, false, now, &remover)
            .map_err(failure)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Archive {
    pub directory: PathBuf,
    pub same_filesystem: bool,
    pub copies: Vec<CopyProof>,
}

/// Copy first. No originals are removed here. A separate reviewed call to
/// `trash_verified` repeats every byte proof before moving originals to Trash.
pub fn archive(
    session: &Session,
    paths: &[PathBuf],
    destination: &Path,
    actor: &Actor,
) -> io::Result<Archive> {
    archive_with_progress(
        session,
        paths,
        destination,
        actor,
        &AtomicBool::new(false),
        &crate::transfer::Progress::default(),
    )
}

pub fn archive_with_progress(
    session: &Session,
    paths: &[PathBuf],
    destination: &Path,
    actor: &Actor,
    cancel: &AtomicBool,
    progress: &crate::transfer::Progress,
) -> io::Result<Archive> {
    crate::transfer::check_cancelled(cancel)?;
    if !actor.is_human() {
        return Err(failure("Archiving requires a human"));
    }
    if paths.is_empty() || paths.len() > 1000 {
        return Err(failure("Choose between 1 and 1000 files"));
    }
    let destination = destination.canonicalize()?;
    crate::explore::validate_directory(&destination, None)?;
    let same_filesystem = Identity::of(&destination)?.dev == session.env.home_dev;
    let items = paths
        .iter()
        .map(|p| personal(session, p))
        .collect::<io::Result<Vec<_>>>()?;
    progress
        .total_files
        .store(items.len() as u64, Ordering::Relaxed);
    let total = items.iter().try_fold(0u64, |sum, item| {
        crate::transfer::check_cancelled(cancel)?;
        Ok::<_, io::Error>(sum.saturating_add(fs::symlink_metadata(&item.path)?.len()))
    })?;
    progress.total_bytes.store(total, Ordering::Relaxed);
    if items.iter().any(|i| destination.starts_with(&i.path)) {
        return Err(failure("Destination is inside a selected source"));
    }
    let name = format!(
        "Raccoon archive {}-{}-{}",
        crate::util::now(),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos()
    );
    let directory = destination.join(name);
    fs::DirBuilder::new().mode(0o700).create(&directory)?;
    *progress
        .directory
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(directory.clone());
    let mut archive = Archive {
        directory,
        same_filesystem,
        copies: Vec::new(),
    };
    for (index, item) in items.iter().enumerate() {
        crate::transfer::check_cancelled(cancel)?;
        progress.phase(1);
        let source = Target::open(&item.path, &item.identity)?;
        let mut input = File::from(source.directory().try_clone_to_owned()?);
        let copy = archive.directory.join(format!(
            "{index}-{}",
            item.path
                .file_name()
                .ok_or_else(|| failure("Missing filename"))?
                .to_string_lossy()
        ));
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&copy)?;
        crate::file_copy::copy(&mut input, &mut output, cancel, &progress.bytes)?;
        output.sync_all()?;
        if !source.is_at(&item.path) {
            return Err(crate::fsat::replaced());
        }
        let proof = CopyProof {
            source: item.path.clone(),
            source_identity: item.identity,
            copy: copy.clone(),
            copy_identity: Identity::of(&copy)?,
        };
        progress.phase(2);
        crate::duplicates::verify_copy_with_progress(
            &proof.source,
            &proof.source_identity,
            &proof.copy,
            &proof.copy_identity,
            cancel,
            Some(&progress.verified_bytes),
        )?;
        archive.copies.push(proof);
        progress.files.fetch_add(1, Ordering::Relaxed);
    }
    let manifest = archive.directory.join("raccoon-manifest.json");
    crate::util::write_private_atomic(
        &manifest,
        &serde_json::to_vec_pretty(&archive).map_err(failure)?,
    )?;
    File::open(&archive.directory)?.sync_all()?;
    File::open(&destination)?.sync_all()?;
    crate::transfer::check_cancelled(cancel)?;
    progress.phase(3);
    Ok(archive)
}
