//! Human-only browser workflows, reached through the same authenticated guard.
use super::{
    Actor, Api, BTreeMap, Deserialize, PathBuf, Reply, document, error, internal, json, now, parse,
};
use raccoon_core::{
    scan::Identity,
    workflows::{Archive, CopyProof},
};
use std::sync::Arc;

#[derive(Debug, Default)]
pub(super) struct State {
    pub(super) duplicates: Option<(
        raccoon_core::duplicates::Report,
        BTreeMap<PathBuf, Identity>,
    )>,
    pub(super) operation: Option<Arc<super::jobs::Operation>>,
    pub(super) archive: Option<Archive>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Root {
    path: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Copies {
    keeper: PathBuf,
    copies: Vec<PathBuf>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Destination {
    ids: Vec<String>,
    destination: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preference {
    id: Option<String>,
    path: Option<PathBuf>,
    kind: Option<raccoon_core::insights::ExclusionKind>,
}

impl Api {
    pub(super) fn insights(&self) -> Result<Reply, Reply> {
        let preferences =
            raccoon_core::insights::Preferences::load(&self.env).map_err(|e| internal(&e))?;
        let history = raccoon_core::insights::History::load(&self.env).map_err(|e| internal(&e))?;
        Ok((
            200,
            json!({"preferences":preferences,"growth":history.growth()}),
        ))
    }
    pub(super) fn preferences(&self, body: &[u8]) -> Result<Reply, Reply> {
        let request: Preference = parse(body)?;
        let mut preferences =
            raccoon_core::insights::Preferences::load(&self.env).map_err(|e| internal(&e))?;
        if let Some(kind) = request.kind {
            let item = self
                .with_state(|s| {
                    s.scan.as_ref().and_then(|(scan, _)| {
                        scan.items
                            .iter()
                            .find(|i| Some(&i.id) == request.id.as_ref())
                            .cloned()
                    })
                })
                .ok_or_else(|| error(409, "usage", "Choose an item from the latest scan"))?;
            if kind == raccoon_core::insights::ExclusionKind::Ignore
                && item.path.parent() == Some(self.env.home.as_path())
            {
                return Err(error(
                    400,
                    "usage",
                    "Choose a folder inside home, rather than the entire home",
                ));
            }
            preferences.set(&item, kind, now());
        } else {
            let path = request
                .path
                .ok_or_else(|| error(400, "usage", "Choose a saved preference"))?;
            preferences.exclusions.retain(|e| e.path != path);
        }
        preferences
            .save(&self.env, &Actor::Human)
            .map_err(|e| internal(&e))?;
        self.invalidate();
        Ok((200, json!({"saved":true})))
    }
    pub(super) fn alerts(&self, body: &[u8]) -> Result<Reply, Reply> {
        let alerts: raccoon_core::insights::Alerts = parse(body)?;
        let mut preferences =
            raccoon_core::insights::Preferences::load(&self.env).map_err(|e| internal(&e))?;
        preferences.alerts = alerts;
        preferences
            .save(&self.env, &Actor::Human)
            .map_err(|e| internal(&e))?;
        Ok((200, json!({"saved":true})))
    }
    pub(super) fn duplicates_scan(&self, body: &[u8]) -> Result<Reply, Reply> {
        let request: Root = parse(body)?;
        let root = self.resolve(&request.path)?;
        if !root.starts_with(&self.env.home) {
            return Err(error(400, "usage", "Choose a folder inside your home"));
        }
        self.start_operation("duplicates", move |operation| {
            let report = raccoon_core::duplicates::discover_with_progress(
                &root,
                1024 * 1024,
                &operation.cancel,
                &operation.files,
                Some(&operation.bytes),
            )
            .map_err(|e| e.to_string())?;
            let identities = report
                .groups
                .iter()
                .flat_map(|g| &g.paths)
                .filter_map(|p| Identity::of(p).ok().map(|identity| (p.clone(), identity)))
                .collect();
            Ok(super::jobs::Completed::Duplicates(report, identities))
        })
    }
    pub(super) fn duplicates_remove(&self, body: &[u8]) -> Result<Reply, Reply> {
        let request: Copies = parse(body)?;
        let proofs = self
            .with_state(|s| {
                let (report, identities) = s.features.duplicates.as_ref()?;
                let group = report
                    .groups
                    .iter()
                    .find(|g| g.paths.contains(&request.keeper))?;
                if request
                    .copies
                    .iter()
                    .any(|p| p == &request.keeper || !group.paths.contains(p))
                {
                    return None;
                }
                request
                    .copies
                    .iter()
                    .map(|p| {
                        Some(CopyProof {
                            source: p.clone(),
                            source_identity: *identities.get(p)?,
                            copy: request.keeper.clone(),
                            copy_identity: *identities.get(&request.keeper)?,
                        })
                    })
                    .collect::<Option<Vec<_>>>()
            })
            .ok_or_else(|| {
                error(
                    409,
                    "usage",
                    "Choose a keeper and copies from the latest duplicate scan",
                )
            })?;
        let session = self.session()?;
        let report = session
            .trash_verified(&proofs, &Actor::Human, now())
            .map_err(|e| error(409, "error", &e.to_string()))?;
        self.with_state(|s| s.features.duplicates = None);
        self.invalidate();
        Ok(document("apply", &report.document()))
    }
    pub(super) fn archive_copy(&self, body: &[u8]) -> Result<Reply, Reply> {
        let request: Destination = parse(body)?;
        let destination = self.resolve(&request.destination)?;
        let paths = self
            .with_state(|s| {
                let (scan, _) = s.scan.as_ref()?;
                request
                    .ids
                    .iter()
                    .map(|id| {
                        scan.items
                            .iter()
                            .find(|i| &i.id == id)
                            .map(|i| i.path.clone())
                    })
                    .collect::<Option<Vec<_>>>()
            })
            .ok_or_else(|| error(409, "usage", "Choose personal files from the current scan"))?;
        let session = self.session()?;
        self.start_operation("archive", move |operation| {
            let archive = raccoon_core::workflows::archive_with_progress(
                &session,
                &paths,
                &destination,
                &Actor::Human,
                &operation.cancel,
                &operation.transfer,
            )
            .map_err(|e| e.to_string())?;
            Ok(super::jobs::Completed::Archive(archive))
        })
    }
    pub(super) fn archive_trash(&self, body: &[u8]) -> Result<Reply, Reply> {
        let request: Root = parse(body)?;
        let archive = self
            .with_state(|s| s.features.archive.clone())
            .filter(|a| a.directory.to_string_lossy() == request.path)
            .ok_or_else(|| error(409, "usage", "No matching verified archive in this session"))?;
        let report = self
            .session()?
            .trash_verified(&archive.copies, &Actor::Human, now())
            .map_err(|e| error(409, "error", &e.to_string()))?;
        self.with_state(|s| s.features.archive = None);
        self.invalidate();
        Ok(document("apply", &report.document()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use raccoon_core::{Env, scan::ScanOptions};
    use serde_json::Value;
    fn fixture() -> (tempfile::TempDir, Api, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let mut env = Env::with_home(temp.path()).unwrap();
        env.isolated = true;
        let downloads = env.home.join("Downloads");
        std::fs::create_dir(&downloads).unwrap();
        let source = downloads.join("report.pdf");
        std::fs::write(&source, vec![42; 1024 * 1024 + 16]).unwrap();
        std::fs::copy(&source, downloads.join("copy.pdf")).unwrap();
        let api = Api::new(env);
        let session = api.session().unwrap();
        let scan = session.scan(&ScanOptions {
            roots: vec![downloads],
            ..ScanOptions::default()
        });
        api.with_state(|s| s.scan = Some((scan, None)));
        (temp, api, source)
    }
    fn post(api: &Api, path: &str, value: &Value) -> Reply {
        let reply = api.handle("POST", path, &serde_json::to_vec(value).unwrap());
        if reply.0 != 202 {
            return reply;
        }
        let id = reply.1["operation"]["id"].as_str().unwrap();
        for _ in 0..1000 {
            let status = api.operation_status().1;
            if status["operation"]["state"] != "running" {
                return api.handle("GET", &format!("/api/operations/result?id={id}"), b"");
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        panic!("Background operation did not finish");
    }
    #[test]
    fn duplicate_review_requires_latest_group_and_returns_restore_accounting() {
        let (_temp, api, source) = fixture();
        let root = source.parent().unwrap();
        let (code, report) = post(&api, "/api/duplicates/scan", &json!({"path":root}));
        assert_eq!(code, 200);
        assert_eq!(report["report"]["groups"].as_array().unwrap().len(), 1);
        let (code, _) = post(
            &api,
            "/api/duplicates/remove",
            &json!({"keeper":source,"copies":[source]}),
        );
        assert_eq!(code, 409);
        let (code, report) = post(
            &api,
            "/api/duplicates/remove",
            &json!({"keeper":source,"copies":[root.join("copy.pdf")]}),
        );
        assert_eq!(code, 200, "{report}");
        assert_eq!(report["space"]["deleted_bytes"], 0);
        assert!(report["space"]["trashed_bytes"].as_u64().unwrap() > 0);
        assert!(source.exists());
        assert_eq!(
            post(&api, "/api/restore", &json!({"op_id":report["op_id"]})).0,
            200
        );
        assert!(root.join("copy.pdf").exists());
    }
    #[test]
    fn archive_changes_fail_closed_and_preferences_are_editable() {
        let (_temp, api, source) = fixture();
        let ids = api.with_state(|s| {
            s.scan
                .as_ref()
                .unwrap()
                .0
                .items
                .iter()
                .find(|i| i.path == source)
                .unwrap()
                .id
                .clone()
        });
        let drive = tempfile::tempdir().unwrap();
        let (code, archive) = post(
            &api,
            "/api/archive/copy",
            &json!({"ids":[ids],"destination":drive.path()}),
        );
        assert_eq!(code, 200, "{archive}");
        assert!(source.exists());
        let copy = archive["copies"][0]["copy"].as_str().unwrap();
        std::fs::write(copy, b"changed archive").unwrap();
        let (code, _) = post(
            &api,
            "/api/archive/trash",
            &json!({"path":archive["directory"]}),
        );
        assert_eq!(code, 409);
        assert!(source.exists());
        assert_eq!(
            post(&api, "/api/preferences", &json!({"id":ids,"kind":"keep"})).0,
            200
        );
        let (code, insights) = api.handle("GET", "/api/insights", b"");
        assert_eq!(code, 200);
        assert_eq!(
            insights["preferences"]["exclusions"][0]["path"],
            json!(source)
        );
        assert_eq!(
            post(&api, "/api/preferences", &json!({"path":source})).0,
            200
        );
        assert!(
            raccoon_core::insights::Preferences::load(&api.env)
                .unwrap()
                .exclusions
                .is_empty()
        );
    }
    #[test]
    fn alert_validation_and_empty_dashboard() {
        let (_temp, api, _) = fixture();
        assert_eq!(
            post(
                &api,
                "/api/alerts",
                &json!({"enabled":true,"low_space_gib":0,"reminder_days":30})
            )
            .0,
            500
        );
        assert_eq!(
            post(
                &api,
                "/api/alerts",
                &json!({"enabled":true,"low_space_gib":10,"reminder_days":30})
            )
            .0,
            200
        );
        api.invalidate();
        let (code, overview) = api.handle("GET", "/api/dashboard", b"");
        assert_eq!(code, 200);
        assert_eq!(overview["has_scan"], false);
        assert_eq!(overview["review"]["bytes"], 0);
        assert!(overview["volume"]["capacity"].as_u64().unwrap() > 0);
    }
}
