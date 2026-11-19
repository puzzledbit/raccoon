//! Plans: a reviewed, hash-sealed list of items to remove.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{Action, Config, RemoveMode};
use crate::env::Env;
use crate::policy::Policy;
use crate::scan::Item;
use crate::util;

pub const PLAN_SCHEMA: &str = "raccoon.plan.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanItem {
    pub item: Item,
    /// The policy's action when the plan was made. Informational only:
    /// it is recomputed at apply time.
    pub action: Action,
    pub mode: RemoveMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub schema: String,
    pub id: String,
    pub created_at: i64,
    /// Makes ids unique: an identical plan made in the same second would
    /// otherwise get the same id. Absent in plans made before it existed,
    /// which therefore hash as they always did.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nonce: String,
    pub home: PathBuf,
    pub items: Vec<PlanItem>,
    pub total_bytes: u64,
    /// SHA-256 over the plan with `id` and `hash` empty.
    pub hash: String,
}

/// Which decided items go into a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// Only items the policy allows without asking.
    Auto,
    /// Everything that is not refused.
    All,
    /// These item ids.
    Ids(Vec<String>),
}

#[derive(Debug, thiserror::Error)]
pub enum PlanError {
    #[error("unknown item or group id {0}; ids come from the latest scan with the same options")]
    UnknownId(String),
    #[error("item {0} is refused by policy and cannot be planned")]
    Refused(String),
    #[error("plan is not a {PLAN_SCHEMA} document: {0}")]
    Format(String),
    #[error("plan hash does not match its contents; it was modified after creation")]
    HashMismatch,
    #[error("plan was made for home {plan} but raccoon is running for {current}")]
    WrongHome { plan: PathBuf, current: PathBuf },
    #[error("plan cannot be serialized: {0}")]
    Serialize(String),
    #[error("cannot access plan {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

/// The items an id stands for: one item, or the members of a group that
/// the policy does not refuse. Refused when nothing is left.
fn resolve<'a>(
    decided: &[(&'a Item, Action)],
    id: &str,
) -> Result<Vec<(&'a Item, Action)>, PlanError> {
    if let Some((item, action)) = decided.iter().find(|(i, _)| i.id == id) {
        if *action == Action::Never {
            return Err(PlanError::Refused(id.to_owned()));
        }
        return Ok(vec![(*item, *action)]);
    }
    let members: Vec<_> = decided
        .iter()
        .filter(|(i, _)| i.group.as_ref().is_some_and(|g| g.id == id))
        .collect();
    if members.is_empty() {
        return Err(PlanError::UnknownId(id.to_owned()));
    }
    let allowed: Vec<_> = members
        .into_iter()
        .filter(|(_, a)| *a != Action::Never)
        .map(|(i, a)| (*i, *a))
        .collect();
    if allowed.is_empty() {
        return Err(PlanError::Refused(id.to_owned()));
    }
    Ok(allowed)
}

impl Plan {
    /// Builds a plan from scanned `items`.
    pub fn build(
        env: &Env,
        config: &Config,
        policy: &Policy<'_>,
        items: &[Item],
        selection: &Selection,
        now: i64,
    ) -> Result<Self, PlanError> {
        let decided: Vec<(&Item, Action)> = items
            .iter()
            .map(|i| (i, policy.decide(i, now).action))
            .collect();
        let chosen: Vec<(&Item, Action)> = match selection {
            Selection::Auto => decided
                .into_iter()
                .filter(|(_, a)| *a == Action::Auto)
                .collect(),
            Selection::All => decided
                .into_iter()
                .filter(|(_, a)| *a != Action::Never)
                .collect(),
            Selection::Ids(ids) => {
                let mut seen = HashSet::new();
                let mut chosen = Vec::new();
                for id in ids {
                    for (item, action) in resolve(&decided, id)? {
                        if seen.insert(item.id.as_str()) {
                            chosen.push((item, action));
                        }
                    }
                }
                chosen
            }
        };
        let items: Vec<PlanItem> = chosen
            .into_iter()
            .map(|(item, action)| PlanItem {
                item: item.clone(),
                action,
                mode: config.remove_mode(item.risk),
            })
            .collect();
        let mut plan = Self {
            schema: PLAN_SCHEMA.to_owned(),
            id: String::new(),
            created_at: now,
            nonce: util::unique_suffix(),
            home: env.home.clone(),
            total_bytes: items.iter().map(|i| i.item.bytes).sum(),
            items,
            hash: String::new(),
        };
        plan.hash = plan.compute_hash()?;
        plan.id = plan.hash[..12].to_owned();
        Ok(plan)
    }

    fn compute_hash(&self) -> Result<String, PlanError> {
        let unsealed = Self {
            id: String::new(),
            hash: String::new(),
            ..self.clone()
        };
        let bytes =
            serde_json::to_vec(&unsealed).map_err(|e| PlanError::Serialize(e.to_string()))?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }

    /// Parses and verifies a plan document.
    pub fn from_json(env: &Env, text: &str) -> Result<Self, PlanError> {
        let plan: Self =
            serde_json::from_str(text).map_err(|e| PlanError::Format(e.to_string()))?;
        if plan.schema != PLAN_SCHEMA {
            return Err(PlanError::Format(format!("schema {:?}", plan.schema)));
        }
        if plan.hash != plan.compute_hash()? || Some(plan.id.as_str()) != plan.hash.get(..12) {
            return Err(PlanError::HashMismatch);
        }
        if plan.home != env.home {
            return Err(PlanError::WrongHome {
                plan: plan.home,
                current: env.home.clone(),
            });
        }
        Ok(plan)
    }

    pub fn load(env: &Env, path: &Path) -> Result<Self, PlanError> {
        let text = fs::read_to_string(path).map_err(|source| PlanError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_json(env, &text)
    }

    /// Saves the plan under the state directory and returns its path.
    pub fn save(&self, env: &Env) -> Result<PathBuf, PlanError> {
        let path = env.plans_dir().join(format!("{}.json", self.id));
        let text =
            serde_json::to_vec_pretty(self).map_err(|e| PlanError::Serialize(e.to_string()))?;
        util::write_private_atomic(&path, &text).map_err(|source| PlanError::Io {
            path: path.clone(),
            source,
        })?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Decisions;

    use crate::rules::Risk;

    fn item(env: &Env, name: &str, risk: Risk) -> Item {
        Item::fixture(env, env.home.join(name), risk, true)
    }

    fn setup() -> (tempfile::TempDir, Env, Config, Decisions) {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::with_home(dir.path()).unwrap();
        (dir, env, Config::default(), Decisions::default())
    }

    #[test]
    fn selection_modes() {
        let (_d, env, config, decisions) = setup();
        let policy = Policy::new(&env, &config, &decisions).unwrap();
        let items = vec![
            item(&env, "a/target", Risk::Regenerable),
            item(&env, "b/.venv", Risk::Redownloadable),
            item(&env, ".ssh/x", Risk::Regenerable),
        ];
        let now = 1_000_000_000;
        let auto = Plan::build(&env, &config, &policy, &items, &Selection::Auto, now).unwrap();
        assert_eq!(auto.items.len(), 1);
        assert_eq!(auto.items[0].mode, RemoveMode::Delete);
        let all = Plan::build(&env, &config, &policy, &items, &Selection::All, now).unwrap();
        assert_eq!(all.items.len(), 2);
        assert_eq!(all.items[1].mode, RemoveMode::Trash);
        let refused = Selection::Ids(vec![items[2].id.clone()]);
        assert!(matches!(
            Plan::build(&env, &config, &policy, &items, &refused, now),
            Err(PlanError::Refused(_))
        ));
        let unknown = Selection::Ids(vec!["nope".to_owned()]);
        assert!(matches!(
            Plan::build(&env, &config, &policy, &items, &unknown, now),
            Err(PlanError::UnknownId(_))
        ));
    }

    #[test]
    fn group_ids_stand_for_their_members() {
        let (_d, env, config, decisions) = setup();
        let policy = Policy::new(&env, &config, &decisions).unwrap();
        let group = crate::group::GroupRef {
            id: "g-000000000001".to_owned(),
            root: env.home.join("app"),
        };
        let member = |name: &str| Item {
            group: Some(group.clone()),
            ..item(&env, name, Risk::Regenerable)
        };
        let mut items = vec![
            member("app/a/__pycache__"),
            member("app/b/__pycache__"),
            // Refused by protection, so the group skips it.
            member(".ssh/__pycache__"),
            item(&env, "c/target", Risk::Regenerable),
        ];
        let now = 1_000_000_000;
        let ids = |ids: &[&str]| Selection::Ids(ids.iter().map(|s| (*s).to_owned()).collect());
        let build =
            |items: &[Item], sel: &Selection| Plan::build(&env, &config, &policy, items, sel, now);

        let plan = build(&items, &ids(&[&group.id, &items[0].id.clone()])).unwrap();
        let got: Vec<&str> = plan.items.iter().map(|p| p.item.id.as_str()).collect();
        assert_eq!(got, [items[0].id.as_str(), items[1].id.as_str()]);

        items.drain(..2);
        assert!(matches!(
            build(&items, &ids(&[&group.id])),
            Err(PlanError::Refused(_))
        ));
        assert!(matches!(
            build(&items, &ids(&["g-ffffffffffff"])),
            Err(PlanError::UnknownId(_))
        ));
    }

    #[test]
    fn ungrouped_items_serialize_as_before() {
        let (_d, env, config, decisions) = setup();
        let policy = Policy::new(&env, &config, &decisions).unwrap();
        let items = vec![item(&env, "a/target", Risk::Regenerable)];
        let plan = Plan::build(&env, &config, &policy, &items, &Selection::All, 1).unwrap();
        let text = serde_json::to_string(&plan).unwrap();
        assert!(!text.contains("\"group\""), "{text}");
        // An item without the field (an older file) still reads.
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(
            value["items"][0]["item"]
                .as_object_mut()
                .unwrap()
                .remove("group")
                .is_none()
        );
        assert_eq!(Plan::from_json(&env, &value.to_string()).unwrap(), plan);
    }

    #[test]
    fn plans_without_a_nonce_still_verify() {
        let (_d, env, config, decisions) = setup();
        let policy = Policy::new(&env, &config, &decisions).unwrap();
        let items = vec![item(&env, "a/target", Risk::Regenerable)];
        let mut plan = Plan::build(&env, &config, &policy, &items, &Selection::All, 1).unwrap();
        assert_ne!(plan.nonce, "");
        // A plan written before nonces existed: no field, sealed without it.
        plan.nonce.clear();
        plan.hash = plan.compute_hash().unwrap();
        plan.id = plan.hash[..12].to_owned();
        let text = serde_json::to_string(&plan).unwrap();
        assert!(!text.contains("nonce"), "{text}");
        assert_eq!(Plan::from_json(&env, &text).unwrap(), plan);
        // The nonce is sealed: changing it breaks the hash.
        let forged = text.replacen("\"created_at\"", "\"nonce\":\"x\",\"created_at\"", 1);
        assert!(matches!(
            Plan::from_json(&env, &forged),
            Err(PlanError::HashMismatch)
        ));
    }

    #[test]
    fn round_trip_and_tamper_detection() {
        let (_d, env, config, decisions) = setup();
        let policy = Policy::new(&env, &config, &decisions).unwrap();
        let items = vec![item(&env, "a/target", Risk::Regenerable)];
        let plan = Plan::build(
            &env,
            &config,
            &policy,
            &items,
            &Selection::All,
            1_000_000_000,
        )
        .unwrap();
        let saved = plan.save(&env).unwrap();
        assert_eq!(Plan::load(&env, &saved).unwrap(), plan);

        let text = fs::read_to_string(&saved).unwrap();
        let tampered = text.replace("a/target", "a/other");
        assert!(matches!(
            Plan::from_json(&env, &tampered),
            Err(PlanError::HashMismatch)
        ));

        let other_dir = tempfile::tempdir().unwrap();
        let other_env = Env::with_home(other_dir.path()).unwrap();
        assert!(matches!(
            Plan::from_json(&other_env, &text),
            Err(PlanError::WrongHome { .. })
        ));
        assert!(matches!(
            Plan::from_json(&env, "{}"),
            Err(PlanError::Format(_))
        ));
    }
}
