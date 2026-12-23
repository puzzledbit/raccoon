//! Explicit ownership records made before uninstalling an application.

use std::io;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{env::Env, util};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub version: u8,
    pub bundle: PathBuf,
    pub identifier: String,
    pub recorded_at: i64,
}

pub fn valid_identifier(id: &str) -> bool {
    id.len() <= 255
        && id.contains('.')
        && id.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

pub fn app_path(path: &Path) -> bool {
    path.is_absolute()
        && path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
        && !path
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
}

impl Record {
    pub fn valid(&self) -> bool {
        self.version == 1 && app_path(&self.bundle) && valid_identifier(&self.identifier)
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let record: Self = serde_json::from_slice(&util::read_regular_bounded(path, 16 * 1024)?)?;
        if !record.valid() {
            return Err(io::Error::other("invalid app ownership record"));
        }
        Ok(record)
    }

    pub fn save_to_state(&self, env: &Env) -> io::Result<()> {
        if !self.valid() {
            return Err(io::Error::other("invalid app ownership record"));
        }
        util::write_private_atomic(
            &env.state_dir.join("app-records").join(format!(
                "{}.json",
                hex::encode(Sha256::digest(self.identifier.as_bytes()))
            )),
            &serde_json::to_vec(self)?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ownership_records_round_trip_privately_and_reject_traversal() {
        let directory = tempfile::tempdir().unwrap();
        let env = Env::with_home(directory.path()).unwrap();
        let mut record = Record {
            version: 1,
            bundle: env.home.join("Applications/Test.app"),
            identifier: "com.example.Test".to_owned(),
            recorded_at: 1,
        };
        record.save_to_state(&env).unwrap();
        let path = fs_record_path(&env);
        assert_eq!(Record::load(&path).unwrap().identifier, record.identifier);
        record.identifier = "../secret".to_owned();
        assert!(record.save_to_state(&env).is_err());
        for invalid in [
            "Example",
            "../com.example",
            "com..example",
            "com.example/App",
        ] {
            assert!(!valid_identifier(invalid));
        }
        assert!(!app_path(Path::new("/Applications/../Test.app")));
    }

    fn fs_record_path(env: &Env) -> PathBuf {
        std::fs::read_dir(env.state_dir.join("app-records"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path()
    }
}
