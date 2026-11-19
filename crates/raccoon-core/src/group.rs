//! Groups: many small items of one rule in one project, shown as one row.
//!
//! A group is only a way to look at and select items. Plans, removal and the
//! journal stay per item, so every member keeps its own checks.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::rules::Catalog;
use crate::scan::Item;

/// Entries that mark a project root for grouping. `pyvenv.cfg` makes a
/// Python environment (a venv, a pipx install) one project, so its
/// `site-packages` caches group too.
const PROJECT_MARKERS: &[&str] = &[
    ".git",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "pyvenv.cfg",
];

/// The group an item belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GroupRef {
    /// `g-` and 12 hex digits; accepted wherever item ids are.
    pub id: String,
    /// The project the members are in.
    pub root: PathBuf,
}

pub fn group_id(rule_id: &str, root: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update([0]);
    hasher.update(root.as_os_str().as_encoded_bytes());
    format!("g-{}", &hex::encode(hasher.finalize())[..12])
}

/// Sets `group` on items of grouping rules that share a project with at
/// least one other item of the same rule. The search for a project root
/// goes up from each item and stops at the scan root it is under, or at
/// `home`, whichever comes first (both are still checked).
pub fn assign(items: &mut [Item], catalog: &Catalog, roots: &[PathBuf], home: &Path) {
    let mut marked: HashMap<PathBuf, bool> = HashMap::new();
    let mut found: Vec<Option<PathBuf>> = Vec::with_capacity(items.len());
    for item in items.iter() {
        let groups = catalog.get(&item.rule_id).is_some_and(|r| r.group);
        found.push(
            groups
                .then(|| project_root(&item.path, roots, home, &mut marked))
                .flatten(),
        );
    }
    let mut members: HashMap<(&str, &Path), usize> = HashMap::new();
    for (item, root) in items.iter().zip(&found) {
        if let Some(root) = root {
            *members
                .entry((item.rule_id.as_str(), root.as_path()))
                .or_default() += 1;
        }
    }
    let shared: Vec<Option<GroupRef>> = items
        .iter()
        .zip(&found)
        .map(|(item, root)| {
            let root = root.as_ref()?;
            (members[&(item.rule_id.as_str(), root.as_path())] >= 2).then(|| GroupRef {
                id: group_id(&item.rule_id, root),
                root: root.clone(),
            })
        })
        .collect();
    for (item, group) in items.iter_mut().zip(shared) {
        item.group = group;
    }
}

fn project_root(
    path: &Path,
    roots: &[PathBuf],
    home: &Path,
    marked: &mut HashMap<PathBuf, bool>,
) -> Option<PathBuf> {
    let mut dir = path.parent()?;
    loop {
        let has_marker = *marked.entry(dir.to_path_buf()).or_insert_with(|| {
            PROJECT_MARKERS
                .iter()
                .any(|m| std::fs::symlink_metadata(dir.join(m)).is_ok())
        });
        if has_marker {
            return Some(dir.to_path_buf());
        }
        if dir == home || roots.iter().any(|r| r == dir) {
            return None;
        }
        dir = dir.parent()?;
    }
}

/// One row of a list: a lone item, or a group of items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row<'a> {
    Single(usize),
    Group {
        group: &'a GroupRef,
        /// Indexes of the members, in input order.
        members: Vec<usize>,
    },
}

/// Folds `items` into rows. A group takes the place of its first member;
/// the order is otherwise kept.
pub fn rows<'a>(items: impl IntoIterator<Item = &'a Item>) -> Vec<Row<'a>> {
    let mut rows = Vec::new();
    let mut at: HashMap<&str, usize> = HashMap::new();
    for (i, item) in items.into_iter().enumerate() {
        let Some(group) = &item.group else {
            rows.push(Row::Single(i));
            continue;
        };
        let next = rows.len();
        let row = *at.entry(&group.id).or_insert(next);
        if row == next {
            rows.push(Row::Group {
                group,
                members: Vec::new(),
            });
        }
        if let Row::Group { members, .. } = &mut rows[row] {
            members.push(i);
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::Env;
    use crate::rules::Risk;

    struct Fx {
        _dir: tempfile::TempDir,
        env: Env,
        catalog: Catalog,
    }

    fn fx() -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::with_home(dir.path()).unwrap();
        let catalog = Catalog::new(env.platform, &[]);
        Fx {
            _dir: dir,
            env,
            catalog,
        }
    }

    fn item(f: &Fx, rel: &str, rule: &str) -> Item {
        let path = f.env.home.join(rel);
        std::fs::create_dir_all(&path).unwrap();
        Item {
            id: crate::scan::item_id(&path, rule),
            rule_id: rule.to_owned(),
            ..Item::fixture(&f.env, path, Risk::Regenerable, true)
        }
    }

    fn touch(f: &Fx, rel: &str) {
        let path = f.env.home.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "").unwrap();
    }

    fn groups(f: &Fx, items: &mut [Item]) -> Vec<Option<PathBuf>> {
        assign(
            items,
            &f.catalog,
            std::slice::from_ref(&f.env.home),
            &f.env.home,
        );
        items
            .iter()
            .map(|i| {
                i.group.as_ref().map(|g| {
                    assert_eq!(g.id, group_id(&i.rule_id, &g.root));
                    g.root.strip_prefix(&f.env.home).unwrap().to_path_buf()
                })
            })
            .collect()
    }

    #[test]
    fn each_marker_makes_a_project_root() {
        for marker in [
            "pyproject.toml",
            "setup.py",
            "setup.cfg",
            ".git",
            "pyvenv.cfg",
        ] {
            let f = fx();
            touch(&f, &format!("app/{marker}"));
            let mut items = [
                item(&f, "app/a/__pycache__", "pycache"),
                item(&f, "app/a/b/__pycache__", "pycache"),
            ];
            let root = Some(PathBuf::from("app"));
            assert_eq!(groups(&f, &mut items), [root.clone(), root], "{marker}");
        }
        // A `.git` directory works as well as the file a worktree has.
        let f = fx();
        std::fs::create_dir_all(f.env.home.join("repo/.git")).unwrap();
        let mut items = [
            item(&f, "repo/x/__pycache__", "pycache"),
            item(&f, "repo/__pycache__", "pycache"),
        ];
        assert!(groups(&f, &mut items).iter().all(Option::is_some));
    }

    #[test]
    fn lone_items_and_items_outside_projects_stay_single() {
        let f = fx();
        touch(&f, "one/pyproject.toml");
        let mut items = [
            item(&f, "one/__pycache__", "pycache"),
            item(&f, "loose/a/__pycache__", "pycache"),
            item(&f, "loose/b/__pycache__", "pycache"),
        ];
        assert_eq!(groups(&f, &mut items), [None, None, None]);
    }

    #[test]
    fn only_grouping_rules_group_and_rules_do_not_mix() {
        let f = fx();
        touch(&f, "app/pyproject.toml");
        let mut items = [
            item(&f, "app/a/__pycache__", "pycache"),
            item(&f, "app/b/__pycache__", "pycache"),
            item(&f, "app/a/.pytest_cache", "pytest-cache"),
            item(&f, "app/b/.pytest_cache", "pytest-cache"),
        ];
        let got = groups(&f, &mut items);
        assert!(got[0].is_some() && got[1].is_some());
        assert_eq!(got[2..], [None, None]);
    }

    #[test]
    fn the_nearest_project_wins() {
        let f = fx();
        touch(&f, "mono/.git");
        touch(&f, "mono/pkg/pyproject.toml");
        let mut items = [
            item(&f, "mono/pkg/a/__pycache__", "pycache"),
            item(&f, "mono/pkg/b/__pycache__", "pycache"),
            item(&f, "mono/tools/__pycache__", "pycache"),
            item(&f, "mono/__pycache__", "pycache"),
        ];
        let got = groups(&f, &mut items);
        let (pkg, mono) = (Some(PathBuf::from("mono/pkg")), Some(PathBuf::from("mono")));
        assert_eq!(got, [pkg.clone(), pkg, mono.clone(), mono]);
    }

    #[test]
    fn the_search_stops_at_the_scan_root_and_home() {
        let f = fx();
        // A marker above the scan root is not used.
        touch(&f, "code/pyproject.toml");
        let mut items = [
            item(&f, "code/sub/a/__pycache__", "pycache"),
            item(&f, "code/sub/b/__pycache__", "pycache"),
        ];
        let root = f.env.home.join("code/sub");
        assign(&mut items, &f.catalog, &[root], &f.env.home);
        assert!(items.iter().all(|i| i.group.is_none()));
        // A marker in home itself counts, but nothing above it.
        let f = fx();
        touch(&f, ".git");
        let mut items = [
            item(&f, "x/__pycache__", "pycache"),
            item(&f, "y/__pycache__", "pycache"),
        ];
        assert_eq!(
            groups(&f, &mut items),
            [Some(PathBuf::new()), Some(PathBuf::new())]
        );
    }

    #[test]
    fn a_marker_above_home_is_never_used() {
        // Home is a subfolder here so there is something above it, and the
        // scan root is above home too: only the home stop can end the walk.
        let base = tempfile::tempdir().unwrap();
        let home = base.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(base.path().join("pyproject.toml"), "").unwrap();
        let env = Env::with_home(&home).unwrap();
        let catalog = Catalog::new(env.platform, &[]);
        let f = Fx {
            _dir: tempfile::tempdir().unwrap(),
            env,
            catalog,
        };
        let mut items = [
            item(&f, "a/__pycache__", "pycache"),
            item(&f, "b/__pycache__", "pycache"),
        ];
        assign(
            &mut items,
            &f.catalog,
            &[base.path().to_path_buf()],
            &f.env.home,
        );
        assert!(items.iter().all(|i| i.group.is_none()));
    }

    #[test]
    fn rows_fold_groups_in_place() {
        let f = fx();
        touch(&f, "app/setup.py");
        let mut items = [
            item(&f, "big/node_modules", "node-modules"),
            item(&f, "app/a/__pycache__", "pycache"),
            item(&f, "other/__pycache__", "pycache"),
            item(&f, "app/b/__pycache__", "pycache"),
        ];
        groups(&f, &mut items);
        let rows = rows(&items);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0], Row::Single(0));
        assert!(matches!(&rows[1], Row::Group { members, .. } if members == &[1, 3]));
        assert_eq!(rows[2], Row::Single(2));
    }
}
