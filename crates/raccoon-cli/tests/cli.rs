//! End-to-end tests of the `raccoon` binary against a throwaway home.
//!
//! stdin is never a terminal under the test harness, so every command here
//! runs with agent authority. `RACCOON_HOME` puts raccoon in isolated mode:
//! trashed items go to a private trash in the fake home, never the user's.

use std::fs;
use std::path::PathBuf;

use assert_cmd::Command;
use serde_json::Value;

struct Home {
    dir: tempfile::TempDir,
    /// First on PATH: a stub `docker` that logs its arguments to `calls`
    /// and answers `system df` with `df.txt`, or fails like a stopped
    /// daemon, so no test depends on the host's Docker.
    bin: tempfile::TempDir,
}

impl Home {
    /// A fake home with `recent_window = "0s"` so fixtures are never
    /// considered recently modified.
    fn new() -> Self {
        let home = Self {
            dir: tempfile::tempdir().unwrap(),
            bin: tempfile::tempdir().unwrap(),
        };
        home.stub_docker();
        home.write_config("[policy]\nrecent_window = \"0s\"\n");
        home
    }

    fn path(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap()
    }

    fn file(&self, rel: &str) {
        let p = self.path().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        // Larger than the default 1 MiB --min-size.
        fs::write(p, vec![1u8; 1_200_000]).unwrap();
    }

    fn write_config(&self, text: &str) {
        let p = self.dir.path().join(".config/raccoon/config.toml");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    fn projects(&self) {
        self.file("code/web/package.json");
        self.file("code/web/node_modules/dep/index.js");
        self.file("code/api/pyproject.toml");
        self.file("code/api/.venv/lib/site.py");
    }

    fn stub_docker(&self) {
        use std::os::unix::fs::PermissionsExt;
        let bin = self.bin.path().display();
        let docker = self.bin.path().join("docker");
        fs::write(
            &docker,
            format!(
                "#!/bin/sh\necho \"$*\" >> {bin}/calls\n\
                 case \"$*\" in\n\
                 'context inspect'*) echo unix:///var/run/docker.sock;;\n\
                 'system df'*) [ -f {bin}/df.txt ] && cat {bin}/df.txt && exit 0\n\
                   echo 'Cannot connect to the Docker daemon (stub)' >&2; exit 1;;\n\
                 *) exit 2;;\n\
                 esac\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn docker_calls(&self) -> Vec<String> {
        fs::read_to_string(self.bin.path().join("calls"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::cargo_bin("raccoon").unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        cmd.env("PATH", format!("{}:{path}", self.bin.path().display()))
            .env_remove("DOCKER_HOST")
            .env_remove("DOCKER_CONTEXT")
            .env("RACCOON_HOME", self.dir.path())
            .env("HOME", self.dir.path())
            .env("XDG_DATA_HOME", self.dir.path().join(".local/share"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME");
        cmd
    }

    fn json(&self, args: &[&str]) -> (Value, i32) {
        let out = self.cmd().arg("--json").args(args).output().unwrap();
        let code = out.status.code().unwrap();
        let value: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "{args:?}: {e}\nstdout: {}",
                String::from_utf8_lossy(&out.stdout)
            )
        });
        assert_eq!(value["schema"], "raccoon.v1");
        check_schema(&value);
        (value, code)
    }

    fn plan(&self, select: &str) -> String {
        let (plan, code) = self.json(&["plan", "--select", select]);
        assert_eq!(code, 0, "{plan}");
        plan["plan_path"].as_str().unwrap().to_owned()
    }

    /// Agent-applies everything; leaves the `.venv` queued.
    fn queue_venv(&self) -> String {
        self.projects();
        let plan = self.plan("all");
        let (report, code) = self.json(&["apply", &plan]);
        assert_eq!(code, 3, "{report}");
        report["next"]["needs_approval"][0]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

/// Fails unless `doc` matches its kind's schema, with unlisted fields
/// forbidden so output cannot drift from the documented contract.
fn check_schema(doc: &Value) {
    let kind = doc["kind"].as_str().expect("every document has a kind");
    let mut schema = Value::Object(
        raccoon_core::schema::document(kind).unwrap_or_else(|| panic!("no schema for kind {kind}")),
    );
    raccoon_core::schema::strict(&mut schema);
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = validator
        .iter_errors(doc)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(
        errors.is_empty(),
        "{kind} document breaks the schema:\n{}\n{doc:#}",
        errors.join("\n")
    );
}

fn actions(scan: &Value) -> Vec<(String, String)> {
    let mut v: Vec<_> = scan["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["item"]["rule_id"].as_str().unwrap().to_owned(),
                i["action"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    v.sort();
    v
}

#[test]
fn general_file_scan_and_explain_use_review_rules_and_valid_json() {
    let home = Home::new();
    home.file("Downloads/setup.apk");
    let path = home.path().join("Downloads/setup.apk");
    fs::write(&path, vec![42; 10 * 1024 * 1024]).unwrap();
    let (scan, code) = home.json(&["scan"]);
    assert_eq!(code, 0, "{scan}");
    assert_eq!(scan["items"].as_array().unwrap().len(), 1);
    assert_eq!(scan["items"][0]["item"]["category"], "installers");
    assert_eq!(scan["items"][0]["item"]["risk"], "review");
    assert_eq!(scan["items"][0]["action"], "ask");
    let (explain, code) = home.json(&["policy", "explain", path.to_str().unwrap()]);
    assert_eq!(code, 0, "{explain}");
    assert_eq!(explain["item"]["rule_id"], "personal-installers");
    assert_eq!(explain["decision"]["action"], "ask");
    let (rules, code) = home.json(&["rules"]);
    assert_eq!(code, 0);
    let general = rules["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|rule| rule["matcher"]["kind"] == "personal-files")
        .collect::<Vec<_>>();
    assert_eq!(general.len(), 11);
    assert!(general.iter().all(|rule| rule["risk"] == "review"));
}

#[test]
fn scan_filters_captures_and_home_download_age_with_valid_json() {
    use std::time::{Duration, SystemTime};
    let home = Home::new();
    for name in [
        "Desktop/Screenshot.png",
        "Movies/Screen Recording.mov",
        "Downloads/old.zip",
        "Downloads/recent.zip",
        "Documents/old.zip",
    ] {
        home.file(name);
    }
    for name in ["Downloads/old.zip", "Documents/old.zip"] {
        fs::File::open(home.path().join(name))
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(45 * 86_400))
            .unwrap();
    }
    for (filter, suffix) in [
        ("kind:screenshots", "Screenshot.png"),
        ("kind:screen-recordings", "Screen Recording.mov"),
        ("kind:old-downloads", "Downloads/old.zip"),
        ("kind:recent-downloads", "Downloads/recent.zip"),
    ] {
        let (doc, code) = home.json(&["scan", "--filter", filter]);
        assert_eq!(code, 0, "{doc}");
        let items = doc["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "{filter}: {doc}");
        assert!(items[0]["item"]["path"].as_str().unwrap().ends_with(suffix));
    }
    let (doc, code) = home.json(&["scan", "--filter", "kind:unknown"]);
    assert_eq!(code, 2, "{doc}");
}

#[cfg(target_os = "macos")]
#[test]
fn recording_an_app_makes_its_exact_leftovers_visible_as_protected_data() {
    let home = Home::new();
    let bundle = home.path().join("Applications/Recorded.app");
    fs::create_dir_all(bundle.join("Contents")).unwrap();
    fs::write(bundle.join("Contents/Info.plist"), br#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.example.Recorded</string></dict></plist>"#).unwrap();
    let record = home.path().join("record.json");
    home.cmd()
        .args([
            "leftovers",
            "record",
            bundle.to_str().unwrap(),
            "--output",
            record.to_str().unwrap(),
        ])
        .assert()
        .success();
    fs::remove_dir_all(&bundle).unwrap();
    home.file("Library/Caches/com.example.Recorded/cache.bin");
    let (doc, code) = home.json(&["scan"]);
    assert_eq!(code, 0, "{doc}");
    let items = doc["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{doc}");
    assert_eq!(items[0]["item"]["category"], "app-leftovers");
    assert_eq!(items[0]["item"]["risk"], "protected");
    assert_eq!(items[0]["action"], "never");
}

#[test]
fn scan_reports_items_with_policy_actions() {
    let home = Home::new();
    home.projects();
    let (scan, code) = home.json(&["scan"]);
    assert_eq!(code, 0);
    assert_eq!(scan["kind"], "scan");
    assert_eq!(
        actions(&scan),
        vec![
            ("node-modules".to_owned(), "auto".to_owned()),
            ("python-venv".to_owned(), "ask".to_owned()),
        ]
    );
    assert_eq!(scan["totals"]["by_action"]["auto"]["count"], 1);
    assert!(scan["totals"]["bytes"].as_u64().unwrap() > 0);
}

#[test]
fn agent_apply_removes_auto_and_queues_ask_with_next_step() {
    let home = Home::new();
    home.projects();
    let plan = home.plan("all");
    let (report, code) = home.json(&["apply", &plan]);
    assert_eq!(code, 3, "partial: one item needs approval\n{report}");
    assert_eq!(report["actor"], "agent:cli");
    assert_eq!(report["counts"]["deleted"], 1);
    assert_eq!(report["counts"]["needs_approval"], 1);
    let command = report["next"]["human_command"].as_str().unwrap();
    assert!(command.starts_with("raccoon pending approve "), "{command}");
    assert!(!home.path().join("code/web/node_modules").exists());
    assert!(home.path().join("code/api/.venv").exists());

    let (pending, _) = home.json(&["pending", "list"]);
    let entries = pending["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["item"]["rule_id"], "python-venv");
    assert_eq!(entries[0]["requested_by"], "agent:cli");

    let (history, _) = home.json(&["history"]);
    assert_eq!(history["operations"].as_array().unwrap().len(), 1);
}

#[test]
fn yes_flag_does_not_grant_human_authority_without_a_terminal() {
    let home = Home::new();
    home.projects();
    let plan = home.plan("all");
    let (_, code) = home.json(&["apply", "--yes", &plan]);
    assert_eq!(code, 3);
    assert!(home.path().join("code/api/.venv").exists());
}

#[test]
fn agents_cannot_approve_reject_or_remember() {
    let home = Home::new();
    let id = home.queue_venv();
    let venv = home.path().join("code/api/.venv");
    for args in [
        vec!["pending", "approve", id.as_str()],
        vec!["pending", "reject", "--all", "--remember"],
        vec!["policy", "remember", venv.to_str().unwrap(), "always"],
    ] {
        let (out, code) = home.json(&args);
        assert_eq!(code, 4, "{args:?}: {out}");
        assert_eq!(out["code"], "not_human");
    }
    assert!(venv.exists());
    let (pending, _) = home.json(&["pending", "list"]);
    assert_eq!(pending["entries"].as_array().unwrap().len(), 1);
    assert!(!home.path().join(".config/raccoon/decisions.toml").exists());
}

#[test]
fn tampered_plan_is_rejected() {
    let home = Home::new();
    home.projects();
    let plan = home.plan("auto");
    let text = fs::read_to_string(&plan)
        .unwrap()
        .replace("node_modules", "src");
    fs::write(&plan, text).unwrap();
    let (out, code) = home.json(&["apply", &plan]);
    assert_eq!(code, 1);
    assert_eq!(out["code"], "error");
    assert!(out["error"].as_str().unwrap().contains("hash"), "{out}");
    assert!(home.path().join("code/web/node_modules").exists());
}

#[test]
fn plan_from_stdin_is_agent_authority() {
    let home = Home::new();
    home.projects();
    let plan = fs::read_to_string(home.plan("all")).unwrap();
    let out = home
        .cmd()
        .args(["--json", "apply", "-"])
        .write_stdin(plan)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(home.path().join("code/api/.venv").exists());
}

#[test]
fn refused_everything_exits_4() {
    let home = Home::new();
    home.projects();
    let plan = home.plan("auto");
    home.write_config(
        "[policy]\nrecent_window = \"0s\"\n[[policy.paths]]\nglob = \"~/code/**\"\naction = \"never\"\n",
    );
    let (report, code) = home.json(&["apply", &plan]);
    assert_eq!(code, 4, "{report}");
    assert!(home.path().join("code/web/node_modules").exists());
}

#[test]
fn dry_run_changes_nothing_and_queues_nothing() {
    let home = Home::new();
    home.projects();
    let plan = home.plan("all");
    let (report, code) = home.json(&["apply", "--dry-run", &plan]);
    assert_eq!(code, 3, "one item would need approval");
    assert_eq!(report["op_id"], Value::Null);
    assert_eq!(report["counts"]["dry_run"], 1);
    // An agent can preview what a real apply would ask the user to run.
    let next = &report["next"];
    assert!(
        next["human_command"]
            .as_str()
            .unwrap()
            .starts_with("raccoon pending approve "),
        "{report}"
    );
    assert!(
        next["note"]
            .as_str()
            .unwrap()
            .starts_with("dry run: nothing was queued")
    );
    assert!(home.path().join("code/web/node_modules").exists());
    let (history, _) = home.json(&["history"]);
    assert_eq!(history["operations"].as_array().unwrap().len(), 0);
    let (pending, _) = home.json(&["pending", "list"]);
    assert_eq!(pending["entries"].as_array().unwrap().len(), 0);

    let out = home
        .cmd()
        .args(["apply", "--dry-run", &plan])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("would need approval") && text.contains("Nothing was changed"),
        "{text}"
    );
    assert!(!text.contains("raccoon pending"), "{text}");
}

#[test]
fn explain_shows_decision_trace() {
    let home = Home::new();
    home.projects();
    let nm = home.path().join("code/web/node_modules");
    let (out, code) = home.json(&["policy", "explain", nm.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert_eq!(out["matched"], true);
    assert_eq!(out["decision"]["action"], "auto");
    assert_eq!(out["decision"]["trace"][0]["source"], "profile");

    let human = home
        .cmd()
        .args(["policy", "explain", "~/code/api/.venv"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("rule python-venv"), "{text}");
    assert!(
        text.contains("the auto profile asks before cleaning redownloadable items"),
        "{text}"
    );
    assert!(text.trim_end().ends_with("Action: ask"), "{text}");

    let (none, _) = home.json(&["policy", "explain", "~/code/web"]);
    assert_eq!(none["matched"], false);
}

#[test]
fn invalid_config_is_reported() {
    let home = Home::new();
    home.write_config("[policy.risk]\nreview = \"auto\"\n");
    let out = home.cmd().arg("scan").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("review"));
}

#[test]
fn unknown_rule_and_bad_root_are_errors() {
    let home = Home::new();
    let out = home
        .cmd()
        .args(["scan", "--rule", "nope"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let out = home
        .cmd()
        .args(["scan", "/definitely/not/here"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn usage_errors_exit_2_and_are_json_with_flag() {
    let home = Home::new();
    let out = home
        .cmd()
        .args(["plan", "--select", "everything"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let (doc, code) = home.json(&["plan", "--select", "everything"]);
    assert_eq!(code, 2);
    assert_eq!(doc["kind"], "error");
    assert_eq!(doc["code"], "usage");
}

#[test]
fn restore_requires_a_human() {
    let home = Home::new();
    let (doc, code) = home.json(&["restore"]);
    assert_eq!(code, 4, "{doc}");
    assert_eq!(doc["code"], "not_human");
}

#[test]
fn rules_explore_and_completions() {
    let home = Home::new();
    home.projects();
    let (rules, _) = home.json(&["rules"]);
    assert!(rules["rules"].as_array().unwrap().len() >= 15);
    let (explore, _) = home.json(&["explore", "~/code", "--limit", "1"]);
    assert_eq!(explore["entries"].as_array().unwrap().len(), 1);
    assert_eq!(explore["total_entries"], 2);
    home.cmd().args(["completions", "zsh"]).assert().success();
}

#[test]
fn human_output_sanitizes_control_characters_in_paths() {
    let home = Home::new();
    home.file("evil\x1b[31m/package.json");
    home.file("evil\x1b[31m/node_modules/a");
    let out = home.cmd().arg("scan").output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("evil[31m"), "{stdout}");
    assert!(!stdout.contains('\x1b'));
}

#[test]
fn state_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let home = Home::new();
    home.queue_venv();
    for rel in [
        ".local/state/raccoon/journal.jsonl",
        ".local/state/raccoon/pending.json",
        ".local/state/raccoon",
        ".local/state/raccoon/plans",
    ] {
        let mode = fs::metadata(home.path().join(rel))
            .unwrap()
            .permissions()
            .mode()
            & 0o077;
        assert_eq!(mode, 0, "{rel} is readable by others");
    }
}

#[test]
fn refuses_a_system_directory_as_home() {
    let out = Command::cargo_bin("raccoon")
        .unwrap()
        .env("RACCOON_HOME", "/")
        .arg("scan")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("system location"));
}

#[test]
fn explain_human_output_snapshot() {
    let home = Home::new();
    home.projects();
    let out = home
        .cmd()
        .args(["policy", "explain", "~/code/web/node_modules"])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    // Allocated size depends on the file system (APFS and ext4 differ by a
    // block), so the snapshot leaves it out; other tests check sizes.
    let (before, after) = text.split_once("(regenerable), ").unwrap();
    let (size, rest) = after.split_once('\n').unwrap();
    assert!(size.ends_with(" MiB"), "{size}");
    let expected = "\
~/code/web/node_modules
  rule node-modules: npm/yarn/pnpm dependencies; `npm install` restores them (regenerable), SIZE
  1. profile            auto   the auto profile cleans regenerable items without asking
Action: auto
";
    assert_eq!(format!("{before}(regenerable), SIZE\n{rest}"), expected);
}

#[test]
fn non_utf8_arguments_do_not_panic() {
    use std::os::unix::ffi::OsStrExt;
    let home = Home::new();
    let out = home
        .cmd()
        .arg("explore")
        .arg(std::ffi::OsStr::from_bytes(b"\xff"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
}

#[test]
fn tui_refuses_without_a_terminal_and_bare_command_prints_help() {
    let home = Home::new();
    let out = home.cmd().arg("tui").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("interactive terminal"));
    let out = home.cmd().output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Usage"));
}

#[test]
fn bare_json_is_a_json_usage_error() {
    let home = Home::new();
    let (doc, code) = home.json(&[]);
    assert_eq!(code, 2);
    assert_eq!(doc["code"], "usage");
}

#[test]
fn tui_rejects_unknown_rules_before_needing_a_terminal() {
    let home = Home::new();
    let out = home.cmd().args(["tui", "--rule", "nope"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown rule"));
}

#[test]
fn suggest_end_to_end_with_a_fake_claude() {
    use std::os::unix::fs::PermissionsExt;
    let home = Home::new();
    home.projects();
    // Agents may use a remote backend only when the config selects it.
    home.write_config("[policy]\nrecent_window = \"0s\"\n[ai]\nbackend = \"claude\"\n");
    let bin = tempfile::tempdir().unwrap();
    let log = bin.path().join("stdin");
    // Answers "keep" for every id it is sent, plus one id it was not sent.
    let script = format!(
        "#!/bin/sh\ncat > {log}\n\
         ids=$(grep -o '\"id\":\"[0-9a-f]*\"' {log} | cut -d'\"' -f4)\n\
         rows=''\nfor id in $ids; do rows=\"$rows{{\\\"id\\\":\\\"$id\\\",\\\"verdict\\\":\\\"keep\\\",\\\"confidence\\\":0.5,\\\"reason\\\":\\\"fake\\\"}},\"; done\n\
         printf '{{\"is_error\":false,\"structured_output\":{{\"suggestions\":[%s{{\"id\":\"intruder\",\"verdict\":\"clean\",\"confidence\":1,\"reason\":\"x\"}}]}}}}' \"$rows\"\n",
        log = log.display()
    );
    let path = bin.path().join("claude");
    fs::write(&path, script).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    let out = home
        .cmd()
        .env("PATH", format!("{}:/usr/bin:/bin", bin.path().display()))
        .args(["--json", "suggest"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    check_schema(&doc);
    assert_eq!(doc["kind"], "suggest");
    assert_eq!(doc["remote"], true);
    assert_eq!(doc["sent_items"], 2);
    assert_eq!(doc["dropped"], 1, "the unknown id is ignored");
    assert_eq!(doc["advice_only"], true);
    assert_eq!(doc["unanswered"].as_array().unwrap().len(), 0);
    let items = doc["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|i| i["verdict"] == "keep"));
    let sent = fs::read_to_string(&log).unwrap();
    assert!(sent.contains("~/code/web/node_modules"));
    assert!(!sent.contains(&home.path().to_string_lossy().into_owned()));
}

#[test]
fn suggest_without_a_backend_is_an_error() {
    let home = Home::new();
    home.write_config("[policy]\nrecent_window = \"0s\"\n[ai]\nbackend = \"none\"\n");
    let (doc, code) = home.json(&["suggest"]);
    assert_eq!(code, 1);
    assert!(
        doc["error"].as_str().unwrap().contains("ai.backend"),
        "{doc}"
    );
}

#[test]
fn agents_cannot_pick_a_remote_backend_on_the_command_line() {
    let home = Home::new();
    home.projects();
    let (doc, code) = home.json(&["suggest", "--backend", "codex"]);
    assert_eq!(code, 4, "{doc}");
    assert_eq!(doc["code"], "not_human");
    assert!(
        doc["error"].as_str().unwrap().contains("ai.backend"),
        "{doc}"
    );
}

#[test]
fn unavailable_backends_have_a_specific_error_code() {
    let home = Home::new();
    home.projects();
    home.write_config("[policy]\nrecent_window = \"0s\"\n[ai]\nbackend = \"claude\"\n");
    let out = home
        .cmd()
        .env("PATH", "/nonexistent")
        .args(["--json", "suggest"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    check_schema(&doc);
    assert_eq!(doc["code"], "ai_unavailable", "{doc}");
}

#[test]
fn schema_check_rejects_drift() {
    let home = Home::new();
    home.projects();
    let (scan, _) = home.json(&["scan"]);
    let drifted = |edit: &dyn Fn(&mut Value)| {
        let mut doc = scan.clone();
        edit(&mut doc);
        std::panic::catch_unwind(|| check_schema(&doc)).is_err()
    };
    assert!(
        drifted(&|d| d["extra"] = Value::Bool(true)),
        "unlisted field"
    );
    assert!(
        drifted(&|d| d["items"][0]["action"] = "maybe".into()),
        "bad enum"
    );
    assert!(
        drifted(&|d| d["items"][0]["item"]["bytes"] = (-1).into()),
        "negative size"
    );
    assert!(
        drifted(&|d| {
            d["items"][0]["item"]
                .as_object_mut()
                .unwrap()
                .remove("risk");
        }),
        "missing field"
    );
}

#[test]
fn policy_and_empty_plan_documents_match_the_schema() {
    let home = Home::new();
    let (shown, code) = home.json(&["policy", "show"]);
    assert_eq!(code, 0, "{shown}");
    let plan = home.plan("auto");
    let (applied, code) = home.json(&["apply", &plan]);
    assert_eq!(code, 0, "{applied}");
    assert_eq!(applied["op_id"], Value::Null, "nothing was journaled");
    assert_eq!(applied["results"].as_array().unwrap().len(), 0);

    let fresh = tempfile::tempdir().unwrap();
    let out = Command::cargo_bin("raccoon")
        .unwrap()
        .env("RACCOON_HOME", fresh.path())
        .env("HOME", fresh.path())
        .args(["--json", "policy", "init"])
        .output()
        .unwrap();
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    check_schema(&doc);
    assert_eq!(doc["kind"], "policy_init", "{doc}");
}

#[test]
fn scan_reports_docker_space_but_never_runs_prune() {
    let home = Home::new();
    // A stopped daemon: the JSON says why, the human output says nothing.
    let (down, _) = home.json(&["scan"]);
    assert_eq!(down["docker"]["status"], "unavailable", "{down}");
    fs::write(
        home.bin.path().join("df.txt"),
        "{\"Reclaimable\":\"1.5GB (60%)\",\"Size\":\"2.5GB\",\"Type\":\"Images\"}\n\
         {\"Reclaimable\":\"3GB (100%)\",\"Size\":\"3GB\",\"Type\":\"Local Volumes\"}\n",
    )
    .unwrap();
    let (doc, _) = home.json(&["scan"]);
    assert_eq!(doc["docker"]["status"], "ok", "{doc}");
    assert_eq!(
        doc["docker"]["reclaimable_bytes"], 1_500_000_000_u64,
        "volumes are not counted: prune keeps them"
    );
    assert_eq!(doc["docker"]["command"], "docker system prune");

    let out = home.cmd().arg("scan").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("docker system prune"), "{text}");
    assert!(text.contains("up to"), "{text}");

    let before = home.docker_calls().len();
    let (limited, _) = home.json(&["scan", &home.path().display().to_string()]);
    assert!(limited.get("docker").is_none());
    let calls = home.docker_calls();
    assert_eq!(
        calls.len(),
        before,
        "a scan limited to roots does not ask docker"
    );
    assert!(
        calls.iter().all(
            |c| c == "context inspect --format {{.Endpoints.docker.Host}}"
                || c == "system df --format {{json .}}"
        ),
        "raccoon only ever reads docker: {calls:?}"
    );
}

#[cfg(feature = "web")]
#[test]
fn the_web_ui_does_not_start_for_an_agent() {
    // The browser acts as the human; an agent without a terminal must not
    // get a link it could use to approve its own queued items.
    let home = Home::new();
    let (doc, code) = home.json(&["web", "--no-open"]);
    assert_eq!(code, 4, "{doc}");
    assert_eq!(doc["code"], "not_human");
    assert!(doc["error"].as_str().unwrap().contains("terminal"), "{doc}");
}

#[test]
fn pycache_folders_are_grouped_per_project() {
    let home = Home::new();
    let small = |rel: &str| {
        let p = home.path().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"x").unwrap();
    };
    for project in ["a", "b", "c"] {
        small(&format!("code/{project}/pyproject.toml"));
        for pkg in 0..10 {
            small(&format!("code/{project}/pkg{pkg}/__pycache__/m.pyc"));
        }
    }
    small("loose/__pycache__/m.pyc");
    for n in 0..2 {
        small(&format!("loose/__pycache__/{n}.pyc"));
    }

    let (scan, code) = home.json(&["scan", "--min-size", "0"]);
    assert_eq!(code, 0);
    let items = scan["items"].as_array().unwrap();
    assert_eq!(items.len(), 31, "--json keeps one entry per item");
    let mut groups: Vec<&str> = items
        .iter()
        .filter_map(|d| d["item"]["group"]["id"].as_str())
        .collect();
    groups.dedup();
    assert_eq!(groups.len(), 3);
    let lone = items
        .iter()
        .find(|d| d["item"]["path"].as_str().unwrap().contains("loose"))
        .unwrap();
    assert!(lone["item"].get("group").is_none());

    let out = home
        .cmd()
        .args(["scan", "--min-size", "0"])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let rows: Vec<&str> = text.lines().filter(|l| l.contains("pycache")).collect();
    assert_eq!(rows.len(), 4, "{text}");
    for (row, path) in rows.iter().zip(["code/a/", "code/b/", "code/c/", "loose/"]) {
        assert!(row.contains(path), "{text}");
    }
    assert!(text.contains("/…/__pycache__ (10 items)"), "{text}");
    assert!(text.contains("raccoon plan --id <group ID>"), "{text}");

    assert!(text.trim_start().starts_with("SIZE"), "{text}");
    assert!(text.contains("Add `--show-ids` to this scan"), "{text}");
    assert!(text.contains("ask = requires your approval"), "{text}");
    let with_ids = home
        .cmd()
        .args(["scan", "--min-size", "0", "--show-ids"])
        .output()
        .unwrap();
    let with_ids = String::from_utf8(with_ids.stdout).unwrap();
    assert!(with_ids.starts_with("ID "), "{with_ids}");
    for id in groups.into_iter().chain(lone["item"]["id"].as_str()) {
        assert!(!text.lines().any(|line| line.starts_with(id)), "{text}");
        assert!(
            with_ids.lines().any(|line| line.starts_with(id)),
            "{with_ids}"
        );
    }
    let (shown_json, code) = home.json(&["scan", "--min-size", "0", "--show-ids"]);
    assert_eq!(code, 0);
    assert_eq!(shown_json["items"], scan["items"]);
    assert_eq!(shown_json["totals"], scan["totals"]);

    // A group id selects its members; each is removed and journaled alone.
    let group = items
        .iter()
        .find(|d| d["item"]["path"].as_str().unwrap().contains("code/b/"))
        .unwrap()["item"]["group"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (plan, code) = home.json(&["plan", "--min-size", "0", "--id", &group]);
    assert_eq!(code, 0, "{plan}");
    assert_eq!(plan["plan"]["items"].as_array().unwrap().len(), 10);
    let (report, code) = home.json(&["apply", plan["plan_path"].as_str().unwrap()]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["counts"]["deleted"], 10);
    assert_eq!(report["results"].as_array().unwrap().len(), 10);
    assert!(!home.path().join("code/b/pkg3/__pycache__").exists());
    assert!(home.path().join("code/a/pkg3/__pycache__").exists());
    assert!(home.path().join("loose/__pycache__").exists());
}

#[test]
fn apply_loads_a_sealed_plan_without_a_nonce() {
    use raccoon_core::plan::Plan;
    use sha2::{Digest, Sha256};

    let home = Home::new();
    home.projects();
    let path = home.plan("auto");
    let mut plan: Plan = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    plan.nonce.clear();
    plan.id.clear();
    plan.hash.clear();
    plan.hash = hex::encode(Sha256::digest(serde_json::to_vec(&plan).unwrap()));
    plan.id = plan.hash[..12].to_owned();
    let legacy = serde_json::to_string(&plan).unwrap();
    assert!(!legacy.contains("\"nonce\""));
    fs::write(&path, legacy).unwrap();

    let (report, code) = home.json(&["apply", &path, "--dry-run"]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["plan_id"], plan.id);
    assert_eq!(report["dry_run"], true);
    assert_eq!(report["results"].as_array().unwrap().len(), 1);
}

#[test]
fn scan_help_explains_approval_and_id_opt_in() {
    let home = Home::new();
    for args in [&["--help"][..], &["scan", "--help"][..]] {
        let out = home.cmd().args(args).output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(
            text.contains("requires your approval") && text.contains("raccoon pending"),
            "{text}"
        );
    }
    let scan_help = home.cmd().args(["scan", "--help"]).output().unwrap();
    assert!(
        String::from_utf8(scan_help.stdout)
            .unwrap()
            .contains("--show-ids")
    );
    let empty = home.cmd().args(["scan", "--show-ids"]).output().unwrap();
    assert!(
        String::from_utf8(empty.stdout)
            .unwrap()
            .starts_with("Nothing to clean.")
    );
    let tui = home.cmd().args(["tui", "--show-ids"]).output().unwrap();
    assert_eq!(tui.status.code(), Some(2));
}

#[test]
fn explore_depth_is_compatible_and_does_not_follow_symlinks() {
    let home = Home::new();
    home.file("tree/a/nested/deep-file");
    home.file("tree/b/sibling-file");
    home.file("outside/secret");
    let root = home.path();
    for name in ["tie-a", "tie-b"] {
        fs::create_dir(root.join("tree").join(name)).unwrap();
    }
    fs::hard_link(
        root.join("tree/a/nested/deep-file"),
        root.join("tree/a/nested/linked"),
    )
    .unwrap();
    std::os::unix::fs::symlink(root.join("outside"), root.join("tree/alias")).unwrap();

    let default = home.cmd().args(["explore", "~/tree"]).output().unwrap();
    let explicit = home
        .cmd()
        .args(["explore", "~/tree", "--depth", "1"])
        .output()
        .unwrap();
    assert_eq!(default.stdout, explicit.stdout);
    assert_eq!(
        home.json(&["explore", "~/tree"]),
        home.json(&["explore", "~/tree", "--depth", "1"])
    );
    let out = home
        .cmd()
        .args(["explore", "~/tree", "--depth", "2"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let tree = String::from_utf8(out.stdout).unwrap();
    for label in ["  nested/", "  sibling-file", "~/tree/alias"] {
        assert!(tree.contains(label), "{tree}");
    }
    assert!(
        !tree.contains("secret") && !tree.contains("deep-file"),
        "{tree}"
    );
    assert_eq!(
        tree.lines().last(),
        String::from_utf8(default.stdout).unwrap().lines().last()
    );

    let flat = home.json(&["explore", "~/tree"]).0;
    let sizes: Vec<_> = flat["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["path"].as_str().unwrap().contains("/tie-"))
        .map(|entry| entry["bytes"].as_u64().unwrap())
        .collect();
    assert_eq!(sizes.len(), 2);
    assert_eq!(sizes[0], sizes[1]);
    assert!(tree.find("tie-a/").unwrap() < tree.find("tie-b/").unwrap());
    let nested = tree.lines().find(|line| line.ends_with("nested/")).unwrap();
    assert_eq!(nested.split_whitespace().nth(2), Some("1"), "{nested}");

    let limited = home
        .cmd()
        .args(["explore", "~/tree", "--depth", "2", "--limit", "1"])
        .output()
        .unwrap();
    let limited = String::from_utf8(limited.stdout).unwrap();
    let rows: Vec<_> = limited
        .lines()
        .skip(1)
        .take_while(|line| !line.is_empty())
        .collect();
    assert_eq!(rows.len(), 2, "{limited}");
    assert!(rows[0].contains("~/tree/"));
    assert!(!rows[1].contains("~/tree/"));

    let (error, code) = home.json(&["explore", "/missing", "--depth", "2"]);
    assert_eq!(code, 2);
    assert_eq!(error["code"], "usage");
    for depth in ["0", "6", "bad"] {
        let (_, code) = home.json(&["explore", "~/tree", "--depth", depth]);
        assert_eq!(code, 2);
    }
}

#[test]
fn explore_depth_reports_partial_output_for_unreadable_branches() {
    use std::os::unix::fs::PermissionsExt;

    let home = Home::new();
    home.file("tree/locked/hidden-file");
    home.file("tree/open/visible-file");
    let locked = home.path().join("tree/locked");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let partial = home
        .cmd()
        .args(["explore", "~/tree", "--depth", "2"])
        .output()
        .unwrap();
    let bad_root = home
        .cmd()
        .args(["explore", "~/tree/locked", "--depth", "2"])
        .output()
        .unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(partial.status.code(), Some(3));
    let text = String::from_utf8(partial.stdout).unwrap();
    assert!(
        text.contains("locked/ (unavailable:") && text.contains("visible-file"),
        "{text}"
    );
    assert!(!text.contains("hidden-file"), "{text}");
    assert_eq!(bad_root.status.code(), Some(1));
}

#[test]
fn explore_tree_caps_output_and_respects_zero_limit() {
    let home = Home::new();
    let dir = home.path().join("tree");
    fs::create_dir(&dir).unwrap();
    for n in 0..65 {
        fs::create_dir(dir.join(format!("dir-{n:02}"))).unwrap();
    }
    for n in 0..1_001 {
        fs::write(dir.join(format!("file-{n:04}")), b"").unwrap();
    }
    let run = |limit| {
        let out = home
            .cmd()
            .args(["explore", "~/tree", "--depth", "2", "--limit", limit])
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    };
    let zero = run("0");
    assert!(
        zero.contains("(1066 entries)") && !zero.contains("dir-"),
        "{zero}"
    );
    let tree = run("2000");
    assert!(tree.contains("truncated at 64 descendant directory listings"));
    assert!(tree.contains("truncated at 1000 displayed rows"));
    assert_eq!(
        tree.lines().filter(|line| line.contains("~/tree/")).count(),
        1_000
    );
}

#[test]
fn explore_files_only_ranks_regular_files_across_directories() {
    let home = Home::new();
    let root = home.path();
    for (name, bytes) in [
        ("search/root.txt", 16_384),
        ("search/a/deep/big.bin", 262_144),
        ("search/b/medium.bin", 131_072),
        ("outside/excluded.bin", 524_288),
    ] {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![1; bytes]).unwrap();
    }
    std::os::unix::fs::symlink(root.join("outside"), root.join("search/link")).unwrap();

    let (report, code) = home.json(&["explore", "~/search", "--files-only", "--limit", "2"]);
    assert_eq!(code, 0);
    assert_eq!(report["total_entries"], 3);
    let entries = report["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(
        entries[0]["path"]
            .as_str()
            .unwrap()
            .ends_with("/a/deep/big.bin")
    );
    assert!(
        entries[1]["path"]
            .as_str()
            .unwrap()
            .ends_with("/b/medium.bin")
    );
    assert!(
        entries
            .iter()
            .all(|entry| entry["is_dir"] == false && entry["files"] == 1)
    );

    let (shallow, code) = home.json(&["explore", "~/search", "--files-only", "--depth", "1"]);
    assert_eq!(code, 0);
    assert_eq!(shallow["total_entries"], 1);
    assert!(
        shallow["entries"][0]["path"]
            .as_str()
            .unwrap()
            .ends_with("/root.txt")
    );

    let (empty, code) = home.json(&["explore", "~/search", "--files-only", "--limit", "0"]);
    assert_eq!(code, 0);
    assert_eq!(empty["total_entries"], 3);
    assert_eq!(empty["entries"].as_array().unwrap().len(), 0);
}

#[test]
fn saved_explore_snapshots_reopen_and_compare_without_overwriting() {
    use std::os::unix::fs::PermissionsExt;

    let home = Home::new();
    let root = home.path();
    fs::create_dir(root.join("tree")).unwrap();
    fs::write(root.join("tree/a.bin"), vec![1; 8192]).unwrap();
    fs::write(root.join("tree/old.bin"), vec![1; 4096]).unwrap();
    let run = |args: &[&str]| home.cmd().current_dir(&root).args(args).output().unwrap();
    assert!(
        run(&["snapshot", "save", "~/tree", "--output", "before.json"])
            .status
            .success()
    );
    let before = fs::read(root.join("before.json")).unwrap();
    assert_eq!(
        fs::metadata(root.join("before.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(
        !run(&["snapshot", "save", "~/tree", "--output", "before.json"])
            .status
            .success()
    );
    assert_eq!(fs::read(root.join("before.json")).unwrap(), before);

    fs::write(root.join("tree/a.bin"), vec![2; 65536]).unwrap();
    fs::remove_file(root.join("tree/old.bin")).unwrap();
    fs::write(root.join("tree/new.bin"), vec![2; 8192]).unwrap();
    assert!(
        run(&["snapshot", "save", "~/tree", "--output", "after.json"])
            .status
            .success()
    );
    fs::rename(root.join("tree"), root.join("moved-tree")).unwrap();
    let show = run(&["snapshot", "show", "before.json"]);
    assert!(show.status.success());
    assert!(String::from_utf8(show.stdout).unwrap().contains("old.bin"));
    let diff = run(&["snapshot", "diff", "before.json", "after.json"]);
    assert!(diff.status.success(), "{:?}", diff.stderr);
    let text = String::from_utf8(diff.stdout).unwrap();
    assert!(
        text.contains("grew") && text.contains("added") && text.contains("removed"),
        "{text}"
    );
    assert!(
        text.find("a.bin").unwrap() < text.find("new.bin").unwrap(),
        "{text}"
    );
    let same = run(&["snapshot", "diff", "before.json", "before.json"]);
    assert_eq!(
        String::from_utf8(same.stdout).unwrap().trim(),
        "No measured changes."
    );

    let mut invalid: Value = serde_json::from_slice(&before).unwrap();
    invalid["incomplete"] = true.into();
    fs::write(root.join("invalid.json"), invalid.to_string()).unwrap();
    let diff = run(&["snapshot", "diff", "before.json", "invalid.json"]);
    assert!(!diff.status.success());
    assert!(
        String::from_utf8(diff.stderr)
            .unwrap()
            .contains("incomplete")
    );
    invalid["rows"][0]["path"] = "../escape".into();
    fs::write(root.join("invalid.json"), invalid.to_string()).unwrap();
    let show = run(&["snapshot", "show", "invalid.json"]);
    assert!(!show.status.success());
}

#[test]
fn zig_cache_requires_a_project_marker() {
    let home = Home::new();
    let root = home.path();
    for path in ["valid/.zig-cache", "unrelated/.zig-cache"] {
        fs::create_dir_all(root.join(path)).unwrap();
        fs::write(root.join(path).join("cache"), vec![1; 32768]).unwrap();
    }
    fs::write(root.join("valid/build.zig"), b"// project").unwrap();
    let (doc, code) = home.json(&["scan", "--rule", "zig-cache", "--min-size", "0"]);
    assert_eq!(code, 0);
    let entries = doc["items"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert!(
        entries[0]["item"]["path"]
            .as_str()
            .unwrap()
            .ends_with("/valid/.zig-cache")
    );
    assert_eq!(entries[0]["item"]["risk"], "regenerable");
}
