use std::collections::HashMap;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use raccoon_core::Env;
use serde_json::Value;

use crate::PLAN_TTL;
use crate::calls::{
    ApplyInput, Calls, ExplainInput, ExploreInput, HistoryInput, NoArgs, PlanInput, ScanInput,
    Select, ToolError, client_name, make_room, within_ttl,
};
use crate::tools::Server;

struct Fixture {
    _dir: tempfile::TempDir,
    env: Env,
}

/// A home with a node project (regenerable: auto) and a Python venv
/// (redownloadable: ask under the default profile), never "recent".
fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let mut env = Env::with_home(dir.path()).unwrap();
    env.isolated = true;
    let file = |rel: &str| {
        let p = env.home.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, vec![1u8; 4096]).unwrap();
    };
    file("code/web/package.json");
    file("code/web/node_modules/dep/index.js");
    file("code/api/pyproject.toml");
    file("code/api/.venv/lib/site.py");
    fs::create_dir_all(&env.config_dir).unwrap();
    // The Gradle build output is a regenerable item the user's override
    // marks `never`.
    file("code/app/build.gradle");
    file("code/app/build/out.bin");
    fs::write(
        env.config_file(),
        "[policy]\nrecent_window = \"0s\"\n[[policy.paths]]\nglob = \"~/code/app/build\"\naction = \"never\"\n[ai]\nbackend = \"none\"\n",
    )
    .unwrap();
    Fixture { _dir: dir, env }
}

/// No docker installed, unless a test says otherwise.
fn calls(f: &Fixture, ttl: Duration) -> Calls {
    Calls::new(f.env.clone(), ttl).with_docker("/nonexistent/docker".into())
}

fn no_cancel() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

/// Fails unless `doc` matches the strict schema for its kind.
fn valid(doc: &Value) -> &Value {
    let kind = doc["kind"].as_str().unwrap();
    let mut schema = Value::Object(raccoon_core::schema::document(kind).unwrap());
    raccoon_core::schema::strict(&mut schema);
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = validator.iter_errors(doc).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{kind}: {}\n{doc:#}", errors.join("\n"));
    doc
}

fn scan_all(c: &Calls) -> Value {
    let doc = c
        .scan(
            ScanInput {
                min_size: Some(0),
                ..ScanInput::default()
            },
            no_cancel(),
        )
        .unwrap();
    valid(&doc).clone()
}

fn plan(c: &Calls, select: Select) -> String {
    let doc = c
        .create_plan(PlanInput {
            select,
            ids: Vec::new(),
        })
        .unwrap();
    valid(&doc);
    doc["plan"]["id"].as_str().unwrap().to_owned()
}

fn apply(c: &Calls, plan_id: &str, dry_run: bool) -> Result<Value, ToolError> {
    c.apply_plan(
        &ApplyInput {
            plan_id: plan_id.to_owned(),
            dry_run,
        },
        "test-agent",
    )
}

#[test]
fn agent_apply_removes_auto_and_queues_ask() {
    let f = fixture();
    let c = calls(&f, PLAN_TTL);
    scan_all(&c);
    let id = plan(&c, Select::All);
    let doc = apply(&c, &id, false).unwrap();
    valid(&doc);
    assert_eq!(doc["actor"], "agent:test-agent");
    assert_eq!(doc["counts"]["deleted"], 1, "{doc:#}");
    assert_eq!(doc["counts"]["needs_approval"], 1, "{doc:#}");
    assert!(!f.env.home.join("code/web/node_modules").exists());
    assert!(f.env.home.join("code/api/.venv").exists(), "ask items stay");
    let next = &doc["next"];
    assert!(
        next["human_command"]
            .as_str()
            .unwrap()
            .starts_with("raccoon pending approve ")
    );

    let pending = valid(&c.list_pending().unwrap()).clone();
    assert_eq!(pending["entries"].as_array().unwrap().len(), 1);
    assert_eq!(pending["entries"][0]["requested_by"], "agent:test-agent");
    let history = c.history(&HistoryInput::default()).unwrap();
    assert_eq!(valid(&history)["operations"].as_array().unwrap().len(), 1);
}

#[test]
fn filtered_scan_keeps_capture_files_reviewable_and_managed_data_protected() {
    let fixture = fixture();
    for name in [
        "Desktop/Screenshot.png",
        "Pictures/Photos.photoslibrary/originals/photo.jpg",
    ] {
        let path = fixture.env.home.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![42; 1_200_000]).unwrap();
    }
    let calls = calls(&fixture, PLAN_TTL);
    let doc = calls
        .scan(
            ScanInput {
                filter: Some("kind:screenshots".to_owned()),
                ..ScanInput::default()
            },
            no_cancel(),
        )
        .unwrap();
    valid(&doc);
    assert_eq!(doc["items"].as_array().unwrap().len(), 1);
    assert_eq!(doc["items"][0]["action"], "ask");
    let plan_id = plan(&calls, Select::All);
    let applied = apply(&calls, &plan_id, false).unwrap();
    valid(&applied);
    assert_eq!(applied["counts"]["needs_approval"], 1);
    assert!(fixture.env.home.join("Desktop/Screenshot.png").exists());
    let all = scan_all(&calls);
    let library = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["item"]["category"] == "photo-libraries")
        .unwrap();
    assert_eq!(library["action"], "never");
    assert_eq!(library["item"]["risk"], "protected");
}

#[test]
fn a_plan_is_used_up_by_a_real_run_but_not_by_a_dry_run() {
    let f = fixture();
    let c = calls(&f, PLAN_TTL);
    scan_all(&c);
    let id = plan(&c, Select::Auto);
    let dry = apply(&c, &id, true).unwrap();
    assert_eq!(valid(&dry)["counts"]["dry_run"], 1, "{dry:#}");
    assert!(dry.get("next").is_none());
    assert!(f.env.home.join("code/web/node_modules").exists());
    assert_ne!(plan(&c, Select::Auto), id, "dry run kept the scan");

    apply(&c, &id, false).unwrap();
    let again = apply(&c, &id, false).unwrap_err();
    assert_eq!(again.code, "plan_used");
    // The scan is stale after a real apply: no plan until a new scan.
    assert_eq!(
        c.create_plan(PlanInput::default()).unwrap_err().code,
        "no_scan"
    );
}

#[test]
fn never_items_are_refused_even_when_planned_by_id() {
    let f = fixture();
    let c = calls(&f, PLAN_TTL);
    let scan = scan_all(&c);
    let never = scan["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["action"] == "never")
        .expect("the override makes the Gradle build output never")["item"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let err = c
        .create_plan(PlanInput {
            select: Select::All,
            ids: vec![never],
        })
        .unwrap_err();
    assert_eq!(err.code, "usage", "{err:?}");
    let id = plan(&c, Select::All);
    let doc = apply(&c, &id, false).unwrap();
    assert!(
        doc["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| !r["path"].as_str().unwrap().ends_with("app/build")),
        "never items are not even planned: {doc:#}"
    );
    assert!(f.env.home.join("code/app/build").exists());
}

#[test]
fn a_cancelled_scan_is_not_kept() {
    let f = fixture();
    let c = calls(&f, PLAN_TTL);
    let err = c
        .scan(ScanInput::default(), Arc::new(AtomicBool::new(true)))
        .unwrap_err();
    assert_eq!(err.code, "cancelled");
    assert_eq!(
        c.create_plan(PlanInput::default()).unwrap_err().code,
        "no_scan"
    );
}

#[test]
fn old_plans_expire_by_either_clock_and_are_capped() {
    let ttl = Duration::from_secs(600);
    assert!(within_ttl(1000, Duration::from_secs(10), ttl, 1010));
    // The machine slept: the process clock barely moved, the wall clock did.
    assert!(!within_ttl(
        1000,
        Duration::from_secs(10),
        ttl,
        1000 + 8 * 3600
    ));
    assert!(!within_ttl(1000, Duration::from_secs(601), ttl, 1010));
    // A wall clock set back is not a reason to accept an old plan.
    assert!(!within_ttl(1000, Duration::from_secs(700), ttl, 900));

    let start = Instant::now();
    let mut plans: HashMap<String, ((), Instant)> = (0..5)
        .map(|n| (n.to_string(), ((), start + Duration::from_secs(n))))
        .collect();
    make_room(&mut plans, 3);
    let mut left: Vec<&str> = plans.keys().map(String::as_str).collect();
    left.sort_unstable();
    assert_eq!(
        left,
        ["3", "4"],
        "the oldest go first, leaving room for one"
    );
}

#[test]
fn expired_and_unknown_plans_are_refused() {
    let f = fixture();
    let c = calls(&f, Duration::ZERO);
    scan_all(&c);
    let id = plan(&c, Select::All);
    let err = apply(&c, &id, false).unwrap_err();
    assert_eq!(err.code, "plan_expired");
    assert!(f.env.home.join("code/web/node_modules").exists());
    valid(&err.document());

    let c = calls(&f, PLAN_TTL);
    let err = apply(&c, "0123456789ab", false).unwrap_err();
    assert_eq!(err.code, "not_found");
}

#[test]
fn a_plan_from_another_process_cannot_be_applied() {
    // Only ids made by create_plan in this process are accepted, so a plan
    // an agent wrote or edited itself never reaches the executor.
    let f = fixture();
    let c = calls(&f, PLAN_TTL);
    scan_all(&c);
    let id = plan(&c, Select::All);
    let other = calls(&f, PLAN_TTL);
    assert_eq!(apply(&other, &id, false).unwrap_err().code, "not_found");
}

#[test]
fn planning_needs_a_scan_and_known_ids() {
    let f = fixture();
    let c = calls(&f, PLAN_TTL);
    let err = c.create_plan(PlanInput::default()).unwrap_err();
    assert_eq!(err.code, "no_scan");
    assert_eq!(
        c.suggest(&AtomicBool::new(false)).unwrap_err().code,
        "ai_unavailable"
    );

    scan_all(&c);
    let err = c
        .create_plan(PlanInput {
            select: Select::Auto,
            ids: vec!["nope".to_owned()],
        })
        .unwrap_err();
    assert_eq!(err.code, "usage", "{err:?}");
}

#[test]
fn bad_inputs_are_errors_not_panics() {
    let f = fixture();
    let c = calls(&f, PLAN_TTL);
    let err = c
        .scan(
            ScanInput {
                rules: vec!["no-such-rule".to_owned()],
                ..ScanInput::default()
            },
            no_cancel(),
        )
        .unwrap_err();
    assert_eq!(err.code, "usage");
    let err = c
        .scan(
            ScanInput {
                roots: vec!["~/does-not-exist".to_owned()],
                ..ScanInput::default()
            },
            no_cancel(),
        )
        .unwrap_err();
    assert_eq!(err.code, "not_found");

    let err = c
        .explore(
            &ExploreInput {
                path: Some("..".to_owned()),
                ..ExploreInput::default()
            },
            &AtomicBool::new(false),
        )
        .unwrap_err();
    assert_eq!(err.code, "usage", "relative paths are refused: {err:?}");

    // Unknown fields are rejected rather than silently ignored, also by
    // tools without arguments.
    assert!(serde_json::from_str::<ApplyInput>(r#"{"plan_id":"x","as_human":true}"#).is_err());
    assert!(serde_json::from_str::<NoArgs>(r#"{"backend":"claude"}"#).is_err());
    assert!(serde_json::from_str::<NoArgs>("{}").is_ok());
}

#[test]
fn read_only_tools_return_schema_documents() {
    let f = fixture();
    let c = calls(&f, PLAN_TTL);
    valid(&c.list_rules().unwrap());
    let explore = c
        .explore(
            &ExploreInput {
                path: Some("~/code".to_owned()),
                limit: Some(1),
                ..ExploreInput::default()
            },
            &AtomicBool::new(false),
        )
        .unwrap();
    assert_eq!(valid(&explore)["entries"].as_array().unwrap().len(), 1);
    let explain = c
        .explain_policy(
            &ExplainInput {
                path: "~/code/web/node_modules".to_owned(),
            },
            &AtomicBool::new(false),
        )
        .unwrap();
    assert_eq!(valid(&explain)["decision"]["action"], "auto");
    let unmatched = c
        .explain_policy(
            &ExplainInput {
                path: "~/code".to_owned(),
            },
            &AtomicBool::new(false),
        )
        .unwrap();
    assert_eq!(valid(&unmatched)["matched"], false);
}

#[test]
fn client_names_are_sanitized() {
    assert_eq!(client_name(Some("claude-code")), "claude-code");
    assert_eq!(client_name(Some("Claude Code 2.1")), "Claude-Code-2.1");
    assert_eq!(client_name(Some("a  \"b\" ; c")), "a-b-c");
    assert_eq!(client_name(Some("\u{1b}[31m")), "31m");
    assert_eq!(client_name(Some("")), "mcp");
    assert_eq!(client_name(None), "mcp");
    assert_eq!(client_name(Some(&"x".repeat(100))).len(), 32);
}

#[test]
fn the_tool_list_has_no_way_to_approve_and_one_destructive_tool() {
    let f = fixture();
    let server = Server::new(f.env.clone(), PLAN_TTL);
    let tools = server.tool_list();
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(names.len(), 9, "{names:?}");
    for forbidden in ["approve", "reject", "restore", "remember", "init"] {
        assert!(
            !names.iter().any(|n| n.contains(forbidden)),
            "{forbidden} in {names:?}"
        );
    }
    for tool in &tools {
        let destructive = tool
            .annotations
            .as_ref()
            .and_then(|a| a.destructive_hint)
            .unwrap_or(false);
        assert_eq!(destructive, tool.name == "apply_plan", "{}", tool.name);
        let schema = Value::Object((**tool.output_schema.as_ref().unwrap()).clone());
        jsonschema::validator_for(&schema).unwrap();
        assert_eq!(schema["type"], "object");
    }
}

#[test]
fn a_full_scan_tells_the_agent_docker_space_is_the_users_call() {
    use std::os::unix::fs::PermissionsExt;
    let f = fixture();
    let bin = tempfile::tempdir().unwrap();
    let docker = bin.path().join("docker");
    fs::write(
        &docker,
        "#!/bin/sh\ncase \"$*\" in 'context inspect'*) echo unix:///var/run/docker.sock;; *) echo '{\"Reclaimable\":\"2GB (50%)\",\"Size\":\"4GB\",\"Type\":\"Build Cache\"}';; esac\n",
    )
    .unwrap();
    fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).unwrap();
    let c = Calls::new(f.env.clone(), PLAN_TTL).with_docker(docker);
    let doc = scan_all(&c);
    assert_eq!(doc["docker"]["status"], "ok", "{doc:#}");
    assert!(
        doc["docker"]["note"]
            .as_str()
            .unwrap()
            .contains("the user, who decides")
    );
    // Limited scans do not ask docker.
    let limited = c
        .scan(
            ScanInput {
                roots: vec!["~/code".to_owned()],
                ..ScanInput::default()
            },
            no_cancel(),
        )
        .unwrap();
    assert!(limited.get("docker").is_none());
}

#[test]
fn a_failed_apply_can_be_retried_and_a_running_one_is_busy() {
    let f = fixture();
    let c = calls(&f, PLAN_TTL);
    scan_all(&c);
    let id = plan(&c, Select::Auto);

    // The config breaks after the plan was made: the apply fails...
    let config = fs::read_to_string(f.env.config_file()).unwrap();
    fs::write(f.env.config_file(), "[policy\n").unwrap();
    let err = apply(&c, &id, false).unwrap_err();
    assert_eq!(err.code, "error", "{err:?}");
    assert!(f.env.home.join("code/web/node_modules").exists());
    // ...and once it is fixed, the same plan applies.
    fs::write(f.env.config_file(), config).unwrap();
    let doc = apply(&c, &id, false).unwrap();
    assert_eq!(valid(&doc)["counts"]["deleted"], 1, "{doc:#}");
    assert_eq!(apply(&c, &id, false).unwrap_err().code, "plan_used");

    // While a real apply runs, another one is told to wait; a failure puts
    // the plan back.
    scan_all(&c);
    let id = plan(&c, Select::All);
    let held = c.begin_apply(&id);
    let made = held.made();
    let busy = apply(&c, &id, false).unwrap_err();
    assert_eq!(busy.code, "plan_busy");
    assert_eq!(valid(&busy.document())["code"], "plan_busy");
    let unwound = std::panic::catch_unwind(|| {
        let _held = held;
        panic!("simulated apply unwind");
    });
    assert!(unwound.is_err());
    assert!(apply(&c, &id, true).is_ok(), "back after a failure");
    assert_eq!(
        c.begin_apply(&id).made(),
        made,
        "retry retains original age"
    );
}

#[test]
fn identical_plans_get_different_ids() {
    let f = fixture();
    let c = calls(&f, PLAN_TTL);
    scan_all(&c);
    // Same scan, same selection, same second.
    let first = plan(&c, Select::Auto);
    let second = plan(&c, Select::Auto);
    assert_ne!(first, second);
    apply(&c, &first, false).unwrap();
    assert_eq!(apply(&c, &first, false).unwrap_err().code, "plan_used");
    // The second one is its own plan: its item is already gone, so it is
    // reported as changed rather than refused as used.
    let doc = apply(&c, &second, false).unwrap();
    assert_eq!(valid(&doc)["counts"]["changed_since_plan"], 1, "{doc:#}");
}

#[test]
fn running_applies_count_toward_plan_capacity() {
    let f = fixture();
    let c = calls(&f, PLAN_TTL);
    scan_all(&c);
    let ids: Vec<_> = (0..crate::calls::MAX_PLANS)
        .map(|_| plan(&c, Select::Auto))
        .collect();
    let mut reservations: Vec<_> = ids.iter().map(|id| c.begin_apply(id)).collect();
    scan_all(&c);
    let err = c.create_plan(PlanInput::default()).unwrap_err();
    assert_eq!(err.code, "plan_busy");

    drop(reservations.pop());
    let replacement = plan(&c, Select::Auto);
    assert_eq!(
        apply(&c, ids.last().unwrap(), true).unwrap_err().code,
        "not_found"
    );
    assert!(apply(&c, &replacement, true).is_ok());
    assert_eq!(apply(&c, &ids[0], true).unwrap_err().code, "plan_busy");
}

#[test]
fn a_dry_run_shows_what_a_real_apply_would_ask_the_user() {
    let f = fixture();
    let c = calls(&f, PLAN_TTL);
    scan_all(&c);
    let id = plan(&c, Select::All);
    let dry = apply(&c, &id, true).unwrap();
    let next = &valid(&dry)["next"];
    assert!(
        next["human_command"]
            .as_str()
            .unwrap()
            .starts_with("raccoon pending approve ")
    );
    assert!(
        next["note"]
            .as_str()
            .unwrap()
            .starts_with("dry run: nothing was queued")
    );
    let pending = c.list_pending().unwrap();
    assert_eq!(valid(&pending)["entries"], serde_json::json!([]));
}

#[test]
fn explore_files_only_keeps_the_existing_schema_and_global_limit() {
    let fixture = fixture();
    let calls = calls(&fixture, PLAN_TTL);
    let input = serde_json::from_str(r#"{"path":"~/code","limit":2,"files_only":true}"#).unwrap();
    let doc = calls.explore(&input, &AtomicBool::new(false)).unwrap();
    let doc = valid(&doc);
    let entries = doc["entries"].as_array().unwrap();
    assert_eq!(doc["total_entries"], 6);
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().all(|entry| entry["is_dir"] == false));
    assert!(entries.iter().any(|entry| {
        entry["path"]
            .as_str()
            .unwrap()
            .ends_with("/.venv/lib/site.py")
    }));
}
