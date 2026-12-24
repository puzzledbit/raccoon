//! Subcommand implementations. Logic lives in `raccoon_core::Session`; this
//! module parses, asks for confirmation and renders.

use std::collections::HashSet;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::time::Duration;

use anyhow::{Context, bail};
use clap::CommandFactory;
use raccoon_core::config::{Action, Config, Profile, Remembered, RemoveMode};
use raccoon_core::docker::DockerUsage;
use raccoon_core::document::{ExplainDocument, ExploreDocument, HistoryDocument, ScanDocument};
use raccoon_core::exec::{Actor, ApplyReport, approval_command};
use raccoon_core::group;
use raccoon_core::journal::{Outcome, OutcomeKind};
use raccoon_core::plan::{Plan, Selection};
use raccoon_core::restore::{RestoreError, RestoreOutcome};
use raccoon_core::rules::Matcher;
use raccoon_core::scan::{ScanOptions, ScanReport};
use raccoon_core::session::{SessionError, Totals};
use raccoon_core::util::{human_bytes, now, sanitize_display, write_private_atomic};
use raccoon_core::{Env, Session};

use crate::Exit;
use crate::args::{
    ApplyArgs, Cli, Command, PendingAction, PendingSelect, PlanArgs, PolicyAction, RememberArg,
    ScanArgs, SelectMode, SuggestArgs,
};
use crate::output::{self, Table, name};

pub(crate) struct Ctx {
    session: Session,
    json: bool,
}

impl Ctx {
    fn show(&self, path: &Path) -> String {
        sanitize_display(&self.session.env.display(path))
    }

    pub(crate) fn env(&self) -> &Env {
        &self.session.env
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn json(&self) -> bool {
        self.json
    }

    /// Resolves a user-supplied path (`~` allowed) to a canonical one.
    pub(crate) fn resolve(&self, raw: &Path) -> anyhow::Result<PathBuf> {
        raw.strip_prefix("~")
            .map_or_else(|_| raw.to_path_buf(), |suffix| self.env().home.join(suffix))
            .canonicalize()
            .with_context(|| format!("{}", raw.display()))
    }
}

/// The caller is a human only with an interactive terminal on stdin.
fn terminal_actor(client: &str) -> Actor {
    if io::stdin().is_terminal() {
        Actor::Human
    } else {
        Actor::agent(client)
    }
}

pub fn run(cli: Cli) -> anyhow::Result<Exit> {
    let command = match cli.command {
        Some(Command::Completions { shell }) => {
            clap_complete::generate(shell, &mut Cli::command(), "raccoon", &mut io::stdout());
            return Ok(Exit::Ok);
        }
        // The server reports config problems per call, as error documents
        // an agent can relay, rather than failing before the handshake.
        Some(Command::Mcp) => return mcp_cmd(Env::from_process()?),
        Some(command) => command,
        #[cfg(feature = "web")]
        None if !cli.json
            && std::env::current_exe()
                .is_ok_and(|path| raccoon_core::desktop::is_bundle_executable(&path)) =>
        {
            Command::Desktop
        }
        None if !cli.json && io::stdin().is_terminal() && io::stdout().is_terminal() => {
            Command::Tui(ScanArgs::defaults())
        }
        None if cli.json => {
            output::error("usage", "a subcommand is required; see `raccoon --help`")?;
            return Ok(Exit::Usage);
        }
        None => {
            Cli::command().print_help()?;
            return Ok(Exit::Usage);
        }
    };
    if cli.json
        && matches!(
            &command,
            Command::Explore {
                depth: Some(2..),
                files_only: false,
                ..
            }
        )
    {
        output::error("usage", "explore --json supports only --depth 1")?;
        return Ok(Exit::Usage);
    }
    if cli.json && matches!(&command, Command::Snapshot { .. }) {
        output::error(
            "usage",
            "snapshot commands use text output; saved snapshot files are JSON",
        )?;
        return Ok(Exit::Usage);
    }
    let session = Session::load(Env::from_process()?)?;
    let mut ctx = Ctx {
        session,
        json: cli.json,
    };
    match command {
        Command::Tui(args) => tui_cmd(ctx, &args),
        Command::Scan(args) => scan_cmd(&ctx, &args.scan, args.show_ids),
        Command::Explore {
            path,
            limit,
            depth,
            files_only,
        } => explore_cmd(&ctx, path.as_deref(), limit, depth, files_only),
        Command::Snapshot { action } => crate::snapshots::run(&ctx, action),
        Command::Duplicates { path, min_size } => duplicates_cmd(&ctx, &path, min_size),
        Command::Leftovers { action } => crate::leftovers::run(&ctx, action),
        Command::Suggest(args) => suggest_cmd(&ctx, &args),
        Command::Plan(args) => plan_cmd(&ctx, &args),
        Command::Apply(args) => apply_cmd(&ctx, &args),
        Command::Pending { action } => match action.unwrap_or(PendingAction::List) {
            PendingAction::List => pending_list(&ctx),
            PendingAction::Approve(sel) => pending_approve(&mut ctx, &sel),
            PendingAction::Reject(sel) => pending_reject(&mut ctx, &sel),
        },
        Command::History { limit } => history_cmd(&ctx, limit),
        Command::Restore { op_id } => restore_cmd(&ctx, op_id.as_deref()),
        Command::Policy { action } => policy_cmd(&mut ctx, action),
        Command::Rules => rules_cmd(&ctx),
        #[cfg(feature = "web")]
        Command::Desktop => {
            if raccoon_core::desktop::confirm_launch()? {
                raccoon_web::serve(
                    ctx.session.env.clone(),
                    &raccoon_web::Options {
                        port: 0,
                        open: true,
                        idle: Duration::from_secs(1800),
                    },
                )?;
            }
            Ok(Exit::Ok)
        }
        #[cfg(feature = "web")]
        Command::Web {
            port,
            no_open,
            idle_minutes,
        } => web_cmd(&ctx, port, !no_open, idle_minutes),
        Command::Mcp | Command::Completions { .. } => unreachable!("handled above"),
    }
}

fn duplicates_cmd(ctx: &Ctx, path: &Path, min_size: u64) -> anyhow::Result<Exit> {
    if ctx.json {
        output::error("usage", "duplicates uses text output")?;
        return Ok(Exit::Usage);
    }
    let root = ctx.resolve(path)?;
    let report = raccoon_core::duplicates::discover(
        &root,
        min_size,
        &AtomicBool::new(false),
        &AtomicUsize::new(0),
    )?;
    if report.groups.is_empty() {
        println!("No duplicate groups found.");
    }
    for (index, group) in report.groups.iter().enumerate() {
        println!(
            "Group {} · {} copies · {} each · {} extra allocated",
            index + 1,
            group.paths.len(),
            human_bytes(group.logical_bytes),
            human_bytes(group.extra_allocated_bytes),
        );
        for path in &group.paths {
            println!("  {}", ctx.show(path));
        }
    }
    if !report.groups.is_empty() {
        println!("Shared blocks and hard links may reduce actual savings.");
    }
    println!(
        "{} files considered · {} read",
        report.considered,
        human_bytes(report.bytes_read)
    );
    if report.incomplete() {
        eprintln!(
            "Partial results: {}. Try a smaller root.",
            report.limits().collect::<Vec<_>>().join(", ")
        );
        return Ok(Exit::Partial);
    }
    Ok(Exit::Ok)
}

/// Asks for a typed `yes` on the terminal.
fn confirm(question: &str) -> anyhow::Result<bool> {
    eprint!("{question} Type 'yes' to continue: ");
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    Ok(answer.trim().eq_ignore_ascii_case("yes"))
}

fn mode_label(mode: RemoveMode) -> &'static str {
    match mode {
        RemoveMode::Delete => "delete permanently",
        RemoveMode::Trash => "move to Trash",
    }
}

// ----------------------------------------------------------------- tui ----

fn tui_cmd(ctx: Ctx, args: &ScanArgs) -> anyhow::Result<Exit> {
    if ctx.json {
        bail!("the TUI has no JSON mode; use `raccoon scan --json`");
    }
    let roots = args
        .roots
        .iter()
        .map(|r| ctx.resolve(r).context("scan root"))
        .collect::<anyhow::Result<Vec<_>>>()?;
    if let Some(id) = args
        .rules
        .iter()
        .find(|id| ctx.session.catalog.get(id).is_none())
    {
        bail!("unknown rule {id:?}; see `raccoon rules`");
    }
    let options = raccoon_tui::Options {
        filter: {
            raccoon_core::filter::Filter::parse(args.filter.clone(), now())
                .map_err(anyhow::Error::msg)?;
            args.filter.clone()
        },
        roots,
        min_bytes: args.min_size,
        rules: (!args.rules.is_empty()).then(|| args.rules.iter().cloned().collect()),
    };
    raccoon_tui::run(ctx.session, &options)?;
    Ok(Exit::Ok)
}

// ---------------------------------------------------------------- scan ----

fn run_scan(ctx: &Ctx, args: &ScanArgs) -> anyhow::Result<ScanReport> {
    let filter = raccoon_core::filter::Filter::parse(args.filter.clone(), now())
        .map_err(anyhow::Error::msg)?
        .in_home(&ctx.session.env.home);
    let roots = args
        .roots
        .iter()
        .map(|r| ctx.resolve(r).context("scan root"))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let rules =
        (!args.rules.is_empty()).then(|| args.rules.iter().cloned().collect::<HashSet<_>>());
    if let Some(ids) = &rules
        && let Some(id) = ids.iter().find(|id| ctx.session.catalog.get(id).is_none())
    {
        bail!("unknown rule {id:?}; see `raccoon rules`");
    }
    if !ctx.json && io::stderr().is_terminal() {
        eprintln!("Scanning…");
    }
    let mut report = ctx.session.scan(&ScanOptions {
        roots,
        min_bytes: args.min_size,
        rules,
        ..ScanOptions::default()
    });
    report.retain_filter(&filter);
    if !ctx.json {
        print_warnings(ctx, &report);
    }
    Ok(report)
}

fn print_warnings(ctx: &Ctx, report: &ScanReport) {
    const SHOWN: usize = 5;
    for w in report.warnings.iter().take(SHOWN) {
        eprintln!(
            "warning: {}: {}",
            ctx.show(&w.path),
            sanitize_display(&w.message)
        );
    }
    if report.warnings.len() > SHOWN {
        eprintln!(
            "warning: {} more locations could not be fully scanned (see --json)",
            report.warnings.len() - SHOWN
        );
    }
}

fn scan_cmd(ctx: &Ctx, args: &ScanArgs, show_ids: bool) -> anyhow::Result<Exit> {
    // Docker is not a path, so only a full scan reports it.
    let full = args.roots.is_empty() && args.rules.is_empty() && args.filter.trim().is_empty();
    let cancel = AtomicBool::new(false);
    let (report, docker) = raccoon_core::docker::alongside(
        full.then_some(|| raccoon_core::docker::usage(&cancel)),
        || run_scan(ctx, args),
    );
    let report = report?;
    let policy = ctx.session.policy()?;
    let doc = ScanDocument::new(&report, &policy, now(), docker);
    if ctx.json {
        output::json("scan", &doc)?;
        return Ok(Exit::Ok);
    }
    let (items, totals) = (&doc.items, &doc.totals);

    if items.is_empty() {
        println!("Nothing to clean.");
        print_docker(doc.docker.as_ref());
        return Ok(Exit::Ok);
    }
    let headers = ["ID", "SIZE", "RISK", "ACTION", "RULE", "PATH"];
    let skip = usize::from(!show_ids);
    let mut table = Table::new(&headers[skip..]).right_align(&[1 - skip]);
    let mut rows = group::rows(items.iter().map(|d| d.item));
    // A group counts with its total size, so the list stays largest first.
    rows.sort_by_cached_key(|row| {
        std::cmp::Reverse(match row {
            group::Row::Single(i) => items[*i].item.bytes,
            group::Row::Group { members, .. } => members.iter().map(|&i| items[i].item.bytes).sum(),
        })
    });
    let grouped = rows.iter().any(|r| matches!(r, group::Row::Group { .. }));
    for row in rows {
        let cells = match row {
            group::Row::Single(i) => {
                let d = &items[i];
                [
                    d.item.id.clone(),
                    human_bytes(d.item.bytes),
                    name(&d.item.risk),
                    name(&d.action),
                    d.item.rule_id.clone(),
                    ctx.show(&d.item.path),
                ]
            }
            group::Row::Group { group, members } => {
                let first = &items[members[0]];
                let uniform = members.iter().all(|&i| items[i].action == first.action);
                let dir_name = first
                    .item
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                [
                    group.id.clone(),
                    human_bytes(members.iter().map(|&i| items[i].item.bytes).sum()),
                    name(&first.item.risk),
                    if uniform {
                        name(&first.action)
                    } else {
                        "mixed".to_owned()
                    },
                    first.item.rule_id.clone(),
                    format!(
                        "{}/…/{} ({} items)",
                        ctx.show(&group.root),
                        sanitize_display(&dir_name),
                        members.len()
                    ),
                ]
            }
        };
        table.row(cells.into_iter().skip(skip));
    }
    table.print();
    println!();
    print_totals(totals);
    println!(
        "Scanned in {:.1}s. Sizes are estimates; clones and hard links may free less.",
        Duration::from_millis(report.elapsed_ms).as_secs_f64()
    );
    print_scan_help(grouped);
    print_docker(doc.docker.as_ref());
    Ok(Exit::Ok)
}

fn print_scan_help(grouped: bool) {
    if grouped {
        println!("Add `--show-ids` to this scan to see group IDs.");
        println!("Use `raccoon plan --id <group ID>` to plan eligible group members.");
    }
    println!("auto = removed without asking, ask = requires your approval, never = kept.");
    println!("`raccoon policy explain PATH` shows why.");
    println!("Plan with `raccoon plan` (auto items) or `raccoon plan --select all`.");
    println!("Then run `raccoon apply PLAN`.");
}

/// Docker's space is the user's to reclaim; raccoon only points at it.
fn print_docker(docker: Option<&DockerUsage>) {
    if let Some(DockerUsage::Ok {
        reclaimable_bytes,
        command,
        ..
    }) = docker
        && *reclaimable_bytes > 0
    {
        println!(
            "Docker: up to {} can be freed with `{command}` (stopped containers, unused networks, dangling images, build cache; volumes are kept). raccoon only read Docker's usage; running it is up to you.",
            human_bytes(*reclaimable_bytes)
        );
    }
}

fn print_totals(totals: &Totals) {
    let parts: Vec<String> = totals
        .by_action
        .iter()
        .map(|(action, c)| {
            format!(
                "{}: {} in {} items",
                name(action),
                human_bytes(c.bytes),
                c.count
            )
        })
        .collect();
    println!("Total {} ({})", human_bytes(totals.bytes), parts.join(", "));
}

// ------------------------------------------------------------- explore ----

fn explore_cmd(
    ctx: &Ctx,
    path: Option<&Path>,
    limit: usize,
    depth: Option<u8>,
    files_only: bool,
) -> anyhow::Result<Exit> {
    let dir = match path {
        Some(p) => ctx.resolve(p).context("explore")?,
        None => ctx.env().home.clone(),
    };
    if !files_only && let Some(depth @ 2..) = depth {
        return crate::explore_tree::print(&dir, depth, limit, |path| ctx.show(path));
    }
    let cancel = AtomicBool::new(false);
    let (doc, incomplete) = if files_only {
        ExploreDocument::measure_files(&dir, depth, limit, &cancel)
            .with_context(|| format!("cannot read {}", dir.display()))?
    } else {
        (
            ExploreDocument::measure(&dir, limit, &cancel)
                .with_context(|| format!("cannot read {}", dir.display()))?,
            false,
        )
    };
    if incomplete {
        eprintln!("Some entries could not be fully measured.");
    }
    let exit = if incomplete { Exit::Partial } else { Exit::Ok };
    if ctx.json {
        output::json("explore", &doc)?;
        return Ok(exit);
    }
    let (entries, total, total_entries) = (&doc.entries, doc.total_bytes, doc.total_entries);
    let mut table = Table::new(&["SIZE", "FILES", "PATH"]).right_align(&[0, 1]);
    for e in entries {
        let suffix = if e.is_dir { "/" } else { "" };
        table.row([
            human_bytes(e.bytes),
            e.files.to_string(),
            format!("{}{suffix}", ctx.show(&e.path)),
        ]);
    }
    table.print();
    println!(
        "\n{} in {} ({total_entries} entries)",
        human_bytes(total),
        ctx.show(&dir)
    );
    Ok(exit)
}

// ------------------------------------------------------------- suggest ----

/// The advisor for this call, enforcing who may send data off the machine.
fn choose_advisor(ctx: &Ctx, args: &SuggestArgs) -> anyhow::Result<Box<dyn raccoon_ai::Advisor>> {
    let config = &ctx.session.config.ai;
    let choice = args
        .backend
        .clone()
        .map(raccoon_core::config::AiBackend::from);
    // Agents may send data off the machine only where the user configured
    // it; a flag on their own command line is not consent.
    if let Some(backend) = &choice
        && raccoon_ai::is_remote(backend)
        && *backend != config.backend
        && !io::stdin().is_terminal()
    {
        return Err(SessionError::NotHuman(
            "choosing a remote AI backend on the command line (set ai.backend in the config instead)",
        )
        .into());
    }
    let advisor = raccoon_ai::advisor_for(config, choice.as_ref())?;
    if let raccoon_ai::Availability::Unavailable(reason) = advisor.availability() {
        return Err(raccoon_ai::AiError::Unavailable {
            backend: advisor.name(),
            reason,
        }
        .into());
    }
    Ok(advisor)
}

fn suggest_cmd(ctx: &Ctx, args: &SuggestArgs) -> anyhow::Result<Exit> {
    let advisor = choose_advisor(ctx, args)?;
    let report = run_scan(ctx, &args.scan)?;
    let policy = ctx.session.policy()?;
    let at = now();
    let decided = policy.decide_all(&report.items, at);
    // Items the policy refuses are not worth asking about.
    let candidates = raccoon_ai::candidates(&decided);
    let send_paths = ctx.session.config.ai.send_paths;
    let answer = if candidates.is_empty() {
        None
    } else {
        if !ctx.json {
            let what = raccoon_ai::payload(send_paths);
            let sent = candidates.len().min(advisor.max_items());
            if advisor.remote() {
                eprintln!(
                    "Asking {} ({}) about {sent} items: sending {what}, sizes and ages; no file contents.",
                    advisor.name(),
                    advisor.provider()
                );
            } else {
                eprintln!("Asking {} about {sent} items on this Mac…", advisor.name());
            }
        }
        Some(raccoon_ai::suggest(
            advisor.as_ref(),
            ctx.env(),
            &candidates,
            send_paths,
            at,
            &AtomicBool::new(false),
        )?)
    };

    let doc = raccoon_ai::SuggestDocument::new(advisor.as_ref(), &decided, answer.as_ref());
    if ctx.json {
        output::json("suggest", &doc)?;
        return Ok(Exit::Ok);
    }
    match &answer {
        Some(answer) => print_suggestions(ctx, &doc.items, answer),
        None => println!("Nothing to ask about."),
    }
    Ok(Exit::Ok)
}

fn print_suggestions(
    ctx: &Ctx,
    rows: &[raccoon_ai::SuggestRow],
    answer: &raccoon_ai::SuggestReport,
) {
    let mut table =
        Table::new(&["ID", "SIZE", "ACTION", "AI", "CONF", "PATH", "REASON"]).right_align(&[1, 4]);
    for r in rows {
        table.row([
            r.item_id.clone(),
            human_bytes(r.bytes),
            name(&r.action),
            r.verdict
                .map_or_else(|| "no answer".to_owned(), |v| name(&v)),
            r.confidence
                .map_or_else(String::new, |c| format!("{:.0}%", c * 100.0)),
            ctx.show(&r.path),
            r.reason.clone(),
        ]);
    }
    table.print();
    println!(
        "\n{} answered for {} of {} items{}{}. Advice only: ACTION is what the policy allows.",
        answer.backend,
        answer.suggestions.len(),
        answer.sent_items,
        if answer.experimental {
            " (experimental: on-device answers are often wrong; confidence hidden)"
        } else {
            ""
        },
        if answer.dropped > 0 {
            format!(
                "; {} invalid {} ignored",
                answer.dropped,
                if answer.dropped == 1 {
                    "answer"
                } else {
                    "answers"
                }
            )
        } else {
            String::new()
        }
    );
}

// ---------------------------------------------------------------- plan ----

fn plan_cmd(ctx: &Ctx, args: &PlanArgs) -> anyhow::Result<Exit> {
    let report = run_scan(ctx, &args.scan)?;
    let policy = ctx.session.policy()?;
    let at = now();
    let selection = if args.ids.is_empty() {
        match args.select {
            SelectMode::Auto => Selection::Auto,
            SelectMode::All => Selection::All,
        }
    } else {
        Selection::Ids(args.ids.clone())
    };
    let env = ctx.env();
    let plan = Plan::build(
        env,
        &ctx.session.config,
        &policy,
        &report.items,
        &selection,
        at,
    )?;
    let totals = Totals::of(&policy.decide_all(&report.items, at));
    let path = match &args.output {
        Some(out) => {
            let text = serde_json::to_vec_pretty(&plan)?;
            write_private_atomic(out, &text)
                .with_context(|| format!("cannot write {}", out.display()))?;
            out.clone()
        }
        None => plan.save(env)?,
    };

    if ctx.json {
        output::json(
            "plan",
            &serde_json::json!({ "plan_path": path, "plan": plan, "scan_totals": totals }),
        )?;
        return Ok(Exit::Ok);
    }
    if plan.items.is_empty() {
        let count = |a: Action| totals.by_action.get(&a).map_or(0, |c| c.count);
        println!(
            "The plan is empty. Scan found {} auto, {} ask and {} never items.",
            count(Action::Auto),
            count(Action::Ask),
            count(Action::Never)
        );
        if args.select == SelectMode::Auto && count(Action::Ask) > 0 {
            println!(
                "Use `raccoon plan --select all` to include items that need a human's approval."
            );
        }
        return Ok(Exit::Ok);
    }
    let mut table = Table::new(&["SIZE", "ACTION", "REMOVAL", "PATH"]).right_align(&[0]);
    for p in &plan.items {
        table.row([
            human_bytes(p.item.bytes),
            name(&p.action),
            mode_label(p.mode).to_owned(),
            ctx.show(&p.item.path),
        ]);
    }
    table.print();
    println!(
        "\nPlan {}: {} items, {}.\nApply with: raccoon apply {}",
        plan.id,
        plan.items.len(),
        human_bytes(plan.total_bytes),
        path.display()
    );
    Ok(Exit::Ok)
}

// --------------------------------------------------------------- apply ----

fn read_plan(ctx: &Ctx, source: &Path) -> anyhow::Result<Plan> {
    if source == Path::new("-") {
        let mut text = String::new();
        io::stdin()
            .read_to_string(&mut text)
            .context("cannot read plan from stdin")?;
        Ok(Plan::from_json(ctx.env(), &text)?)
    } else {
        Ok(Plan::load(ctx.env(), source)?)
    }
}

fn items(n: usize) -> String {
    if n == 1 {
        "1 item".to_owned()
    } else {
        format!("{n} items")
    }
}

/// Shows what a human is about to approve, grouped by how it is removed,
/// with the policy's reason for each item.
fn describe_plan(ctx: &Ctx, plan: &Plan) -> anyhow::Result<()> {
    let policy = ctx.session.policy()?;
    let at = now();
    for mode in [RemoveMode::Delete, RemoveMode::Trash] {
        let planned: Vec<_> = plan.items.iter().filter(|p| p.mode == mode).collect();
        if planned.is_empty() {
            continue;
        }
        let bytes: u64 = planned.iter().map(|p| p.item.bytes).sum();
        let heading = match mode {
            RemoveMode::Delete => "Deleted permanently (cannot be restored)",
            RemoveMode::Trash => "Moved to Trash (restore with `raccoon restore`)",
        };
        eprintln!(
            "{heading}: {}, {}",
            items(planned.len()),
            human_bytes(bytes)
        );
        for p in planned {
            let reason = policy.decide(&p.item, at).reason().to_owned();
            eprintln!(
                "  {:>10}  {:<14}  {}  ({})",
                human_bytes(p.item.bytes),
                name(&p.item.risk),
                ctx.show(&p.item.path),
                sanitize_display(&reason)
            );
        }
    }
    Ok(())
}

fn apply_cmd(ctx: &Ctx, args: &ApplyArgs) -> anyhow::Result<Exit> {
    let interactive = io::stdin().is_terminal() && args.plan != Path::new("-");
    let actor = if args.as_agent || !interactive {
        Actor::agent(&args.client)
    } else {
        Actor::Human
    };
    let plan = read_plan(ctx, &args.plan)?;
    if plan.items.is_empty() {
        if ctx.json {
            print_apply(ctx, &ctx.session.apply(&plan, &actor, args.dry_run, now())?)?;
        } else {
            println!("The plan is empty; nothing to do.");
        }
        return Ok(Exit::Ok);
    }

    if actor.is_human() && !args.dry_run && !args.yes {
        eprintln!("Plan {}:", plan.id);
        describe_plan(ctx, &plan)?;
        if !confirm(&format!("Remove {}?", items(plan.items.len())))? {
            eprintln!("Cancelled; nothing was removed.");
            return Ok(Exit::Ok);
        }
    } else if args.yes && !actor.is_human() && !ctx.json {
        eprintln!("note: --yes is ignored without an interactive terminal; acting as an agent.");
    }

    let report = ctx.session.apply(&plan, &actor, args.dry_run, now())?;
    print_apply(ctx, &report)?;
    Ok(apply_exit(&report))
}

fn apply_exit(report: &ApplyReport) -> Exit {
    let total = report.results.len();
    let done = report
        .results
        .iter()
        .filter(|r| r.outcome.removed() || r.outcome.kind() == OutcomeKind::DryRun)
        .count();
    if total > 0 && report.count(OutcomeKind::Refused) == total {
        Exit::Refused
    } else if done < total {
        Exit::Partial
    } else {
        Exit::Ok
    }
}

fn print_apply(ctx: &Ctx, report: &ApplyReport) -> anyhow::Result<()> {
    let queued = report.ids(OutcomeKind::NeedsApproval);
    if ctx.json {
        output::json("apply", &report.document())?;
        return Ok(());
    }

    let mut table = Table::new(&["RESULT", "SIZE", "PATH", "DETAIL"]).right_align(&[1]);
    for r in &report.results {
        let (label, detail) = match &r.outcome {
            Outcome::Refused { reason } => ("refused".to_owned(), reason.clone()),
            Outcome::ChangedSincePlan { detail } => ("changed".to_owned(), detail.clone()),
            Outcome::Failed { error } => ("failed".to_owned(), error.clone()),
            Outcome::Trashed { .. } => (
                "trashed".to_owned(),
                "restore with `raccoon restore`".to_owned(),
            ),
            Outcome::DryRun { mode } => (format!("would {}", mode_label(*mode)), String::new()),
            Outcome::NeedsApproval { reason } if report.dry_run => {
                ("would need approval".to_owned(), reason.clone())
            }
            Outcome::NeedsApproval { reason } => ("needs approval".to_owned(), reason.clone()),
            other => (other.kind().as_str().to_owned(), String::new()),
        };
        table.row([label, human_bytes(r.bytes), ctx.show(&r.path), detail]);
    }
    table.print();
    if report.dry_run {
        let would: u64 = report
            .results
            .iter()
            .filter(|r| r.outcome.kind() == OutcomeKind::DryRun)
            .map(|r| r.bytes)
            .sum();
        println!(
            "\nDry run: would process {}. Nothing was changed.",
            human_bytes(would)
        );
        return Ok(());
    }
    let op = report.op_id.as_deref().unwrap_or_default();
    println!(
        "\nDeleted {}; moved {} to Trash (still uses space). Operation {op}.",
        human_bytes(report.space.deleted_bytes),
        human_bytes(report.space.trashed_bytes)
    );
    if let (Some(before), Some(after)) =
        (report.space.available_before, report.space.available_after)
    {
        println!(
            "Available on home filesystem: {} -> {} (observed; other activity and snapshots may affect it).",
            human_bytes(before),
            human_bytes(after)
        );
    }
    if !queued.is_empty() {
        if report.actor.is_human() {
            println!("{} item(s) were queued for approval.", queued.len());
        } else {
            println!(
                "{} item(s) need a human's approval. Ask the user to run in a terminal:\n  {}",
                queued.len(),
                approval_command(&queued)
            );
        }
    }
    Ok(())
}

// ------------------------------------------------------------- pending ----

fn pending_list(ctx: &Ctx) -> anyhow::Result<Exit> {
    let queue = ctx.session.pending().load()?;
    if ctx.json {
        output::json("pending", &queue)?;
        return Ok(Exit::Ok);
    }
    if queue.entries.is_empty() {
        println!("No items are waiting for approval.");
        return Ok(Exit::Ok);
    }
    let mut table =
        Table::new(&["ID", "SIZE", "RISK", "REQUESTED BY", "PATH", "WHY"]).right_align(&[1]);
    for e in &queue.entries {
        let gone = if e.item.path.exists() { "" } else { " (gone)" };
        table.row([
            e.item.id.clone(),
            human_bytes(e.item.bytes),
            name(&e.item.risk),
            e.requested_by.to_string(),
            format!("{}{gone}", ctx.show(&e.item.path)),
            e.reason.clone(),
        ]);
    }
    table.print();
    println!(
        "\nApprove with `raccoon pending approve ID…` (or --all); drop with `raccoon pending reject ID…`."
    );
    Ok(Exit::Ok)
}

/// The ids a pending command acts on. `--all` means the queue as it is
/// now; the same ids are shown to the human and passed to the core, so an
/// item queued after the prompt is never included.
fn pending_ids(ctx: &Ctx, sel: &PendingSelect) -> anyhow::Result<Vec<String>> {
    if sel.all {
        let queue = ctx.session.pending().load()?;
        Ok(queue.entries.into_iter().map(|e| e.item.id).collect())
    } else {
        Ok(sel.ids.clone())
    }
}

/// Shows the selected queue entries and asks for confirmation.
fn confirm_pending(ctx: &Ctx, ids: &[String], verb: &str) -> anyhow::Result<bool> {
    let queue = ctx.session.pending().load()?;
    let chosen: Vec<_> = queue
        .entries
        .iter()
        .filter(|e| ids.contains(&e.item.id))
        .collect();
    if chosen.len() < ids.len() {
        // Unknown ids: let the session report which one.
        return Ok(true);
    }
    for e in &chosen {
        eprintln!(
            "  {:>10}  {:<14}  {:<20}  {}  ({})",
            human_bytes(e.item.bytes),
            name(&e.item.risk),
            mode_label(ctx.session.config.remove_mode_for(&e.item)),
            ctx.show(&e.item.path),
            sanitize_display(&e.reason)
        );
    }
    let ok = confirm(&format!("{verb} {}?", items(chosen.len())))?;
    if !ok {
        eprintln!("Cancelled; nothing changed.");
    }
    Ok(ok)
}

fn pending_approve(ctx: &mut Ctx, sel: &PendingSelect) -> anyhow::Result<Exit> {
    let actor = terminal_actor("cli");
    let ids = pending_ids(ctx, sel)?;
    if ids.is_empty() {
        println!("No items are waiting for approval.");
        return Ok(Exit::Ok);
    }
    if actor.is_human() && !confirm_pending(ctx, &ids, "Remove")? {
        return Ok(Exit::Ok);
    }
    let report = ctx
        .session
        .approve_pending(&ids, sel.remember, &actor, now())?;
    if ctx.json {
        output::json("pending_approve", &report)?;
    } else {
        print_apply(ctx, &report.apply)?;
        if !report.dropped.is_empty() {
            println!(
                "{} left the queue without being removed (refused by policy, changed, or gone).",
                items(report.dropped.len())
            );
        }
        if !report.kept.is_empty() {
            println!("{} failed and stay queued.", items(report.kept.len()));
        }
    }
    Ok(apply_exit(&report.apply))
}

fn pending_reject(ctx: &mut Ctx, sel: &PendingSelect) -> anyhow::Result<Exit> {
    let actor = terminal_actor("cli");
    let ids = pending_ids(ctx, sel)?;
    if ids.is_empty() {
        println!("No items are waiting for approval.");
        return Ok(Exit::Ok);
    }
    if actor.is_human() && !confirm_pending(ctx, &ids, "Reject")? {
        return Ok(Exit::Ok);
    }
    let taken = ctx.session.reject_pending(&ids, sel.remember, &actor)?;
    if ctx.json {
        output::json("pending_reject", &serde_json::json!({ "rejected": taken }))?;
    } else {
        println!("Rejected {}; nothing was removed.", items(taken.len()));
    }
    Ok(Exit::Ok)
}

// ------------------------------------------------------ history/restore ----

fn history_cmd(ctx: &Ctx, limit: usize) -> anyhow::Result<Exit> {
    let doc = HistoryDocument::read(&ctx.session.journal(), limit)?;
    if ctx.json {
        output::json("history", &doc)?;
        return Ok(Exit::Ok);
    }
    let ops = &doc.operations;
    if ops.is_empty() {
        println!("No cleanup history yet.");
        return Ok(Exit::Ok);
    }
    let mut table =
        Table::new(&["OP", "WHEN", "ACTOR", "ITEMS", "PROCESSED", "OUTCOMES"]).right_align(&[3, 4]);
    for op in ops.iter().rev() {
        let when = raccoon_core::time::format_utc(op.at);
        let outcomes: Vec<String> = op
            .counts
            .iter()
            .map(|(k, v)| format!("{} {v}", k.as_str()))
            .collect();
        table.row([
            op.op_id.clone(),
            when,
            op.actor.to_string(),
            op.entries.len().to_string(),
            human_bytes(op.freed_bytes),
            outcomes.join(", "),
        ]);
    }
    table.print();
    if doc.skipped_lines > 0 {
        eprintln!(
            "warning: {} unreadable journal line(s) skipped",
            doc.skipped_lines
        );
    }
    Ok(Exit::Ok)
}

fn restore_cmd(ctx: &Ctx, op_id: Option<&str>) -> anyhow::Result<Exit> {
    let actor = terminal_actor("cli");
    let report = match ctx.session.restore(op_id, &actor, now()) {
        Ok(report) => report,
        Err(SessionError::Restore(RestoreError::Nothing)) => {
            if ctx.json {
                output::json(
                    "restore",
                    &serde_json::json!({ "op_id": null, "results": [] }),
                )?;
            } else {
                println!("Nothing to restore.");
            }
            return Ok(Exit::Ok);
        }
        Err(e) => return Err(e.into()),
    };
    if ctx.json {
        output::json("restore", &report)?;
    } else {
        let mut table = Table::new(&["RESULT", "PATH", "DETAIL"]);
        for r in &report.results {
            let (label, detail) = match &r.outcome {
                RestoreOutcome::Restored => ("restored", String::new()),
                RestoreOutcome::NotRestorable { reason } => ("skipped", reason.clone()),
                RestoreOutcome::Failed { error } => ("failed", error.clone()),
            };
            table.row([label.to_owned(), ctx.show(&r.path), detail]);
        }
        table.print();
    }
    let all_restored = report
        .results
        .iter()
        .all(|r| r.outcome == RestoreOutcome::Restored);
    Ok(if all_restored {
        Exit::Ok
    } else {
        Exit::Partial
    })
}

// -------------------------------------------------------------- policy ----

fn policy_cmd(ctx: &mut Ctx, action: PolicyAction) -> anyhow::Result<Exit> {
    match action {
        PolicyAction::Show => {
            let file = ctx.env().config_file();
            if ctx.json {
                output::json(
                    "policy",
                    &serde_json::json!({ "config_file": file, "config": ctx.session.config }),
                )?;
            } else {
                println!("# {}\n{}", file.display(), ctx.session.config.to_toml()?);
            }
        }
        PolicyAction::Init => {
            let path = Config::init(ctx.env())?;
            if ctx.json {
                output::json("policy_init", &serde_json::json!({ "config_file": path }))?;
            } else {
                println!("Config: {}", path.display());
            }
        }
        PolicyAction::Explain { path } => return explain(ctx, &path),
        PolicyAction::Remember { path, answer } => {
            let path = ctx.resolve(&path)?;
            let remembered = match answer {
                RememberArg::Always => Some(Remembered::Always),
                RememberArg::Never => Some(Remembered::Never),
                RememberArg::Forget => None,
            };
            let label = format!("{answer:?}").to_lowercase();
            let actor = terminal_actor("cli");
            if actor.is_human() && !confirm(&format!("Remember {label} for {}?", ctx.show(&path)))?
            {
                eprintln!("Cancelled; nothing changed.");
                return Ok(Exit::Ok);
            }
            ctx.session.remember(&path, remembered, &actor)?;
            if ctx.json {
                output::json(
                    "policy_remember",
                    &serde_json::json!({ "path": path, "answer": remembered }),
                )?;
            } else {
                println!("Remembered {label} for {}", ctx.show(&path));
                if remembered == Some(Remembered::Always)
                    && ctx.session.config.policy.profile != Profile::PerDirectory
                {
                    println!(
                        "Note: \"always\" answers only take effect in the per-directory profile; \
                         the current profile is {}.",
                        name(&ctx.session.config.policy.profile)
                    );
                }
            }
        }
    }
    Ok(Exit::Ok)
}

fn explain(ctx: &Ctx, raw: &Path) -> anyhow::Result<Exit> {
    let path = ctx.resolve(raw)?;
    let doc = ExplainDocument::new(&ctx.session, &path, now(), &AtomicBool::new(false))?;
    if ctx.json {
        output::json("explain", &doc)?;
        return Ok(Exit::Ok);
    }
    let (Some(item), Some(decision)) = (&doc.item, &doc.decision) else {
        println!(
            "No rule matches {}; raccoon will not clean it.",
            ctx.show(&path)
        );
        return Ok(Exit::Ok);
    };
    let rule = ctx
        .session
        .catalog
        .get(&item.rule_id)
        .context("the matched rule is in the catalog")?;
    println!(
        "{}\n  rule {}: {} ({}), {}",
        ctx.show(&path),
        rule.id,
        sanitize_display(&rule.description),
        name(&rule.risk),
        human_bytes(item.bytes)
    );
    for (n, step) in decision.trace.iter().enumerate() {
        println!(
            "  {}. {:<18} {:<5}  {}",
            n + 1,
            step.source.as_str(),
            name(&step.action),
            sanitize_display(&step.detail)
        );
    }
    println!("Action: {}", name(&decision.action));
    Ok(Exit::Ok)
}

// ----------------------------------------------------------------- mcp ----

fn mcp_cmd(env: Env) -> anyhow::Result<Exit> {
    if io::stdin().is_terminal() {
        eprintln!(
            "raccoon mcp is an MCP server for AI agents and talks JSON-RPC on stdin/stdout.\nAdd it to your agent instead, e.g. `claude mcp add --scope user raccoon -- raccoon mcp`.\nCtrl-D quits."
        );
    }
    raccoon_mcp::serve(env)?;
    Ok(Exit::Ok)
}

// ----------------------------------------------------------------- web ----

/// The browser acts as the human, so like the TUI the server starts only
/// from an interactive terminal: an agent cannot start it and use the
/// link to approve its own queued items.
#[cfg(feature = "web")]
fn web_cmd(ctx: &Ctx, port: u16, open: bool, idle_minutes: u64) -> anyhow::Result<Exit> {
    if !io::stdin().is_terminal() {
        return Err(
            SessionError::NotHuman("the web UI (start `raccoon web` from a terminal)").into(),
        );
    }
    raccoon_web::serve(
        ctx.session.env.clone(),
        &raccoon_web::Options {
            port,
            open,
            idle: Duration::from_secs(idle_minutes * 60),
        },
    )?;
    Ok(Exit::Ok)
}

// --------------------------------------------------------------- rules ----

fn rules_cmd(ctx: &Ctx) -> anyhow::Result<Exit> {
    let rules = ctx.session.catalog.rules();
    if ctx.json {
        output::json("rules", &serde_json::json!({ "rules": rules }))?;
        return Ok(Exit::Ok);
    }
    let mut table = Table::new(&["ID", "RISK", "CATEGORY", "MATCHES"]);
    for rule in rules {
        let target = match &rule.matcher {
            Matcher::Inventory {} => "managed data (report only)".to_owned(),
            Matcher::PersonalFiles {} => format!(
                "personal files, at least {}",
                human_bytes(rule.category.personal_min_bytes())
            ),
            Matcher::KnownPath { path } => path.clone(),
            Matcher::ProjectArtifact { dir_name, markers } if markers.is_empty() => {
                format!("{dir_name}/")
            }
            Matcher::ProjectArtifact { dir_name, markers } => {
                format!("{dir_name}/ next to {}", markers.join(" | "))
            }
        };
        table.row([
            rule.id.clone(),
            name(&rule.risk),
            name(&rule.category),
            target,
        ]);
    }
    table.print();
    Ok(Exit::Ok)
}
