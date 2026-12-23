# `--json` output (schema `raccoon.v1`)

Every command accepts `--json` and then prints exactly one JSON document to stdout. Human messages go to stderr. Every document has two fields:

- `schema`: always `"raccoon.v1"`.
- `kind`: the document type, listed below.

The formal JSON Schema (draft 2020-12) is [crates/raccoon-core/schemas/raccoon.v1.schema.json](../crates/raccoon-core/schemas/raccoon.v1.schema.json): one `$defs/doc_<kind>` per document kind. The MCP server uses the same schema for its tools' output schemas. Tests validate every document the CLI and MCP tests produce against it, with unlisted fields forbidden; consumers should still ignore fields they do not know, since later versions may add some.

## Common shapes

**Item**: a cleanup candidate.

```json
{ "id": "3f2a…", "path": "/Users/me/code/app/node_modules", "rule_id": "node-modules",
  "category": "javascript", "risk": "regenerable", "artifact": true,
  "bytes": 123456, "files": 42, "newest_mtime": 1761600000,
  "identity": { "dev": 16777230, "ino": 123, "mtime": 1761600000, "created_ns": 1761600000123456789 },
  "git": { "state": "untracked" }, "contains_git": false, "foreign_mounts": 0, "unreadable": 0 }
```

- `risk` is one of `regenerable`, `redownloadable` or `review`.
- `git` is `null` for cache locations. For build artifacts it is `{ "state": "untracked" | "tracked" | "unknown", "reason"? }`.
- `group?: { "id": "g-…", "root": "…" }` is present when the item is one of several items of its rule in one project (today: `__pycache__`). Human output shows the group as one row. The group id is accepted wherever item ids are (`plan --id`, MCP `create_plan` `ids`) and stands for every member the policy does not refuse; plans, removal and history stay per item.

**Decided item**: `{ "item": Item, "action": "auto" | "ask" | "never", "reason": "…" }`.

**Actor**: a string, either `"human"` or `"agent:<client>"`.

**Outcome**: `{ "status": S, … }`. The possible values of `S`, with any extra fields:

| `status` | Extra fields | Meaning |
|---|---|---|
| `deleted` | | Removed permanently. |
| `trashed` | `trash_path` | Moved to the trash; `trash_path` is where it went, or `null`. |
| `restored` | `from_op` | Put back by `raccoon restore`. |
| `dry_run` | `mode` | Would be removed; `mode` is `delete` or `trash`. |
| `needs_approval` | `reason` | Queued for a human. |
| `refused` | `reason` | The policy or a protection refused it. |
| `changed_since_plan` | `detail` | The directory changed after the plan was made. |
| `failed` | `error` | The removal failed. |

## Documents by `kind`

| kind | command | fields |
|---|---|---|
| `scan` | `scan` | `roots`, `items: [Decided]`, `warnings: [{path, message}]`, `totals: {bytes, by_action: {auto?: {count, bytes}, ask?, never?}}`, `elapsed_ms`, `docker?` (scans without roots or rule filters, docker installed: `{status: "ok", reclaimable_bytes, by_type: [{type, size_bytes, reclaimable_bytes}], command, note}` or `{status: "unavailable", reason}`). `reclaimable_bytes` is at most what `command` frees: Docker's estimate without volumes, which it keeps; `by_type` lists every type. Advice for the user only: raccoon never runs it, and the daemon is asked only through a local socket |
| `explore` | `explore` | `path`, `total_bytes`, `total_entries`, `entries: [{path, is_dir, bytes, files, newest_mtime}]` (limited by `--limit`) |
| `suggest` | `suggest` | `backend`, `remote`, `experimental`, `advice_only: true`, `sent_items`, `dropped`, `unanswered: [id]`, `items: [{item_id, path, bytes, action, verdict: clean \| keep \| review \| null, confidence: number \| null, reason}]` |
| `plan` | `plan` | `plan_path` (CLI only), `ttl_seconds` (MCP only), `plan: {schema: "raccoon.plan.v1", id, created_at, nonce?, home, items: [{item, action, mode}], total_bytes, hash}` (`nonce` keeps ids of identical plans apart; older plans lack it), `scan_totals` |
| `apply` | `apply` | `op_id` (`null` for dry runs and empty plans), `plan_id`, `actor`, `dry_run`, `results: [{item_id, path, rule_id, bytes, outcome}]`, `freed_bytes`, `counts: {status: n}`, `next?: {needs_approval: [id], human_command, note}` (also on a dry run, where nothing was queued yet) |
| `pending` | `pending list` | `entries: [{item, requested_by: Actor, requested_at, plan_id, reason}]` |
| `pending_approve` | `pending approve` | `apply` (an `apply` body), `dropped: [id]` (left the queue: refused, changed or gone), `kept: [id]` (failed, still queued) |
| `pending_reject` | `pending reject` | `rejected: [entry]` |
| `history` | `history` | `operations: [{op_id, at, actor, freed_bytes, counts, entries}]`, `skipped_lines` |
| `restore` | `restore` | `op_id` (`null` when nothing was restorable), `results: [{item_id, path, outcome: {status: restored \| not_restorable \| failed, …}}]` |
| `policy` | `policy show` | `config_file`, `config` |
| `policy_init` | `policy init` | `config_file` |
| `policy_remember` | `policy remember` | `path`, `answer` |
| `explain` | `policy explain` | `path`, `matched`, `item?`, `decision?: {action, trace: [{source, action, detail}]}` |
| `rules` | `rules` | `rules: [{id, category, risk, description, platforms, matcher}]` |
| `error` | any failure | `code: usage \| not_human \| not_found \| ai_unavailable \| ai_failed \| ai_refused \| plan_expired \| plan_used \| plan_busy \| no_scan \| cancelled \| error`, `error` (message). `plan_expired`, `plan_used`, `plan_busy`, `no_scan` and `cancelled` come from MCP only. |

## Exit codes

`freed_bytes` is a legacy **processed allocation estimate**, including files moved
to Trash. It is not an amount of disk space recovered. New apply reports include
`space: {deleted_bytes, trashed_bytes, available_before, available_after}`.
The first two fields describe allocation measured immediately before removal;
they remain estimates because of shared blocks and snapshots. Available readings
describe the home filesystem only and are `null` when unavailable (also in dry
runs). Their signed difference is an observed filesystem change; concurrent
activity can affect it, and files on another volume do not necessarily affect
the home reading. History retains the legacy field for v1 compatibility and
human interfaces label it **Processed**.

| code | meaning |
|---|---|
| 0 | ok |
| 1 | error (including `ai_refused`: the AI backend misbehaved, not a policy refusal) |
| 2 | usage |
| 3 | partial: some items need approval, changed, or failed |
| 4 | refused: by policy, or the operation needs a human (`code: not_human`) |

## Agent workflow

1. `raccoon --json scan`: see what exists and what the policy allows.
2. `raccoon --json plan --select all`: write a plan and get its `plan_path`.
3. `raccoon --json apply PLAN_PATH`: `auto` items are removed. `ask` items come back as `needs_approval`, and the document has a `next.human_command`.
4. Show `next.human_command` to the user. Approving needs a human at a terminal; agents get exit code 4.
