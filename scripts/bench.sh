#!/bin/sh
# Benchmarks a full walk of the spec §12 tree: raccoon against `dua`.
# Needs python3, hyperfine and dua (cargo install dua-cli). Results are
# warm-cache numbers; see docs/benchmark.md.
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
# Outside any git repository: inside one, scan asks git about every build
# folder (one process each), which measures git, not the walk.
work=${BENCH_DIR:-${TMPDIR:-/tmp}/raccoon-bench}
# Spotlight skips `.noindex` folders; indexing 200,000 new files would
# otherwise slow the runs it overlaps.
tree=$work/tree.noindex

for tool in python3 hyperfine dua; do
    command -v "$tool" >/dev/null || { echo "bench: $tool is required" >&2; exit 1; }
done

cargo build --release --locked -p raccoon-cli --manifest-path "$repo/Cargo.toml"
raccoon=$repo/target/release/raccoon

mkdir -p "$work"
[ -d "$tree" ] || python3 "$repo/scripts/bench-tree.py" "$tree"

# The tree must be inside raccoon's home (it never cleans outside it), and
# this keeps raccoon's config and state out of the real home.
export RACCOON_HOME="$work"
hyperfine -N --warmup 3 --runs 20 --export-markdown "$work/results.md" --export-json "$work/results.json" \
    --command-name 'dua aggregate' "dua aggregate '$tree'" \
    --command-name 'raccoon explore' "'$raccoon' --json explore '$tree'" \
    --command-name 'raccoon scan' "'$raccoon' --json scan --min-size 0 '$tree'"
# Medians and minimums show the spread better than means on a busy machine.
python3 - "$work/results.json" <<'PY' | tee -a "$work/results.md"
import json, statistics, sys
rows = []
for r in json.load(open(sys.argv[1]))["results"]:
    wall = [m["time_wall_clock"]["value"] for m in r["measurements"]]
    rows.append((r["name"], statistics.median(wall), min(wall)))
_, base_median, base_min = rows[0]
print("\n| Command | Median | Min | Median vs first | Min vs first |\n|:---|---:|---:|---:|---:|")
for name, median, low in rows:
    print(f"| `{name}` | {median * 1000:.1f} ms | {low * 1000:.1f} ms "
          f"| {median / base_median:.2f} | {low / base_min:.2f} |")
PY
echo "results: $work/results.md"
