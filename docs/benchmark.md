# Benchmark

Spec §12 target: a full walk of a synthetic tree of 200,000 files and 20,000 directories takes at most 1.2× `dua aggregate` on the same machine.

Reproduce with `scripts/bench.sh` (needs `python3`, `hyperfine` and `dua`, e.g. `cargo install dua-cli`). It builds a release binary, creates the tree with `scripts/bench-tree.py` under `$TMPDIR/raccoon-bench` (100 projects: npm, Rust and plain sources; empty files), and runs each command 20 times after 3 warm-up runs. Numbers are warm-cache.

## Results (2026-10-30)

Apple M2 Max, 32 GB, macOS 26.6.2, APFS; dua 2.46.0, hyperfine 2.0.0. 20 runs each, warm cache.

| Command | Mean | Median | Min | Median vs dua | Min vs dua |
|---|---:|---:|---:|---:|---:|
| `dua aggregate` | 315 ms ± 23 | 313 ms | 285 ms | 1.00 | 1.00 |
| `raccoon --json explore` | 359 ms ± 9 | 357 ms | 344 ms | 1.14 | 1.21 |
| `raccoon --json scan --min-size 0` | 331 ms ± 12 | 330 ms | 312 ms | 1.05 | 1.10 |

By mean and median both meet the 1.2× target; `explore` is close to it, and comparing best runs only it is just over (1.21). Runs vary by about 10% between sessions on the same machine, so treat the explore result as "at the target", not under it. `scan` finds the 67 build folders (node_modules, target) and measures them; `explore` measures everything, like `dua`.

The tree has 10 files per directory. raccoon measures the entries of one directory on one thread and parallelizes across directories, so a single directory with very many files is measured more slowly than with dua; that case is not benchmarked.

## What made the difference

- **Threads.** On macOS, metadata calls from more than about 8 threads contend in the kernel: with all 12 cores raccoon spent 3 to 6 s of system time per walk against 1.5 s for dua. raccoon now uses at most 8 threads on macOS, as dua does (`RAYON_NUM_THREADS` overrides).
- **One task per directory, not per file**, and progress counters updated once per directory.
- **Spotlight.** A freshly created tree is indexed by Spotlight for minutes, which slowed whichever runs overlapped it by about 40%. The tree folder ends in `.noindex`, which Spotlight skips.

## Inside a git repository

Every build folder found inside a git repository is checked with `git ls-files` (one process each) so tracked files are never removed. With the same tree inside a repository, `scan` took about 400 ms instead of 310 ms, about 1.3 ms per build folder. raccoon skips git when neither the folder nor any parent has a `.git` entry or a `HEAD` file.
