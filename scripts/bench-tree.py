#!/usr/bin/env python3
"""Creates the benchmark tree of spec §12: 100 projects, 20,000 directories
and 200,000 empty files (plus one marker file per project).

A third of the projects are npm projects (the files are in node_modules), a
third Rust projects (in target/), the rest plain sources. Files are empty,
so the tree costs inodes, not disk space.

Usage: scripts/bench-tree.py DIR   (DIR must not exist)
"""

import os
import sys

PROJECTS = 100
DIRS_PER_PROJECT = 200
FILES_PER_DIR = 10


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    root = sys.argv[1]
    os.makedirs(root)  # refuses an existing directory
    for p in range(PROJECTS):
        project = os.path.join(root, f"project{p:03}")
        kind = p % 3
        if kind == 0:
            marker, base = "package.json", os.path.join(project, "node_modules")
        elif kind == 1:
            marker, base = "Cargo.toml", os.path.join(project, "target", "debug")
        else:
            marker, base = "README.md", os.path.join(project, "src")
        os.makedirs(base)
        open(os.path.join(project, marker), "w").close()
        for d in range(DIRS_PER_PROJECT):
            directory = os.path.join(base, f"d{d:03}")
            os.mkdir(directory)
            for f in range(FILES_PER_DIR):
                open(os.path.join(directory, f"f{f}"), "w").close()


if __name__ == "__main__":
    main()
