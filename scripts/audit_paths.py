#!/usr/bin/env python3
"""Show every lock-graph path from a workspace crate to a flagged package.

Lock-only: `cargo metadata --locked` (a wasi-only crate needs one metadata fetch
even though it is never built here). Used to state the
real reachability of an advisory (a bundled crate, a build-only proc-macro, or
a target-gated crate) instead of guessing. Usage:
    audit_paths.py <package> [<package> ...]
"""
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
metadata = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--format-version", "1"], cwd=ROOT, text=True))
packages = {package["id"]: package for package in metadata["packages"]}
names = {package["name"]: package["id"] for package in metadata["packages"]}
roots = [package["id"] for package in metadata["packages"]
         if package["name"].startswith("ffimzo")]
workspace = set(metadata["workspace_members"])


def walk(package_id, target, seen):
    package = packages[package_id]
    if package["name"] == target:
        return [[package["name"] + " " + package["version"] + (" (build)" if package_id not in workspace else "")]]
    if package_id in seen:
        return []
    found = []
    for dependency in package["dependencies"]:
        if dependency["name"] not in names:
            continue
        for path in walk(names[dependency["name"]], target, seen | {package_id}):
            found.append([f"{package['name']} {package['version']} [{dependency['kind'] or 'normal'}]"] + path)
    return found


def package_of(target):
    for package in metadata["packages"]:
        if package["name"] == target:
            return package
    return None


for target in sys.argv[1:]:
    package = package_of(target)
    print(f"=== {target} {package['version'] if package else 'NOT IN LOCK'}")
    if package and not package["dependencies"]:
        print("    (no manifest dependency edges recorded)")
    paths = [path for root in roots for path in walk(root, target, set())]
    if not paths:
        print("    UNREACHABLE from workspace members in the metadata graph")
    for path in paths:
        print("    " + " -> ".join(path))
