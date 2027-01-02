# Copyright 2026 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0
"""Collect go test -json streams and check the operation inventory on one tree."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = "github.com/BorealCryptosystems/bigfoot-ca/"
CA = "certificates/ca"
SQL = {
    (CA, "TestMTCSharedGenerationAndInventory"): ("postgresql", "mysql"),
    (CA, "TestCAStartsMTCSQLFromConfigurationWithRealServices"): ("postgresql", "mysql"),
    (CA, "TestRAOperations"): ("bbolt", "postgresql", "mysql"),
}


def source_tree(expected=None):
    """Bind each stream to the checked-out tree, including isolated CI snapshots."""
    if expected is None:
        expected = os.environ.get("BIGFOOT_QUALIFICATION_TREE", "")
    if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", expected):
        raise ValueError("pin the expected Git tree before running the tests")
    subprocess.run(["git", "diff", "--quiet", "--"], check=True)
    if subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"]):
        raise ValueError("untracked sources in qualification checkout")
    actual = subprocess.check_output(["git", "write-tree"], text=True).strip()
    if actual != expected:
        raise ValueError("checkout differs from the pinned source tree")
    return actual


def package_name(package):
    if package.startswith(ROOT):
        return package[len(ROOT):]
    if package.endswith("/ci/e2e") and package.startswith("_/"):
        return "ci/e2e"
    raise ValueError("unexpected test package")


def collect(lines, tree):
    """Keep only structured outcomes and inventory fields, never process output."""
    states = {}
    operations = []
    sources = set()
    for line in lines:
        event = json.loads(line)
        action = event["Action"]
        if action in ("build-output", "pause", "cont", "bench"):
            continue
        if action == "build-fail":
            raise ValueError("build failed")
        pkg = package_name(event["Package"])
        name = event.get("Test", "")
        key = pkg, name
        if action == "output":
            if key == ("ci/e2e", "TestHTTPBindings") and states.get(key) == "RUNNING":
                text = event["Output"].rstrip("\r\n")
                match = re.fullmatch(r"\s*\w+\.go:[0-9]+: (scenario|operation)\t(.+)", text)
                if match:
                    fields = match[2].split("\t")
                    if match[1] == "scenario":
                        test, path = fields
                        if path != "." and not path.startswith("../../certificates/"):
                            raise ValueError("invalid scenario source")
                        sources.add((test, "ci/e2e" if path == "." else path[6:]))
                    else:
                        if len(fields) != 8 or not all(fields):
                            raise ValueError("invalid operation")
                        operations.append(fields)
            continue
        if action == "start" and not name:
            if key in states:
                raise ValueError("duplicate package")
        elif states.get((pkg, "")) != "RUNNING":
            raise ValueError("event outside a running package")
        if action in ("start", "run"):
            if key in states or bool(name) != (action == "run"):
                raise ValueError("invalid or duplicate start")
            states[key] = "RUNNING"
        elif action in ("pass", "skip", "fail"):
            if states.get(key) != "RUNNING":
                raise ValueError("terminal event without matching start")
            states[key] = action.upper()
        else:
            raise ValueError("unknown event")
    if not states:
        raise ValueError("empty test run")
    return dict(tree=tree, operations=operations, sources=sorted(sources),
                states=[[pkg, name, "INTERRUPTED" if result == "RUNNING" else result]
                        for (pkg, name), result in sorted(states.items())])


def requirements(inventory):
    sources = {}
    for name, pkg in inventory["sources"]:
        sources.setdefault(name, set()).add(pkg)
    if not inventory["operations"]:
        raise ValueError("empty operation inventory")
    for row in inventory["operations"]:
        cases = []
        for name in row[-1].split():
            if len(sources.get(name, ())) != 1:
                raise ValueError(f"unknown or ambiguous scenario {name}")
            pkg, = sources[name]
            cases.append((pkg, name))
        if not cases:
            raise ValueError("missing scenario")
        yield row, cases


def child_plan(rows, targets):
    """Pin the minimum named children before execution, including nested cases."""
    children = {}
    for row in rows:
        key = row["package"], row["test"]
        names = row["children"]
        if (key in children or not isinstance(names, list)
                or any(not isinstance(n, str) or not n for n in names)
                or len(set(names)) != len(names)):
            raise ValueError("invalid child plan")
        children[key] = set(names)
    if set(children) != targets:
        raise ValueError("test plan and operation inventory disagree")
    for key, names in SQL.items():
        if not set(names) <= children.get(key, set()):
            raise ValueError("missing required database targets")
    return children


def verify(inventory, runs, plan):
    targets = {key for _, tests in requirements(inventory) for key in tests}
    children = child_plan(plan, targets)
    cases = {}
    problems = []
    for run in [inventory, *runs]:
        if run["tree"] != inventory["tree"]:
            raise ValueError("source tree mismatch")
        packages = {pkg for pkg, name, _ in run["states"] if not name}
        if not packages or any(pkg not in packages for pkg, _, _ in run["states"]):
            raise ValueError("missing terminal package evidence")
        for pkg, name, result in run["states"]:
            if not name:
                if result != "PASS":
                    problems.append([pkg, "<package>", result])
                continue
            key = pkg, name
            if key in cases:
                raise ValueError(f"duplicate test result {key}")
            cases[key] = result
            if result != "PASS":
                problems.append([pkg, name, result])
    required = {("ci/e2e", "TestHTTPBindings")}
    operations = []
    for row, tests in requirements(inventory):
        expected = set(tests)
        for pkg, name in tests:
            expected.update((pkg, name + "/" + child) for child in children[pkg, name])
            expected.update(key for key in cases if key[0] == pkg and key[1].startswith(name + "/"))
        required.update(expected)
        ok = all(cases.get(key) == "PASS" for key in expected)
        operations.append([*row, "PASS" if ok else "INCOMPLETE"])
    if not SQL.keys() <= required:
        raise ValueError("SQL scenarios missing from operation inventory")
    problems.extend([pkg, name, "NOT RUN"] for pkg, name in sorted(required - cases.keys()))
    return dict(tree=inventory["tree"], result="FAIL" if problems else "PASS",
                problems=problems, operations=operations, required=len(required))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tree", default=os.environ.get("BIGFOOT_QUALIFICATION_TREE"),
                        help="Git tree ID fixed before the run, also BIGFOOT_QUALIFICATION_TREE")
    parser.add_argument("action", choices=["collect", "plan", "verify"])
    parser.add_argument("files", type=Path, nargs="*")
    args = parser.parse_args()
    tree = source_tree(args.tree)
    if args.action == "collect":
        if args.files:
            parser.error("collect reads go test -json from stdin")
        data = collect(sys.stdin, tree)
    else:
        if not args.files:
            parser.error("supply the TestHTTPBindings record first")
        inventory, *runs = [json.loads(path.read_text(encoding="utf-8")) for path in args.files]
        if inventory["tree"] != tree:
            raise ValueError("inventory does not match checkout")
        path = Path(__file__).with_name("qualification_children.json")
        plan = json.loads(path.read_text(encoding="utf-8"))
        if args.action == "plan":
            targets = {key for _, tests in requirements(inventory) for key in tests}
            child_plan(plan, targets)
            data = sorted(targets)
        else:
            data = verify(inventory, runs, plan)
    source_tree(tree)
    json.dump(data, sys.stdout, indent=2)
    print()
    if args.action == "verify" and data["result"] != "PASS":
        sys.exit(1)


if __name__ == "__main__":
    main()
