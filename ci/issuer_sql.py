# Copyright 2026 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0
"""Run the issuer service against both empty, disposable SQL fixtures."""

import json
import os
import re
from pathlib import Path
import subprocess
import tempfile

from driver_profiles import GRAPH, PROFILES, ROOT, check_graph, run

FIXTURES = {
    "postgresql": "BIGFOOT_SQL_TEST_POSTGRES_DSN",
    "mysql": "BIGFOOT_SQL_TEST_MYSQL_DSN",
}
# Each scenario is required on each engine. Instrumented binaries may pause an
# effect but use the same actual storage, protocol handlers and signing keys.
CA = {
    "GuidedSameDNSQL": (),
    "GuidedRetirementSQL": ("restart",),
    "GuidedSharedSQL": ("restart", "rollback"),
    "GuidedCatchupSQL": ("restart", "rollback"),
    "GuidedTrafficSQL": ("restart", "rollback"),
    "SharedServiceProcesses": (),
    "SharedBootstrap": (),
}
INTERRUPTIONS = {
    "WriteInterruptionsSQL": (
        "plan-reserving", "plan-reserved", "csr-stored",
        "path-registering", "path-registered", "parent-recorded",
        "scope-recorded", "import-stored", "plan-approving",
        "candidate-loading", "candidate-loaded", "candidate-prepared",
        "intent-writing", "intent-written", "before-prepublication",
        "publication-checked", "policy-writing", "plan-before-activation",
        "restart", "rollback",
    ),
    "ConcurrentApplySQL": ("restart", "rollback"),
    "SQLBoundaries": ("concurrent", "withdraw", "compromised", "native-before-reservation",
                      "native-registry-reserved", "native-before-signature",
                      "native-issued-before-delivery"),
    "SharedTransport": ("idle-read", "lag", "lost-before-signature", "lost-result"),
    "PlanInterruptions": ("plan-before-activation", "plan-committed-before-pin",
                          "plan-pinned-before-response"),
}
REGISTRY = ("SharedEnrollmentProcesses", "SharedDecisionProcesses", "SharedCRLProcesses", "SharedCRLCleanupScale",
            "SharedGuardActivationSQL", "SharedGuardIndependentEffectsSQL",
            "SharedLateResultSQL", "GuidedPlanSQL", "IssuerLargeRevisionSQL", "DatabaseRegistrySQL")


def registry_cases():
    cases = {"Test" + name: () for name in REGISTRY}
    cases["TestSharedEnrollmentProcesses"] = ("interrupted=false", "interrupted=true",
                                              "competing-dn", "competing-import", "authority", "simultaneous-csr")
    return cases


def require_results(engine, expected, output):
    passed = set()
    for line in output.splitlines():
        event = json.loads(line)
        if event.get("Action") == "skip":
            raise SystemExit(f"{engine}: SQL test skipped")
        if event.get("Action") == "pass":
            passed.add(event.get("Test"))
    missing = sorted(expected - passed)
    if missing:
        raise SystemExit(f"{engine}: required SQL results absent: {missing}")


def failure_summary(expected, output, sources):
    """Report expected tests, known source locations and bounded HTTP diagnostics."""
    failed, locations, statuses = set(), {}, {}
    for line in output.splitlines():
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(event, dict):
            continue
        name = event.get("Test")
        if not isinstance(name, str) or name not in expected:
            continue
        if event.get("Action") == "fail":
            failed.add(name)
        text = event.get("Output")
        if event.get("Action") == "output" and isinstance(text, str):
            match = re.match(r"^\s*(?:Error Trace:\s+(?:[^:\r\n]*/)?)?([a-z0-9_]+_test\.go):([1-9][0-9]{0,5})(?:[:\s]|$)", text)
            if match and match[1] in sources:
                status = re.fullmatch(
                    r"\s*[a-z0-9_]+_test\.go:[1-9][0-9]{0,5}: issuer HTTP "
                    r"expected=([1-5][0-9]{2}) got=([1-5][0-9]{2}) phase=(synchronize|response)\s*",
                    text,
                )
                if status:
                    statuses[name] = " expected={} got={} phase={}".format(*status.groups())
            if not match:
                # The process harness reports child assertions through the
                # parent's event comparison. Never forward the event itself.
                match = re.fullmatch(
                    r'\s*actual\s*:\s*"child-test-failure:([a-z0-9_]+_test\.go):([1-9][0-9]{0,5})"\s*',
                    text,
                )
            if match and match[1] in sources:
                locations.setdefault(name, set()).add(f"{match[1]}:{match[2]}")
    details = []
    for name in sorted(failed):
        sites = sorted(locations.get(name, ()))[:5]
        details.append(name + (" @" + ",".join(sites) if sites else "") + statuses.get(name, ""))
    return " | ".join(details) or "no named test failure"


def exercise(engine, env, package, cases):
    required = set()
    for root, leaves in cases.items():
        parent = root + "/" + engine
        required.update((root, parent))
        required.update(parent + "/" + leaf for leaf in leaves)
    exercise_required(engine, env, package, cases, required)


def local_required():
    root = "TestIssuerLocalWriteInterruptions"
    required = {root}
    required.update(root + "/" + point for point in (
        "key-before-generation", "key-generated", "key-file-created", "key-file-synced",
        "replace-created", "replace-synced", "replace-renamed"))
    for driver in ("bbolt", "badgerv1", "badgerv2"):
        required.update(root + "/" + driver + "/" + point for point in (
            "csr-signing", "csr-signed", "csr-persisted"))
    return root, required


def local_interruptions():
    root, required = local_required()
    env = dict(os.environ, GOWORK="off", GOFLAGS="-mod=readonly -tags=noyubikey,bigfoot_ra_faults")
    for key in (*FIXTURES.values(), "BIGFOOT_SQL_TEST_MYSQL_ADMIN_DSN"):
        env.pop(key, None)
    check_graph(run("certificates", env, "list", "-deps", "-test", "-f", GRAPH, "./ca"), "full")
    exercise_required("local", env, "./ca", [root, "TestRoutedPopulationRecovery"], required | {"TestRoutedPopulationRecovery"})


def nosql_contracts(env):
    # Run inside the lifetime of the disposable issuer fixtures. A package
    # exit code alone cannot show that both database contracts ran.
    cases = ["TestMySQL", "TestPostgreSQL"]
    isolated = dict(env, GOWORK="off", GOFLAGS="-mod=readonly -tags=noyubikey",
                    BIGFOOT_FIXTURE_DATABASE="issuer")
    exercise_required("nosql", isolated, ".", cases, set(cases), module="third_party/nosql")


def exercise_required(engine, env, package, cases, required, *, race=False, module="certificates", timeout="45m"):
    pattern = "^(" + "|".join(cases) + ")$"
    # Do not forward raw test output, even on failure. Fixture secrets may
    # occur in diagnostics from dependencies.
    command = ["go", "test"]
    if race:
        command.append("-race")
    command.extend(["-count=1", "-timeout=" + timeout, "-json", package, "-run", pattern])
    proc = subprocess.run(command, cwd=ROOT / module, env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode:
        sources = {p.name for p in (ROOT / module / package).glob("*_test.go")}
        details = failure_summary(required, proc.stdout, sources)
        raise SystemExit(f"{engine}: required test failed in {package} ({pattern}): {details}")
    require_results(engine, required, proc.stdout)
    for result in sorted(required):
        print("PASS", engine, result, flush=True)


def fault_cases(engine, env):
    cases = {"TestIssuer" + k: v for k, v in INTERRUPTIONS.items()}
    if env.get("BIGFOOT_PKCS11_TEST_MODULE"):
        cases["TestIssuerTokenLostResult"] = ()
    else:
        print("NOT RUN", engine, "TestIssuerTokenLostResult (no PKCS#11 test module)", flush=True)
    return cases


def main():
    if not all(os.environ.get(key) for key in FIXTURES.values()):
        raise SystemExit("Both PostgreSQL and MySQL issuer fixtures are required")
    local_interruptions()
    for engine, name in FIXTURES.items():
        flags = "-mod=readonly -tags=" + ",".join(("noyubikey", *PROFILES[engine]))
        env = dict(os.environ, GOWORK="off", GOFLAGS=flags)
        for other in FIXTURES.values():
            if other != name:
                env.pop(other)
        if engine != "mysql":
            env.pop("BIGFOOT_SQL_TEST_MYSQL_ADMIN_DSN", None)
        with tempfile.TemporaryDirectory() as private:
            for module, binary, key in (
                ("certificates", "bigfoot-ca", "BIGFOOT_CA_BIN"),
                ("cli", "bigfoot", "BIGFOOT_CLI_BIN"),
            ):
                pkg = "./cmd/" + binary
                check_graph(run(module, env, "list", "-deps", "-f", GRAPH, pkg), engine)
                env[key] = str(Path(private) / binary)
                run(module, env, "build", "-o", env[key], pkg)
            exercise(engine, env, "./db/registry", registry_cases())
            exercise(engine, env, "./ca", {"TestIssuer" + k: v for k, v in CA.items()})
            env["GOFLAGS"] += ",bigfoot_ra_faults"
            # Fault scenarios start child services from the Go test executable.
            check_graph(run("certificates", env, "list", "-deps", "-test", "-f", GRAPH, "./ca"), engine)
            exercise(engine, env, "./ca", fault_cases(engine, env))


if __name__ == "__main__":
    main()
