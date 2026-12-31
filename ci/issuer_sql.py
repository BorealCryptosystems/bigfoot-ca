# Copyright 2026 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0
"""Run the issuer service against both empty, disposable SQL fixtures."""

import json
import os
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
    "GuidedSharedSQL": ("restart", "rollback"),
    "GuidedCatchupSQL": ("restart", "rollback"),
    "GuidedTrafficSQL": ("restart", "rollback"),
    "SharedServiceProcesses": (),
    "SharedBootstrap": (),
}
INTERRUPTIONS = {
    "SQLBoundaries": ("concurrent", "withdraw", "compromised", "native-before-reservation",
                      "native-registry-reserved", "native-before-signature",
                      "native-issued-before-delivery"),
    "SharedTransport": ("lag", "lost-result"),
    "PlanInterruptions": ("plan-before-activation", "plan-committed-before-pin",
                          "plan-pinned-before-response"),
}
REGISTRY = ("SharedEnrollmentProcesses", "SharedDecisionProcesses", "SharedCRLProcesses",
            "SharedGuardActivationSQL", "SharedGuardIndependentEffectsSQL",
            "SharedLateResultSQL", "GuidedPlanSQL", "DatabaseRegistrySQL")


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


def exercise(engine, env, package, cases):
    required = set()
    for root, leaves in cases.items():
        parent = root + "/" + engine
        required.update((root, parent))
        required.update(parent + "/" + leaf for leaf in leaves)
    pattern = "^(" + "|".join(cases) + ")$"
    # Do not forward raw test output, even on failure. Fixture secrets may
    # occur in diagnostics from dependencies.
    proc = subprocess.run(["go", "test", "-count=1", "-timeout=45m", "-json",
                           package, "-run", pattern], cwd=ROOT / "certificates",
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode:
        raise SystemExit(f"{engine}: required test failed in {package} ({pattern})")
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
            exercise(engine, env, "./db/registry", {"Test" + k: () for k in REGISTRY})
            exercise(engine, env, "./ca", {"TestIssuer" + k: v for k, v in CA.items()})
            env["GOFLAGS"] += ",bigfoot_ra_faults"
            # Fault scenarios start child services from the Go test executable.
            check_graph(run("certificates", env, "list", "-deps", "-test", "-f", GRAPH, "./ca"), engine)
            exercise(engine, env, "./ca", fault_cases(engine, env))


if __name__ == "__main__":
    main()
