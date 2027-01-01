# Copyright 2026 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0
"""Isolated SQL fixtures for Linux CI. Only Go NoSQL tests access stored data."""

from contextlib import ExitStack
import ipaddress
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import time

POSTGRES = "postgres@sha256:ff64c9e3bdf8e2120107d3559de8db314e8305f7e38c5105903c6295876738ff"
MYSQL = "mysql@sha256:d749cff259216c79bc22f77d1f1cbbe8a4673cfa22d9ad810fa4119b03e183e1"


def start(stack, image, env, port):
    args = ["docker", "run", "--detach", "--network", "bridge",
            "--log-driver=none", "--memory", "1536m"]
    for key in env:
        args.extend(["--env", key])
    if "MTC_INIT" in env:
        # Materialize the private image bootstrap only in its own tmpfs.
        # The environment and the SQL never appear in the Docker command.
        args.extend(["--tmpfs", "/docker-entrypoint-initdb.d:rw,nosuid,nodev,noexec,size=1m",
                     "--entrypoint", "sh", image, "-c",
                     'set -eu; printf "%s\\n" "$MTC_INIT" > /docker-entrypoint-initdb.d/00-service.sql; '
                     'unset MTC_INIT; exec docker-entrypoint.sh "$1"',
                     "sh", "postgres" if image == POSTGRES else "mysqld"])
    else:
        args.append(image)
    identifier = subprocess.check_output(args, env={**os.environ, **env},
                                         text=True, timeout=240).strip()
    if not re.fullmatch("[0-9a-f]{64}", identifier):
        raise RuntimeError("invalid fixture identifier")
    stack.callback(subprocess.run, ["docker", "rm", "-fv", identifier],
                   check=True, timeout=60, stdout=subprocess.DEVNULL)
    value = subprocess.check_output(
        ["docker", "inspect", "--format", "{{.NetworkSettings.Networks.bridge.IPAddress}}",
         identifier], text=True, timeout=15)
    address = str(ipaddress.IPv4Address(value.strip()))
    # Temporary init servers listen on a local socket only. Probe TCP readiness
    # without credentials, SQL commands or a native database connection.
    for _ in range(120):
        try:
            with socket.create_connection((address, port), timeout=1):
                return address
        except OSError:
            time.sleep(1)
    raise RuntimeError("database fixture failed to start")


def checkpoint_fixtures(stack):
    """Give each restoration domain its own disposable SQL instance."""
    result = {}
    for role in ("STATE", "ANCHOR"):
        name = "mtc_" + role.lower()
        pg, my = secrets.token_hex(32), secrets.token_hex(32)
        postgres = start(stack, POSTGRES, {
            "POSTGRES_DB": name, "POSTGRES_PASSWORD": pg,
        }, 5432)
        mysql = start(stack, MYSQL, {
            "MYSQL_USER": "reader", "MYSQL_DATABASE": name,
            "MYSQL_PASSWORD": my, "MYSQL_ROOT_PASSWORD": secrets.token_hex(32),
        }, 3306)
        result["BIGFOOT_GENERATION_PG_" + role + "_ADMIN"] = (
            f"postgresql://postgres:{pg}@{postgres}:5432/{name}?sslmode=disable")
        result["BIGFOOT_GENERATION_MY_" + role + "_ADMIN"] = (
            f"reader:{my}@tcp({mysql}:3306)/{name}?parseTime=true")
    return result


# Provision only empty databases and a locked service identity during the
# image's private initialization phase. No CI connection, schema, data or
# grant here. NoSQL testutil owns all subsequent access and service grants.
def service_fixtures(stack, *, authority=False):
    # The authority and its view share a service identity with the two
    # lifecycle domains. Only the disposable image creates databases.
    extra = "CREATE DATABASE mtc_ca; CREATE DATABASE mtc_view; " if authority else ""
    pg_admin, pg_service = secrets.token_hex(32), secrets.token_hex(32)
    my_admin, my_service = secrets.token_hex(32), secrets.token_hex(32)
    # The test enables the shared service identity only after all of its
    # independently named domains are ready.
    postgres = start(stack, POSTGRES, {
        "POSTGRES_DB": "mtc_state", "POSTGRES_PASSWORD": pg_admin,
        "MTC_INIT": "CREATE DATABASE mtc_anchor; " + extra +
                    f"CREATE ROLE mtc_service NOLOGIN PASSWORD '{pg_service}';",
    }, 5432)
    mysql = start(stack, MYSQL, {
        "MYSQL_DATABASE": "mtc_state", "MYSQL_ROOT_PASSWORD": my_admin,
        "MYSQL_ROOT_HOST": "%",
        "MTC_INIT": "CREATE DATABASE mtc_anchor; " + extra +
                    f"CREATE USER 'mtc_service'@'%' IDENTIFIED BY '{my_service}' ACCOUNT LOCK;",
    }, 3306)
    result = {}
    roles = ("STATE", "ANCHOR", "CA", "VIEW") if authority else ("STATE", "ANCHOR")
    for role in roles:
        name = "mtc_" + role.lower()
        pg = f"@{postgres}:5432/{name}?sslmode=disable"
        my = f"@tcp({mysql}:3306)/{name}?parseTime=true"
        result[f"BIGFOOT_GENERATION_PG_{role}_ADMIN"] = f"postgresql://postgres:{pg_admin}{pg}"
        result[f"BIGFOOT_GENERATION_PG_{role}_SERVICE"] = f"postgresql://mtc_service:{pg_service}{pg}"
        result[f"BIGFOOT_GENERATION_MY_{role}_ADMIN"] = f"root:{my_admin}{my}"
        result[f"BIGFOOT_GENERATION_MY_{role}_SERVICE"] = f"mtc_service:{my_service}{my}"
    result["BIGFOOT_GENERATION_MY_STATE_LOW_PACKET"] = (
        result["BIGFOOT_GENERATION_MY_STATE_SERVICE"] + "&maxAllowedPacket=65536")
    return result


def checkpoint_suites():
    from issuer_sql import exercise_required

    # Diagnostics leave tables and a test can even close its native handle.
    # Use a new fixture set per root. Never depend on test ordering or reset
    # a pre-existing database. Reject skips and omissions on both engines.
    observation = ("readback", "clock", "cancel-readback", "cancel-clock",
                   "readback-crl", "readback-policy", "readback-alarm",
                   "clock-crl", "clock-policy", "clock-alarm", "unchanged", "successor-clock")
    cases = {
        "TestGenerationSharedCheckpointProcesses": (
            "pmax-restart", "policy-completion",
            "pmax-before-resolution", "resolution-before-pmax",
            "conflict-before-confirmation", "confirmation-before-conflict",
            "replay-before-renewal", "renewal-before-replay",
            "revocation-before-validation", "validation-before-revocation"),
        "TestGenerationSharedApplicationOutcome": (
            "private/advanced", "private/confirmed",
            "ldp-amendment-v3/advanced", "ldp-amendment-v3/confirmed"),
        "TestGenerationSharedContinuityCompetition": (
            "older", "crl", "policy", "alarm", "file-alarm", "bounded", "alarm-bounded",
            "older-alarm", "alarm-cancel", "alarm-policy", "alarm-later", "alarm-acquire", "alarm-invalid-subtree", "recovery", "capacity", "prefix-below-head", "prefix-equal-head", "prefix-leaf", "prefix-committed", "prefix", "prefix-third", "prefix-crl", "prefix-policy",
            "sdk-policy", "sdk-exact", "sdk-exact-long", "sdk-pmax", "sdk-new-view", "sdk-third-recovery", "sdk-abort", "sdk-partial", "sdk-observation"),
        "TestGenerationSharedPostCommitObservation": (
            *(source + "-" + stage for source in ("files", "ldp-amendment-v3") for stage in observation),
            "ldp-amendment-v3-current"),
        "TestGenerationSharedConflictDiagnostics": (),
        "TestGenerationSharedNativeNoWriteRefusal": ("invalid", "unsupported"),
        "TestGenerationSharedDomains": ("live_acceptance_clock", "expiry_between_domain_writes"),
        "TestGenerationSharedReadBetweenCommits": (
            "head", "policy", "crl", "exhausted", "deadline", "deadline-read", "canceled"),
    }
    for test, leaves in cases.items():
        expected = {test}
        for engine in ("postgresql", "mysql"):
            parent = test + "/" + engine
            expected.add(parent)
            expected.update(parent + "/" + leaf for leaf in leaves)
        with ExitStack() as resources:
            child = {k: v for k, v in os.environ.items()
                     if not k.startswith(("BIGFOOT_GENERATION_", "BIGFOOT_SQL_TEST_", "BIGFOOT_CHECKPOINT_"))}
            setup = service_fixtures if test == "TestGenerationSharedDomains" else checkpoint_fixtures
            child.update(setup(resources))
            child.update(GOWORK="off", GOFLAGS="-mod=readonly -tags=noyubikey")
            exercise_required("checkpoint", child, "./mtc/truststate", [test], expected, race=True)


def fixtures(stack):
    pg, my = secrets.token_hex(32), secrets.token_hex(32)
    postgres = start(stack, POSTGRES, {
        "POSTGRES_DB": "issuer", "POSTGRES_PASSWORD": pg,
    }, 5432)
    mysql = start(stack, MYSQL, {
        "MYSQL_USER": "issuer", "MYSQL_DATABASE": "issuer",
        "MYSQL_PASSWORD": my, "MYSQL_ROOT_PASSWORD": secrets.token_hex(32),
    }, 3306)
    return {
        "BIGFOOT_SQL_TEST_POSTGRES_DSN":
            f"postgresql://postgres:{pg}@{postgres}:5432/issuer?sslmode=disable",
        "BIGFOOT_SQL_TEST_MYSQL_DSN": f"issuer:{my}@tcp({mysql}:3306)/issuer",
    }


if __name__ == "__main__":
    from issuer_sql import nosql_contracts

    with ExitStack() as resources:
        child = {k: v for k, v in os.environ.items() if not k.startswith("BIGFOOT_SQL_TEST_")}
        child.update(fixtures(resources))
        nosql_contracts(child)
        subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("issuer_sql.py"))],
                       check=True, env=child, timeout=6600)

    checkpoint_suites()
