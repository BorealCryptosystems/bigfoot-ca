# Copyright 2027 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0
"""Qualify MTC authority paths using fresh, isolated NoSQL domains per test.

Run from a Linux checkout with Docker and the matching Go toolchain.
Pass the two binaries built from that checkout. Example for one scenario

    python3 -B ci/mtc_sql.py --server ./bigfoot-ca --cli ./bigfoot \
        --test TestMTCSharedLookupAcrossAppend

Repeat --test for additional scenarios. Omit it for all authority cases.
"""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path

from issuer_fixtures import service_fixtures
from issuer_sql import exercise_required

# Group by domain requirements. A previous scenario can leave a principal
# active, so no other root may reuse its server, even on a clean exit.
GENERATION = ("TestMTCGenerationSQLInitialization",)
FAMILY = ("TestCAMTCSharedFamilyFromConfiguration", "TestMTCSharedFamilyMirrorReplacement")
LIFECYCLE = (
    "TestCAStartsMTCSQLFromConfigurationWithRealServices",
    "TestMTCSQLInitializationAndFencedAppendOnRealSQL",
    "TestMTCSharedAppendObservation",
    "TestMTCSharedFamilyGenerationLifecycleCLI",
    "TestMTCSharedGenerationAndInventory",
    "TestMTCIdentityBindingSharedStores",
    "TestMTCMirrorChangeSharedStores",
    "TestMTCSharedLookupAcrossAppend",
    "TestMTCSharedOwnerGeneration",
    "TestMTCSharedPostClaimRefusal",
)
ROOTS = GENERATION + FAMILY + LIFECYCLE
SUBCASES = {
    "TestMTCSharedLookupAcrossAppend": ("absent", "concurrent-append", "orphan-payload"),
    "TestCAStartsMTCSQLFromConfigurationWithRealServices": (
        "wrong_capacity", "wrong_CA_ID", "wrong_log_number", "wrong_cosigner_key",
        "same_signer_and_cosigner_key", "wrong_root", "malformed_capability",
        "expired_certificate", "wrong_public_prefix", "v3_single-log_saturation_and_recovery",
    ),
}


def domains(stack, root):
    if root not in ROOTS:
        raise ValueError("unknown MTC authority scenario")
    values = service_fixtures(stack, authority=root in LIFECYCLE)
    if root in GENERATION:
        return values
    roles = (("STATE", ""), ("ANCHOR", "VIEW_"))
    if root in LIFECYCLE:
        roles = (("CA", ""), ("VIEW", "VIEW_"), ("STATE", "STATE_"), ("ANCHOR", "ANCHOR_"))
    result = {}
    for engine, code, admin, service in (
        ("POSTGRES", "PG", "postgres", "mtc_service"),
        ("MYSQL", "MY", "root@%", "mtc_service@%"),
    ):
        prefix = "BIGFOOT_MTC_SQL_TEST_" + engine + "_"
        result[prefix + "INIT_PRINCIPAL"] = admin
        result[prefix + "SERVICE_PRINCIPAL"] = service
        for role, field in roles:
            source = "BIGFOOT_GENERATION_" + code + "_" + role
            result[prefix + field + "DATABASE"] = "mtc_" + role.lower()
            result[prefix + field + "RUNTIME_DSN"] = values[source + "_SERVICE"]
            result[prefix + (field or "INIT_") + "DSN"] = values[source + "_ADMIN"]
    return result


def required(root):
    names = {root}
    for engine in ("postgresql", "mysql"):
        parent = root + "/" + engine
        names.add(parent)
        names.update(parent + "/" + case for case in SUBCASES.get(root, ()))
    return names


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--server", required=True, type=Path)
    parser.add_argument("--test", action="append", choices=ROOTS)
    args = parser.parse_args()
    for program in (args.cli, args.server):
        if not program.is_file() or not os.access(program, os.X_OK):
            parser.error("each program must be an executable file")
    for root in dict.fromkeys(args.test or ROOTS):
        with ExitStack() as stack:
            child = {k: v for k, v in os.environ.items() if not k.startswith("BIGFOOT_")}
            child.update(domains(stack, root))
            child.update(GOWORK="off", GOFLAGS="-mod=readonly -tags=noyubikey",
                         BIGFOOT_CA_BIN=str(args.server.resolve()),
                         BIGFOOT_MTC_CLI_BIN=str(args.cli.resolve()))
            exercise_required("mtc", child, "./ca", [root], required(root), race=True, timeout="300s")


if __name__ == "__main__":
    main()
