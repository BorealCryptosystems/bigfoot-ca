# Copyright 2026 Boreal Cryptosystems
# SPDX-License-Identifier: Apache-2.0
"""Independent checks of the two deliberate same-DN CRL populations."""

import os
from pathlib import Path
import subprocess


def check(peers, backend):
    records = []
    for population in ("source", "target"):
        other = "target" if population == "source" else "source"
        checks = [(None, True, "valid-chain"),
                  (population + ".crl.pem", population == "target", "own-population"),
                  (other + ".crl.pem", False, "foreign-population")]
        if backend == "wolfssl":
            checks = checks[:2]
        for crl, expected, reason in checks:
            if backend == "openssl":
                args = ["verify", "-no-CApath", "-no-CAstore", "-CAfile", "root.pem",
                        "-untrusted", population + ".pem", "-verify_hostname", "continuity.example"]
                if crl:
                    args += ["-CRLfile", crl, "-crl_check", "-extended_crl"]
                result = peers.run(*args, population + "-leaf.pem")
            else:
                binary = Path(os.environ["BIGFOOT_CONTINUITY_WOLF_VERIFY"])
                result = subprocess.run([str(binary), "root.pem", population + ".pem",
                                         population + "-leaf.pem", crl or "none"],
                                        cwd=peers.fixture, capture_output=True, timeout=300)
                if result.returncode not in (0, 1):
                    raise RuntimeError("wolfSSL DN verifier setup failed")
            if backend == "wolfssl" and crl:
                if result.returncode != 1 or b"crl_result=-160" not in result.stdout:
                    raise AssertionError("wolfSSL IDP capability changed; reassess scope")
                records.append({"population": population, "crl": crl,
                                "status": "CAPABILITY_ABSENT", "diagnostic": result.stdout.decode().strip()})
                peers.records = records
                continue
            accepted = result.returncode == 0
            records.append({"population": population, "crl": crl, "expected": expected,
                            "accepted": accepted, "reason": reason, "rc": result.returncode,
                            "diagnostic": (result.stdout + result.stderr).decode(errors="replace")[-1500:]})
            peers.records = records
            if accepted != expected:
                raise AssertionError(records[-1])
            if population == "source" and reason == "own-population":
                if backend == "openssl" and b"certificate revoked" not in result.stderr:
                    raise AssertionError("missing revoked diagnostic")
                # CRL_CERT_REVOKED in the pinned wolfSSL headers.
                if backend == "wolfssl" and b"leaf_result=-361" not in result.stdout:
                    raise AssertionError("missing wolfSSL revoked diagnostic")
