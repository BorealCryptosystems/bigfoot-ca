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
    identifier = subprocess.check_output(args + [image], env={**os.environ, **env},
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
    with ExitStack() as resources:
        child = {k: v for k, v in os.environ.items() if not k.startswith("BIGFOOT_SQL_TEST_")}
        child.update(fixtures(resources))
        subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("issuer_sql.py"))],
                       check=True, env=child, timeout=6600)
