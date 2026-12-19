#!/bin/bash
# Copyright 2026 BorealCryptosystems
# SPDX-License-Identifier: Apache-2.0
set -eo pipefail

entrypoint_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bigfoot() {
    if [ "$1" = path ]; then
        printf '%s' "$entrypoint_dir"
    else
        return 1
    fi
}

# Load only the entrypoint's functions; running its final exec would start a CA.
source <(sed '/^if \[ -f \/usr\/sbin\/pcscd/,$d' "${entrypoint_dir}/entrypoint.sh")

DOCKER_BIGFOOT_INIT_NAME=demo
DOCKER_BIGFOOT_INIT_DNS_NAMES=localhost
DOCKER_BIGFOOT_INIT_ACME_ADDRESS=
DOCKER_BIGFOOT_INIT_ACME_PUBLIC_URL=https://localhost:9001
if init_if_possible 2>/dev/null; then
    echo "missing ACME listener was accepted" >&2
    exit 1
fi

DOCKER_BIGFOOT_INIT_ACME_ADDRESS=:9001
DOCKER_BIGFOOT_INIT_ACME_PUBLIC_URL=
if init_if_possible 2>/dev/null; then
    echo "missing ACME public URL was accepted" >&2
    exit 1
fi
