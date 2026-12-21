#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
workdir=$(mktemp -d ./ci/.test-sbom-package.XXXXXXXX)
trap 'rm -rf -- "$workdir"' EXIT
helper=./ci/sbom-package.sh

assert_exit_2() {
    local result
    result=0
    "$helper" "$@" >"$workdir/output" 2>&1 || result=$?
    if [[ $result -ne 2 ]]; then
        printf 'expected exit 2, got %s for %s\n' "$result" "$*" >&2
        exit 1
    fi
}

assert_exit_2
assert_exit_2 "$workdir/missing.deb" "$workdir/output.json"
printf 'not a package\n' >"$workdir/not-a-package.txt"
assert_exit_2 "$workdir/not-a-package.txt" "$workdir/output.json"
printf 'SBOM_PACKAGE_NEGATIVE_PASS\n'
