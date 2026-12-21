#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    printf 'usage: %s PACKAGE.deb|PACKAGE.rpm OUTPUT.json\n' "$0" >&2
    exit 2
fi

artifact=$1
document=$2
if [[ ! -f $artifact ]]; then
    printf 'package does not exist: %s\n' "$artifact" >&2
    exit 2
fi

case $artifact in
    *.deb|*.rpm) ;;
    *)
        printf 'unsupported package format: %s\n' "$artifact" >&2
        exit 2
        ;;
esac

workdir=$(mktemp -d "$(dirname "$artifact")/.sbom-tmp.XXXXXXXX")
trap 'rm -rf -- "$workdir"' EXIT

case $artifact in
    *.deb)
        dpkg-deb --extract "$artifact" "$workdir"
        ;;
    *.rpm)
        rpm2cpio "$artifact" | (cd "$workdir" && cpio --extract --make-directories --quiet --no-absolute-filenames)
        ;;
esac

SYFT_CHECK_FOR_APP_UPDATE=false syft "dir:$workdir" \
    --source-name "$(basename "$artifact")" \
    --output "spdx-json=$document"
