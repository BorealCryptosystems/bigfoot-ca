#!/usr/bin/env bash
# Copyright 2026 BorealCryptosystems
# SPDX-License-Identifier: Apache-2.0

set -uo pipefail

failed=0
while IFS= read -r -d '' file; do
    case "$file" in
        *.sh|Makefile|*/Makefile|*.mk|*.goreleaser.yml)
            ;;
        *)
            continue
            ;;
    esac

    if LC_ALL=C od -An -v -tx1 "$file" |
        grep -E '(^|[[:space:]])0d([[:space:]]|$)' >/dev/null; then
        printf 'CR byte in Linux build file: %s\n' "$file" >&2
        failed=1
    fi
    if [[ $(git check-attr eol -- "$file") != "$file: eol: lf" ]]; then
        printf 'Missing LF checkout attribute: %s\n' "$file" >&2
        failed=1
    fi

    if [[ $file != *.sh ]]; then
        continue
    fi
    mode=$(git ls-files --stage -- "$file")
    if [[ ${mode%% *} != 100755 ]]; then
        printf 'Shell script is not executable in Git: %s\n' "$file" >&2
        failed=1
    fi

    IFS= read -r shebang < "$file" || true
    case "$shebang" in
        '#!/bin/sh'|'#!/usr/bin/env sh') interpreter=sh ;;
        '#!/bin/bash'|'#!/usr/bin/env bash') interpreter=bash ;;
        *)
            printf 'Unknown shell shebang: %s\n' "$file" >&2
            failed=1
            continue
            ;;
    esac
    if ! "$interpreter" -n "$file"; then
        printf 'Shell syntax check failed: %s\n' "$file" >&2
        failed=1
    fi
done < <(git ls-files -z)

exit "$failed"
