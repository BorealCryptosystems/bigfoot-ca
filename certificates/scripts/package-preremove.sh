#!/bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet bigfoot-ca.service; then
        echo 'stop bigfoot-ca.service before removing or upgrading' >&2
        exit 1
    fi
fi