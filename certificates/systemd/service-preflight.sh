#!/bin/sh
# Check the default local CA layout before the daemon reads secrets.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

uid=$(id -u)
gid=$(id -g)
if [ "$uid" -eq 0 ]; then
    echo 'Bigfoot CA must not run as root' >&2
    exit 1
fi

check_dir() {
    path=$1
    if [ -L "$path" ] || [ ! -d "$path" ] || \
        [ "$(stat -c '%u:%g' "$path")" != "$uid:$gid" ] || \
        [ "$(stat -c '%a' "$path")" != 700 ]; then
        echo "unsafe CA directory: $path" >&2
        exit 1
    fi
}

check_file() {
    path=$1
    expected_mode=$2
    if [ -L "$path" ] || [ ! -f "$path" ] || [ ! -s "$path" ] || \
        [ "$(stat -c '%u:%g' "$path")" != "$uid:$gid" ]; then
        echo "unsafe CA file: $path" >&2
        exit 1
    fi
    mode=$(stat -c '%a' "$path")
    case "$expected_mode:$mode" in
        config:400|config:600|secret:400|secret:600) ;;
        *) echo "unsafe CA file mode: $path" >&2; exit 1 ;;
    esac
}

check_dir /etc/bigfoot-ca
check_dir /etc/bigfoot-ca/config
check_dir /etc/bigfoot-ca/certs
check_dir /etc/bigfoot-ca/secrets
check_dir /var/lib/bigfoot-ca
check_dir /var/lib/bigfoot-ca/db
if [ -L /etc/bigfoot-ca/db ]; then
    if [ "$(readlink /etc/bigfoot-ca/db)" != /var/lib/bigfoot-ca/db ]; then
        echo 'unsafe CA database link' >&2
        exit 1
    fi
else
    check_dir /etc/bigfoot-ca/db
fi
check_file /etc/bigfoot-ca/config/ca.json config
check_file /etc/bigfoot-ca/password.txt secret