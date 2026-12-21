#!/bin/sh
# Run only inside a disposable, unprivileged Docker container.
set -eu
if [ "${BIGFOOT_PACKAGE_TEST_CONTAINER:-}" != 1 ] || [ "$(id -u)" -ne 0 ]; then
    echo 'run in a disposable test container as container root' >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/../.." && pwd)
case "${1:-}" in
    collision)
        groupadd -g 50000 bigfoot
        if sh "$root/certificates/scripts/package-preinstall.sh"; then
            echo 'accepted an incompatible preexisting group' >&2
            exit 1
        fi
        test ! -e /etc/bigfoot-ca
        echo 'COLLISION_REFUSED'
        ;;
    normal)
        sh "$root/certificates/scripts/package-preinstall.sh"
        user_id=$(id -u bigfoot)
        group_id=$(getent group bigfoot | cut -d: -f3)
        test "$user_id" -gt 0 && test "$user_id" -lt 1000
        test "$group_id" -gt 0 && test "$group_id" -lt 1000
        test "$(id -g bigfoot)" = "$group_id"
        test "$(stat -c '%u:%g %a' /etc/bigfoot-ca)" = "$user_id:$group_id 700"
        test "$(stat -c '%u:%g %a' /var/lib/bigfoot-ca/db)" = "$user_id:$group_id 700"
        test "$(readlink /etc/bigfoot-ca/db)" = /var/lib/bigfoot-ca/db
        test ! -e /etc/bigfoot-ca/config/ca.json
        test ! -e /etc/bigfoot-ca/password.txt
        if command -v su >/dev/null 2>&1; then
            if su -s /bin/sh bigfoot -c "sh $root/certificates/systemd/service-preflight.sh"; then
                echo 'accepted a missing CA configuration' >&2
                exit 1
            fi
        fi
        sh "$root/certificates/scripts/package-preinstall.sh"
        printf '{}\n' > /etc/bigfoot-ca/config/ca.json
        printf 'synthetic test password\n' > /etc/bigfoot-ca/password.txt
        chown bigfoot:bigfoot /etc/bigfoot-ca/config/ca.json /etc/bigfoot-ca/password.txt
        chmod 0644 /etc/bigfoot-ca/config/ca.json
        chmod 0600 /etc/bigfoot-ca/password.txt
        preflight_tested=0
        if command -v su >/dev/null 2>&1; then
            preflight_tested=1
            if su -s /bin/sh bigfoot -c "sh $root/certificates/systemd/service-preflight.sh"; then
                echo 'accepted public CA configuration mode' >&2
                exit 1
            fi
        else
            echo 'SERVICE_USER_PREFLIGHT_NOT_RUN: su absent from base image'
        fi
        chmod 0600 /etc/bigfoot-ca/config/ca.json
        if command -v su >/dev/null 2>&1; then
            su -s /bin/sh bigfoot -c "sh $root/certificates/systemd/service-preflight.sh"
        fi
        if command -v su >/dev/null 2>&1; then
            mv /etc/bigfoot-ca/password.txt /etc/bigfoot-ca/password-real.txt
            ln -s /tmp/forbidden-password /etc/bigfoot-ca/password.txt
            if su -s /bin/sh bigfoot -c "sh $root/certificates/systemd/service-preflight.sh"; then
                echo 'accepted a linked password' >&2
                exit 1
            fi
            rm /etc/bigfoot-ca/password.txt
            mv /etc/bigfoot-ca/password-real.txt /etc/bigfoot-ca/password.txt
        fi
        mv /etc/bigfoot-ca/config /etc/bigfoot-ca/config-real
        ln -s /tmp /etc/bigfoot-ca/config
        if sh "$root/certificates/scripts/package-preinstall.sh"; then
            echo 'accepted a substituted config directory' >&2
            exit 1
        fi
        test "$(stat -c '%a' /tmp)" = 1777
        if [ "$preflight_tested" -eq 1 ]; then
            echo 'SOURCE_INSTALL_PREFLIGHT_PASS'
        else
            echo 'SOURCE_INSTALL_IDENTITY_PATH_PASS'
        fi
        ;;
    *)
        echo 'select normal or collision' >&2
        exit 2
        ;;
esac