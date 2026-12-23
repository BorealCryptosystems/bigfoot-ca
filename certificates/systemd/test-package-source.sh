#!/bin/sh
# Run only inside a disposable, unprivileged Docker container.
set -eu
if [ "${BIGFOOT_PACKAGE_TEST_CONTAINER:-}" != 1 ] || [ "$(id -u)" -ne 0 ]; then
    echo 'run in a disposable test container as container root' >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/../.." && pwd)
case "${1:-}" in
    installed_reload)
        unit=/usr/lib/systemd/system/bigfoot-ca.service
        grep -Fx 'ExecReload=/bin/kill --signal HUP $MAINPID' "$unit" >/dev/null
        if command -v dpkg-query >/dev/null 2>&1; then
            dependencies=$(dpkg-query -W -f='${Depends}' bigfoot-ca)
            printf '%s\n' "$dependencies" | tr ',' '\n' |
                grep -E '^[[:space:]]*procps[[:space:]]*$' >/dev/null
        elif command -v rpm >/dev/null 2>&1; then
            dependencies=$(rpm -q --requires bigfoot-ca)
            printf '%s\n' "$dependencies" | grep -Fx util-linux-core >/dev/null
        else
            echo 'no package database available' >&2
            exit 1
        fi
        # Probe this shell without signalling the running CA.
        /bin/kill --signal 0 "$$"
        systemd-analyze verify "$unit"
        echo 'INSTALLED_RELOAD_PASS'
        ;;
    collision)
        groupadd -g 50000 bigfoot
        if sh "$root/certificates/scripts/package-preinstall.sh"; then
            echo 'accepted an incompatible preexisting group' >&2
            exit 1
        fi
        test ! -e /etc/bigfoot-ca
        echo 'COLLISION_REFUSED'
        ;;
    missing_useradd)
        mv /usr/sbin/useradd /usr/sbin/useradd.unavailable
        if sh "$root/certificates/scripts/package-preinstall.sh"; then
            echo 'accepted a missing account-management tool' >&2
            exit 1
        fi
        test ! -e /etc/bigfoot-ca
        if getent group bigfoot >/dev/null; then
            echo 'created a partial service identity' >&2
            exit 1
        fi
        echo 'MISSING_TOOL_REFUSED'
        ;;
    existing_user_no_group)
        useradd --system --gid 65534 --home-dir /tmp --no-create-home \
            --shell /bin/false bigfoot
        before=$(getent passwd bigfoot)
        if sh "$root/certificates/scripts/package-preinstall.sh"; then
            echo 'accepted an existing user without its dedicated group' >&2
            exit 1
        fi
        test "$(getent passwd bigfoot)" = "$before"
        if getent group bigfoot >/dev/null; then
            echo 'created a partial service group' >&2
            exit 1
        fi
        test ! -e /etc/bigfoot-ca
        test ! -e /var/lib/bigfoot-ca
        echo 'EXISTING_USER_WITHOUT_GROUP_REFUSED'
        ;;
    uid_alias|gid_alias|home_mismatch|supplementary_group|shell_mismatch)
        scenario=$1
        sh "$root/certificates/scripts/package-preinstall.sh"
        user_id=$(id -u bigfoot)
        group_id=$(id -g bigfoot)
        printf '%s\n' 'preserve identity data' > /var/lib/bigfoot-ca/db/sentinel
        case "$scenario" in
            uid_alias)
                printf 'other:x:%s:%s:alias:/nonexistent:/bin/false\n' \
                    "$user_id" "$group_id" >> /etc/passwd
                ;;
            gid_alias)
                printf 'other:x:%s:\n' "$group_id" >> /etc/group
                ;;
            home_mismatch)
                usermod -d /tmp bigfoot
                ;;
            supplementary_group)
                groupadd --system privileged-test
                usermod -a -G privileged-test bigfoot
                ;;
            shell_mismatch)
                usermod -s /bin/sh bigfoot
                ;;
        esac
        if sh "$root/certificates/scripts/package-preinstall.sh"; then
            echo "accepted incompatible identity: $scenario" >&2
            exit 1
        fi
        test "$(cat /var/lib/bigfoot-ca/db/sentinel)" = 'preserve identity data'
        test "$(stat -c '%u:%g %a' /var/lib/bigfoot-ca/db)" = "$user_id:$group_id 700"
        echo "IDENTITY_REFUSED: $scenario"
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
        echo 'select normal, installed_reload, collision, missing_useradd, existing_user_no_group, or an identity refusal scenario' >&2
        exit 2
        ;;
esac
