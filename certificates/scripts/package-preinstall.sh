#!/bin/sh
# Prepare a dedicated service identity without changing existing CA data.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077

# Detect missing base or account-management tools before changing any identity.
for tool in getent groupadd useradd stat readlink cut id mkdir chown ln; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "required package installation tool is unavailable: $tool" >&2
        exit 1
    fi
done

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet bigfoot-ca.service; then
        echo 'stop bigfoot-ca.service before installing or upgrading' >&2
        exit 1
    fi
fi

# A preexisting user without its dedicated group is a collision, not a fresh install.
if getent passwd bigfoot >/dev/null && ! getent group bigfoot >/dev/null; then
    echo 'bigfoot user exists without the dedicated bigfoot group' >&2
    exit 1
fi

if ! getent group bigfoot >/dev/null; then
    groupadd --system bigfoot
fi
group_entry=$(getent group bigfoot)
group_id=$(printf '%s\n' "$group_entry" | cut -d: -f3)
case "$group_id" in
    ''|*[!0-9]*) echo 'invalid bigfoot group' >&2; exit 1 ;;
esac
if [ "$group_id" -eq 0 ] || [ "$group_id" -ge 1000 ]; then
    echo 'bigfoot group is not a dedicated system group' >&2
    exit 1
fi
group_members=$(printf '%s\n' "$group_entry" | cut -d: -f4)
case "$group_members" in
    ''|bigfoot) ;;
    *) echo 'bigfoot group has unrelated members' >&2; exit 1 ;;
esac

if ! getent passwd bigfoot >/dev/null; then
    if [ -x /usr/sbin/nologin ]; then
        shell=/usr/sbin/nologin
    elif [ -x /sbin/nologin ]; then
        shell=/sbin/nologin
    else
        shell=/bin/false
    fi
    useradd --system --gid bigfoot --home-dir /var/lib/bigfoot-ca \
        --no-create-home --shell "$shell" bigfoot
fi
user_entry=$(getent passwd bigfoot)
user_id=$(printf '%s\n' "$user_entry" | cut -d: -f3)
user_group=$(printf '%s\n' "$user_entry" | cut -d: -f4)
user_home=$(printf '%s\n' "$user_entry" | cut -d: -f6)
user_shell=$(printf '%s\n' "$user_entry" | cut -d: -f7)
case "$user_id" in
    ''|*[!0-9]*) echo 'invalid bigfoot user' >&2; exit 1 ;;
esac
if [ "$user_id" -eq 0 ] || [ "$user_id" -ge 1000 ] || \
    [ "$user_group" != "$group_id" ] ||
    [ "$user_home" != /var/lib/bigfoot-ca ]; then
    echo 'bigfoot user is not dedicated to the bigfoot group' >&2
    exit 1
fi
case "$user_shell" in
    /usr/sbin/nologin|/sbin/nologin|/bin/false) ;;
    *) echo 'bigfoot user has an interactive shell' >&2; exit 1 ;;
esac
# Require a local, unique identity; do not chown data through an NSS alias.
check_unique_id() {
    database=$1
    number=$2
    file=$3
    resolved=$(getent "$database" "$number" | cut -d: -f1)
    if [ "$resolved" != bigfoot ]; then
        echo "bigfoot $database ID resolves to another name" >&2
        exit 1
    fi
    matches=0
    while IFS=: read -r name ignored entry_id remainder; do
        if [ "$entry_id" = "$number" ]; then
            if [ "$name" != bigfoot ]; then
                echo "bigfoot $database ID is shared" >&2
                exit 1
            fi
            matches=$((matches + 1))
        fi
    done < "$file"
    if [ "$matches" -ne 1 ]; then
        echo "bigfoot $database identity is not uniquely local" >&2
        exit 1
    fi
}
check_unique_id passwd "$user_id" /etc/passwd
check_unique_id group "$group_id" /etc/group
if [ "$(id -G bigfoot)" != "$group_id" ]; then
    echo 'bigfoot user has supplementary groups' >&2
    exit 1
fi

check_dir() {
    path=$1
    if [ -L "$path" ] || [ ! -d "$path" ]; then
        echo "invalid service directory: $path" >&2
        exit 1
    fi
    owner=$(stat -c '%u:%g' "$path")
    mode=$(stat -c '%a' "$path")
    if [ "$owner" != "$user_id:$group_id" ] || [ "$mode" != 700 ]; then
        echo "service directory has unexpected owner or mode: $path" >&2
        exit 1
    fi
}

# Create complete trees while their top directories are still root-only.
# An existing tree is inspected, never chowned, chmodded or repaired by root.
if [ ! -e /var/lib/bigfoot-ca ] && [ ! -L /var/lib/bigfoot-ca ]; then
    mkdir -m 0700 /var/lib/bigfoot-ca
    mkdir -m 0700 /var/lib/bigfoot-ca/db
    chown "$user_id:$group_id" /var/lib/bigfoot-ca/db
    chown "$user_id:$group_id" /var/lib/bigfoot-ca
else
    check_dir /var/lib/bigfoot-ca
    check_dir /var/lib/bigfoot-ca/db
fi

if [ ! -e /etc/bigfoot-ca ] && [ ! -L /etc/bigfoot-ca ]; then
    mkdir -m 0700 /etc/bigfoot-ca
    for name in config certs secrets; do
        mkdir -m 0700 "/etc/bigfoot-ca/$name"
    done
    ln -s /var/lib/bigfoot-ca/db /etc/bigfoot-ca/db
    for name in config certs secrets; do
        chown "$user_id:$group_id" "/etc/bigfoot-ca/$name"
    done
    chown "$user_id:$group_id" /etc/bigfoot-ca
else
    check_dir /etc/bigfoot-ca
    for name in config certs secrets; do
        check_dir "/etc/bigfoot-ca/$name"
    done
    if [ -L /etc/bigfoot-ca/db ]; then
        if [ "$(readlink /etc/bigfoot-ca/db)" != /var/lib/bigfoot-ca/db ]; then
            echo 'unexpected CA database link' >&2
            exit 1
        fi
    else
        # Historical installations may have a real directory here.
        check_dir /etc/bigfoot-ca/db
    fi
fi
