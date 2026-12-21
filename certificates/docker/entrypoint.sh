#!/bin/bash
set -eo pipefail

# Paraphrased from:
# https://github.com/influxdata/influxdata-docker/blob/0d341f18067c4652dfa8df7dcb24d69bf707363d/influxdb/2.0/entrypoint.sh
# (a repo with no LICENSE.md)

export BIGFOOTPATH=$(bigfoot path)

# List of env vars required for bigfoot ca init
declare -ra REQUIRED_INIT_VARS=(
    DOCKER_BIGFOOT_INIT_NAME
    DOCKER_BIGFOOT_INIT_DNS_NAMES
    DOCKER_BIGFOOT_INIT_ACME_ADDRESS
    DOCKER_BIGFOOT_INIT_ACME_PUBLIC_URL
)

# Ensure all env vars required to run bigfoot ca init are set.
function init_if_possible () {
    local missing_vars=0
    for var in "${REQUIRED_INIT_VARS[@]}"; do
        if [ -z "${!var}" ]; then
            missing_vars=1
        fi
    done
    if [ ${missing_vars} = 1 ]; then
        >&2 echo "there is no ca.json config file; please run bigfoot ca init, or provide config parameters via DOCKER_BIGFOOT_INIT_ vars"
        return 1
    else
        bigfoot_ca_init "${@}"
    fi
}

function generate_password () {
    set +o pipefail
    < /dev/urandom tr -dc A-Za-z0-9 | head -c40
    echo
    set -o pipefail
}

# Initialize a CA if not already initialized
function bigfoot_ca_init () {
    DOCKER_BIGFOOT_INIT_PROVISIONER_NAME="${DOCKER_BIGFOOT_INIT_PROVISIONER_NAME:-admin}"
    DOCKER_BIGFOOT_INIT_ADMIN_SUBJECT="${DOCKER_BIGFOOT_INIT_ADMIN_SUBJECT:-bigfoot}"
    DOCKER_BIGFOOT_INIT_ADDRESS="${DOCKER_BIGFOOT_INIT_ADDRESS:-:9000}"
    DOCKER_BIGFOOT_INIT_ROOT_FILE="${DOCKER_BIGFOOT_INIT_ROOT_FILE:-"/run/secrets/root_ca.crt"}"
    DOCKER_BIGFOOT_INIT_KEY_FILE="${DOCKER_BIGFOOT_INIT_KEY_FILE:-"/run/secrets/root_ca_key"}"
    DOCKER_BIGFOOT_INIT_KEY_PASSWORD_FILE="${DOCKER_BIGFOOT_INIT_KEY_PASSWORD_FILE:-"/run/secrets/root_ca_key_password"}"

    local -a setup_args=(
        --name "${DOCKER_BIGFOOT_INIT_NAME}"
        --dns "${DOCKER_BIGFOOT_INIT_DNS_NAMES}"
        --provisioner "${DOCKER_BIGFOOT_INIT_PROVISIONER_NAME}"
        --password-file "${BIGFOOTPATH}/password"
        --provisioner-password-file "${BIGFOOTPATH}/provisioner_password"
        --address "${DOCKER_BIGFOOT_INIT_ADDRESS}"
        --acme-address "${DOCKER_BIGFOOT_INIT_ACME_ADDRESS}"
        --acme-public-url "${DOCKER_BIGFOOT_INIT_ACME_PUBLIC_URL}"
    )
    if [ -n "${DOCKER_BIGFOOT_INIT_PASSWORD_FILE}" ]; then
        cat < "${DOCKER_BIGFOOT_INIT_PASSWORD_FILE}" > "${BIGFOOTPATH}/password"
        cat < "${DOCKER_BIGFOOT_INIT_PASSWORD_FILE}" > "${BIGFOOTPATH}/provisioner_password"
    elif [ -n "${DOCKER_BIGFOOT_INIT_PASSWORD}" ]; then
        echo "${DOCKER_BIGFOOT_INIT_PASSWORD}" > "${BIGFOOTPATH}/password"
        echo "${DOCKER_BIGFOOT_INIT_PASSWORD}" > "${BIGFOOTPATH}/provisioner_password"
    else
        generate_password > "${BIGFOOTPATH}/password"
        generate_password > "${BIGFOOTPATH}/provisioner_password"
    fi
    if [ -f "${DOCKER_BIGFOOT_INIT_ROOT_FILE}" ]; then
        setup_args=("${setup_args[@]}" --root "${DOCKER_BIGFOOT_INIT_ROOT_FILE}")
    fi
    if [ -f "${DOCKER_BIGFOOT_INIT_KEY_FILE}" ]; then
        setup_args=("${setup_args[@]}" --key "${DOCKER_BIGFOOT_INIT_KEY_FILE}")
    fi
    if [ -f "${DOCKER_BIGFOOT_INIT_KEY_PASSWORD_FILE}" ]; then
        setup_args=("${setup_args[@]}" --key-password-file "${DOCKER_BIGFOOT_INIT_KEY_PASSWORD_FILE}")
    fi
    if [ -n "${DOCKER_BIGFOOT_INIT_DEPLOYMENT_TYPE}" ]; then
        setup_args=("${setup_args[@]}" --deployment-type "${DOCKER_BIGFOOT_INIT_DEPLOYMENT_TYPE}")
    fi
    if [ -n "${DOCKER_BIGFOOT_INIT_WITH_CA_URL}" ]; then
        setup_args=("${setup_args[@]}" --with-ca-url "${DOCKER_BIGFOOT_INIT_WITH_CA_URL}")
    fi
    if [ "${DOCKER_BIGFOOT_INIT_SSH}" == "true" ]; then
        setup_args=("${setup_args[@]}" --ssh)
    fi
    if [ "${DOCKER_BIGFOOT_INIT_ACME}" == "true" ]; then
        setup_args=("${setup_args[@]}" --acme)
    fi
    if [ "${DOCKER_BIGFOOT_INIT_REMOTE_MANAGEMENT}" == "true" ]; then
        setup_args=("${setup_args[@]}" --remote-management
                       --admin-subject "${DOCKER_BIGFOOT_INIT_ADMIN_SUBJECT}"
        )
    fi
    bigfoot ca init "${setup_args[@]}"
   	echo ""
    if [ "${DOCKER_BIGFOOT_INIT_REMOTE_MANAGEMENT}" == "true" ]; then
        echo "👉 Your CA administrative username is: ${DOCKER_BIGFOOT_INIT_ADMIN_SUBJECT}"
    fi
    echo "CA initialized."
    shred -u "${BIGFOOTPATH}/provisioner_password"
    mv "${BIGFOOTPATH}/password" "${PWDPATH}"
}

if [ -f /usr/sbin/pcscd ]; then
    if [ -e /var/run/pcscd/pcscd.comm ]; then
        echo "Using host pcscd (socket detected at /var/run/pcscd/pcscd.comm)"
    else
        /usr/sbin/pcscd --disable-polkit
    fi
fi

if [ ! -f "${BIGFOOTPATH}/config/ca.json" ]; then
    init_if_possible
fi

exec "${@}"
