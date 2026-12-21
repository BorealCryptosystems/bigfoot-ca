#!/bin/sh

# Wait for CA
sleep 5

# Clean old certificates
rm -f /var/local/bigfoot/root_ca.crt
rm -f /var/local/bigfoot/site.crt /var/local/bigfoot/site.key

# Download the root certificate
bigfoot ca root /var/local/bigfoot/root_ca.crt

# Get token
BIGFOOT_TOKEN=$(bigfoot ca token "$COMMON_NAME")
# Download the root certificate
bigfoot ca certificate --token "$BIGFOOT_TOKEN" "$COMMON_NAME" /var/local/bigfoot/site.crt /var/local/bigfoot/site.key

exec "$@"
