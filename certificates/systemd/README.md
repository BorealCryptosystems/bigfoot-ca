### Systemd unit files for `bigfoot-ca`

Install `bigfoot-ca.service` with `bigfoot-ca` available at `/usr/bin/bigfoot-ca`.
The service uses the `bigfoot` account and `/etc/bigfoot-ca`; create those
with the permissions appropriate to the deployment before starting it.

The CLI module contains certificate renewal units invoking `bigfoot`.
