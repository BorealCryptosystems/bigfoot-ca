### Systemd unit files for `bigfoot`

The renewal units invoke `/usr/bin/bigfoot` and use the `bigfoot-` unit
prefix, so they can be installed beside upstream units. Configure
`BIGFOOTPATH` and the certificate locations before enabling a timer.
