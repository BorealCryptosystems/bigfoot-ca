#!/bin/sh

while true; do
    inotifywait -e modify /var/local/bigfoot/site.crt
    nginx -s reload
done
