#!/bin/sh
# packaging/preremove.sh
set -e
if [ "$1" = "remove" ] && [ -d /run/systemd/system ]; then
    systemctl stop acme-stateless.service >/dev/null 2>&1 || true
    systemctl disable acme-stateless.service >/dev/null 2>&1 || true
fi