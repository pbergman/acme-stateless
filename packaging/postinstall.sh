#!/bin/sh
# packaging/postinstall.sh
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    if systemctl is-enabled --quiet acme-stateless.service 2>/dev/null; then
        systemctl restart acme-stateless.service >/dev/null 2>&1 || true
    fi
fi