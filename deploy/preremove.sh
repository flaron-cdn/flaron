#!/bin/sh
set -e

# Stop service before removal
if systemctl is-active --quiet flaron.service; then
    systemctl stop flaron.service
fi

systemctl disable flaron.service 2>/dev/null || true
