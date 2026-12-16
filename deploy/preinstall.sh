#!/bin/sh
set -e

# Create flaron system user if it doesn't exist
if ! id -u flaron >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin flaron
fi

# Create directories
mkdir -p /var/lib/flaron
mkdir -p /etc/flaron

chown flaron:flaron /var/lib/flaron
