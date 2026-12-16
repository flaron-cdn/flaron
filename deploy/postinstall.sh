#!/bin/sh
set -e

# Reload systemd to pick up unit file changes
systemctl daemon-reload

# Enable on boot (don't start — operator starts manually or via Ansible)
systemctl enable flaron.service
