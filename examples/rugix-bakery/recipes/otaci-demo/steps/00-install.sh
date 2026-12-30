#!/bin/bash

set -euo pipefail

install -D -m 644 "${RECIPE_DIR}/files/dhcp.network" /etc/systemd/network/dhcp.network
systemctl enable systemd-networkd.service

install -D -m 644 "${RECIPE_DIR}/files/otaci-state.toml" /etc/rugix/state/otaci.toml
install -D -m 755 "${RECIPE_DIR}/files/otaci-agent" /usr/local/bin/otaci-agent
install -D -m 644 "${RECIPE_DIR}/files/keyring.json" /etc/otaci/keyring.json
