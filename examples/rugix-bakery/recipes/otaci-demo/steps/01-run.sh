#!/bin/bash

set -euo pipefail

GRUB_CFG="${RUGIX_LAYER_DIR}/roots/boot/grub.cfg"
sed -i 's|^linux /vmlinuz ${rugpi_bootargs}$|linux /vmlinuz ${rugpi_bootargs} console=ttyS0,115200n8|' "${GRUB_CFG}"
