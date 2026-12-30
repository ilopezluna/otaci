#!/bin/bash

set -euo pipefail

mkdir -p /etc/otaci
printf '%s\n' "${RECIPE_PARAM_VERSION}" > /etc/otaci/version
