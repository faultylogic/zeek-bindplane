#!/usr/bin/env bash
# Validate the OTel collector config without running it.
# Requires: otelcol-contrib (or otelcol) in PATH

set -euo pipefail

CONFIG="$(cd "$(dirname "$0")/.." && pwd)/otelcol/config.yaml"

echo "Validating: $CONFIG"

if command -v otelcol-contrib &>/dev/null; then
  otelcol-contrib validate --config="$CONFIG"
elif command -v otelcol &>/dev/null; then
  otelcol validate --config="$CONFIG"
else
  echo "ERROR: otelcol-contrib or otelcol not found in PATH" >&2
  exit 1
fi

echo "Config is valid."
