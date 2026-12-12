#!/usr/bin/env bash
# Verify a downloaded CyberDistro ISO against its published SHA-256.
set -euo pipefail
ISO="${1:-CyberDistro-PC-x86_64.iso}"
SUM="${2:-${ISO}.sha256}"
[ -f "$ISO" ] || { echo "ISO not found: $ISO" >&2; exit 1; }
[ -f "$SUM" ] || { echo "Checksum file not found: $SUM" >&2; exit 1; }
echo "Verifying $ISO against $SUM ..."
if sha256sum -c "$SUM"; then
    echo "OK: integrity verified."
else
    echo "WARNING: the hash does NOT match. Do not use this image." >&2
    exit 1
fi
