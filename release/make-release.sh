#!/usr/bin/env bash
# Produce release artifacts for a built ISO: SHA-256, a manifest, and notes.
# Run AFTER build/build.sh has produced ../iso/CyberDistro-PC-x86_64.iso.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
VERSION="$(cat "$ROOT/VERSION")"
ISO="$ROOT/iso/CyberDistro-PC-x86_64.iso"

[ -f "$ISO" ] || { echo "ISO not found: $ISO — run build/build.sh first" >&2; exit 1; }

echo "[release] computing SHA-256"
( cd "$ROOT/iso" && sha256sum "$(basename "$ISO")" | tee "$(basename "$ISO").sha256" )

SIZE=$(stat -c%s "$ISO")
HASH=$(awk '{print $1}' "$ISO.sha256")

echo "[release] generating manifest"
cat > "$HERE/manifest-${VERSION}.json" <<EOF
{
  "name": "CyberDistro",
  "edition": "PC-x86_64",
  "version": "${VERSION}",
  "iso_file": "$(basename "$ISO")",
  "size_bytes": ${SIZE},
  "sha256": "${HASH}",
  "built_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "base": "Debian trixie + Kali tools (APT pinning)",
  "boot": ["UEFI", "BIOS-legacy (isohybrid)"],
  "secure_boot": "not signed (alpha) — disable Secure Boot to boot",
  "sbom": "sbom/cyberdistro.cdx.json"
}
EOF

echo "[release] generating release notes"
cat > "$HERE/RELEASE-NOTES-${VERSION}.md" <<EOF
# CyberDistro ${VERSION} — Release notes

**SHA-256:** \`${HASH}\`
**Size:** ${SIZE} bytes

## Integrity check
\`\`\`bash
cd iso
sha256sum -c CyberDistro-PC-x86_64.iso.sha256
\`\`\`
Compare the hash with the one published above and, when available, with the
project's GPG signature.

## Status
**ALPHA** release. See \`docs/architecture/03-status.md\` for verified and
unverified features and known limitations. Secure Boot: not signed.
EOF

echo "[release] done:"
echo "  $HERE/manifest-${VERSION}.json"
echo "  $HERE/RELEASE-NOTES-${VERSION}.md"
echo "  $ISO.sha256"
