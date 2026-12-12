#!/usr/bin/env bash
# Release notes for CyberDistro Sentinel (Q3_K_M). Run after
#   editions/sentinel/build.sh --flavour <kiosk|lite>
# Usage: release/make-sentinel-release.sh [kiosk|lite]   (default kiosk)
# Does not touch PC Edition artifacts.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
FLAVOUR="${1:-kiosk}"
case "$FLAVOUR" in
    kiosk) NAME=Kiosk; VER="$(cat "$ROOT/editions/sentinel/VERSION")"; LIMIT_TXT="2,000,000,000 bytes"
           EXTRA="$HERE/sentinel-verification-${VER}.md" ;;
    lite)  NAME=Lite;  VER="$(cat "$ROOT/editions/sentinel/flavours/lite/VERSION")"; LIMIT_TXT="2,147,483,648 bytes = 2 GiB, GitHub per-file limit"
           EXTRA="$HERE/sentinel-lite-verification-${VER}.md" ;;
    *) echo "unknown flavour: $FLAVOUR" >&2; exit 2 ;;
esac
FILE="CyberDistro-Sentinel-${NAME}-Q3_K_M-x86_64.iso"
ISO="$ROOT/iso/$FILE"
[ -f "$ISO" ] || { echo "ISO not found: $ISO" >&2; exit 1; }
SIZE=$(stat -c%s "$ISO")
HASH=$(awk '{print $1}' "$ISO.sha256")
INFO="$(cat "$ROOT/iso/sentinel-${FLAVOUR}-build-info.txt" 2>/dev/null || true)"
NOTES="$HERE/RELEASE-NOTES-sentinel-${FLAVOUR}-${VER}.md"

if [ "$FLAVOUR" = lite ]; then
INTRO="The version of Sentinel **with a lightweight desktop (LXQt)**: the same monitoring, the same AI
assistant and the same Security Center as the Kiosk version, plus a regular desktop with a menu,
taskbar, file manager, terminal, text editor and Firefox."
SESSION="- **LXQt** desktop (Xorg, xfwm4 window manager) in Italian: menu, taskbar, PCManFM-Qt file manager,
  QTerminal terminal, FeatherPad editor, network from the panel (nm-tray), **Firefox ESR**.
- The Security Center opens at boot as a normal window and can be reopened from the icon in the taskbar."
else
INTRO="The version of Sentinel **without a desktop**: at boot only the Security Center opens, full
screen. It is the simplest version to use and the lightest."
SESSION="- Kiosk session (labwc, Wayland): the Security Center is the only screen. No desktop,
  no browser."
fi

cat > "$NOTES" <<EOF
# CyberDistro Sentinel ${NAME} Q3_K_M ${VER}

${INTRO}

A separate CyberDistro edition for **passive network monitoring** with a local AI assistant.
It does not replace the PC Edition: previous releases remain unchanged.

**File:** \`${FILE}\`
**Size:** ${SIZE} bytes (limit: ${LIMIT_TXT})
**SHA-256:** \`${HASH}\`

> The Sentinel interface is currently in Italian.

## Kiosk or Lite: which one to download
| | **Sentinel Kiosk** | **Sentinel Lite** |
| --- | --- | --- |
| What you see at boot | only the Security Center, full screen | an LXQt desktop with the Security Center open |
| Other applications | none | file manager, terminal, editor, Firefox |
| Monitoring, local AI, reports | yes | yes, identical |
| For whom | people who only want to check the network, with no distractions | people who also want to browse, save files or use the terminal |
| Recommended RAM | 4 GB (8 GB with the AI assistant) | 4 GB (8 GB with the AI assistant) |
| Where to download it | releases tagged \`sentinel-v*\` | releases tagged \`sentinel-lite-v*\` |

List of all releases: https://github.com/sciarmatissimo/cyberdistro/releases

## What it contains
- Debian 13 live, UEFI (including Secure Boot) and BIOS boot from a USB stick, optional LUKS2 persistence.
${SESSION}
- Layer 1: Suricata 7 (reduced Emerging Threats Open ruleset), Zeek 9.0 core, Sentinel passive
  sensor (ARP, DHCP, mDNS, NDP). Nmap and arp-scan only with consent.
- Layer 2: sentinel-core, deterministic correlation (scans, brute force, ARP spoofing,
  anomalous DNS, beaconing, exfiltration, lateral movement, new devices) and a
  green/yellow/red/grey status.
- Layer 3: Qwen3.5-2B Q3_K_M (Apache-2.0) running locally with llama.cpp; it only explains
  verified facts, and every answer goes through a verifier. No cloud.
- Sentinel Security Center: Home, Network, Protection, AI Assistant, Reports, Privacy, Settings.
- Tor is **not included**: it can be installed from the Privacy section. Without Tor, browsing is **not anonymous**.

## How to write the USB stick
The ISO must be **written as an image**, not copied as a file: copying the \`.iso\` file onto an
already formatted USB stick does not make it bootable.

- **Windows:** [Rufus](https://rufus.ie) → select the ISO → when it asks for the mode, choose
  **"Write in DD Image mode"**. Alternatively, [balenaEtcher](https://etcher.balena.io).
- **macOS / Linux:** balenaEtcher, or \`sudo dd if=${FILE} of=/dev/sdX bs=4M status=progress conv=fsync\`
  (replace \`/dev/sdX\` with the USB stick: all of its contents will be erased).
- Booting: plug in the USB stick, turn on the PC and open the boot menu (usually **F12**, F11,
  F10, F8 or Esc, depending on the manufacturer), then choose the USB entry.
- **Secure Boot can stay enabled**: the loader is signed (Debian shim signed by Microsoft +
  GRUB signed by Debian). If the PC still rejects it, check that the firmware settings allow the
  "Microsoft UEFI CA" (third-party certificates; on some Lenovo laptops and some "Secured-core"
  PCs it is disabled by default).

## Live credentials
User \`analyst\`, password \`cyberdistro\`.

## Verification
\`\`\`bash
sha256sum -c ${FILE}.sha256
\`\`\`

## Components
\`\`\`
${INFO}
\`\`\`

Status: **alpha**.
EOF
[ -f "$EXTRA" ] && cat "$EXTRA" >> "$NOTES"
echo "[release] $NOTES"
