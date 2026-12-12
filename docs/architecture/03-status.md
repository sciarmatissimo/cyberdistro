# 03 — Detailed status and known limitations

## What's new in 0.5.0-alpha (2026-11-19)
- **Keyboard layout choice, independent of the language**: a selector in the
  Security Center sidebar (under "Mode") with ~24 layouts; it applies the
  change immediately with `setxkbmap` and remembers the choice
  (`~/.config/cyberdistro/keyboard`, re-applied at login by the
  `cyberdistro-keyboard` autostart entry). The language (it/en) only sets a
  *default* layout, which the user can change freely. Core
  `tools/keyboard.py` (tested parsers), helper
  `/usr/local/bin/cyberdistro-keyboard`, package `x11-xkb-utils`.
- **AI assistant (local)**: a new "AI Assistant" page (visible in Beginner mode
  too) and an "Ask the AI what you're seeing" box inside the Network Monitor,
  with the context of the observed traffic. The user asks free-form questions;
  if a local model is running (llama.cpp with an OpenAI-compatible API, or
  Ollama — detected on 127.0.0.1) the model answers, otherwise a built-in
  knowledge base does (bridge, HTTPS, devices, sites, Tor, authorizations).
  **Local only**: no data leaves the PC, no account. Core `tools/assistant.py`
  (pure FAQ + injectable HTTP plumbing). The PC Edition stays light: the model
  is not included (it is in the Sentinel edition) but can be used if started.
- **Verification**: unit tests (keyboard + assistant), ~66 in total; offscreen
  GUI smoke test in IT and EN that exercises the assistant (simulated backend)
  and the keyboard switch (simulated setxkbmap), with screenshots.
- **CI**: fixed the Sentinel step that ran `bash -n` on `sentinel-inspect` (a
  Python script): linting is now shebang-aware (`bash -n` for shell,
  `py_compile` for Python).


## What's new in 0.4.0-alpha (2026-11-19)
- **Network Monitor (transparent bridge)**: a new guided mode in the Security
  Center (entry in the left menu, visible in Beginner mode too). A 4-step
  wizard: authorization confirmation → choice of the two network cards →
  creation of a transparent L2 bridge with no IP via the privileged helper
  `/usr/local/sbin/cyberdistro-netbridge` (pkexec) → capture with a
  pre-filtered Wireshark + a visual view of the devices (tiles) and of the
  sites contacted (from DNS/SNI via tshark). Core `tools/netmonitor.py` with
  pure parsers (bridgeable interfaces, tshark summary) and 7 unit tests.
  Passive observation only; it refuses to put the card carrying the Internet
  route into the bridge unless forced. Non-root capture enabled (hook 0300:
  dumpcap + wireshark group).
- **Two language editions (Italian and English)**: the GUI is bilingual
  (`L(it,en)` helper + i18n from `CYBERDISTRO_LANG`), with a translated
  on-demand catalog. `build.sh` accepts `CYBERDISTRO_EDITION_LANG=it|en`
  (+ `CYBERDISTRO_MULTILANG=1` for suffixed ISO names) and sets the locale,
  keyboard and `CYBERDISTRO_LANG` in `/etc/environment` (hook 0650,
  auto/config). The workflow builds both ISOs in parallel and publishes them
  as two assets of the same release.
- **Verification**: 49 unit tests; offscreen GUI smoke test run in IT and EN
  (navigates every page, installs an app, walks through the monitor wizard
  with simulated bridge/capture and populates the visual view) with
  screenshots for each language.


## What's new in 0.3.0-alpha (2026-11-01)
- **Security Center**: two new sections in the left menu, visible in Beginner
  mode too:
  - **Forensics and acquisition** (11 apps: Guymager, GNOME Disks, Autopsy,
    TestDisk/PhotoRec, E01 tools, dc3dd/dcfldd/ddrescue forensic copy,
    foremost/scalpel carving, Plaso, Volatility 3, ExifTool, hashdeep).
  - **Debugging and binary analysis** (9 apps: Ghidra, Okteta, wxHexEditor,
    ClamTk, GDB, strace/ltrace, radare2, binwalk, Capstone+Unicorn).
  Each app is a card with a description, use cases, a GUI/CLI badge and an
  **Install and use** button (installs on demand, then launches). GUI apps
  suited to beginners are shown first.
- **On-demand installation**: `/usr/local/sbin/cyberdistro-install-app`
  (via pkexec) installs from Debian, from Kali (pinned) or via pip, depending
  on the app. Machine-readable catalog in
  `security-center/.../data/ondemand.yaml`; CLI command `cyberdistro-sc apps`.
- **Smaller image**: these applications are NO LONGER preinstalled (some of
  them were before). The heavy forensics and reversing tools (gdb-multiarch,
  clamav, autopsy, plaso, exiftool, capstone/unicorn, radare2…) and the hooks
  that installed them were removed from the base packages. SBOM down from 120
  to 100 components; the ISO is expected to shrink by a few hundred MB.
- **Tested invariant**: a unit test checks that no on-demand app is
  preinstalled in the package lists, so the build stays light.
- **Verification**: 42 unit tests + offscreen GUI smoke test (which installs
  and launches an app with simulated install/launch) with screenshots of the
  two sections.
- **Actual availability**: Ghidra and radare2 from Kali; gdb/gdb-multiarch from
  Debian (the Kali build requires a newer libc than trixie's); Volatility 3 via
  pip. Cutter/rizin-cutter not offered: they can't be installed on trixie
  (libc6 conflict).


## What's new in 0.2.0-alpha (2026-10-30)
- **Desktop**: the `org.cyberdistro.desktop` Plasma look-and-feel
  (`desktop/look-and-feel/`), selected via `/etc/xdg/kdeglobals`. Bottom bar:
  menu → **System Settings** → **Security Center** → Files → Terminal → Tor
  Browser; top bar with global menu, system tray and clock. The
  `0250-desktop-layout` hook fails the build if a pinned launcher doesn't
  exist. Added `kwin-x11` (the default X11 session had no guaranteed window
  manager), `bluez`, `bluedevil`.
- **Security Center — "Explore"** (`tools/explore.py`, entry in the left
  menu): visual discovery of devices on the local network (nmap `-sn` +
  neighbour table + OUI → type/icon) and Bluetooth (`bluetoothctl`,
  read-only). Each device is a clickable tile with a details window. Limited
  to the networks the computer is connected to, with explicit user
  confirmation; prefixes wider than /24 are narrowed. 13 unit tests on parsers
  and gating.
- **Beginner mode** redesigned: reduced menu (Explore, Overview, Privacy,
  Learn), an Overview with large buttons and network/Tor/Bluetooth status;
  Professional/Expert show everything and the commands that are run. The
  switch is reversible.
- **Privacy**: the `privacy-mode` CLI is now **installed** in the image
  (`/usr/local/sbin`; it was missing before) and can be called from the GUI via
  pkexec; `cyberdistro-tor-browser` launcher. Default Tor Browser **15.0.26**
  (14.0.1 is no longer on dist.torproject.org, so 0.1.0 didn't include it).
- **Verification**: 35 unit tests + offscreen GUI smoke test with screenshots
  (`tests/results/gui-screenshots/`), also run in CI. A real scan of the
  development sandbox's network completed successfully (self + gateway).
- **Tor Browser**: 0.2.0 really includes it (verified in the squashfs). It is
  installed as a template in `/opt/tor-browser` and copied into the user's
  home at first launch by the `cyberdistro-tor-browser` launcher (Tor Browser
  needs a writable copy that it owns). With encrypted persistence, the copy and
  the profile survive reboots.
- **ISO size**: 2,036,080,640 bytes, 95% of GitHub's 2 GiB per-asset Release
  limit. The workflow already falls back to the artifact if it's exceeded.
- **Not verified**: boot on real hardware, Plasma layout rendering on a real
  display, Bluetooth on hardware (the sandbox has no bluez/adapter).


An honest comparison with the "Definition of done" of the project
specification (section 18) and with the mandatory deliverables (section 4).
**Legend:** ✅ done/verified here · 🟡 implemented but not verifiable in this
environment · ⛔ not done yet.

## Definition of done (section 18)

| Criterion | Status | Notes |
|---|---|---|
| The ISO actually exists | ⛔ | The **build configuration** exists and is real; the ISO must be generated on a Debian host (the development sandbox has no mirrors/privileged chroot). No ISO file has been made up. |
| The ISO boots on the reference configurations | ⛔ | Requires a build + testing on a VM/hardware. |
| The desktop works | 🟡 | KDE Plasma configured via package lists + includes; not started here. |
| The Security Center is operational | ✅ (core/CLI) 🟡 (GUI) | The core and CLI **work and are tested** (22 tests). GUI = PySide6 skeleton, not run here. |
| The main features are not mockups | ✅ | Real wrappers (nmap-inventory, forensic-hash, privacy-status) with real parsing and gating. No fake buttons. |
| Encrypted persistence is verified | 🟡 | Real LUKS2 scripts that pass `bash -n`; an end-to-end test on a USB stick can't be run here. |
| The main workflows are tested | ✅ (logic) 🟡 (live) | The authorization→execution→report chain is tested via the CLI. |
| Tor browsing integrated and verified | 🟡 | Integration (GPG-verify hook) + kill-switch (syntax OK) + real verification scripts; end-to-end verification requires a live system. |
| Test results available | ✅ | `tests/results/` contains **real** output. |
| Complete documentation | 🟡 | Beginner/professional/maintainer guides are present; to be expanded with the GUI. |
| Licenses and components inventoried | ✅ | `sbom/cyberdistro.cdx.json` (120 components) + `licenses/`. |
| Known limitations stated | ✅ | This document. |
| The build can be reproduced | ✅ (instructions) | `build/` + `build/README.md`; reproducibility depends on mirrors/pinning. |

## Mandatory deliverables (section 4) — status
1. Bootable, verified x86-64 ISO — ⛔ (built on a host; see above)
2. Working live system — 🟡 (configured)
3. USB procedure — ✅ (`build/README.md`)
4. Encrypted persistence — 🟡 (real scripts)
5. Complete, consistent desktop — 🟡 (configured)
6. Security Center (control center) — ✅ core/CLI, 🟡 GUI
7. Guided interfaces by category — 🟡 (3 real wrappers; other categories modeled)
8. Configurable privacy/anonymity — 🟡 (real profiles + kill-switch)
9. Beginner/professional documentation — ✅ present
10. Scripts/config to reproduce the build — ✅
11. Automated tests + results + limits — ✅
12. SBOM with versions and licenses — ✅ (versions "resolved-at-build", not made up)
13. ISO SHA-256 + verification instructions — 🟡 tooling ready (`release/`), hash after the build
14. Update/maintenance/vulnerability plan — ✅ (`docs/maintainer/update-and-maintenance.md`)

## Known limitations (explicit statement)
- **ISO not generated in this environment**: no access to the Debian/Kali
  mirrors nor to a privileged chroot. The config is real; the ISO is obtained
  with `build.sh` on a suitable host. No ISO artifact has been simulated.
- **GUI not run**: PySide6 is missing in the sandbox. The GUI code is a
  navigable skeleton that calls the core; panels that aren't implemented say
  so explicitly instead of pretending.
- **No testing on real hardware**: USB boot, Secure Boot, Wi-Fi monitor mode
  and suspend/resume have not been tested.
- **Secure Boot**: unsigned in the alpha.
- **Anonymity**: no absolute guarantee (see `privacy/README.md`).
- **Forensic wipe of RAM/flash**: cannot be guaranteed; not promised.
- **PDF/HTML reporting**: JSON and HTML implemented and tested; PDF depends on
  reportlab (present → it works), minimal layout.
- **Tool categories**: all present in the package lists; so far, the real
  *guided wrappers* cover network inventory, forensic hashing and privacy
  status. The other entries can be launched in their original form and are
  modeled in the catalog, with guided wrappers planned (Phase 6).

This document must be updated with every step forward. Don't declare "done"
anything that doesn't pass its own tests.
