# 01 — Architecture and compatibility

Technical reference document (Phase 1).

## 1. Choice of base: stable Debian + Kali tools (pinning)

**Decision:** a **stable Debian 13 (trixie)** base, with the **Kali** repository
added and kept at low priority through APT pinning. The tools come from the
Kali selection; the base operating system, with its security lifecycle,
remains Debian.

Rationale:

| Criterion | Stable Debian | Why it matters |
|---|---|---|
| Stability | Frozen releases, rare regressions | A forensics/IR system must not break in the middle of an investigation |
| Security updates | Debian Security Team + LTS | A mature, verifiable chain of trust |
| Package compatibility | The largest `.deb` ecosystem | Kali itself is derived from Debian testing/sid |
| Hardware support | Debian kernel + non-free `firmware-*` | Modern Wi-Fi/GPUs work with declared firmware |
| Maintenance | Well-known processes, huge documentation | Reproducibility and bus factor |
| Reproducibility | Debian's official `live-build` | Deterministic, auditable build |

**Why not start from pure Kali:** Kali is rolling (it tracks sid) → a larger
regression surface, less suitable as a *stable* OS for forensics, where
repeatability matters. We take Kali's **tools** without inheriting its rolling
model for the whole system.

### APT pinning (see `build/config/includes.chroot/etc/apt/preferences.d/`)

- Debian: priority **990** (default, always wins when versions tie)
- Kali: priority **100** (can be installed explicitly, doesn't upgrade the system in bulk)

This prevents an `apt upgrade` from dragging half of Kali rolling into a stable
Debian system, while still allowing `apt install <kali-tool>`.

## 2. Hardware architecture

- Primary target: **x86-64 / amd64** (Intel and AMD).
- No promise of universal compatibility. Matrix in `docs/maintainer/compatibility-matrix.md`.
- Apple Silicon (ARM64): **no** native USB boot (iBoot constraint). VM only or
  Asahi-style assisted installation, separate image, out of scope for the alpha.

### Firmware & boot

- **UEFI**: GRUB EFI (`grubx64.efi`) + bootloader.
- **Legacy BIOS**: GRUB PC (`i386-pc`) with isohybrid → the same ISO boots in
  both modes (`grub-mkrescue`/`live-build` handle the hybrid image).
- **Secure Boot**: the first alpha release is **not** signed with a Microsoft
  key. Documented: the user disables Secure Boot *or* uses shim+MOK enrollment
  (Phase 7 roadmap). We don't declare Secure Boot "supported" until it has been
  tested.
- **USB**: isohybrid image that can be written to a USB stick with `dd`/Etcher.
  USB 3.x recommended; USB 2.0 works but is slow (documented).

## 3. Live model + persistence

- **Live** (`live-boot`): read-only squashfs root + tmpfs overlay in RAM.
  Nothing is written to the internal disk. On shutdown, the RAM overlay is lost.
- **Optional persistence** (`live-boot` persistence): a LUKS2 partition/file
  labeled `persistence` with a `persistence.conf`. Encrypted, unlocked with a
  passphrase at boot. Non-destructive: it coexists with the live partition on
  the same USB stick. See `privacy/` and the scripts in
  `build/config/includes.chroot`.
- Optional **toram**: copies the squashfs into RAM so the USB stick can be
  removed.

## 4. Desktop

- **KDE Plasma** (Wayland with X11 fallback). Chosen because it is highly
  themeable without forking, its components are maintained, HiDPI/scaling is
  solid, accessibility is built in, and it has two native themes (light/dark).
- A macOS-inspired look and feel achieved through **configuration** (top
  Plasma panel for the global menu/status + a Latte-style dock or bottom
  Plasma panel), **not** by rewriting a desktop environment from scratch. No
  Apple assets: freely licensed icons and fonts (e.g. a free icon theme, the
  Inter/Noto font families). Details in `desktop/`.
- Central launcher: KRunner (universal search: apps, files, guides, actions).

## 5. Security Center (software architecture)

- **Language:** Python 3.11+.
- **Clean core/GUI separation:**
  - `core/` — headless logic, no GUI dependencies. Testable and usable from the
    CLI. Tool catalog model, capability detection, authorization gating,
    command execution, output parsing, project/report management.
  - `gui/` — PySide6 (Qt6). Presentation only; it calls the core.
- **Three modes** (Beginner/Professional/Expert) implemented as *exposure
  levels* on the same engine: the mode changes what you see and which defaults
  apply, **never** the results, silently.
- **Privileges:** the core runs unprivileged; privileged actions go through
  `pkexec`/polkit with an explicit prompt. No network daemon listens by
  default.

## 6. Privacy

- **Official Tor Browser** (not repackaged in any way that would alter its
  fingerprinting). Downloaded/verified from the Tor Project at build time.
- Three profiles: Standard / Tor Anonymity / Hardened.
- **Fail-closed nftables kill-switch** (`privacy/nftables/`): in Tor mode, all
  non-Tor traffic is blocked; no silent direct fallback.
- DNS-leak test and path verification in `privacy/tests/`.
- The limits of anonymity are stated explicitly (see `privacy/README.md`).

## 7. System security

- Least privilege, polkit for privileged actions, documented firewall, signed
  updates (APT + keys), encrypted persistence, non-essential telemetry
  disabled, no remote access enabled by default, SBOM + dependency scanning in
  CI.

## 8. Main risks and dependencies (Phase 1)

| Risk | Impact | Mitigation |
|---|---|---|
| Debian/Kali mirrors unreachable during the build | Build fails | Configurable mirror, apt cache, documented offline build |
| Redistribution of Tor Browser/Burp/Ghidra | License constraints | Tor/Ghidra/ZAP are redistributable; Burp Community → guided optional installation, not included in the ISO |
| Secure Boot | Won't boot on some machines | Documented; shim/MOK on the roadmap |
| Wi-Fi monitor-mode drivers | Wireless features not guaranteed | Runtime capability detection; no promises |
| Non-free firmware | Some users prefer blob-free systems | The image includes `firmware-*`; a blob-free variant is on the roadmap |
