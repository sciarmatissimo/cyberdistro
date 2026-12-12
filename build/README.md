# Build — CyberDistro ISO

This tree is a complete **`live-build`** (Debian Live) configuration. It does
not contain an ISO: the ISO is **generated** on a Debian host.

## Build host requirements

- **OS:** Debian 12/13 amd64 (or a `--privileged` Debian container).
- **Packages:** `live-build debootstrap xorriso squashfs-tools mtools dosfstools grub-pc-bin grub-efi-amd64-bin python3-pip wget gnupg`
- **Privileges:** root (live-build uses chroot and mount).
- **Network:** access to `deb.debian.org`, `http.kali.org`, `dist.torproject.org`.
- **Resources:** ~25 GB of free disk space, ~2 GB of RAM, and time (first build: tens of minutes).

> ⚠️ **Why the build doesn't run in the CI/sandbox development environment:** the
> development sandbox has no access to the Debian/Kali mirrors nor chroot/mount
> privileges. The configuration is real and reproducible; it must be run on a
> suitable host.

## Command

```bash
sudo apt-get update
sudo apt-get install -y live-build debootstrap xorriso squashfs-tools \
    mtools dosfstools grub-pc-bin grub-efi-amd64-bin python3-pip wget gnupg
cd build
sudo CYBERDISTRO_EDITION_LANG=en ./build.sh   # English edition
sudo ./build.sh                                # default (Italian edition); add --clean for a clean build
```

Output: `../iso/CyberDistro-PC-x86_64-en.iso` (English edition) or
`../iso/CyberDistro-PC-x86_64.iso` (default), each with its `.sha256`.

## Create the bootable USB stick

The image is **isohybrid** (boots from USB in both UEFI and BIOS mode).

**Linux/macOS (`dd`)** — ⚠️ `of=` erases the entire device: double-check the name!
```bash
lsblk                                  # find the USB stick, e.g. /dev/sdX
sudo dd if=iso/CyberDistro-PC-x86_64-en.iso of=/dev/sdX bs=4M status=progress oflag=sync
sync
```
**Cross-platform (recommended for beginners):** use **balenaEtcher** or
**Rufus** (Windows), in "DD image" mode.

## Encrypted persistence

After writing the ISO, add a LUKS2 persistence partition with the dedicated
script (non-destructive for the live partition):
```bash
sudo ../security-center/../privacy/../scripts  # see privacy/persistence/README
sudo ./make-persistence.sh /dev/sdX            # see privacy/persistence/
```
(detailed instructions: `privacy/persistence/README.md`)

## Integrity check

```bash
cd iso
sha256sum -c CyberDistro-PC-x86_64-en.iso.sha256
```
Also compare the hash with the one published in `release/` (once signed).

## Automated build (CI/CD)

The ISO can also be built on **GitHub Actions** without a local host: the
`.github/workflows/build-iso.yml` workflow (manual dispatch or on `v*` tags)
runs `build.sh` in a privileged Debian trixie container. The fast CI
(`ci.yml`) runs the tests on every push/PR. Details, options and limits in
`.github/workflows/README.md`.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `lb: command not found` | live-build not installed | `apt-get install live-build` |
| Download fails halfway | mirror/network | retry; set a nearby mirror in `auto/config` |
| ISO doesn't boot in UEFI | Secure Boot enabled | disable Secure Boot (unsigned alpha) |
| Slow boot from USB 2.0 | USB bandwidth | use USB 3.x; enable `toram` |
| Invalid Kali key | keyring missing | hook 0100 reinstalls/verifies the key |
