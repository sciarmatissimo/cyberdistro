
## What changes compared to 0.1.0

**Fix: the USB stick was not recognized at boot on PCs with Secure Boot enabled**
(the vast majority of PCs running Windows 10/11). The 0.1.0 UEFI loader was not signed and
the firmware rejected it ("Access Denied", "No bootable option or device was found").

- UEFI boot through Debian's signed chain: `bootx64.efi` = shim signed by Microsoft
  (UEFI CA 2011), `grubx64.efi` = GRUB signed by Debian, kernel signed by Debian.
- When booting in BIOS mode, the GRUB menu is now visible (the `unicode.pf2` font used to be
  missing and an error appeared).
- The build fails automatically if the shim, the signed GRUB or the font are missing from the ISO.
- System content and features unchanged compared to 0.1.0.

## Verification (7 November 2026)

ISO booted **as a USB stick** (`usb-storage` device in QEMU), not as a CD:

| Mode | 0.1.0 | 0.1.1 |
| --- | --- | --- |
| UEFI with Secure Boot (Microsoft keys) | ❌ rejected: "Access Denied" | ✅ GRUB menu, interface, GREEN status |
| UEFI without Secure Boot | ✅ | ✅ |
| Legacy BIOS | ⚠️ boots, menu invisible and font error | ✅ menu visible, interface |

The 0.1.0 tests of the engines, port-scan detection and AI assistant remain valid: the system
installed in the ISO is the same.

## Not yet verified
- Real hardware and a physical USB stick (virtual machines only).
- PCs that have disabled Microsoft's third-party certificates ("Microsoft UEFI CA") in the
  firmware: there you need to enable them or disable Secure Boot.
