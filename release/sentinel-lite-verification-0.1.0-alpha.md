## What's added compared to Sentinel Kiosk 0.1.1

The same system as Kiosk 0.1.1 (engines, rules, model, Security Center), plus:

- **LXQt** desktop on Xorg with the **xfwm4** window manager, automatic login (greetd + `startx`);
- bottom bar with menu, quick launch (Security Center, file manager, terminal, Firefox),
  open windows, network connections (nm-tray), USB sticks, clock;
- **PCManFM-Qt** (files), **QTerminal** (terminal), **FeatherPad** (text), **Firefox ESR** in Italian;
- Italian keyboard in X too (`/etc/X11/xorg.conf.d/00-keyboard.conf`);
- the Security Center opens at boot as a normal window (not full screen) and can be reopened
  from the shield icon in the bar;
- the Security Center's Wi‑Fi window was redone: normal size, buttons in Italian
  ("Connetti" = Connect, "Annulla" = Cancel), password field only for protected networks, no emoji.

Space: +135 MB of `.deb` packages (of which ~70 MB is Firefox), ISO of about 2,056 MB,
~91 MB below GitHub's 2 GiB per-file limit.

## Verification (7 November 2026)

ISO booted **as a USB stick** (`usb-storage` in QEMU, 4 GB of RAM, 2 cores):

| Mode | Result |
| --- | --- |
| UEFI with Secure Boot (Microsoft keys) | ✅ GRUB menu, LXQt desktop, Security Center with GREEN status |
| UEFI without Secure Boot | ✅ same as above |
| Legacy BIOS | ✅ same as above |

- `sentinel-engines`, `sentinel-sensor`, `sentinel-core` services running; GREEN status at rest.
- Start menu (Alt+F1) and launcher (Alt+F2) working and in Italian; Firefox, the file manager and
  the terminal open.
- RAM used with the Security Center, Firefox and a terminal open: ~1.46 GB out of 4 GB.
- Defects found and fixed during testing: black screen (live-config started a second graphical
  session on tty1, conflicting with greetd's); empty Start menu icon (Qt's SVG plugin was
  missing).

Published ISO (built by GitHub Actions, 2,056,024,064 bytes): downloaded from the release,
SHA-256 verified, booted as a USB stick in UEFI with Secure Boot to the LXQt desktop with the
Security Center and GREEN status.

## Not yet verified
- Real hardware and a physical USB stick (virtual machines only). Kiosk 0.1.1 booted
  successfully on a Dell laptop, with working Wi‑Fi.
- Browsing with Firefox: it opens and shows its internal pages; web pages were not tested
  because the test VM's network goes through a proxy that intercepts HTTPS.
- Recent NVIDIA graphics cards: Xorg uses the generic `modesetting` driver (no proprietary driver).
