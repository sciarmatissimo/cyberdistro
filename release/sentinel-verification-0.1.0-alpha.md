
## What was verified (2–3 November 2026)

The checks below were run on a local build of the **same commit and the same
configuration** (1,889,988,608 bytes, SHA-256 `006db05bb6ad163d8580e296e60993fa3ffa0e9ba0e56ea9ecc72ab3ae7ff2fb`).
The ISO attached to this release is rebuilt by GitHub Actions from the same source: it is not
byte-for-byte identical (build date and the daily version of the ET Open rules, recorded in
`sentinel-build-info.txt`), so its SHA-256 is the one given at the top of these notes.

| Check | Result | How |
| --- | --- | --- |
| Size below 2,000 MB | ✅ 1,889,988,608 bytes | Automatic check in the build |
| Legacy BIOS boot to the interface | ✅ | QEMU (SeaBIOS, `-cpu max`, 6 GB), about 10 minutes in software emulation |
| UEFI boot to the interface | ✅ | QEMU (OVMF, `-cpu max`, 4 GB) |
| Suricata, Zeek, sensor and sentinel-core running at boot | ✅ GREEN status, "monitoring active" | Same QEMU tests, `systemctl status` |
| Real port scan detected on the booted ISO | ✅ "Someone is probing the ports", confirmed, high severity, RED status | 30 connections from the host to the VM |
| Real RAM of the booted system | ✅ 1,049 MB used in total; Suricata + Zeek 596 MB; sentinel-core 14 MB; sensor 13 MB | `free -m`, `systemctl status` in the VM |
| AI assistant with the ISO's runtime and model | ✅ 25–48 s per explanation on 2 cores; 2 answers accepted and 1 discarded by the verifier out of 3 | The ISO's squashfs run in a chroot on a real CPU |
| Correlation on six synthetic attack scenarios | ✅ 7 rules out of 7 | 28 unit tests (`sentinel/tests`) |
| False positives on normal LAN traffic (IPv6, mDNS, DHCP, SSDP, NTP…) | ✅ 0 alerts after disabling SID 2030387 | `tests/make_benign_pcap.py` + Suricata |
| Interface: 7 sections with no errors | ✅ | Offscreen smoke test + VM |

## Problems found by testing and already fixed in this ISO
- ET rule 2030387 (Ripple20, CVE-2020-11899) fired on normal IPv6 multicast traffic and turned the
  status RED with no attack at all: disabled.
- On a virtual CPU without SSSE3 (QEMU `qemu64`) Suricata didn't start and the status stayed
  GREY. With a full CPU it works. Requirement: an x86-64 CPU with SSSE3 (Intel Core 2 or
  later, AMD Bulldozer or later).
- The boot menu used to wait forever: it now starts automatically after 5 seconds.

## Not yet verified
- **Real hardware** (virtual machines only), real Wi-Fi, a physical USB stick.
- AI assistant inside the VM: in software emulation it times out (480 s) and the interface
  correctly shows the hand-written card; on a real CPU it works (see table).
- Installing Tor and Tor Browser from the Privacy section (requires a real network): the commands
  are written but have not been run end-to-end.
- Encrypted persistence on this edition, nftables block actions on a booted system,
  exporting the report to a USB stick.
- Correlation thresholds on real networks (false positives beyond those above).

## Known limitations
- It only sees the traffic reaching this PC: on switched networks it doesn't see traffic between other devices.
- The assistant often repeats the card instead of simplifying it; when it adds facts that aren't
  in the evidence, the verifier discards the answer (about half of the answers in testing).
- The included firmware still contains small files for server network cards (e.g. Chelsio `cxgb4`)
  that are part of the `firmware-misc-nonfree` package; datacenter firmware packages are excluded.
- `firmware-ipw2x00` (Intel Wi-Fi from 2003) excluded: it requires interactive acceptance of a license.
