# CyberDistro Sentinel (Q3_K_M)

A CyberDistro edition dedicated to **passive monitoring of the network** the PC
is connected to, with an AI assistant that runs **locally**. It starts from a
USB stick without installing anything. It is a separate build profile
(`editions/sentinel/`): the PC Edition (`build/`) and its releases are not
touched.

> **Language note:** the Sentinel interface is currently in Italian. In this
> document, buttons and screen names are given in English, followed by the
> original Italian label in parentheses (e.g. **"AI Activity"** («Attività
> AI»)) so you can find them on screen.

Feasibility studies: [v1](https://claude.ai/artifact/QLPXQ7jdxpCWkW1VwTiFN9) ·
[v2 — decisions applied here](https://claude.ai/artifact/FzvjQ5WrDVaWmTgEbaSvHw).

## Two versions: Kiosk and Lite

Sentinel comes in two versions. The monitoring system, the AI assistant and
the Security Center are **identical**; only what you see after booting
changes.

| | **Sentinel Kiosk** | **Sentinel Lite** |
| --- | --- | --- |
| At startup | only the Security Center, full screen | LXQt desktop with the Security Center open |
| Desktop | none (labwc kiosk session, Wayland) | LXQt on Xorg, xfwm4 window manager, in Italian |
| Extra applications | none | PCManFM-Qt file manager, QTerminal terminal, FeatherPad editor, Firefox ESR, network from the panel (nm-tray) |
| Choose it if… | you only want to know whether your network is safe, with no distractions | you also want to browse, save reports wherever you like, use the terminal |
| Release (tag) | `sentinel-v*` | `sentinel-lite-v*` |
| File | `CyberDistro-Sentinel-Kiosk-Q3_K_M-x86_64.iso` (up to 0.1.1: `CyberDistro-Sentinel-Q3_K_M-x86_64.iso`) | `CyberDistro-Sentinel-Lite-Q3_K_M-x86_64.iso` |
| Size limit | < 2,000,000,000 bytes | < 2 GiB (GitHub per-file limit) |

Build: `./build.sh --flavour kiosk` (default) or `./build.sh --flavour lite`.
The Lite version is the common profile plus the
`editions/sentinel/flavours/lite/` folder (desktop packages, LXQt
configuration, automatic login with `startx`).

### Sentinel Lite 0.4.0-alpha — the whole network

Adds tools **2a/2b/2c** to see and check the whole network (device inventory,
timed inspection, Wi-Fi/DNS check) and the **"Automatic protection"**
autonomy level (see "Seeing and checking the whole network (0.4)"). The build
was verified in a virtual machine, booted from a USB stick to the desktop, by
testing all three tools by hand with a real attack: inventory of the /24 (ARP
requests to every address), automatic protection pinning the router to its
real hardware address, traffic inspection started and then stopped with the
network restored (IP forwarding back to zero), and the Wi-Fi/DNS check
reporting a healthy DNS. 76 automated tests passed. ISO published in the
[`sentinel-lite-v0.4.0-alpha`](https://github.com/sciarmatissimo/cyberdistro/releases/tag/sentinel-lite-v0.4.0-alpha)
release (2,055,956,480 bytes, SHA-256
`17777869e3ac5c8de4f4b827b3fd167de5830647ccbf79075cfdbaf0f757485d`, built by
GitHub Actions): downloaded, checksum verified, booted with Secure Boot to the
desktop (GREEN status, monitoring active) and re-tested in the lab on the
published ISO — inventory of the /24 (`sent=253`) and the Wi-Fi/DNS check
showing its result. Details and evidence:
[`release/sentinel-lite-verification-0.4.0-alpha.md`](../../release/sentinel-lite-verification-0.4.0-alpha.md).

| AI Activity (my network) | Inspection: consent | Automatic protection |
| --- | --- | --- |
| ![AI Activity](screenshots/lite04-attivita-ai.png) | ![Consent](screenshots/lite04-ispezione-consenso.png) | ![Auto](screenshots/lite04-protezione-automatica.png) |

### Sentinel Lite 0.3.0-alpha — the agent

Published in the
[`sentinel-lite-v0.3.0-alpha`](https://github.com/sciarmatissimo/cyberdistro/releases/tag/sentinel-lite-v0.3.0-alpha)
release (2,056,103,936 bytes, SHA-256
`6965cc9cd4340fff927838199a7250c8e3ac7235ac29da147c46daca39666c88`, built by
GitHub Actions): downloaded, checksum verified, booted with Secure Boot to the
desktop and re-tested in the lab (approved block, router pinned, "Stop the
agent" undoing everything).

Adds the **protection agent** and the **"AI Activity"** («Attività AI») tab
(see below). Tested in a virtual machine with real attacks from another
device. Details:
[`release/sentinel-lite-verification-0.3.0-alpha.md`](../../release/sentinel-lite-verification-0.3.0-alpha.md).

| Approved block | Router pinned against ARP spoofing | Agent stopped: everything undone |
| --- | --- | --- |
| ![Block](screenshots/lite03-agente-blocco.png) | ![Router](screenshots/lite03-agente-router.png) | ![Stopped](screenshots/lite03-agente-fermo.png) |

### Sentinel Lite 0.2.0-alpha

Published in the
[`sentinel-lite-v0.2.0-alpha`](https://github.com/sciarmatissimo/cyberdistro/releases/tag/sentinel-lite-v0.2.0-alpha)
release (2,056,069,120 bytes, SHA-256
`813c83c63b99510ee4733873c2fa9e437867d2e52da931a3b8968ac09e23b948`, built by
GitHub Actions): downloaded, checksum verified, booted with Secure Boot to the
desktop and re-tested with an Nmap scan (your own scan → green; unrequested
scan → yellow).

It tells scans you started apart from attacks, knows which devices are the
router and this PC, explains the open ports found by device examinations and
gives an action plan. Details and evidence:
[`release/sentinel-lite-verification-0.2.0-alpha.md`](../../release/sentinel-lite-verification-0.2.0-alpha.md).

| Scan started by you | Action plan | Examining a device |
| --- | --- | --- |
| ![Scan](screenshots/lite02-scansione-tua.png) | ![Plan](screenshots/lite02-assistente-piano.png) | ![Network](screenshots/lite02-rete-esame.png) |

### Sentinel Lite 0.1.0-alpha

ISO published in the
[`sentinel-lite-v0.1.0-alpha`](https://github.com/sciarmatissimo/cyberdistro/releases/tag/sentinel-lite-v0.1.0-alpha)
release (2,056,024,064 bytes, SHA-256
`304444f243c636bc0a4d98d51b9bdece6d6fe3fc2cc0d9dd10d0b9dfbb936002`, built by
GitHub Actions): downloaded, checksum verified and booted in QEMU with Secure
Boot to the desktop. The local build (2,055,823,360 bytes) was verified in a
virtual machine as a USB stick in UEFI with Secure Boot, UEFI and BIOS: LXQt
desktop, Security Center with GREEN status, menu, Firefox, file manager and
terminal all working; ~1.46 GB of RAM used with the Security Center, Firefox
and a terminal open. Details:
[`release/sentinel-lite-verification-0.1.0-alpha.md`](../../release/sentinel-lite-verification-0.1.0-alpha.md).
**Not yet tested on real hardware.**

| Desktop (UEFI, Secure Boot) | Menu | Firefox and terminal |
| --- | --- | --- |
| ![Desktop](screenshots/lite-desktop-uefi-sb.png) | ![Menu](screenshots/lite-menu.png) | ![Apps](screenshots/lite-firefox-terminal.png) |

## Status of release 0.1.0-alpha (Kiosk)

Verified in a virtual machine (BIOS and UEFI): boots to the interface, engines
running, GREEN status at rest, a real port scan detected with RED status,
~1.05 GB of total RAM used. The ISO's AI assistant works on a real CPU (25–48 s
per explanation on 2 cores). **Not yet tested on real hardware.**

ISO published in the
[`sentinel-v0.1.0-alpha`](https://github.com/sciarmatissimo/cyberdistro/releases/tag/sentinel-v0.1.0-alpha)
release (1,890,187,264 bytes, SHA-256
`51368bba0ca8b010097799fdf366e1f88fb29e1c202fd044b68d192bfab41b77`, built by
GitHub Actions): downloaded and re-tested in QEMU (BIOS) on 3 November 2026 —
boots to the interface, GREEN status at rest, a port scan from the host
detected with RED status. Details:
[`release/sentinel-verification-0.1.0-alpha.md`](../../release/sentinel-verification-0.1.0-alpha.md).

| Home in a VM (UEFI) | Port scan detected in a VM (BIOS) |
| --- | --- |
| ![Home](screenshots/vm-uefi-home-verde.png) | ![Port scan](screenshots/vm-bios-portscan-rilevato.png) |

Requirements: x86-64 PC with SSSE3 (Intel Core 2 / AMD Bulldozer or later),
4 GB of RAM for monitoring, 8 GB recommended for the AI assistant, a 4 GB USB
stick.

## The protection agent (0.3)

A separate service (`sentinel-agent`, user `sentinel`, unprivileged) follows
the alerts and applies hand-written *playbooks*. The AI model does not make
the decisions: it is only used to explain a proposal (**"Explain it to me
(AI)"** button, «Spiegamelo (AI)», with the verifier).

| Alert | What the agent proposes |
| --- | --- |
| Scan, login attempts, lateral movement, Suricata signature from another device | block that address **on this PC** for 24 hours; for high severity, also save 60 s of traffic as evidence |
| Someone is impersonating the router (ARP spoofing) | pin the router's real hardware address (the first one seen) on this PC |
| Beaconing or exfiltration **from this PC** | block the external server and save the evidence |
| New device | Nmap examination, **only** if you have declared "this is my network" |
| Every medium- or high-severity alert | automatic context collection from the Zeek logs (connections, ports, DNS lookups): it is passive |

- **Levels**: **"Ask"** («Chiede»; default: no action without **"Approve"**
  «Approva»), **"Observe"** («Osserva»; advice only) and, since 0.4,
  **"Automatic protection"** («Protezione automatica»; performs local,
  reversible actions by itself; examinations and inspections still need
  approval).
- **Fixed rules**: never against this PC, the router or the DNS servers (also
  enforced by `sentinel-action`); the router and local addresses are read from
  the kernel; blocks expire; every action can be undone; at most 12 proposals
  per hour; a rejection lasts 24 hours.
- **"Stop the agent"** («Ferma l'agente») rejects the proposals and undoes
  blocks and the pinned router.
- Approved actions go through `pkexec sentinel-action` (`block`, `unblock`,
  `pin-gateway`, `unpin-gateway`, `capture`); evidence goes to
  `/var/lib/sentinel/evidence`.
- It doesn't touch the router or other devices: it protects **this PC**.

## Seeing and checking the whole network (0.4)

Up to 0.3, Sentinel only saw the traffic reaching this PC. 0.4 adds three
**optional** tools designed for non-experts, all in the **"AI Activity"**
(«Attività AI») tab. They stay off until you turn them on, and the tools that
look at the whole network first ask you to confirm that the network is yours.

- **Full network map (2a — inventory).** With **"This is my network"**
  («Questa è la mia rete») and **"Full network map"** («Mappa completa»)
  enabled, every few minutes the sensor sends an ARP request to every address
  in your subnet and notes who answers: this way the agent also finds devices
  that never talk to this PC (cameras, printers, home automation) and can
  propose examining them with Nmap. The inventory uses the same network socket
  already used by the passive sensor (a single service with network
  privileges); the agent and the interface remain unprivileged. No scanning of
  huge networks: if the netmask is too wide, the inventory refuses to run.

- **Inspect the network traffic (2b — timed inspection).** For the number of
  minutes you choose (1–10), this PC routes the other devices' traffic through
  itself **while continuing to forward it** (the network isn't interrupted),
  so Suricata and Zeek can see *who talks to whom*, how much, and which sites
  are looked up — encrypted content (HTTPS) stays unreadable. Before starting,
  a window explains what it does, reminds you that it must be used **only on
  your own network and with the consent of the people using it** (in Italy,
  articles 617 et seq. of the Criminal Code; check the laws of your country)
  and asks you to tick a confirmation box. The inspection **stops by itself**
  when the time runs out and puts the network back in order; a triple safety
  stop (time limit, internal clock, stop signal) and the healing of ARP caches
  are guaranteed by the `sentinel-inspect` program, which never touches this
  PC, the router or the DNS servers and only works on private subnets. At the
  end it shows a summary per device.

- **Check this network — Wi-Fi and DNS (2c).** An instant check that flags an
  open Wi-Fi network or one with weak encryption (WEP/WPA1), two networks with
  the same name but different security (a possible "evil twin"), and a DNS
  server that returns an address for a non-existent name (possible hijacking).
  Everything in plain words, with an OK/Warning/Danger level.

- **Automatic protection ("auto" autonomy level).** Besides "Ask" (default)
  and "Observe", the agent can carry out local, reversible defense actions
  **by itself** — blocking an address on this PC, collecting evidence,
  pinning the router — while examinations and inspections always need
  approval. Automatic execution happens in the user's session via `pkexec` (a
  dedicated polkit action, fixed paths only): the agent's system service
  **never** gets passwordless sudo.

These functions look at or act on the whole network **only when you ask them
to**; the defense actions still only touch this PC. Tested in a virtual
machine with real attacks: inventory of the /24, automatic protection pinning
the router, inspection started and stopped with the network restored,
Wi-Fi/DNS check. Details:
[`release/sentinel-lite-verification-0.4.0-alpha.md`](../../release/sentinel-lite-verification-0.4.0-alpha.md).

## The assistant (0.2)

The security "reasoning" is deterministic, so an answer is always correct with
respect to the evidence; the AI model (2 billion parameters) is used for
rephrasing and for free-form questions, always with the verifier.

- **Examine this device** («Esamina questo dispositivo»; Nmap, 100 common
  ports, `-Pn`): the result is explained port by port (what it is,
  high/medium/low risk, what to do: e.g. Telnet, RDP, SMB, VNC, RTSP cameras)
  and stays in the device's card.
- Instant answers to: questions about an address ("who is 192.168.1.20?"),
  "how many computers/phones/…", "what did my examinations find", "is someone
  attacking me?" (your own scans don't count).
- **Action plan** ("What should I do now?", "should I be worried?", "how do I
  protect the network?"): urgent alerts first, then risky ports found by the
  examinations, new devices, devices not yet examined, and good practices for
  the router.
- Free-form questions: the model receives the network picture (this PC, the
  router, devices with type and manufacturer, alerts with "what to do",
  completed examinations with the ports explained), never the names announced
  by the devices. If the verifier discards an answer, the reason appears below
  the chat.
- The devices' operating system (Windows, Android…) is not guessed: the
  assistant says so.

## Architecture

| Layer | Components | Where in the repository |
| --- | --- | --- |
| 1. Detection | Suricata 7 + a reduced ET Open ruleset; Zeek 9.0 core (JSON logs); passive ARP/DHCP/mDNS/NDP sensor | `editions/sentinel/rules/`, `sentinel/src/cyberdistro_sentinel/sensor.py`, `sentinel-engines` |
| 2. Correlation | Normalization, deterministic rules, SQLite database, 4-color status | `events.py`, `rules.py`, `store.py`, `status.py`, `daemon.py` |
| 3. Assistant | Hand-written it/en cards; Qwen3.5-2B Q3_K_M with llama.cpp; verifier | `templates.py`, `assistant.py` |
| Interface | Sentinel Security Center (PySide6): labwc kiosk session (Kiosk) or a window on the LXQt desktop (Lite) | `gui/app.py`, `editions/sentinel/config/`, `editions/sentinel/flavours/lite/` |

Layer 3 safety rules: the model never receives strings that came from the
network (DNS names, device names, user agents); it only rewrites layer-2
facts; color and urgency never come from the model; an answer containing
numbers, addresses, "already done" actions or security judgments not present
in the facts is discarded, and the user sees the hand-written card instead.

## Correlation rules (layer 2)

| Rule | Condition | Confidence |
| --- | --- | --- |
| port_scan | ≥ 25 different ports on one host, with no answer, within 60 s | confirmed |
| host_sweep | ≥ 20 hosts on the same port within 60 s | confirmed |
| brute_force | ≥ 10 answered connections to a login service within 120 s | confirmed |
| arp_spoof | an IP already bound to one network card answers from another (gateway: high) | confirmed (gateway) / suspected |
| suricata_alert | Suricata signature (severity 1 high, 2 medium, 3 low) | confirmed |
| dns_nxdomain_burst | ≥ 25 non-existent domains from one host within 5 min | suspected |
| dns_tunnel | ≥ 20 queries with labels ≥ 40 characters, or TXT queries, to the same domain within 5 min | suspected |
| beaconing | ≥ 6 connections to the same external host at a regular interval (CV ≤ 0.15, ≥ 10 s) | suspected |
| exfiltration | ≥ 200 MB to one external host within 10 min | suspected |
| lateral_movement | one internal host towards ≥ 5 internal hosts on administration ports within 10 min | suspected |
| new_device | device that appeared after the first 2 minutes ("found by your scan" if it answered an examination started by the user) | informational |
| own_scan (0.2) | **this PC** is scanning: started from the Security Center → informational; not started by Sentinel → suspected (a program on the PC is exploring the network) | confirmed |

Since 0.2, every incident knows whether its source or destination is **this
PC** or **the router**: the cards say so ("between the router (192.168.1.1)
and this PC (192.168.1.35)") and the advice adapts (the router must never be
blocked). Suricata signatures in the *Not Suspicious Traffic*, *Unknown
Traffic* and *Generic Protocol Command Decode* categories are recorded as
information, not alerts. Scans started by the user (Examine device / Examine
the network) are recorded with a start and an end: the traffic they generate
towards their target doesn't become an alert, while an attack from another
device at the same moment is still an alert. NTP, DNS, SSDP and mDNS are
excluded from beaconing.

Status: **red** with at least one confirmed high-severity event in the last
hour; **yellow** with medium- or high-severity events; **green** otherwise
(not a guarantee); **grey** if the network is missing or an engine is not
running.

## Known limitations (alpha)

- At rest, it only sees the traffic reaching this PC: on a switched network it
  doesn't see traffic between other devices. Since 0.4, on **your** network
  and with your consent, you can turn on the inventory (to list every device)
  and the timed inspection (to see *who talks to whom*); both are off by
  default.
- Encrypted traffic is analyzed through its metadata only.
- The thresholds have only been tuned on synthetic traffic: they must be
  validated on real networks (false positives).
- On 2 cores the assistant takes 20–60 seconds per answer and needs at least
  2.6 GB of free RAM (measured: the model server uses 2.0–2.3 GB); on PCs with
  4 GB it stays off. With a 2B model, complex free-form questions may be
  discarded by the verifier: the common cases have deterministic answers.
- Encrypted persistence: the script is present
  (`sudo cyberdistro-make-persistence`) but has not yet been tested on a real
  USB stick in this edition.
- Up to 0.1.0 the UEFI loader was not signed: with Secure Boot enabled the PC
  didn't recognize the USB stick. Since 0.1.1 it is signed (Debian's shim +
  GRUB). Instructions for writing the USB stick are in the release notes.

## Build

```bash
docker run --rm --privileged -v "$PWD":/work -w /work/editions/sentinel debian:trixie bash -c '
  apt-get update && apt-get install -y --no-install-recommends live-build debootstrap xorriso \
    squashfs-tools mtools dosfstools grub-pc-bin grub-efi-amd64-bin python3 wget gnupg \
    ca-certificates cmake g++ git make binutils xz-utils && ./build.sh --flavour kiosk'   # or --flavour lite
```

The build verifies: the fingerprint of Zeek's OBS key, the SHA-256 of the
model (pinned Hugging Face revision), the pinned llama.cpp commit, that the
Suricata rules load (`suricata -T`), and it fails if the ISO is not below the
version's limit (Kiosk 2,000,000,000 bytes, Lite 2 GiB). On GitHub Actions:
the **Build Sentinel ISO** workflow (manual only, choosing `kiosk` or `lite`).

## Tests

```bash
cd sentinel
PYTHONPATH=src python3 -m unittest discover -s tests -v          # correlation, verifier, sensor
QT_QPA_PLATFORM=offscreen PYTHONPATH=src python3 tests/gui_smoke.py shots/
```

The fixtures in `sentinel/tests/fixtures/` are the real outputs of Suricata,
Zeek and the sensor on the synthetic pcap generated by
`tests/make_synthetic_pcap.py` (six attack scenarios plus normal traffic).
