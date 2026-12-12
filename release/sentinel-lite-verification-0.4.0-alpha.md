> The Sentinel interface is currently in Italian: button and window names are translated here,
> with the original Italian label in parentheses where useful.

## What's new: seeing and checking the whole network (phase 2)

Three optional tools in the **"AI Activity"** tab («Attività AI»), off by default, plus a new
autonomy level. The tools that look at the whole network first ask you to confirm that the
network is yours.

- **2a — Full network map (inventory).** With **"This is my network"** («Questa è la mia rete»)
  and **"Full network map"** («Mappa completa») enabled, every few minutes the sensor sends an ARP
  request to every address in the subnet and notes who answers, so the agent also finds devices
  that never talk to this PC and can propose examining them with Nmap. It uses the same network
  socket as the passive sensor (a single service with network privileges); it refuses to run on
  subnets that are too large.
- **2b — Inspect the network traffic (timed inspection).** For 1–10 minutes this PC routes the
  other devices' traffic through itself **while continuing to forward it** (the network isn't
  interrupted), so Suricata and Zeek can see *who talks to whom*; encrypted content stays
  unreadable. A warning window with a legal reminder (in Italy, articles 617 et seq. of the
  Criminal Code) and a mandatory consent checkbox. It stops by itself when the time runs out
  (triple safety stop), restores the network and heals the ARP caches; `sentinel-inspect` never
  touches this PC, the router or the DNS servers and only works on private subnets. At the end it
  shows a summary per device.
- **2c — Check this network (Wi-Fi and DNS).** Flags open or weak Wi-Fi (WEP/WPA1), networks with
  the same name but different security (a possible "evil twin") and a DNS server that answers for
  a non-existent name (possible hijacking), with an OK/Warning/Danger level.
- **Automatic protection ("auto" level).** Performs local, reversible actions by itself (block on
  this PC, evidence, pinned router); examinations and inspections still need approval. Automatic
  execution happens in the user's session via `pkexec` (a dedicated polkit action, fixed paths):
  the agent's system service never gets passwordless sudo.

## Lab verification (8 November 2026)

Lab: the Lite ISO booted in QEMU as a USB stick on a virtual network with a router (DHCP/DNS at
192.168.77.254). The clicks were made in the real Security Center, in the LXQt session, so the
actions went through `pkexec`/`sudo`. The virtual PC got the address 192.168.77.111.

| Test | Result |
| --- | --- |
| **2a** Inventory enabled (/24) | the sensor logs `{"kind":"census","sent":253}`: one ARP request to every usable address in the subnet |
| **2b** "Inspect the traffic" → consent window | warning with legal reminder and mandatory checkbox; "Start inspection" disabled until you confirm |
| **2b** Starting the inspection (whole network) | state `running`, IP forwarding set to 1, banner "Traffic inspection in progress … 2:59 left" |
| **2b** "Stop inspection" | state `idle`, IP forwarding back to 0, worker state file removed, no leftover processes; router reachable again, DNS working, default route intact (network restored) |
| **2b** Summary at the end of the inspection | "Traffic inspection — results" window (little traffic on the test network) |
| **2c** "Check this network (Wi-Fi and DNS)" | "Network check" window: "[OK] The network's DNS answers correctly — a non-existent name is reported as such" (no Wi-Fi: wired PC) |
| **2c auto** Router-pinning proposal at the "Automatic protection" level | the agent pins the router **by itself**: `PERMANENT` ARP entry on the router's real card; the proposal becomes ACTIVE |

Automated tests: **76 tests** (including the new `test_network_tools.py` — ARP frames,
inventory, port-mirror detection, Wi-Fi/DNS checks, per-device summary — and `test_gui_job.py` on
reliable callback delivery). Offscreen GUI test passed.

Defect found in the lab and fixed: the Wi-Fi/DNS check (2c) stayed stuck on "Check in
progress…". Cause: the object carrying the result of a background job was destroyed as soon as
the job finished and, if the signal hadn't yet been delivered to the interface, the callback was
lost — a latent defect in **all** asynchronous actions (block, inspection, network check,
"Explain it to me"). Fixed by keeping every job alive until its callback has run (`gui/app.py`,
guarded by `test_gui_job.py`). After the fix, in the lab the Wi-Fi/DNS check shows its result and
the button becomes active again; inspection and automatic protection run normally.

## Published ISO

Built by GitHub Actions in the `sentinel-lite-v0.4.0-alpha` release (pre-release):
`CyberDistro-Sentinel-Lite-Q3_K_M-x86_64.iso`, **2,055,956,480 bytes** (below the 2 GiB limit),
SHA-256 **`17777869e3ac5c8de4f4b827b3fd167de5830647ccbf79075cfdbaf0f757485d`**.

Re-test on the published ISO: downloaded from the release, **checksum verified**
(`sha256sum -c` → OK); booted in QEMU as a USB stick with **OVMF Secure Boot** (Microsoft-signed
shim + Debian-signed GRUB): correct graphical GRUB menu and boot **to the desktop** with the
Security Center in GREEN status and monitoring active; re-tested on the published ISO: the
**Wi-Fi/DNS check** ("[OK] The network's DNS answers correctly" window) and the **inventory** of
the /24 (`{"kind":"census","sent":253}`).

## Not yet verified
- Real hardware (the lab is virtual).
- "Explain it to me (AI)" in the lab (the virtual machine didn't have enough free RAM for the model).
- Inspection with several real devices at the same time (in the lab, test traffic was sparse).
