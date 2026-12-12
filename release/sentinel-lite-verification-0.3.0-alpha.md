> The Sentinel interface is currently in Italian: button names are translated here, with the
> original Italian label in parentheses where useful.

## What's new: the protection agent (phase 1)

- **Sentinel agent** (`sentinel-agent` service, unprivileged): it follows the alerts and prepares
  defense actions using hand-written rules. The AI model doesn't decide or execute anything: it
  explains the proposals, with the verifier.
- **"AI Activity" tab** («Attività AI») in the Security Center:
  - **To approve**: each proposal with the reason, what happens if you approve and the collected
    context, with the buttons Approve («Approva»), Reject («Rifiuta») and Explain it to me (AI)
    («Spiegamelo (AI)»);
  - **Active actions**: for example blocks with the remaining time and an Undo action button;
  - **History** of everything the agent noticed and did;
  - autonomy level, **"Stop the agent"** («Ferma l'agente») and a counter in the sidebar and on
    the Home page.
- **Levels**: **Ask** («Chiede», default) and **Observe** («Osserva»).
- **Actions**:
  - blocking an attacker on this PC for 24 hours;
  - pinning the router against ARP spoofing;
  - saving 60 seconds of traffic as evidence;
  - Nmap examination of new devices, only on a network you've declared as yours;
  - context collected automatically from the logs.
- **Safety**:
  - never against this PC, the router or the DNS servers;
  - expiry times, undo, at most 12 proposals per hour;
  - "Stop the agent" undoes everything.
- The Security Center's confirmation questions have buttons in Italian («Sì» = Yes / «No»).

## Verification (8 November 2026)

Lab: ISO booted in QEMU on a virtual network with a router (DHCP/DNS) and an **attacker with its
own network card**. The clicks were made in the real Security Center, in the LXQt session, so the
actions went through `pkexec`.

| Test | Result |
| --- | --- |
| 300-port scan from the attacker | RED alert; the agent collects the context and proposes a **24 h block** and **evidence** |
| Clicking "Approve" on the block | `nftables` rule active (expires after 24 h); this PC's ports show as *filtered* to the attacker |
| ARP spoofing of the router (fake replies from another card) | RED alert; proposal to **pin the router** to the real card |
| Clicking "Approve" on pinning the router | `PERMANENT` ARP entry on the real card; a new spoofing attempt no longer changes it |
| Clicking "Approve" on the evidence | 10 KB pcap file in `/var/lib/sentinel/evidence` |
| "Stop the agent" → "Yes" | proposals rejected, block removed (port reachable again), router learned normally again |

Automated tests: 58 tests, 16 of them on the agent (playbooks, protected addresses, levels,
duplicates, hourly limit, execution, undo, expiry, no network names passed to the model).

Defect found in the lab and fixed: if the router's network card also had another address, the
agent could mistake it for the router. The router and this PC's addresses are now read from the
kernel.

Published ISO (GitHub Actions, 2,056,103,936 bytes): downloaded from the release, SHA-256
verified, booted as a USB stick with Secure Boot to the desktop and re-tested in the lab:
approved block (port *filtered*), router pinned (`PERMANENT`, resists a new spoofing attempt),
"Stop the agent" → "Yes" (block and pinned router undone, port reachable again).

## Not yet verified
- Real hardware (the lab is virtual).
- "Explain it to me (AI)" in the lab (the virtual machine didn't have enough free RAM for the model).
- An Nmap examination proposed by the agent on a network declared as your own (covered by the
  automated tests).
