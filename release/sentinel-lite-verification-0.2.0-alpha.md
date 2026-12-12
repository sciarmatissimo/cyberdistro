## What changes compared to Lite 0.1.0

This version comes from a real-world test on a Dell laptop: when using **"Examine this device
(Nmap)"** («Esamina questo dispositivo (Nmap)»), the Security Center reported *"Someone is probing
the ports"*, *"suspicious traffic"* between the router and the PC (an informational DNS signature)
and many *"New device"* events, and proposed blocking the router.

- **Your own scans are no longer attacks.** Examinations started from the Security Center are
  recorded; the traffic they generate towards their target becomes **"Scan started by you"**
  (informational). If instead this PC is scanning without you having asked for it from Sentinel,
  **"This PC is examining the network, but you didn't ask for it from Sentinel"** appears (yellow
  status): it may be an unwanted program. An attack from another device at the same moment is
  still an alert.
- **Sentinel knows who's who**: the cards say "the router (…)" and "this PC (…)", the advice adapts,
  and the **"Block"** button is disabled for the router, for this PC and for informational events.
- **Informational** Suricata signatures (*Not Suspicious Traffic* etc.) are recorded, no longer
  alerts.
- **Devices found by your scan** are labeled as such and grouped in one row.
- **Examination explained port by port**: what the service is, high/medium/low risk, what to do
  (Telnet, FTP, RDP, VNC, SMB, RTSP cameras, databases…). The result stays in the device's card.
  The examination uses `-Pn`, so devices that ignore ping don't show up as "off".
- **A more useful assistant**:
  - instant answers about an address ("who is 192.168.1.20?"), about counts by type and about the
    examinations performed;
  - an ordered **action plan** ("What should I do now?", "should I be worried?", "how do I protect
    the network?"): alerts, risky ports, new or unexamined devices, good practices for the router;
  - for free-form questions the AI model receives the full network picture (roles, devices,
    alerts, examinations and port risks), with stricter rules, and if an answer is discarded you
    can see why.
- **Fixed**: the database was readable but not writable by the Security Center, so **"Mark as
  handled"** and the history of actions (blocks) were not saved.

## Verification (8 November 2026)

ISO booted in QEMU as a USB stick, Italian session, real Suricata/Zeek/sensor:

| Test | Result |
| --- | --- |
| Examining a device the way the Security Center does it (recording + `nmap -Pn -sT -F`) | ✅ a single "Scan started by you" event, **green** status |
| Scan of 300 ports from the same PC, not started by Sentinel | ✅ "This PC is examining the network, but you didn't ask for it from Sentinel", **yellow** status |
| "Is someone trying to attack my network?" | ✅ points to the unrequested scan with origin "this PC" |
| "What should I do now?" | ✅ ordered action plan |
| Database writable by the `analyst` user | ✅ `sentinel.db` 0660 |

Automated tests: 42 tests (correlation, verifier, new rules, port knowledge, action plan).
The Qwen3.5-2B model was tested on the new network picture: correct answers to simple questions,
but on complex questions it can misattribute events; this is why the common cases have
deterministic answers and the verifier stays active. Model server measured at 2.0–2.3 GB.

Published ISO (GitHub Actions, 2,056,069,120 bytes): downloaded from the release, SHA-256
verified, booted as a USB stick in UEFI with Secure Boot to the desktop (GREEN status) and
re-tested with the same two scans: same results.

## Not yet verified
- Real hardware with this version (Lite 0.1.0 boots on the Dell).
- A genuinely risky port (e.g. Telnet) on a real device: the explanation is covered by the tests.
