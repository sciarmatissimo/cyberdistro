# License inventory (human-readable summary)

> Authoritative and complete source: `sbom/cyberdistro.cdx.json`. This table
> summarizes the known licenses of the main components. **Versions** are fixed
> at build time by the package manager (apt/dpkg); they are not made up here.

| Component | Category | License (known) | Redistributable in the ISO |
|---|---|---|---|
| cyberdistro-security-center | first-party | GPL-3.0-or-later | yes |
| nmap | network | NPSL | yes |
| wireshark / tshark | network | GPL-2.0-or-later | yes |
| tcpdump | network | BSD-3-Clause | yes |
| zeek | network | BSD-3-Clause | yes |
| OWASP ZAP (zaproxy) | web | Apache-2.0 | yes |
| nikto | web | GPL-2.0-only | yes |
| **Burp Suite Community** | web | Proprietary (PortSwigger) | **no → guided optional install** |
| The Sleuth Kit | forensics | GPL-2.0-or-later / CPL-1.0 | yes |
| Autopsy | forensics | Apache-2.0 | yes |
| Volatility 3 | forensics | VSL (custom) | yes (via pip, pinned) |
| YARA | forensics/RE | BSD-3-Clause | yes |
| Ghidra | reversing | Apache-2.0 | yes |
| radare2 / rizin / Cutter | reversing | LGPL-3.0 | yes |
| GDB | reversing | GPL-3.0-or-later | yes |
| binwalk | reversing | MIT | yes |
| John the Ripper | crypto | GPL-2.0-or-later | yes |
| hashcat | crypto | MIT | yes |
| OpenSSL | crypto | Apache-2.0 | yes |
| aircrack-ng | wireless | GPL-2.0-or-later | yes |
| Tor / torsocks | privacy | BSD-3-Clause / GPL-2.0 | yes |
| **Tor Browser** | privacy | MPL-2.0 / Tor Project | yes (official, unmodified build) |
| KDE Plasma | desktop | GPL-2.0-or-later / LGPL | yes |

**Detect It Easy** and other tools that were evaluated but not yet included are
listed in `docs/maintainer/tool-decisions.md`, together with the reasoning
(license/packaging).
