# Tool decisions (inclusion / exclusion)

Criteria: legitimacy for defensive/authorized use, redistributable license,
sustainable packaging, real value (not "number of tools"). Scans and intrusive
operations are always behind authorization gating.

| Tool | Decision | Rationale |
|---|---|---|
| Nmap, Wireshark, tcpdump, Zeek | included | Standard, licenses OK, wrapper/direct use |
| OWASP ZAP | included | Apache-2.0; guided web scanning |
| Burp Suite Community | **not included** → guided optional installation | Proprietary PortSwigger license: redistribution not guaranteed |
| The Sleuth Kit, Autopsy | included | Standard forensics, licenses OK |
| Volatility 3 | included via pip (pinned) | Debian packaging lags behind; the license allows it |
| YARA | included | Malware rules, BSD |
| Ghidra, radare2/rizin, GDB, binwalk | included | Static RE, licenses OK |
| Detect It Easy | evaluated, not yet included | Packaging/license to be checked case by case |
| John the Ripper, hashcat | included | **Authorized** credential audits; behind gating and warnings |
| aircrack-ng, reaver | included | Wireless; hardware capabilities detected at runtime, no promises |
| Tor + Tor Browser | included | Privacy is central; **official, unmodified** Tor Browser |
| Metasploit and exploitation frameworks | **not included by default in the alpha** | A cautious choice: the project's priority is assessment/forensics/privacy with responsible use; a separate evaluation with stronger gating comes before any inclusion |
| Purely offensive tools / pre-packaged payloads | excluded | Outside the "safe by default" scope; no automated attacks |

Note: excluding some frameworks by default is not a technical judgment but a
product choice for the alpha (responsibility, attack surface, user
expectations). Any future inclusion goes through a security review and
dedicated gating, consistent with section 11 of the project specification.
