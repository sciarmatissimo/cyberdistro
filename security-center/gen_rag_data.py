#!/usr/bin/env python3
"""One-off generator for the RAG corpus and deterministic tables (English).

Run from security-center/: python3 gen_rag_data.py
Writes src/cyberdistro_sc/data/rag/corpus.jsonl and data/tables/*.json.
The corpus is small, curated and authoritative: it grounds the local assistant
so it explains CyberDistro and security concepts accurately instead of guessing.
"""
import json
import os
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
RAG = HERE / "src/cyberdistro_sc/data/rag"
TBL = HERE / "src/cyberdistro_sc/data/tables"
RAG.mkdir(parents=True, exist_ok=True)
TBL.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------- corpus
# Each chunk: id, title, tags (aid lexical recall), text (the grounded answer).
CORPUS = [
    ("start", "Getting started with CyberDistro",
     "start begin first steps where how use new beginner guide",
     "CyberDistro is a live security system you run from a USB stick; nothing is "
     "installed on the computer and, without persistence, nothing is kept after "
     "reboot. Open the Security Center and pick a task: 'Explore the network' to "
     "see who is connected, 'Network monitor' to watch traffic, 'Browse "
     "anonymously' for Tor, and 'Learn' for plain-language explanations. Every "
     "action is guided and explains itself before doing anything. Use the tools "
     "only on your own or authorized networks and systems."),
    ("modes", "Beginner, Professional and Expert modes",
     "mode beginner professional expert level switch change control",
     "The Security Center has three modes, switchable at the bottom left and "
     "reversible without losing work. Beginner gives guided, visual workflows "
     "with safe defaults and no commands. Professional shows the exact command "
     "before it runs and adds projects and reporting. Expert unlocks full, "
     "unmediated access to the underlying tools and the terminal."),
    ("explore", "Explore: who is on your network",
     "explore devices who connected scan discover map network inventory",
     "'Explore' shows the devices on your Wi-Fi or wired network and the "
     "Bluetooth devices nearby, each as an icon with its IP and hardware (MAC) "
     "address and, when known, its vendor. The scan is limited to your own "
     "network and only lists devices. Focus on anything you do not recognize: an "
     "unknown device is the first thing worth investigating."),
    ("monitor", "Network monitor and the transparent bridge",
     "monitor bridge transparent probe two cards nics traffic observe passive",
     "The Network Monitor turns a PC with two network cards into an invisible, "
     "in-line 'transparent bridge': placed between the router and the rest of the "
     "network, it has no IP address and lets all traffic pass while showing it to "
     "you. It is passive observation only and changes nothing. You see which "
     "devices talk and which sites they contact; it then opens Wireshark "
     "pre-filtered for a closer look."),
    ("https", "Why HTTPS contents are not readable",
     "https tls encrypt encrypted contents read see payload sni certificate",
     "Most traffic today is encrypted with HTTPS/TLS, so a passive monitor cannot "
     "read the contents of pages or messages. What you can see are addresses, the "
     "site names (from DNS lookups or the TLS SNI field) and metadata such as "
     "timing and volume. Reading contents would require active TLS interception "
     "and installing a certificate on every device, which CyberDistro does not do."),
    ("sni-dns", "Site names: DNS and SNI",
     "dns sni domain site name lookup resolve contacted background",
     "The 'sites contacted' are domain names that devices looked up via DNS or "
     "opened over HTTPS (the SNI field of the TLS handshake). A frequently "
     "contacted domain does not necessarily mean a person is visiting it: apps, "
     "operating systems and services contact many domains in the background for "
     "updates, telemetry and content delivery."),
    ("mac-oui", "MAC addresses and random MACs",
     "mac address hardware oui vendor random private randomized device identify",
     "Every network device has a MAC (hardware) address; its first half (the OUI) "
     "usually identifies the manufacturer. Modern phones and laptops often use a "
     "randomized MAC for privacy, so the vendor may show as unknown or 'random'. "
     "A randomized MAC is normal and not by itself suspicious."),
    ("ports", "Ports and services",
     "port ports service open scan listening tcp udp number meaning",
     "A network 'port' is a numbered door on a device where a service listens; a "
     "scan (e.g. Nmap) reports which ports are open and therefore which services "
     "are reachable. Common examples: 22 SSH (remote login), 80/443 web "
     "(HTTP/HTTPS), 53 DNS, 445 Windows file sharing. Unexpected open ports on a "
     "device, especially remote-access ones, are worth investigating."),
    ("nmap", "Scanning with Nmap",
     "nmap scan scanning ports discovery hosts services inventory",
     "Nmap discovers which hosts are up and which ports/services they expose. In "
     "'Explore' the scan is limited to your network and only lists devices. For a "
     "detailed, repeatable inventory use Professional mode with a project that "
     "declares an authorized scope. Scanning hosts you are not authorized to test "
     "can be illegal."),
    ("wireshark", "Reading a Wireshark capture",
     "wireshark capture packet pcap tshark sniff analyze filter traffic",
     "Wireshark records packets and shows them. In the Network Monitor it opens "
     "pre-filtered to understandable things: DNS lookups, HTTPS site names (SNI) "
     "and plain HTTP requests. Remember encrypted contents are not readable — you "
     "see addresses, site names and timing, not the content of pages. Start from "
     "the DNS/SNI names to understand what a device is doing."),
    ("tor", "Browsing anonymously with Tor",
     "tor anonymous anonymity privacy browser onion killswitch hide ip",
     "To browse anonymously use the Privacy section and Tor Browser, which routes "
     "traffic through the Tor network to hide your IP address. The 'Tor "
     "anonymity' mode enables a fail-closed kill-switch: if Tor drops, no traffic "
     "leaks out. Anonymity is never absolute — logging into personal accounts, "
     "browser fingerprinting and metadata can still identify you."),
    ("killswitch", "The Tor kill-switch",
     "killswitch kill switch fail closed leak nftables firewall tor drop",
     "The kill-switch is a firewall rule set (nftables) that only allows traffic "
     "through Tor. It is 'fail-closed': if the Tor connection drops, nothing falls "
     "back to a direct, de-anonymizing connection — traffic is simply blocked "
     "until Tor is back. This prevents accidental IP leaks."),
    ("forensics", "Digital forensics and file recovery",
     "forensics forensic recover deleted file disk image acquisition autopsy guymager photorec",
     "In 'Forensics & acquisition' you can make an exact copy (image) of a disk "
     "with Guymager, analyze it with Autopsy, recover deleted files with "
     "PhotoRec or foremost, and reconstruct a timeline of what happened with "
     "Plaso. Golden rule: always work on a copy, never the original, and record "
     "hashes so the evidence can be verified later (chain of custody)."),
    ("reversing", "Reverse engineering and binary analysis",
     "reverse engineering reversing binary malware ghidra disassemble decompile debug firmware",
     "In 'Debugging & binary analysis' you can understand a program you have no "
     "source for — a suspicious executable, a malware sample, a router firmware. "
     "Ghidra decompiles and analyses binaries graphically; GDB debugs; "
     "strace/ltrace show system and library calls; radare2 is a full toolkit; "
     "binwalk extracts firmware. Analyze untrusted samples offline and carefully."),
    ("persistence", "Encrypted persistence (LUKS2)",
     "persistence persist save keep luks encrypted reboot storage data settings",
     "In Live mode without persistence everything is lost at reboot. Enabling "
     "encrypted persistence (LUKS2) keeps your settings, projects and installed "
     "tools across reboots, protected by a passphrase. The computer's internal "
     "disk is never touched automatically; any destructive action names the exact "
     "device and asks for explicit confirmation."),
    ("ondemand", "On-demand tools keep the image light",
     "install on demand ondemand tools apps download light image size",
     "Heavier forensics and reverse-engineering tools are not pre-installed, so "
     "the USB image stays small and fast. Open the Forensics or Debugging section "
     "and press Install on the tool you need; an internet connection is required. "
     "Each tool comes with a short explanation and a real-world example of when "
     "to use it."),
    ("keyboard", "Choosing the keyboard layout",
     "keyboard layout language key typing qwerty azerty change",
     "Choose the keyboard layout from the 'Keyboard' menu at the bottom left of "
     "the Security Center. It is independent of the interface language and applies "
     "immediately, so you can read the English interface while typing on, say, an "
     "Italian or German keyboard."),
    ("authorized", "Authorized use only",
     "authorized authorization legal permission consent lawful allowed ethics",
     "CyberDistro is for authorized work only: learning, research and security "
     "testing on systems you own or have explicit written permission to test. "
     "Monitoring a network or scanning or attacking systems without consent is "
     "illegal in most places. The safe-by-default prompts record a declared scope "
     "but are not a substitute for legal authorization; responsibility is the "
     "operator's."),
    ("assistant", "The local AI assistant",
     "assistant ai local model offline privacy answer help chat",
     "The assistant runs entirely on this computer: no account, no cloud, no data "
     "leaving the machine. It answers from a built-in security knowledge base "
     "(grounded retrieval) and, when a local model is present, phrases free-form "
     "answers using those retrieved facts. If little memory is available it still "
     "answers from the knowledge base. It is a helper, not an authority: verify "
     "important findings."),
    ("anonymity-limits", "The limits of anonymity",
     "anonymity limits deanonymize fingerprint metadata account leak privacy real",
     "Tor hides your IP but not everything. Logging into a personal account ties "
     "activity to you; browser fingerprinting, window size, installed fonts and "
     "behaviour can single you out; and traffic timing/volume are still visible. "
     "Do not resize the Tor Browser window, do not install extra add-ons, and do "
     "not log into identifiable accounts if you need to stay anonymous."),
    ("suspicious", "Is something suspicious on my network?",
     "suspicious hacked compromised intrusion spy spying snoop someone unknown attack",
     "To judge whether something is wrong: open 'Explore' and look for devices you "
     "do not recognize; use the 'Network Monitor' to see who devices talk to and "
     "which sites they contact. Encrypted traffic is normal. The signals to focus "
     "on are an unknown device, a device contacting many addresses you do not "
     "recognize, or activity at odd hours — not the mere presence of encryption."),
    ("triage", "How to triage a security alert",
     "triage alert prioritize severity investigate respond what to do next steps",
     "When something looks off, triage calmly: (1) identify the device and the "
     "remote address or domain involved; (2) decide if it is expected (an update "
     "server, a known app) or unknown; (3) check how much and how often; (4) if it "
     "is your device, isolate it from the network and investigate; (5) keep a note "
     "of times and addresses. Do not take action against the remote side — that is "
     "not defense, and it is usually illegal."),
    ("safe-default", "Safe by default",
     "safe default confirm scope authorization intrusive action guardrail",
     "Every potentially intrusive action in CyberDistro states its target, scope "
     "and effect and asks you to confirm you are authorized before it runs. "
     "Nothing offensive runs automatically. This 'safe by default' discipline is "
     "there to keep casual use lawful and reversible."),
]


def write_corpus():
    path = RAG / "corpus.jsonl"
    with path.open("w", encoding="utf-8") as fh:
        for cid, title, tags, text in CORPUS:
            fh.write(json.dumps({"id": cid, "title": title, "tags": tags,
                                 "text": text}, ensure_ascii=False) + "\n")
    print(f"wrote {path} ({len(CORPUS)} chunks)")


# ------------------------------------------------------- deterministic tables
PORTS = {
    "20": "FTP data transfer", "21": "FTP control (file transfer, legacy/insecure)",
    "22": "SSH — secure remote login and file transfer",
    "23": "Telnet — remote login (insecure, plaintext)",
    "25": "SMTP — sending email", "53": "DNS — domain name lookups",
    "67": "DHCP server", "68": "DHCP client", "69": "TFTP (trivial file transfer)",
    "80": "HTTP — unencrypted web", "110": "POP3 — receiving email (legacy)",
    "123": "NTP — time synchronization", "135": "Windows RPC endpoint mapper",
    "137": "NetBIOS name service", "138": "NetBIOS datagram", "139": "NetBIOS session",
    "143": "IMAP — receiving email", "161": "SNMP — network management",
    "389": "LDAP — directory service", "443": "HTTPS — encrypted web",
    "445": "SMB — Windows file and printer sharing",
    "465": "SMTPS — secure email submission", "514": "Syslog",
    "587": "SMTP submission (email sending, with auth)",
    "631": "IPP — printing", "993": "IMAPS — secure IMAP", "995": "POP3S — secure POP3",
    "1080": "SOCKS proxy", "1433": "Microsoft SQL Server", "1521": "Oracle database",
    "1723": "PPTP VPN (legacy)", "2049": "NFS — network file system",
    "3306": "MySQL/MariaDB database", "3389": "RDP — Windows remote desktop",
    "5432": "PostgreSQL database", "5900": "VNC — remote desktop",
    "6379": "Redis database (often should not be exposed)",
    "8080": "HTTP alternate / web proxy", "8443": "HTTPS alternate",
    "9001": "Tor relay (common)", "9050": "Tor SOCKS proxy (local)",
    "9051": "Tor control port", "27017": "MongoDB database",
}

# A small, curated subset of MITRE ATT&CK tactics and well-known techniques,
# enough to explain an alert in plain language. Not exhaustive.
ATTACK = {
    "TA0001": "Initial Access — how an attacker first gets into a network (e.g. phishing, exposed service).",
    "TA0002": "Execution — running malicious code on a system.",
    "TA0003": "Persistence — keeping access across reboots and logins.",
    "TA0004": "Privilege Escalation — gaining higher permissions.",
    "TA0005": "Defense Evasion — avoiding detection.",
    "TA0006": "Credential Access — stealing passwords and keys.",
    "TA0007": "Discovery — learning about the system and network.",
    "TA0008": "Lateral Movement — spreading to other systems.",
    "TA0009": "Collection — gathering data of interest.",
    "TA0010": "Exfiltration — stealing data out of the network.",
    "TA0011": "Command and Control (C2) — a compromised host talking to the attacker's server.",
    "TA0040": "Impact — destroying, encrypting (ransomware) or disrupting systems.",
    "T1046": "Network Service Scanning — scanning for open ports/services (reconnaissance).",
    "T1071": "Application Layer Protocol — C2 hidden inside normal protocols like HTTPS/DNS.",
    "T1110": "Brute Force — trying many passwords to log in.",
    "T1566": "Phishing — tricking a user into opening a malicious link or file.",
    "T1059": "Command and Scripting Interpreter — abusing shells/PowerShell to run commands.",
    "T1048": "Exfiltration Over Alternative Protocol — stealing data over DNS/ICMP/etc.",
    "T1021": "Remote Services — moving between hosts via RDP/SSH/SMB.",
}

GLOSSARY = {
    "ip address": "A numeric address that identifies a device on a network (e.g. 192.168.1.10).",
    "mac address": "A hardware address burned into a network card; its first half often identifies the vendor.",
    "dns": "The 'phone book' of the internet: it turns domain names into IP addresses.",
    "sni": "Server Name Indication — the site name sent in the clear during a TLS handshake, visible to a passive observer.",
    "tls": "Transport Layer Security — the encryption behind HTTPS that protects contents in transit.",
    "https": "HTTP over TLS: encrypted web traffic; contents are not readable to an observer.",
    "vpn": "Virtual Private Network — an encrypted tunnel that hides your traffic from the local network.",
    "tor": "A network that routes your traffic through several relays to hide your IP address.",
    "c2": "Command and Control — the server a compromised machine contacts to receive instructions.",
    "payload": "The part of an attack (or packet) that carries the actual action or data.",
    "exploit": "Code that abuses a vulnerability to make software do something it should not.",
    "cve": "Common Vulnerabilities and Exposures — a public identifier for a specific known vulnerability.",
    "cwe": "Common Weakness Enumeration — a category of software weakness (e.g. CWE-79 cross-site scripting).",
    "bridge": "Two network cards joined so traffic passes through transparently, with no IP address.",
    "promiscuous mode": "A network card setting that captures all passing traffic, not only its own.",
    "kill-switch": "A firewall rule that blocks all traffic if the privacy tunnel (Tor/VPN) drops, preventing leaks.",
    "persistence": "Keeping files and settings across reboots; in CyberDistro it is encrypted with LUKS2.",
    "luks": "Linux Unified Key Setup — full-disk/volume encryption used for CyberDistro's persistence.",
    "hash": "A fixed-length fingerprint of data; identical data gives the same hash, used to verify integrity.",
    "osint": "Open-Source Intelligence — gathering information from publicly available sources.",
}


def write_tables():
    for name, obj in (("ports", PORTS), ("attack", ATTACK), ("glossary", GLOSSARY)):
        p = TBL / f"{name}.json"
        p.write_text(json.dumps(obj, ensure_ascii=False, indent=0) + "\n", encoding="utf-8")
        print(f"wrote {p} ({len(obj)} entries)")


if __name__ == "__main__":
    write_corpus()
    write_tables()
