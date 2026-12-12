# Beginner's guide

Welcome. This guide takes you from zero to your first security task **safely
and in a way you can understand**, without needing to know any Linux commands.

> The labels quoted in this guide are those of the **English edition**
> (`CyberDistro-PC-x86_64-en.iso`). The Italian edition shows the same items in
> Italian.

## 1. What CyberDistro is
An operating system that starts from a USB stick. It contains professional
cybersecurity tools, made easy to use by the **Security Center**. Everything
runs from the USB stick: the computer and its disk are **not** modified unless
you explicitly ask for it.

## 2. The golden rule (really, read it)
Use these tools **only** on systems that are **yours** or for which you have
**written authorization**. Testing other people's systems without permission
is illegal. The Security Center always asks you to declare *who the owner is*
and *which targets you are authorized to test*: this is there to protect you
and to remind you of your responsibility. It is **not** a legal permission:
that is something you must have yourself.

## 3. Prepare the USB stick
1. Download the image for your language: `CyberDistro-PC-x86_64-en.iso`
   (English) or `CyberDistro-PC-x86_64-it.iso` (Italian), from the
   [Releases page](https://github.com/sciarmatissimo/cyberdistro/releases).
2. **Verify its integrity** (important): open a terminal where you downloaded
   the file and check that the SHA-256 fingerprint matches the published one:
   `sha256sum -c CyberDistro-PC-x86_64-en.iso.sha256` (the reference hash is
   also in the release notes).
3. Write it to a USB stick (at least 16 GB) with **balenaEtcher** (simple) or
   **Rufus** on Windows, choosing "DD image" mode.
4. Plug the stick into the PC and, when it powers on, open the boot menu
   (usually one of `F12`, `F10`, `Esc` or `F2`) and pick the USB stick.
   If it doesn't start: see "Troubleshooting".

## 4. First boot
- Choose **Live** for a temporary session (nothing is saved).
- Choose **persistence** if you have created the encrypted storage (it asks
  for the password).
- You land on a clean, modern-looking desktop: at the top, the status bar
  (menu, clock, network, Bluetooth, battery); at the bottom, the taskbar with:
  menu, **System Settings**, **Security Center**, Files, Terminal, Tor Browser.

## 5. Open the Security Center
It's the shield icon in the **bottom bar on the left, right after System
Settings**. In **Beginner** mode (the default) the left-hand menu is reduced to
the essentials:
- **Explore**: who is on your Wi‑Fi network and which Bluetooth devices are
  around you.
- **Overview**: four large buttons (Explore the network, Network monitor,
  Browse anonymously, Learn) and the network/Tor/Bluetooth status at a glance.
- **Privacy**: Standard / Tor anonymity / Hardened modes and Tor Browser.
- **Learn**: what each tool does, in plain words.

The advanced items (Tools, Projects, Reports) appear when you switch to
**Professional** or **Expert** using the selector at the bottom left. The
switch is reversible and doesn't delete anything.

## 6. Your first task: explore your network
Goal: see which devices are connected to **your** network.
1. Security Center → **Explore** (*Wi‑Fi / wired network* tab). Your network
   is already selected (e.g. `Wi‑Fi "MyHome" — 192.168.1.0/24`).
2. Press **Find devices**. You'll be asked to confirm that this is your
   network (or that you are authorized to inspect it): tick the box and
   confirm.
3. After a few seconds the devices appear as **icons**: your computer, the
   router, phones, printers, TVs, "smart" devices… If a device type can't be
   recognized it is shown as a generic device (nothing is made up).
4. **Click an icon** for the details: IP address, physical (MAC) address,
   manufacturer, name, whether it is the router, with a plain-language
   explanation.
5. **Bluetooth** tab → **Find devices**: it listens for a few seconds for
   nearby devices (headphones, phones, smartwatches…) and shows them the same
   way. It doesn't connect to or pair with anything.

What really happens: for the network, a presence check (`nmap -sn`) is run
**only** on the network you are connected to — you can't enter other targets
here; for Bluetooth, `bluetoothctl` is used in read-only mode. In
Professional/Expert mode the exact command is shown in the details window.

Want to know *which services* a device exposes? Switch to **Professional**,
create a **Project** with your authorized range and use **Tools → Network
inventory (Nmap)**. If you try a target **outside** the authorized scope, the
system **blocks** you: that's intentional.

## 6a. Install the tools you need (Forensics / Debugging)
To keep the USB stick light, the forensics and program-analysis tools are
**not preinstalled**: you choose them from the Security Center, in the two
left-menu sections **Forensics & acquisition** and **Debugging & binary
analysis** (visible in Beginner mode too).

Each section has a card for every tool with: what it's for, a practical
example of when to use it, and a label that tells you whether it has a
**Graphical interface** (better for beginners) or is **Command line**. Press
**Install and use**: the tool is downloaded and installed (an Internet
connection is required) and then opens by itself. Next time, the button
becomes **Open**.

Tips for getting started, with simple graphical tools:
- **Guymager** (Forensics): make an exact copy of a USB stick before analyzing it.
- **Autopsy** (Forensics): browse the contents of that copy and recover deleted files.
- **Okteta** (Debugging): look at the bytes of a file in a graphical window.
- **ClamTk** (Debugging): scan a file or folder with the antivirus in one click.

> With **encrypted persistence**, installed tools are kept after a reboot; in
> Live mode without persistence they must be reinstalled at every boot.

## 6b. Network monitor (see the traffic)
With two network cards you can turn the PC into a transparent "probe" placed
between the router and the rest of the network. Security Center → **Network
monitor**:
1. Confirm that it's your network (or that you are authorized).
2. Choose the two cards (one towards the router, one towards the rest of the
   network).
3. Press **Create the bridge**: the two cards become an invisible "bridge"
   with no IP address, and the traffic flows through it.
4. Press **Start capture**: Wireshark opens already filtered and you can see,
   visually, the **devices** on the network (one tile each) and the **sites
   contacted**. When you're done, press **Tear down bridge**.

It's **passive** listening: it doesn't change anything. You'll mostly see "who
talks to whom" and the names of the sites; encrypted content (HTTPS) stays
unreadable. Only use it on your own network or on a network you are authorized
to monitor.

## 6c. Change the keyboard and ask the assistant
**Keyboard**: at the bottom left, under "Mode", there's the **Keyboard** menu.
Choose your layout (it's independent of the interface language): it changes
immediately and is remembered.

**AI assistant**: the **AI assistant** entry in the left menu lets you ask
questions (about security, the Network monitor, privacy…). The **Network
monitor** also has an "Ask the AI what you are seeing" box: it explains the
devices and sites that appear. Everything stays on your computer. If a local
AI model is running it answers free-form questions; otherwise it gives basic
explanations.

## 7. Browse anonymously
- Status bar → privacy icon → choose **Tor anonymity**.
- The *kill-switch* turns on: if Tor isn't working, the network is **blocked**
  instead of exposing you. No "sneaky" connections.
- Open **Tor Browser** (the official one). Check the status in the Overview.
- **Important**: Tor doesn't make you invisible if you log into your personal
  accounts, download files and open them outside Tor Browser, or if the
  computer is already infected. Read the warnings.

## 8. Shut down
Menu → Leave/Shut down. In Live mode, the session data in RAM is lost.
Wait for the message before removing the USB stick.

## 9. Troubleshooting (quick)
| Problem | What to do |
|---|---|
| It won't start from USB | Open the boot menu (F12/Esc…) and choose the USB stick; disable **Secure Boot** in the BIOS/UEFI |
| No Wi-Fi | Some cards need firmware or external adapters; see the compatibility matrix |
| It's slow | Use a USB 3.x port/stick; enable the *toram* option at boot |
| I forgot the persistence password | It can't be recovered (it's encrypted). Recreate the persistence partition; the old data stays unreadable |

To go further: `docs/professional/professional-guide.md`.
