# Updates, maintenance and vulnerability management

## Principles
- **Verified repositories** and **signed packages** (APT + Debian/Kali keys).
- Download **integrity** is verified (hash/signature).
- A clear **distinction** between updates to the *base system* (Debian) and to
  the *tools* (Kali), consistent with the APT pinning (Debian 990, Kali 100).
- **Recovery**: the ability to go back to a working configuration.

## Update flow
1. **Base system (Debian)**: Debian security updates; high priority.
   ```bash
   sudo apt update && sudo apt upgrade        # stays on Debian stable thanks to pinning
   ```
2. **Tools (Kali)**: explicit, never in bulk.
   ```bash
   sudo apt install -t kali-rolling <tool>    # updates only the requested tool
   ```
3. **External components**: Tor Browser (GPG verification, hook/updater),
   Volatility (pinned pip). Never update during critical work.

## Operational security rules
- Do **not** update tools during a **forensic examination** or other critical
  work (reproducibility). Freeze versions for the duration of the
  investigation.
- Do **not** run destructive updates on the **persistence** partition without
  a backup (LUKS header + data) and confirmation.
- Updates applied to **live sessions** only last for that session (RAM): to
  make them permanent you need persistence.

## Vulnerability management
- The **SBOM** (`sbom/cyberdistro.cdx.json`) is the basis for scanning.
- In CI (roadmap): scan the SBOM against a CVE database (e.g. OSV/Grype) on
  every release; block the release on critical vulnerabilities with no
  mitigation.
- **Advisories**: the Security Center shows critical security advisories in
  the Overview (roadmap: signed feed).

## Versioning and release
- Version in `VERSION` (SemVer + `-alpha/-beta` tags).
- `release/make-release.sh` produces SHA-256 checksums, the manifest and the
  notes.
- Per-release changelog in `release/RELEASE-NOTES-<version>.md`.
- **Reproducible** build process (`build/`), documented and auditable.

## Recovery / rollback
- Keep the last working ISO and its manifest.
- For persistence: periodic backup of `/home` and `/etc/cyberdistro` + a
  backup of the LUKS header (see `privacy/persistence/README.md`).
- Known incompatibilities are documented in the release notes.
