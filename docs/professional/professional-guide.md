# Professional guide

For people who know offensive security/forensics and want efficiency, control
and repeatable reports.

## Operating modes
- **Professional**: exposed parameters, workflows, report export. The
  underlying command can be shown on request.
- **Expert**: all parameters, terminal, command always visible and
  reproducible, extra flags (`--extra` in the CLI). No mode silently alters the
  results: the executed argv is always recorded in the project.

## CLI (headless) — a complete equivalent of the GUI
```bash
cyberdistro-sc doctor
cyberdistro-sc catalog
cyberdistro-sc explain nmap-inventory
cyberdistro-sc project new "ACME Audit" --owner "ACME Inc." --scope 192.168.50.0/24
cyberdistro-sc run nmap-inventory --project "ACME Audit" \
    --target 192.168.50.0/24 --profile service-inventory --mode expert --dry-run
cyberdistro-sc run nmap-inventory --project "ACME Audit" \
    --target 192.168.50.0/24 --profile service-inventory --yes
cyberdistro-sc report "ACME Audit" --format html > report.html
cyberdistro-sc report "ACME Audit" --format pdf --out report.pdf
```
Projects live in `$CYBERDISTRO_PROJECTS` (default
`~/.local/share/cyberdistro/projects`); point it at the encrypted persistence
partition.

## Safe-by-default gating (how it really works)
- Every **active** operation requires a project with an *owner* and a *scope*.
- The *scope* accepts IPs/CIDRs/hostnames; the engine checks membership
  (`Authorization.covers`). An out-of-scope target is **rejected** (exit 4),
  not executed.
- `active_intrusive` operations require explicit confirmation (`--yes` or a
  GUI dialog).
- Every execution is logged in the project: timestamp, exact argv, return
  code, and hashes of the saved evidence (chain of custody).

## Authorized penetration-testing workflow (recommended)
1. **Project + scope**: record the client, systems, time windows and intensity
   limits. Attach the authorization (out of band).
2. **Passive reconnaissance** before active reconnaissance.
3. **Inventory** (`nmap-inventory`, increasingly intensive profiles). Start
   from `discovery`.
4. **Controlled validation** of the evidence; distinguish
   confirmed/probable/possible/false positive (`confidence` field in the
   findings).
5. **Documentation**: findings with a justified severity; AI suggestions are
   tagged `source=ai` and kept separate from data collected by the tools.
6. **Reports**: JSON (interchange), HTML (reading), PDF (delivery). JSON is the
   canonical schema for import into vulnerability-management platforms.

## Forensics and IR
- `forensic-hash`: streaming hashing (handles large images), verification
  against an expected hash, chain-of-custody log. Work on **copies**.
- Principle: repeatability and traceability. Reports with date/time, tool
  versions, parameters.
- **Write blocking**: the `write_blocker_declared` field reflects a
  *declaration* by the operator, not a guarantee by the system. For guarantees,
  use a hardware write-blocker.

## Reverse engineering / malware
- **Static analysis first** (`file-triage`, Ghidra, radare2). Samples are
  **not** executed automatically.
- An isolated environment is recommended (VM with no network, snapshots). No
  access to the network, USB or host filesystem during dynamic analysis.

## Advanced privacy
- `privacy-mode {standard|tor|hardened|off}` manages the nftables kill-switch.
- `privacy/tests/check-tor-path.sh` and `check-dns-leak.sh` verify the Tor
  path and the absence of leaks (run them on the live system).
- Don't combine VPN+Tor "blindly"; don't modify Tor Browser.

## Extending the catalog
Add tools in `security-center/src/cyberdistro_sc/data/catalog.yaml`
(documentation + activity + optional `wrapper`). A guided wrapper is a module
in `tools/` that exposes `explain()`, `plan()` and `run(...)` and uses
`Authorization.require()` for gating. Use `network_inventory.py` as a model.
