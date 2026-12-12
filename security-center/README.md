# Security Center

A guided, *safe-by-default* front end for CyberDistro's security tools.
Two-layer architecture:

- **`core/`** — headless engine with no GUI dependencies. Tool catalog,
  capability detection, authorization gating, command execution, parsing,
  project and report management. Usable from the CLI and testable.
- **`gui/`** — PySide6 interface (presentation only; it calls the core).

## CLI usage (headless, works without the GUI)

```bash
cyberdistro-sc doctor                 # system status + tool capabilities
cyberdistro-sc catalog                # list tools by category
cyberdistro-sc explain nmap-inventory # explain what it does, when to use it, permissions
cyberdistro-sc project new "ACME Audit" --owner "ACME Inc." --scope 192.168.50.0/24
cyberdistro-sc run nmap-inventory --project "ACME Audit" --target 192.168.50.0/24
cyberdistro-sc report "ACME Audit" --format json
```

Every active operation requires a **project** with a declared **owner** and
**authorized scope**, plus an explicit confirmation before any intrusive
action. This records the operator's declared intent; it is **not** a legal
authorization (see NOTICE).

## Three modes

| Mode | What changes |
|---|---|
| Beginner | Guided procedures, safe defaults, explanations, no Linux commands required |
| Professional | Exposed parameters, workflows, report export |
| Expert | All parameters, terminal, underlying command shown and reproducible |

Switching modes does **not** silently change results or configurations.

## Tests

```bash
cd security-center && python3 -m unittest discover -s tests -v
```
(or the repository-wide suite in `../tests/`)
