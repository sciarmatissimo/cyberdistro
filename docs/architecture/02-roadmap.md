# 02 — Roadmap in verifiable phases

Each phase has acceptance criteria. A feature is "done" only if it passes its
tests and is not a mockup.

## Phase 1 — Research and architecture ✅
- [x] Base analysis (Debian + Kali pinning); alternatives evaluated (Tails, Parrot, Qubes)
- [x] Functional/non-functional requirements, risks, acceptance criteria
- [x] Project structure defined

## Phase 2 — Bootable prototype 🟡
- [x] Complete `live-build` configuration (package lists, hooks, GRUB UEFI+BIOS)
- [x] Reproducible `build.sh` with documented requirements
- [ ] ISO generated on a Debian host  ← **requires a host with network access to the mirrors + privileges**
- [ ] Boot verified in a VM (QEMU/VirtualBox) and on physical hardware
- [ ] KDE desktop starts with the theme applied

## Phase 3 — Security Center 🟡
- [x] Headless core: catalog, capability detection, gating, execution, parsing
- [x] Beginner/Professional/Expert modes (model)
- [x] Real wrappers: network inventory (nmap), forensic hashing, privacy status
- [x] Core unit tests (run, see `tests/results/`)
- [ ] Complete PySide6 GUI (a navigable skeleton is present)
- [ ] Complete contextual in-app documentation

## Phase 4 — Privacy 🟡
- [x] Fail-closed nftables kill-switch ruleset + verification script
- [x] DNS-leak / Tor path test scripts (real logic)
- [ ] Tor Browser integration in the ISO + end-to-end test on the live system
- [ ] Verify behavior on connection loss on real hardware

## Phase 5 — Encrypted persistence 🟡
- [x] Non-destructive LUKS2 setup + unlock scripts (real)
- [ ] End-to-end test on a real USB stick (create/unlock/recover/repeated reboots)
- [ ] Passphrase backup/recovery documentation verified in the field

## Phase 6 — Professional tools 🟡
- [x] Priority categories modeled in the catalog
- [x] Real (not fake) graphical wrappers for the priority safe operations
- [ ] Complete PDF/HTML/JSON reporting (JSON available; PDF/HTML on the roadmap)
- [ ] Verify that "every button really performs its action" on the live system

## Phase 7 — Testing and release 🟡
- [x] Test suite runnable locally + results
- [x] SHA-256 / manifest / release-notes tooling
- [x] SBOM generator (CycloneDX) + license inventory
- [x] CI/CD pipeline (GitHub Actions): tests on every push + on-demand/tag ISO build
- [ ] USB boot test on real hardware
- [ ] Dependency scanning in CI on the real ISO
- [ ] ISO signing and publication

## Definition of done (first public release)
See `docs/architecture/03-status.md` for the detailed status of each criterion
in section 18 of the project specification. A public release will **not** be
declared until the ISO actually boots on the declared reference
configurations.
