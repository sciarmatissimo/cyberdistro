# GitHub Actions — workflows

Two workflows, validated with `actionlint` (no issues found).

## `ci.yml` — fast CI
**When:** every push to `main`/`master`, every PR, or manually.
**What it does:** runs `tests/run-all.sh` (22 Security Center tests, `shellcheck`,
kill-switch syntax check with `nft -c`, SBOM generation) and uploads
`tests/results/` + the SBOM as artifacts. It does **not** build the ISO. It
takes a few minutes.

## `build-iso.yml` — ISO build
**When:**
- **manually** (`workflow_dispatch`) with these options:
  - `full_build` (default `true`): full build. If `false`, it only validates the
    `live-build` configuration (`lb config`), which is fast.
  - `tbb_version`: the Tor Browser version to include.
- **on push of a `v*` tag**: full build + creation of a **Release**
  (pre-release) with checksums, SBOM and notes.

**How it works:** the build runs in a **privileged Debian trixie container**
(`docker run --privileged`), because `live-build` needs root and
chroot/mount/loop. Steps: free up space on the runner → cache the `live-build`
packages → `build.sh` in the container → SBOM + SHA-256 + manifest + notes
(`release/make-release.sh`) → upload the `cyberdistro-iso` artifact.

### Requirements and limits (stated up front)
- **Duration:** tens of minutes. `timeout-minutes: 120`.
- **Disk:** an ISO with these tools can be large. The workflow frees ~25 GB on
  the hosted runner; very large images may need a **self-hosted or larger
  runner**. If the build fails with "no space left", this is why.
- **Network:** requires `deb.debian.org`, `http.kali.org`, `dist.torproject.org`.
- **Release assets > 2 GiB:** GitHub limits Release assets to 2 GiB. If the ISO
  exceeds that limit, it remains available as a workflow **artifact** and the
  Release receives only the checksums + SBOM + notes, with an explicit warning.
- **Secure Boot:** the alpha ISO is not signed (see `docs/architecture/03-status.md`).

### Quick usage
```text
# Full manual build:
Actions → "Build ISO" → Run workflow → full_build = true

# Configuration validation only (fast):
Actions → "Build ISO" → Run workflow → full_build = false

# Automatic release:
git tag v0.1.0 && git push origin v0.1.0
```

### Security note (supply chain)
We only use official actions (`actions/checkout`, `actions/cache`,
`actions/upload-artifact`) and the preinstalled `gh` for Releases — no
third-party actions. To harden things further, the actions can be **pinned to
a commit SHA** instead of the `@v4` tag. Token permissions are minimal
(`contents: read` in CI, `contents: write` only to create Releases).
