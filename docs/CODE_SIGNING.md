# Code signing and release verification (DRAFT ONLY)

Nothing here has been applied for or bought. Windows installers are **unsigned** today. Checked 29 December 2026;
prices and eligibility change, so confirm before spending.

| Option | Cost | Notes |
|---|---|---|
| [SignPath Foundation](https://signpath.org) | Free for qualifying open-source projects | Needs a public repository, an OSI licence and their review. Draft artifact configurations are in `.signpath/` |
| Microsoft Store (MSIX) | Store signs MSIX packages | Tauri does not build MSIX itself, so this needs a separate packaging step |
| Commercial OV certificate | About US$150-300 a year (estimate, not quoted) | Key must be in hardware or a cloud HSM |
| Azure Artifact Signing, Public Trust | Monthly fee | India is **not** on [Microsoft's list](https://learn.microsoft.com/azure/artifact-signing/quickstart) of eligible organization countries |

## Provenance and SBOM
- `release.yml` attests the archives and Windows programs of tagged builds **only when the repository is public**.
  It does not build or publish the desktop installers: attach those by hand with their own `SHA256SUMS`.
  Verify with `gh attestation verify <file> --repo quanyom-security/khaquon`.
- No SBOM is generated or attested yet. `caplane-scan cbom` lists cryptography, not dependencies.
- `SHA256SUMS` proves a download is intact, not who built it.

## Updates
The desktop app has no auto-updater. Before adding one, require a signature check with a minisign key kept off the
build machine, and refuse the update if the signature or SHA-256 is missing or wrong.

## WinGet (after the repository is public)
Replace the placeholder hash in `packaging/winget/DRAFT_ONLY_Quanyom.Khaquon.yaml`, then either submit by hand or
use `wingetcreate update` in a release job with a classic GitHub token stored as `WINGET_TOKEN`. Submitting opens a
pull request in `microsoft/winget-pkgs`, so it needs explicit approval.
