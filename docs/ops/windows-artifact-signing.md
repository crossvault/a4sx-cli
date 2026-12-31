# Windows Artifact Signing Runbook (Microsoft Artifact Signing)

This runbook covers Authenticode signing of Windows PE binaries (`a4sx.exe`, `a4sx-ipc-proxy.exe`, and any shipped Windows executables) using **Microsoft Artifact Signing** (formerly Trusted Signing) via [`tools/sign_windows_artifact_signing.py`](../../tools/sign_windows_artifact_signing.py).

## 1. Security Model & Boundaries

- **Zero secrets in `argv`**: `sign_windows_artifact_signing.py` never accepts client secrets, tokens, or passwords on the command line and refuses secret-like flags or values.
- **Auth via Azure OIDC / Managed Identity / Environment**: In live mode, **Microsoft `sign` CLI (`--tool sign`) is the primary production tool** because it natively authenticates via `DefaultAzureCredential` (GitHub Actions OIDC federated credentials, Azure Managed Identity, or CI-injected Azure environment variables) with zero command-line tokens. `--tool jsign` is supported for dry-run / env-only invocation without `--storepass`.
- **Key-isolation boundary**: Windows Authenticode signing runs in a separate job from the RS256 signing of the release manifest. The wrapper refuses to execute if `A4SX_RELEASE_KEY` or `A4SX_RELEASE_SIGN` is present in the environment.
- **Windows executable & CWD-hijack hardening**: On Windows, only `.exe` executables are allowed (never `.bat`, `.cmd`, `.com`, `.ps1`), `PATHEXT` is never consulted for script extensions, relative/CWD `PATH` entries are excluded, and the resolved absolute path is passed as `argv[0]`.
- **Path confinement & symlink defense**: UNC and Windows device paths (`\\`, `//`, `\\?\`, `\\.\`, `\??\`, `/??/`) are refused before any `lstat`/`open`. Every `--file` target must remain strictly inside `--allowed-root` (required in live mode; `--dry-run` defaults to the current working directory; a filesystem root is refused) with zero symlinks or Windows junctions/reparse points in any path component.
- **Fail-closed validation & post-sign verification**:
  - `--endpoint` must be `https://<region>.codesigning.azure.net` (HTTPS only, no userinfo/query/fragment/path/port).
  - `--account` and `--cert-profile` must match `^[A-Za-z0-9][A-Za-z0-9-]{1,62}[A-Za-z0-9]$`.
  - `--timestamp-url` defaults to `http://timestamp.acs.microsoft.com` and is allowlisted to `timestamp.acs.microsoft.com`.
  - `--description` must not start with `@` or `-` (response-file / option injection guard).
  - Every `--file` target must be a valid Windows PE binary (`MZ` DOS header + `PE\0\0` signature at `e_lfanew`).
  - After live signing exits `0`, the wrapper re-opens each file safely and fails closed unless the PE32 (`0x10b`) / PE32+ (`0x20b`) Certificate Table (Data Directory #4) is non-empty and `sha256_after != sha256_before`.

## 2. Environment Variables

### Non-secret Signing Target Configuration (optional fallbacks for CLI flags)

| Variable | CLI Flag | Example |
|---|---|---|
| `AZURE_ARTIFACT_SIGNING_ENDPOINT` | `--endpoint` | `https://weu.codesigning.azure.net` |
| `AZURE_ARTIFACT_SIGNING_ACCOUNT` | `--account` | `a4sx-prod-signing` |
| `AZURE_ARTIFACT_SIGNING_CERT_PROFILE` | `--cert-profile` | `a4sx-win-public-trust` |

### Azure Identity / OIDC Authentication (live mode only)

Preferred (keyless OIDC in GitHub Actions via `azure/login` with `id-token: write`):

- `AZURE_TENANT_ID` — Entra ID tenant GUID
- `AZURE_CLIENT_ID` — Entra ID App Registration / User-Assigned Managed Identity client ID
- `AZURE_FEDERATED_TOKEN_FILE` — path to OIDC federated token (populated automatically by workload identity / GitHub Actions)

Fallback (Azure Managed Identity on self-hosted Azure VM):

- `MSI_ENDPOINT` / `IDENTITY_ENDPOINT` / `IMDS_ENDPOINT`

> **Dry-run guard**: `--dry-run` explicitly refuses to run if live secret env vars (`AZURE_CLIENT_SECRET`, `AZURE_CLIENT_CERTIFICATE_PATH`, `AZURE_CLIENT_CERTIFICATE_PASSWORD`, `AZURE_ACCESS_TOKEN`, `JSIGN_STOREPASS`) are set in the environment.

## 3. Dry Run (Dummy Profile — Pre-Approval Verification)

Before Microsoft completes Artifact Signing identity validation, verify the full pipeline locally or in CI with `--dry-run` and a dummy profile:

```bash
python3 -I tools/sign_windows_artifact_signing.py \
  --tool sign \
  --endpoint https://weu.codesigning.azure.net \
  --account a4sx-dryrun \
  --cert-profile a4sx-win-dryrun \
  --allowed-root dist \
  --file dist/ipc-proxy/0.59.222/a4sx-ipc-proxy-windows-amd64.exe \
  --dry-run
```

`--dry-run` validates all parameters and PE headers, emits the canonical redacted signing plan JSON + exact `argv` list to stdout, and exits `0` without contacting Azure or requiring `sign`/`jsign` to be installed.

To preview `jsign` invocation (dry-run / env-only, zero `--storepass`):

```bash
python3 -I tools/sign_windows_artifact_signing.py \
  --tool jsign \
  --endpoint https://weu.codesigning.azure.net \
  --account a4sx-dryrun \
  --cert-profile a4sx-win-dryrun \
  --allowed-root dist \
  --file dist/a4sx.exe \
  --dry-run
```

## 4. CI / GitHub Actions OIDC Integration

Use a dedicated Windows signing job with `id-token: write`, full 40-hex commit-SHA pinned actions, and a protected GitHub Environment (`windows-artifact-signing`) holding only the non-secret Azure identifiers:

```yaml
jobs:
  sign-windows:
    runs-on: windows-latest
    environment: windows-artifact-signing
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
      - uses: actions/setup-dotnet@67a3573c9a986a3f9c594539f4ab511d57bb3ce9 # v4.3.1
        with:
          dotnet-version: "8.0.x"
      - name: Install Microsoft Sign CLI
        run: dotnet tool install --global sign --version 0.9.1-beta.24212.1
      - name: Azure OIDC Login
        uses: azure/login@a65d910e8af852a8061c627c456678983e180302 # v2.2.0
        with:
          client-id: ${{ vars.AZURE_SIGNING_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_SIGNING_TENANT_ID }}
          subscription-id: ${{ vars.AZURE_SIGNING_SUBSCRIPTION_ID }}
      - name: Sign Windows PE artifacts
        env:
          AZURE_ARTIFACT_SIGNING_ENDPOINT: ${{ vars.AZURE_ARTIFACT_SIGNING_ENDPOINT }}
          AZURE_ARTIFACT_SIGNING_ACCOUNT: ${{ vars.AZURE_ARTIFACT_SIGNING_ACCOUNT }}
          AZURE_ARTIFACT_SIGNING_CERT_PROFILE: ${{ vars.AZURE_ARTIFACT_SIGNING_CERT_PROFILE }}
        run: |
          python -I tools/sign_windows_artifact_signing.py `
            --tool sign `
            --allowed-root dist `
            --timeout 120 `
            --description "a4sx" `
            --description-url "https://session-exchange.com" `
            --file dist/a4sx-windows-amd64.exe `
            --file dist/a4sx-ipc-proxy-windows-amd64.exe
      - name: Verify Authenticode signatures
        shell: pwsh
        run: |
          foreach ($f in @("dist/a4sx-windows-amd64.exe", "dist/a4sx-ipc-proxy-windows-amd64.exe")) {
            $sig = Get-AuthenticodeSignature $f
            if ($sig.Status -ne "Valid") { throw "Invalid Authenticode signature on ${f}: $($sig.Status)" }
          }
```

## 5. Flipping From Dry-Run to Live (Day-0 Cutover Checklist)

The day Microsoft approves the Artifact Signing identity validation:

1. **Create the Certificate Profile** in the Azure Artifact Signing account (`Public Trust` profile, e.g., `a4sx-win-public-trust`) and confirm the regional endpoint (`https://weu.codesigning.azure.net` or assigned region).
2. **Assign RBAC**: Grant the CI Entra ID App Registration (federated to the `windows-artifact-signing` GitHub Environment) the `Artifact Signing Certificate Profile Signer` role scoped strictly to that certificate profile.
3. **Set GitHub Environment variables** (non-secret `vars`, not `secrets`):
   - `AZURE_SIGNING_TENANT_ID`
   - `AZURE_SIGNING_CLIENT_ID`
   - `AZURE_SIGNING_SUBSCRIPTION_ID`
   - `AZURE_ARTIFACT_SIGNING_ENDPOINT`
   - `AZURE_ARTIFACT_SIGNING_ACCOUNT`
   - `AZURE_ARTIFACT_SIGNING_CERT_PROFILE`
4. **Smoke-test live signing** on one non-release Windows PE binary by removing `--dry-run`:
   ```bash
   python3 -I tools/sign_windows_artifact_signing.py \
     --tool sign \
     --allowed-root dist \
     --file dist/a4sx-windows-amd64.exe
   ```
5. **Verify on Windows**: Confirm `Get-AuthenticodeSignature dist/a4sx-windows-amd64.exe` reports `Status = Valid` and a valid RFC 3161 Microsoft timestamp (`SignerCertificate` + `TimeStamperCertificate`).
6. **Enable in release workflow**: Remove `--dry-run` from the Windows release signing job and archive the signed `.exe` files into `a4sx-windows-x64.zip` before computing the `a4sx-cli-binaries.json` hashes.
