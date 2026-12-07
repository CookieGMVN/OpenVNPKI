# Releasing OVNP

**English** · [Tiếng Việt](releasing.vi.md)

Releases are built, signed and drafted by [.github/workflows/release.yml](../.github/workflows/release.yml) when a version tag is pushed. Both signing certificates are issued to **StickUpz LLC**:

- **macOS:** a Developer ID Application certificate from Apple. The app is notarized and the ticket stapled, so Gatekeeper opens it without a warning, even offline.
- **Windows:** Azure Artifact Signing (formerly Trusted Signing). The Windows job stays off until OVNP builds on Windows (milestone 3).

The workflow only drafts the GitHub release. A maintainer checks it and publishes it.

## One-time setup

### Apple

1. As the Account Holder of the StickUpz LLC team, create a **Developer ID Application** certificate (developer.apple.com → Certificates). Install it, export it from Keychain Access as a `.p12` file with a strong password, and turn it into one line of text: `base64 -i DeveloperID.p12 | pbcopy`.
2. In App Store Connect → Users and Access → Integrations → **App Store Connect API**, create a team key with the **Developer** role. Download the `.p8` file (Apple offers it only once) and note the **Key ID** and **Issuer ID**. Then: `base64 -i AuthKey_XXXXXXXXXX.p8 | pbcopy`.

### Azure

1. Have an Artifact Signing account with a completed identity validation for StickUpz LLC and a **Public Trust** certificate profile. Note the account's endpoint (it depends on the region, e.g. `https://eus.codesigning.azure.net/`), the account name and the profile name.
2. In Microsoft Entra ID, register an app for GitHub Actions. Under **Certificates & secrets → Federated credentials**, add a GitHub Actions credential: organization `CookieGMVN`, repository `OpenVNPKI`, entity **Environment**, name `release`. The subject is `repo:CookieGMVN/OpenVNPKI:environment:release`. No client secret is needed.
3. Give that app the **Artifact Signing Certificate Profile Signer** role on the certificate profile (or the signing account).

### GitHub

In the repository's **Settings → Environments**, create an environment named `release`:

- **Deployment branches and tags:** selected only, the tag pattern `v*` and the branch `main` (for test runs).
- **Required reviewers:** add yourself. Every release then waits for your approval before any key is used.

Add these to the `release` environment:

| Kind | Name | Value |
|---|---|---|
| Secret | `MACOS_CERTIFICATE_P12_BASE64` | the base64 of the `.p12` |
| Secret | `MACOS_CERTIFICATE_PASSWORD` | its password |
| Variable | `MACOS_SIGN_IDENTITY` | `Developer ID Application: StickUpz LLC (TEAMID)`, exactly as `security find-identity -v -p codesigning` shows it |
| Secret | `APPLE_API_KEY_P8_BASE64` | the base64 of the `.p8` |
| Secret | `APPLE_API_KEY_ID` | the Key ID |
| Secret | `APPLE_API_ISSUER` | the Issuer ID |
| Secret | `AZURE_CLIENT_ID` | the Entra app's Application (client) ID |
| Secret | `AZURE_TENANT_ID` | the Directory (tenant) ID |
| Secret | `AZURE_SUBSCRIPTION_ID` | the subscription that holds the signing account |
| Variable | `AZURE_SIGNING_ENDPOINT` | the account endpoint |
| Variable | `AZURE_SIGNING_ACCOUNT` | the account name |
| Variable | `AZURE_CERTIFICATE_PROFILE` | the certificate profile name |

`WINDOWS_RELEASE` is different: set it as a **repository** variable (Settings → Secrets and variables → Actions → Variables), not an environment one, because GitHub decides whether to run the Windows job before it opens the environment. Leave it unset until Windows builds; then set it to `true`.

The macOS job refuses to sign unless `MACOS_SIGN_IDENTITY` starts with `Developer ID Application: StickUpz LLC (`, and it fails if Gatekeeper does not report a notarized StickUpz LLC app. The Windows job fails unless the signature is valid and its subject includes `O=StickUpz LLC`. On Windows the build runs in a job with no access to Azure; a separate job that runs nothing from the repository downloads the built `.exe` and signs it, so a dependency's build script cannot get an Azure token.

## Making a release

1. Set the new version in the root `Cargo.toml` (`[workspace.package] version`) and run `cargo build`, so `Cargo.lock` follows. The release builds with `--locked` and fails if the lock file is stale.
2. Commit, then tag and push the tag:
   ```sh
   git tag -a v0.2.0 -m "OpenVNPKI 0.2.0"
   git push origin v0.2.0
   ```
   The tag must be `v` plus the version in `Cargo.toml`, or the workflow stops.
3. In the Actions tab, approve the `release` environment. The macOS job runs the tests, builds, signs, notarizes (a few minutes per submission, two submissions) and checks the result with Gatekeeper.
4. A draft release appears with `OpenVNPKI-<version>-macos-arm64.dmg` and `SHA256SUMS`. Edit the notes and publish it.

To test the setup without releasing, run the **Release** workflow by hand from `main` (Actions → Release → Run workflow). It signs and notarizes and keeps the `.dmg` as a workflow artifact, but makes no release.

## Building a signed app locally

With the certificate in your keychain and the API key on disk:

```sh
export APPLE_API_KEY_PATH=~/keys/AuthKey_XXXXXXXXXX.p8 APPLE_API_KEY_ID=… APPLE_API_ISSUER=…
scripts/package-macos.sh --sign "Developer ID Application: StickUpz LLC (TEAMID)" --dmg --notarize
```

Without `--sign`, `scripts/package-macos.sh` makes an ad-hoc signed build that runs only on your Mac.

## Why the app has a hardened-runtime exception

Notarization requires the hardened runtime, which by default lets an app load only libraries signed by Apple or by its own team. OVNP has to load the PKCS#11 driver that each CA ships, signed by that CA's developer, so [scripts/macos/entitlements.plist](../scripts/macos/entitlements.plist) turns on `com.apple.security.cs.disable-library-validation`. It is the only exception. After the first signed release, check that a CA's own driver still loads.
