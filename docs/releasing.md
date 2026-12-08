# Releasing OVNP

[Tiếng Việt](releasing.vi.md)

Releases are built on a maintainer's Mac by [scripts/release.sh](../scripts/release.sh), not on GitHub. The script builds the app, signs it, has Apple notarize it, checks the result, and uploads the DMG to Maby's download bucket. The download page at [opensource.maby.vn/ovnp](https://opensource.maby.vn/ovnp) reads the manifest the script publishes next to it. No CI job ever sees a signing key or a bucket key.

Everything is signed by **StickUpz LLC**, with an Apple Developer ID Application certificate. The script refuses any other identity, because the README tells users to refuse a build signed by anyone else. For now there's one build: macOS on Apple Silicon. Windows (signed with Azure Artifact Signing) and Linux come with milestone 3.

## One-time setup

You need an Apple Silicon Mac with Xcode, Rust, Python 3 (only for the script's own tests), and the tools [adapters/opensc-castle](../adapters/opensc-castle/README.md#build) needs to build OpenSC.

**The certificate.** The Developer ID Application certificate and its private key go in your login keychain. Only the team's Account Holder can create one (developer.apple.com → Certificates → +). `security find-identity -v -p codesigning` should list it as valid; if it doesn't, install the "Developer ID - G2" intermediate from [Apple's CA page](https://www.apple.com/certificateauthority/).

**Notarization.** Create an App Store Connect API key with the Developer role (Users and Access → Integrations → Team Keys) and store it in your keychain once:

```sh
xcrun notarytool store-credentials ovnp-notary --key AuthKey_XXXXXXXXXX.p8 --key-id <key id> --issuer <issuer id>
```

After that you can delete the `.p8` file. If you'd rather not use the keychain, the script also takes the key's path, ID and issuer in `APPLE_API_KEY_PATH`, `APPLE_API_KEY_ID` and `APPLE_API_ISSUER`.

**The bucket.** The files live in an S3-compatible bucket; we use Cloudflare R2. You need:

- a bucket, with a custom domain in front of it so anyone can download from it (R2 → the bucket → Settings → Custom Domains);
- a CORS rule on the bucket that allows `GET` from `https://opensource.maby.vn`, so the download page can read the manifest;
- an API token limited to that bucket with Object Read & Write.

**release.env.** Copy [release.env.example](../release.env.example) to `release.env` at the repository root, fill it in and `chmod 600` it. It's git-ignored. With the keychain profile, the bucket token is the only secret in it.

## Making a release

1. Raise `[workspace.package] version` in the root `Cargo.toml` and run `cargo build`, so `Cargo.lock` follows. Use `x.y.z`, or `x.y.z-beta.N` for a beta. A beta gets its own manifest (`beta.json`), so it never replaces the stable download.
2. Commit. The script won't release from a tree with uncommitted changes.
3. Try it first: `scripts/release.sh --dry-run`. That does everything except the upload, including the build and the notarization, so it takes as long as the real thing.
4. Run `scripts/release.sh`.
5. Tag the commit it was built from. The script prints the command when it's done.

It takes 10 to 30 minutes, mostly waiting for Apple.

## What the script checks

It fails early when it can. Before anything is built, it checks that:

- this is an Apple Silicon Mac with Xcode's notarytool and stapler;
- `OVNP_SIGN_IDENTITY` names exactly one valid Developer ID Application identity, and it's StickUpz LLC's;
- Apple accepts the notarization credentials;
- this version's DMG isn't in the bucket yet. A published file is never replaced, since browsers and caches keep the old bytes. If a release goes wrong after the upload, raise the version and release again;
- the version is newer than the one the manifest offers now;
- `OVNP_DOWNLOAD_URL` really serves the bucket's files to anyone. It uploads a small random file, fetches it through that URL without credentials, and deletes it.

Then it runs `cargo test --workspace` and its own tests, and builds with [scripts/package-macos.sh](../scripts/package-macos.sh), which signs the app and the bundled OpenSC with the hardened runtime and a secure timestamp, then notarizes and staples the app and the DMG.

Before uploading, it checks the app (on its own, and again inside the mounted DMG) the way Gatekeeper will:

- signed by StickUpz LLC, with the hardened runtime and a timestamp;
- the bundled OpenSC module signed by StickUpz LLC as well;
- exactly one entitlement, the one explained below;
- notarized and stapled, and accepted by `spctl` as "Notarized Developer ID".

Then it writes the manifest (`latest.json`) and uploads the DMG, then the manifest. The DMG goes up first so the download page never links a file that isn't there yet. Finally, it reads both back through the public URL and warns if the CORS rule is missing.

The manifest looks like this:

```json
{
  "version": "0.2.0",
  "releaseDate": "2026-12-08T10:00:00Z",
  "downloads": {
    "mac": {
      "arm64": {
        "url": "https://downloads.example.com/ovnp/OpenVNPKI-0.2.0-macos-arm64.dmg",
        "size": 12345678,
        "sha256": "…"
      }
    }
  }
}
```

`scripts/release-test.sh` tests the version rules, the manifest and the upload against a fake bucket on 127.0.0.1. The fake bucket checks every request's AWS signature, so a mistake in how curl signs requests shows up there rather than on release day. CI runs it on macOS.

## Why the app turns off library validation

Notarization requires the hardened runtime, and by default the hardened runtime only lets an app load libraries signed by Apple or by the app's own team. That's a problem for OVNP, because the whole point is to load the PKCS#11 driver your CA ships, and that driver is signed by the CA's developer. So [scripts/macos/entitlements.plist](../scripts/macos/entitlements.plist) sets `com.apple.security.cs.disable-library-validation`, and nothing else. The release script checks that this is still the only entitlement. After the first signed release, check that a CA's own driver still loads.
