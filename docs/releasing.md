# Releasing OVNP

[Tiếng Việt](releasing.vi.md)

We build and sign releases by hand, on a maintainer's Mac, and put them on [opensource.maby.vn/ovnp](https://opensource.maby.vn/ovnp). Nothing gets uploaded to GitHub, and no CI job ever sees the signing keys. Both signing certificates belong to **StickUpz LLC**. On macOS that's an Apple Developer ID Application certificate, and the app is notarized with the ticket stapled, so Gatekeeper opens it without complaining, even offline. Windows builds will be signed with Azure Artifact Signing once OVNP runs on Windows (milestone 3).

## Making a macOS release

Bump `[workspace.package] version` in the root `Cargo.toml` and run `cargo build` so `Cargo.lock` catches up. The packaging script builds with `--locked`, so a stale lock file stops it. Run `cargo test --workspace` while you're at it.

You need the Developer ID certificate in your keychain and an App Store Connect API key with the Developer role somewhere on disk. Then:

```sh
export APPLE_API_KEY_PATH=~/keys/AuthKey_XXXXXXXXXX.p8 APPLE_API_KEY_ID=… APPLE_API_ISSUER=…
scripts/package-macos.sh --sign "Developer ID Application: StickUpz LLC (TEAMID)" --dmg --notarize
```

This signs the app, sends both the app and the `.dmg` to Apple's notary service (a few minutes each), and staples the tickets. Before you publish anything, check what came out:

```sh
spctl -a -vv target/release/OpenVNPKI.app       # should say source=Notarized Developer ID
shasum -a 256 target/release/OpenVNPKI-*-macos-arm64.dmg
```

If it looks right, tag the commit and push the tag:

```sh
git tag -a v0.2.0 -m "OpenVNPKI 0.2.0"
git push origin v0.2.0
```

Then upload `OpenVNPKI-<version>-macos-arm64.dmg` to opensource.maby.vn/ovnp along with its SHA-256.

If you leave out `--sign`, `scripts/package-macos.sh` makes an ad-hoc signed build. That's fine for trying things on your own Mac, but it won't open anywhere else.

## Why the app turns off library validation

Notarization requires the hardened runtime, and by default the hardened runtime only lets an app load libraries signed by Apple or by the app's own team. That's a problem for OVNP, because the whole point is to load the PKCS#11 driver your CA ships, and that driver is signed by the CA's developer. So [scripts/macos/entitlements.plist](../scripts/macos/entitlements.plist) sets `com.apple.security.cs.disable-library-validation`, and nothing else. After the first signed release, check that a CA's own driver still loads.
