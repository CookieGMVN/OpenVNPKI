# OpenVNPKI (OVNP)

**English** · [Tiếng Việt](README.VI.md)

One desktop app for signing with Vietnamese USB tokens (VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA, Nacencomm CA2 and others), on macOS, Windows and Linux.

OVNP talks to your token through PKCS#11. It runs a small gateway on `127.0.0.1` so that websites and desktop apps you allow can list your certificates and ask for a signature. Nothing is signed until you approve it in OVNP's own window and enter your PIN.

> **Status:** early development (milestone 1). Not ready for production signing.

## About how this project is written

**This project is mainly written by AI, with human reviewers.** The code, tests and documents are mostly produced by an AI coding assistant. People review and direct the work, but it does not get the line-by-line scrutiny that fully hand-written security software usually gets.

Decide for yourself whether that fits your needs. You are free to use it, fork it, audit it, or not use it at all. If you rely on it for legal signatures, review the code and test it with your own tokens first. Reports of bugs and security problems are very welcome.

## What it does (milestone 1)

- Finds plugged-in tokens through OpenSC and any vendor PKCS#11 drivers already installed, or a library you choose.
- Shows each certificate: holder, tax code (MST) or ID number, issuer, validity and PIN state.
- Serves `GET /v1/status`, `GET /v1/certificates` and `POST /v1/sign` on `127.0.0.1:52080`, for allowed sites only.
- Asks you to approve every signature, in Vietnamese or English, with light and dark themes.

Planned next: XML signing for e-invoices and tax filings, PDF signing, a local HTTPS certificate (for Safari), installers, and adapters for existing vendor plugin protocols.

## Design

- Design document: [docs/superpowers/specs/2026-12-07-openvnpki-design.md](docs/superpowers/specs/2026-12-07-openvnpki-design.md)
- Milestone 1 plan: [docs/superpowers/plans/2026-12-07-ovnp-milestone-1.md](docs/superpowers/plans/2026-12-07-ovnp-milestone-1.md)
- UI mock (canvas source): [docs/design/canvas/](docs/design/canvas/)

## License

[MIT](LICENSE). OpenSC and any vendor PKCS#11 drivers keep their own licenses. OVNP does not bundle proprietary vendor drivers.
