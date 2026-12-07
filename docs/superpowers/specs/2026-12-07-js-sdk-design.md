# JS SDK design

Status: builder's design, 2026-12-07. The user asked for the pending milestone 2 work to go ahead without questions ("do all the pending things that don't require me"), so every call below is the builder's.

## Why

Every website that uses OVNP repeats the same code: find the port, base64 the digest, map the error codes, and explain Chrome's Local Network Access prompt when the call fails. The design doc (2026-12-07-openvnpki-design.md) puts a JS SDK in milestone 2 and says it must explain that prompt. The SDK is the shortest path from "I have a document" to "I have a signature" for a website developer.

## Goals

- One small file a website can import with no build step and no dependencies.
- Covers the whole protocol v1: status, certificates, `POST /v1/sign` (with hashing done for the caller), `POST /v1/sign/xml`.
- Errors are one class with the protocol's code, plus codes for the cases the protocol cannot report itself (helper not found, blocked by the browser, network).
- Explains Local Network Access: knows the permission state where the browser exposes it, and gives the developer one message to show the user that covers both "OVNP is not running" and "the browser blocked it".

## Non-goals

- Publishing to npm (needs the user's account; the package is ready for it).
- Verifying signatures for the caller. The test page shows how with WebCrypto; XML signatures are verified by OVNP itself before they are returned.
- UI. The SDK returns data and messages; the website draws.
- Node.js as a runtime target. It runs where `fetch`, `crypto.subtle` and `TextEncoder` exist; tests run in Node with a fake fetch.

## Anti-goals

- Hiding the approval step. Calls that sign return only after the user decides in OVNP; the SDK never sets a short timeout on them.
- Retrying a sign call. A retry could ask the user twice.

## Approaches

1. **One ES module, JSDoc types plus a hand-written `.d.ts` (chosen).** No build, no dependencies, works from a `<script type="module">` or a bundler. Types for TypeScript users without making TypeScript a requirement.
2. TypeScript source compiled to ESM and CJS. Better types, but adds a build step and a toolchain to a Rust repo for a few hundred lines.
3. No SDK, only the spec's Appendix A. That is what exists today; it leaves every site to rediscover LNA and the error codes.

## The design

Location: `sdk/js/` with `package.json` (`"name": "@openvnpki/sdk"`, `"type": "module"`, MIT), `ovnp.js`, `ovnp.d.ts`, `README.md` and `README.vi.md`, `test/` run with `node --test` (Node 20+, no dependencies).

API:

```js
import { connect, OvnpError } from "./ovnp.js";

const ovnp = await connect();            // finds the helper on 52080..52089
const certs = await ovnp.certificates();
const r1 = await ovnp.sign({ certId, data, document: { name, kind, summary } });
const r2 = await ovnp.signDigest({ certId, digest, document });
const r3 = await ovnp.signXml({ certId, profile: "vn-einvoice", xml });
```

- `connect({ ports = 52080..52089, timeoutMs = 1000, fetch = globalThis.fetch })`: tries each port's `GET /v1/status` in order and returns a client bound to the first that answers with a string `version`. Throws `OvnpError("not_found")`. Every request passes `targetAddressSpace: "loopback"` (ignored by browsers that do not know it).
- `client.status()`, `client.certificates()`: certificates come back with `certificate` decoded to `Uint8Array` and dates as `Date`.
- `client.sign({ certId, data, document })`: `data` is `string | ArrayBuffer | ArrayBufferView | Blob`; strings are UTF-8. Hashes with SHA-256 via WebCrypto, then `signDigest`.
- `client.signDigest({ certId, digest, document })`: `digest` is 32 bytes. Returns `{ signature, certificate, publicKey }` as `Uint8Array`.
- `client.signXml({ certId, profile, xml })`: `xml` is `string | Uint8Array`. Returns `{ xml: string, certificate: Uint8Array }`.
- Sign calls accept `{ signal }` to let the page cancel waiting; there is no default timeout.
- `OvnpError`: `code` (every protocol code, plus `not_found`, `blocked`, `network`, `too_large` for 413, `bad_response`), `status` (HTTP status or 0), `message` in English. Unknown protocol codes pass through.
- `localNetworkPermission()`: `"granted" | "prompt" | "denied" | "unknown"`, from `navigator.permissions.query({ name: "loopback-network" })` in try/catch (a TypeError means the browser does not have it: `"unknown"`). Never queries the legacy `local-network-access` name, which crashes older Chrome renderers.
- A failed fetch (TypeError) becomes `network`, or `blocked` when the permission state is `"denied"`. `connect` reports `not_found` with `blocked: true` on the error object when the permission is denied, so the page can say which.
- `helpText(error, lang = "en" | "vi")`: one short sentence per code for the page to show; for `not_found` it covers both causes (start OVNP, or allow the site to reach the computer in the browser's site settings).

Docs: `sdk/js/README.md` + `.vi.md` (usage, LNA, iframes need `allow="local-network; loopback-network"`, errors table). The main README's "For website developers" section points at the SDK.

Builder's calls made while building:
- The test page stays standalone (it mirrors the spec's Appendix A, and `python3 -m http.server -d tools/testpage` cannot serve a file above it). The SDK gets its own `sdk/js/example/index.html` instead.
- While the `loopback-network` permission is still `prompt`, `connect` tries the first port without a timeout: Chrome may hold that request while it asks the user, and a 1 s timeout would report "not found" mid-prompt.

## Left to the builder

Exact help-text wording, internal structure of `ovnp.js`, test layout.
