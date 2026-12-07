# Feitian ePass2003 tokens with the Castle layout

[Tiếng Việt](feitian-castle-epass2003.vi.md)

Status: research note, 2026-12-07. It describes what we observed on one token. It is not a specification from Feitian or from any CA.

## Why this matters

Many Vietnamese CAs ship the Feitian ePass2003 USB token. On macOS, OpenSC recognises the chip but cannot read its contents:

```
$ opensc-tool -n
epass2003
$ pkcs11-tool --module /opt/homebrew/lib/opensc-pkcs11.so -L
Slot 0 (0x0): FT ePass2003Auto
  (token not recognized)
$ pkcs15-tool --dump
PKCS#15 binding failed: Unsupported card
```

OpenSC's `epass2003` card driver works. What fails is the PKCS#15 layer, because there is no PKCS#15 application on the token: `3F00/5015` and `3F00/5031` return "File not found". The CA's own middleware reads the token through a different file layout. If OpenSC understood that layout, OVNP and every other OpenSC user could read these tokens without a vendor driver.

## The token and the vendor software

- Token: Feitian ePass2003 (reader name `FT ePass2003Auto`), issued by MATBAO-CA.
- ATR: `3b:9f:95:81:31:fe:9f:00:66:46:53:05:10:52:39:71:df:00:00:84:00:00:fc`
- Vendor software for Windows: "MATBAO-CA Token Manager v1.0" and a certificate registration tool. Both are signed by Mobile-ID Technologies and Services JSC. A source path left in the tool, `…\castle\project_branches\ePass2003_Mobile-ID_MATBAO-CA_…`, shows it is a CA-branded build of Feitian's **Castle** middleware. The PKCS#11 module itself, "MATBAO-CA PKCS#11 Module v1.0", is a separate Windows DLL. We have not seen it.

Other CAs that ship Castle-based middleware probably use the same layout. This needs checking with their tokens.

## Method

The file layout was read with OpenSC 0.27.1 (`opensc-explorer`), using only SELECT, LIST FILES and READ BINARY. No PIN was sent and nothing was written to the token. We did not disassemble or decompile any vendor software. We read text strings from the Windows tool to identify the vendor. Later, the token's holder recorded one login and one signature made by the CA's own driver on Windows (see below).

## File layout

```
3F00  MF  (DF name "1PAY.SYS.DDF01")
├── 2F01  EF, 15 bytes: a copy of the ATR historical bytes
└── 2003  DF  (DF name "ENTERSAFE-ESPK")
    ├── 6F01  EF, 1500 bytes: directory table (below)
    ├── 2400  mscp/cmapfile          (not selectable without authentication)
    ├── 2420  internal/containermap  EF, 1024 bytes
    ├── 2440  tkinfdir/tokeninfo     (not selectable)
    ├── 2460  cardid                 (not selectable)
    ├── 2480  pkcs11/pubk0001        EF, 477 bytes
    ├── 24A0  pkcs11/prvk0001        EF, 510 bytes
    ├── 24C0  pkcs11/cert0001        EF, 1748 bytes
    ├── 8000  internal EF (listed with size 0)
    └── 9F00  (not selectable)
```

Access conditions reported by the card: on the MF, DELETE and CREATE are `NONE`. On DF 2003, DELETE is `CHV1` and CREATE is `NONE`.

### Directory table (EF 6F01)

The table is a sequence of 30-byte entries:

| Offset | Size | Meaning |
|---|---|---|
| 0 | 2 | File ID, little-endian. `FF FF` marks a folder entry. |
| 2 | 10 | Folder name, ASCII, zero-padded. For a folder entry this is the folder's own name. |
| 12 | 12 | File name, ASCII, zero-padded. Empty for folder entries. |
| 24 | 1 | Always `00` so far |
| 25 | 1 | Type or flags: `D0` for most files, `DB` for tokeninfo, `93` for cardid |
| 26 | 2 | Allocated size, little-endian |
| 28 | 2 | Used size, little-endian |

Observed entries: the folders `mscp`, `pkcs11`, `internal` and `tkinfdir`; then `mscp/cmapfile` (2400), `internal/containermap` (2420), `tkinfdir/tokeninfo` (2440), `cardid` (2460), and `pkcs11/pubk0001` (2480), `pkcs11/prvk0001` (24A0) and `pkcs11/cert0001` (24C0). The sizes in the table match the EF sizes reported by the card.

The `mscp` folder and `cmapfile` / `containermap` names follow the Microsoft smart card minidriver file system. The `pkcs11` folder holds the PKCS#11 objects.

### PKCS#11 object files (pkcs11/*)

Each object file is a list of PKCS#11 attributes in this format:

```
repeat:
  type    u32 little-endian   (CKA_* value)
  length  u32 little-endian
  value   <length> bytes
```

The file ends with the last attribute, and any space after it is padding. Booleans are one byte. CK_ULONG values are 4 bytes, little-endian.

| File | CKA_CLASS | Attributes seen |
|---|---|---|
| `cert0001` | 1 (certificate) | TOKEN, PRIVATE=0, LABEL (UTF-8), VALUE (DER X.509), CERTIFICATE_TYPE=X.509, ISSUER, SERIAL_NUMBER, TRUSTED, CERTIFICATE_CATEGORY, SUBJECT, ID, MODIFIABLE |
| `pubk0001` | 2 (public key) | KEY_TYPE=RSA, ID, ENCRYPT, WRAP, VERIFY, VERIFY_RECOVER, MODULUS (256 bytes), MODULUS_BITS=2048, PUBLIC_EXPONENT=65537 |
| `prvk0001` | 3 (private key) | PRIVATE=1, KEY_TYPE=RSA, ID, SENSITIVE=1, DECRYPT, UNWRAP, SIGN, SIGN_RECOVER, MODULUS, PUBLIC_EXPONENT, EXTRACTABLE=0, NEVER_EXTRACTABLE=1, ALWAYS_SENSITIVE=1 |

The three objects share one CKA_ID, which is a 38-byte ASCII GUID with braces. The private key file holds **no** private key material. The key stays inside the chip.

All three files also carry the attributes `0x171` and `0x172` (one byte each), plus a vendor-defined attribute `0x80000100` (4 bytes):

- in `pubk0001` it is `0x00008000`, which matches the internal EF `8000`;
- in `prvk0001` it is `0x0000A020`.

These are probably references to the key inside the chip, but this is **not confirmed**. The private key also carries `0x202` and `0x210` (one byte each).

The certificate, the public key and the private key's description can all be read without the PIN.

## What one signing session showed

The token holder recorded the card commands while the CA's own Windows PKCS#11 driver (`matbaoca_csp11_v1.dll`, 64-bit, a combined CSP and PKCS#11 module) logged in once and signed once. The recording tool, `tools/castle-capture/`, wraps only `SCardTransmit`. We did not disassemble the driver.

- **Secure messaging.** Every command after the handshake is encrypted and MACed. The handshake is the same one OpenSC's `epass2003` driver performs (`80 50` INITIALIZE UPDATE, then `84 82 03 00` mutual authentication). It uses AES with the **publicly known default keys** found in OpenSC's source. Anyone who records the USB traffic can therefore decrypt the whole session.
- **PIN presentation.** There is no VERIFY command. The driver asks for an 8-byte challenge (`84 00 00 08`) and answers with an 8-byte cryptogram in EXTERNAL AUTHENTICATE, key 1 (`82 01 81`). This is the same command pair OpenSC's `epass2003` driver uses. However, OpenSC's way of turning the PIN into a key (3DES keyed with the SHA-1 of the PIN), and two close variants, do **not** reproduce the cryptogram. Castle derives the key some other way, which is still unknown.
- **Signing key.** MANAGE SECURITY ENVIRONMENT `22 41 B6` carries `80 01 82` (algorithm) and `81 02 A0 20`, a reference to key file `A020`. This is the value of the vendor attribute `0x80000100` in `prvk0001`, so that attribute **is** the key reference.
- **Signing.** PERFORM SECURITY OPERATION `2A 90 80` sends the message itself, and the token returns its SHA-256 hash. `2A 9E 9A` then returns a 256-byte RSA PKCS#1 v1.5 signature, which verified against the token's certificate.
- **Other reads.** GET DATA `CA 01 81` to `01 86` return card information. `01 83` returns the ATR, and `01 85` returns a table of key slots.
- The token flags were `0x0008040D`, which includes `CKF_USER_PIN_TO_BE_CHANGED`.

Note that OpenSC's `epass2003` signing path differs. It computes raw RSA (`22 41 B8`, algorithm `84`, `2A 80 86`), and it derives the key file as `0x2900 + 0x20 × index`, which cannot address `A020`.

## Other Castle builds

- **VNPT-CA's macOS driver** (SecureMetric, universal binary, ad-hoc signed) shows an empty slot for this MATBAO-CA token. Castle builds appear to be locked to their own CA.
- **Feitian's generic Castle SDK headers** define `CKA_CONTAINER_NAME` (`0x80455053`) and `CKA_REAL_KEY_INDEX` (`0x80455054`), plus a `EP_GET_PIN_INFO` extension. The MATBAO-CA driver reports a container name equal to the GUID in `CKA_ID`, and says `CKA_REAL_KEY_INDEX` is invalid (`CKR_ATTRIBUTE_TYPE_INVALID`).

## What is still unknown

1. **How Castle derives the login key from the PIN.** The capture matched no known scheme. OpenSC pull request [#3835](https://github.com/OpenSC/OpenSC/pull/3835) reports that a Castle-layout ePass2003 accepts OpenSC's standard `epass2003` PIN check, so the vendor's scheme may not be required. A MATBAO-CA token accepted it on 2026-12-07, on the first try. Whether every Castle build does is not known. A wrong cryptogram uses up a PIN try, so **never test guesses against a real token.**
2. How to give the token a hash that was computed elsewhere, rather than the whole message.
3. Whether other CAs' Castle builds use the same layout and the same PIN derivation.
4. The meaning of `tokeninfo`, `cardid` and `containermap`.

## Plan for OVNP

1. An **OpenSC emulator** for this layout (`adapters/opensc-castle/`). It finds DF `ENTERSAFE-ESPK`, parses `6F01` and the `pkcs11/*` objects, and exposes the certificates. Done.
2. **Signing**, ported from pull request #3835. The emulator adds a user PIN and the RSA private keys (key handle from `0x80000100`), and the `epass2003` driver addresses the key as file `0xA000 | key reference`. It signs with OpenSC's raw RSA operation, not the vendor's `B6` / `82` / hash sequence. Done: on 2026-12-07 a MATBAO-CA token logged in with the standard PIN check and signed, and the signature verified against its certificate.
3. **Upstream:** offer the emulator to OpenSC, so every OpenSC user benefits.

## Safety notes for anyone repeating this

- Use only SELECT, LIST FILES and READ BINARY. Never write, and never send VERIFY or CHANGE REFERENCE DATA.
- On the token we examined, the MF allows CREATE and DELETE without a PIN. A careless tool could damage the token's structure.
- Do not publish dumps from a real token. The certificate holds the holder's name and tax or ID numbers. Use synthetic test data instead.
