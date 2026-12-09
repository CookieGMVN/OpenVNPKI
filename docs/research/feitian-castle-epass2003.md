# Feitian ePass2003 tokens with the Castle layout

[Tiếng Việt](feitian-castle-epass2003.vi.md)

Research notes, 2026-12-07. This is what we observed on one token, not a specification from Feitian or from any CA.

## The problem

Many Vietnamese CAs ship the Feitian ePass2003 USB token. On macOS, OpenSC recognises the chip but can't read what's on it:

```
$ opensc-tool -n
epass2003
$ pkcs11-tool --module /opt/homebrew/lib/opensc-pkcs11.so -L
Slot 0 (0x0): FT ePass2003Auto
  (token not recognized)
$ pkcs15-tool --dump
PKCS#15 binding failed: Unsupported card
```

OpenSC's `epass2003` card driver is fine. It's the PKCS#15 layer that fails, because the token has no PKCS#15 application: `3F00/5015` and `3F00/5031` both return "File not found". The CA's own middleware reads the token through a different file layout. If OpenSC understood that layout, OVNP and every other OpenSC user could read these tokens without a vendor driver.

## The token and the vendor software

- Token: Feitian ePass2003 (reader name `FT ePass2003Auto`), issued by MATBAO-CA.
- ATR: `3b:9f:95:81:31:fe:9f:00:66:46:53:05:10:52:39:71:df:00:00:84:00:00:fc`
- Windows software: "MATBAO-CA Token Manager v1.0" and a certificate registration tool, both signed by Mobile-ID Technologies and Services JSC.

A source path left in the tool, `…\castle\project_branches\ePass2003_Mobile-ID_MATBAO-CA_…`, shows it's a CA-branded build of Feitian's Castle middleware. The PKCS#11 module itself, "MATBAO-CA PKCS#11 Module v1.0", is a separate Windows DLL that we haven't seen.

Other CAs that ship Castle-based middleware probably use the same layout, but we haven't checked that against their tokens.

## How we looked

We read the file layout with OpenSC 0.27.1 (`opensc-explorer`), using only SELECT, LIST FILES and READ BINARY. No PIN was sent and nothing was written to the token. We didn't disassemble or decompile any vendor software; we only read text strings from the Windows tool to identify the vendor. (The PKCS#11 DLL was analysed statically later; see [The MATBAO-CA PKCS#11 module](#the-matbao-ca-pkcs11-module).) Later, the token's holder recorded one login and one signature made by the CA's own driver on Windows (see [below](#what-one-signing-session-showed)).

## File layout

```
3F00  MF  (DF name "1PAY.SYS.DDF01")
├── 2F01  EF, 15 bytes: a copy of the ATR historical bytes
└── 2003  DF  (DF name "ENTERSAFE-ESPK")
    ├── 6F01  EF, 1500 bytes: directory table (below)
    ├── 2400  mscp/cmapfile          (not selectable without authentication)
    ├── 2420  internal/containermap  EF, 1024 bytes
    ├── 2440  tkinfdir/tokeninfo     EF, 40 bytes
    ├── 2460  cardid                 EF, 16 bytes
    ├── 2480  pkcs11/pubk0001        EF, 477 bytes
    ├── 24A0  pkcs11/prvk0001        EF, 510 bytes
    ├── 24C0  pkcs11/cert0001        EF, 1748 bytes
    ├── 8000  internal EF (listed with size 0)
    └── 9F00  EF, 2 bytes: PIN max tries
```

The card reports these access conditions: on the MF, DELETE and CREATE are `NONE`; on DF 2003, DELETE is `CHV1` and CREATE is `NONE`.

Our first survey listed `2440`, `2460` and `9F00` as not selectable. That was wrong: on 2026-12-10 OpenSC 0.27.1's `opensc-explorer` selected and read all three without a PIN. `tokeninfo` (2440) and `cardid` (2460) have READ and UPDATE `NONE`; `9F00` has READ `NONE` and UPDATE `CHV1`. On our token `tokeninfo` holds the label `MATBAO-CA Token v1.0` and the flags `0x0000040D`, and `9F00` holds `08 08`: 8 tries each for the user PIN and the SO PIN.

### Directory table (EF 6F01)

The table is a run of 30-byte entries:

| Offset | Size | Meaning |
|---|---|---|
| 0 | 2 | File ID, little-endian. `FF FF` marks a folder entry. |
| 2 | 10 | Folder name, ASCII, zero-padded. For a folder entry this is the folder's own name. |
| 12 | 12 | File name, ASCII, zero-padded. Empty for folder entries. |
| 24 | 1 | Always `00` so far |
| 25 | 1 | Type or flags: `D0` for most files, `DB` for tokeninfo, `93` for cardid |
| 26 | 2 | Allocated size, little-endian |
| 28 | 2 | Used size, little-endian |

On our token the table lists the folders `mscp`, `pkcs11`, `internal` and `tkinfdir`, then `mscp/cmapfile` (2400), `internal/containermap` (2420), `tkinfdir/tokeninfo` (2440), `cardid` (2460), `pkcs11/pubk0001` (2480), `pkcs11/prvk0001` (24A0) and `pkcs11/cert0001` (24C0). The sizes in the table match the EF sizes the card reports.

The `mscp` folder and the `cmapfile` and `containermap` names come from the Microsoft smart card minidriver file system. The `pkcs11` folder holds the PKCS#11 objects.

### PKCS#11 object files (pkcs11/*)

Each object file is a list of PKCS#11 attributes:

```
repeat:
  type    u32 little-endian   (CKA_* value)
  length  u32 little-endian
  value   <length> bytes
```

The file ends with the last attribute; anything after it is padding. Booleans are one byte, and CK_ULONG values are 4 bytes, little-endian.

| File | CKA_CLASS | Attributes seen |
|---|---|---|
| `cert0001` | 1 (certificate) | TOKEN, PRIVATE=0, LABEL (UTF-8), VALUE (DER X.509), CERTIFICATE_TYPE=X.509, ISSUER, SERIAL_NUMBER, TRUSTED, CERTIFICATE_CATEGORY, SUBJECT, ID, MODIFIABLE |
| `pubk0001` | 2 (public key) | KEY_TYPE=RSA, ID, ENCRYPT, WRAP, VERIFY, VERIFY_RECOVER, MODULUS (256 bytes), MODULUS_BITS=2048, PUBLIC_EXPONENT=65537 |
| `prvk0001` | 3 (private key) | PRIVATE=1, KEY_TYPE=RSA, ID, SENSITIVE=1, DECRYPT, UNWRAP, SIGN, SIGN_RECOVER, MODULUS, PUBLIC_EXPONENT, EXTRACTABLE=0, NEVER_EXTRACTABLE=1, ALWAYS_SENSITIVE=1 |

The three objects share one CKA_ID, a 38-byte ASCII GUID with braces. Despite its name, the private key file holds no private key material. The key itself stays inside the chip.

All three files also carry the attributes `0x171` and `0x172` (one byte each) and a vendor-defined attribute `0x80000100` (4 bytes). In `pubk0001` that one is `0x00008000`, which matches the internal EF `8000`; in `prvk0001` it's `0x0000A020`. From the file listing alone, these looked like references to keys inside the chip, but we couldn't confirm it. The signing capture below did confirm it for the private key. The private key also carries `0x202` and `0x210` (one byte each).

The certificate, the public key and the private key's description can all be read without the PIN.

## What one signing session showed

The token holder recorded the card commands while the CA's own Windows PKCS#11 driver (`matbaoca_csp11_v1.dll`, 64-bit, a combined CSP and PKCS#11 module) logged in once and signed once. The recording tool, [`tools/castle-capture/`](../../tools/castle-capture/), wraps only `SCardTransmit`. We didn't disassemble the driver for that note; later we analysed it statically, see [The MATBAO-CA PKCS#11 module](#the-matbao-ca-pkcs11-module).

Every command after the handshake is wrapped in secure messaging, encrypted and MACed. The handshake is the same one OpenSC's `epass2003` driver performs (`80 50` INITIALIZE UPDATE, then `84 82 03 00` mutual authentication), and it uses AES with the publicly known default keys that are in OpenSC's source. So anyone who records the USB traffic can decrypt the whole session.

There's no VERIFY command. To present the PIN, the driver asks for an 8-byte challenge (`84 00 00 08`) and answers with an 8-byte cryptogram in EXTERNAL AUTHENTICATE, key 1 (`82 01 81`). That's the same command pair OpenSC's `epass2003` driver uses. But OpenSC's way of turning the PIN into a key (3DES keyed with the SHA-1 of the PIN), and two close variants of it, don't reproduce the cryptogram. Castle derives the key some other way; the analysis of the DLL below found which one.

For signing, MANAGE SECURITY ENVIRONMENT `22 41 B6` carries `80 01 82` (algorithm) and `81 02 A0 20`, a reference to key file `A020`. That's the value of the vendor attribute `0x80000100` in `prvk0001`, so that attribute is the key reference.

PERFORM SECURITY OPERATION `2A 90 80` then sends the message itself, and the token returns its SHA-256 hash. `2A 9E 9A` returns a 256-byte RSA PKCS#1 v1.5 signature, which verified against the token's certificate.

The driver also sent GET DATA `CA 01 81` through `01 86`, which return card information. `01 83` returns the ATR and `01 85` returns a table of key slots. The token flags were `0x0008040D`, which includes `CKF_USER_PIN_TO_BE_CHANGED`.

OpenSC's `epass2003` signing path is different. It computes raw RSA (`22 41 B8`, algorithm `84`, `2A 80 86`), and it derives the key file as `0x2900 + 0x20 × index`, which can't address `A020`.

## The MATBAO-CA PKCS#11 module

On 2026-12-10 we analysed `matbaoca_csp11_v1.dll` statically (PE32+ x86-64, 1,464,848 bytes, SHA-256 `a093173e4b929c9818adcd01d96d6a66a8b5eefa18f994bdce7dc002ecbe2bd0`). We didn't run it. It exports three interfaces at once: a CryptoAPI CSP (`CPAcquireContext`, …), PKCS#11 (`C_Initialize`, …) and a smart card minidriver (`CardAcquireContext`, `GetKeyStorageInterface`), plus a few `eb_*` helpers. Its C++ RTTI names (`CToken2003`, `CStore2003`, `CFileSystem2003`, `AuthManager2003`, `CFileCacheShm`, …) are the classes of Feitian's Castle SDK.

It confirms the file layout we read from the token. The file system mount selects `3F00` and `3F00/2003`, reads `2F01` (15 bytes) and `6F01` (1500 bytes), and works with the folders `mscp`, `internal`, `tkinfdir` and `pkcs11`, the files `cmapfile` (2400), `containermap` (2420), `tokeninfo` (2440) and `cardid` (2460), and the `pkcs11/{cert,pubk,prvk,seck,data}NNNN` object files.

`tokeninfo` starts with a 32-byte label and a 32-bit little-endian flag word at offset 0x20. The DLL copies the label into `CK_TOKEN_INFO.label`, ORs the flags into `CK_TOKEN_INFO.flags` with `0x40d`, and reports `ulMinPinLen` 8 and `ulMaxPinLen` 0xFF. The manufacturer is `MATBAO-CA` and the model `ePass2003`; `cardid` supplies the 14-byte serial number.

The PIN cryptogram is now explained. `AuthManager2003` asks the token for an 8-byte challenge, derives a 24-byte 3DES key as `SHA-1(PIN)` followed by the PIN length as a big-endian 32-bit number, encrypts the challenge with that key (ECB, one block), and sends the result in EXTERNAL AUTHENTICATE with key reference `0x401` for the user PIN (`0x402` for the SO PIN). We checked this by emulating the DLL's own code: its SHA-1 functions match `hashlib.sha1` on several inputs, and its 3DES function matches PyCryptodome for the derived key. OpenSC's `hash_data()` in `card-epass2003.c` derives the same key (SHA-1, then `REVERSE_ORDER4(datalen)`), which is why the standard login worked on the token.

The DLL keeps the `tokeninfo` PIN flags up to date itself. After every PIN check it rewrites the flag word from the card's status word: `6983` or `63C0` sets USER_PIN_LOCKED, `63C1` sets COUNT_LOW and FINAL_TRY, any other `63Cx` sets COUNT_LOW, and `9000` clears all three. It writes the file only when the flags change. Its PIN unblock clears those three and sets USER_PIN_TO_BE_CHANGED. After a failed check it asks for the tries left with GET CHALLENGE and an EXTERNAL AUTHENTICATE that carries no data. OpenSC never writes these flags, so they show what the CA's software last saw.

Its Change PIN sends the same commands OpenSC's `epass2003` driver does. It checks the old PIN with GET CHALLENGE and EXTERNAL AUTHENTICATE, reads the 2-byte max-tries file `9F00` in DF 2003, and writes the new key with `80 E5 04 01`, data `[(max << 4) | max][24-byte key]`, the key derived as above. There are two differences. OpenSC looked for `9F00` in `3F00/5015`, which Castle tokens don't have. And OpenSC reads `9F00` after the PIN check by a path from `3F00`, which leaves DF 2003 for a moment; the token then forgets the PIN check and answers the key write with `6982`. The DLL stays in DF 2003 between the check and the write. The DLL's PIN dialog and token setup accept PINs of 8 to 255 characters; its C_Login doesn't check the length.

For signing, the DLL builds MANAGE SECURITY ENVIRONMENT `22 41 B6` with `80 01 <algorithm id> 81 02 <key handle>`, hashes with PERFORM SECURITY OPERATION `2A 90 <…>`, and signs with `2A 9E 9A`, as the capture showed. Its key lookup maps a private key to handle `0xA020` and a public key to `0x8000`, matching the vendor attribute `0x80000100`.

## Other Castle builds

VNPT-CA's macOS driver (SecureMetric, universal binary, ad-hoc signed) shows an empty slot for this MATBAO-CA token. It looks like each Castle build is locked to its own CA.

Feitian's generic Castle SDK headers define `CKA_CONTAINER_NAME` (`0x80455053`) and `CKA_REAL_KEY_INDEX` (`0x80455054`), plus an `EP_GET_PIN_INFO` extension. The MATBAO-CA driver reports a container name equal to the GUID in `CKA_ID`, and says `CKA_REAL_KEY_INDEX` is invalid (`CKR_ATTRIBUTE_TYPE_INVALID`).

## Still unknown

1. Whether every Castle build derives the login key this way. The MATBAO-CA DLL does, and OpenSC's standard `epass2003` PIN check, which derives the same key, was accepted by a MATBAO-CA token on 2026-12-07, on the first try. We don't know whether every Castle build does. A wrong cryptogram uses up a PIN try, so never test guesses against a real token.
2. How to give the token a hash computed elsewhere, instead of the whole message.
3. Whether other CAs' Castle builds use the same layout and the same PIN derivation.
4. What `containermap` means, and what else `cardid` holds. `tokeninfo` is now known: a label and a flag word.

## What OVNP does with this

1. An OpenSC emulator for this layout, in [`adapters/opensc-castle/`](../../adapters/opensc-castle/). It finds DF `ENTERSAFE-ESPK`, parses `6F01` and the `pkcs11/*` objects, and exposes the certificates. Done.
2. Signing, ported from pull request #3835. The emulator adds a user PIN and the RSA private keys (key handle from `0x80000100`), and the `epass2003` driver addresses the key as file `0xA000 | key reference`. It signs with OpenSC's raw RSA operation, not the vendor's `B6` / `82` / hash sequence. Done: on 2026-12-07 a MATBAO-CA token logged in with the standard PIN check and signed, and the signature verified against its certificate.
3. Reading `tokeninfo` for the token's own label, and its PIN flags when the token states them. Done: the emulator falls back to "Feitian Castle" when the file is missing or unreadable.
4. Changing the user PIN. In the emulator's MSCP mode the `epass2003` driver reads max tries from `3F00/2003/9F00` before checking the old PIN, refuses new PINs outside 8 to 16 characters before any PIN reaches the card, and reports the model `ePass2003 Castle`, which OVNP uses to offer Change PIN on this write-protected token. The first try on a real token, on 2026-12-10, read `9F00` after the PIN check and got `6982` on the key write; the old PIN stayed. With the read moved first, a MATBAO-CA token took a new PIN the same day. Whether the CA's own software accepts it is still to be checked.
5. Offer the emulator to OpenSC upstream, so every OpenSC user gets it.

## If you repeat this

Use only SELECT, LIST FILES and READ BINARY. Never write, and never send VERIFY or CHANGE REFERENCE DATA.

Be careful with tools: on the token we examined, the MF allows CREATE and DELETE without a PIN, so a careless tool could damage the token's structure.

Don't publish dumps from a real token. The certificate holds the holder's name and tax or ID numbers. Use synthetic test data instead.
