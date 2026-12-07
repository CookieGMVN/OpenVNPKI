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

All observations were made with OpenSC 0.27.1 (`opensc-explorer`), using only SELECT, LIST FILES and READ BINARY. No PIN was sent and nothing was written to the token. We did not disassemble or decompile any vendor software. We only read text strings from the Windows tool to identify the vendor.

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

## What is still unknown

1. **The key reference used for signing.** We don't know how the chip is told which key to use. `0x80000100` is the leading candidate.
2. **How the PIN is presented.** Castle middleware may transform or hash the PIN before VERIFY instead of sending the digits. Each wrong VERIFY uses up one try, and the token locks when the tries run out. **Do not send VERIFY to a Castle token until this is known.**
3. Whether other CAs' Castle builds use the same layout, and whether a CA's token refuses another CA's middleware.
4. The meaning of `tokeninfo`, `cardid` and `containermap`.

Watching the commands sent while the vendor driver signs once on Windows, using a spare or test token, should answer questions 1 and 2.

## Plan for OVNP

1. A **read-only OpenSC emulator** for this layout. It finds DF `ENTERSAFE-ESPK`, parses `6F01` and the `pkcs11/*` objects, and exposes certificates and public keys. It defines no PIN object and no private key object, so it can never send VERIFY. With it, OVNP lists Castle certificates. Signing still fails safely with "no such certificate".
2. **Signing**, added only after the questions above are answered.
3. **Upstream:** offer the emulator to OpenSC, so every OpenSC user benefits.

## Safety notes for anyone repeating this

- Use only SELECT, LIST FILES and READ BINARY. Never write, and never send VERIFY or CHANGE REFERENCE DATA.
- On the token we examined, the MF allows CREATE and DELETE without a PIN. A careless tool could damage the token's structure.
- Do not publish dumps from a real token. The certificate holds the holder's name and tax or ID numbers. Use synthetic test data instead.
