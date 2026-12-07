# ovnp-castle-capture (Windows)

A one-shot diagnostic. It records the card commands a Feitian Castle PKCS#11
driver (MATBAO-CA, VNPT-CA, …) sends while it logs in once and signs once.
The log tells us two things an open read-only adapter cannot guess: how the
PIN is presented to the token, and which key reference the token signs with.

## Safety (read this first)

- Your token locks after a few wrong PINs, and you have only one token.
- This program calls `C_Login` **exactly once**, from one place in the code.
  There is no retry loop. If login fails, it logs the error and stops.
- Before you type the PIN it checks the token's PIN counter. It refuses if
  the token is locked, is on its final try, or has no user PIN. If the
  counter is already low it warns you and makes you type `YES`.
- If it cannot create the log file, it stops **before** touching the token,
  so a login is never spent without a recording.
- Pressing Enter on an empty PIN stops the program safely, without logging in.
- **If the vendor driver opens its own PIN window at any point, press
  Cancel.** Typing the PIN there would be a second attempt.
- The session is read-only. The program never initialises, writes, creates,
  deletes, or changes anything on the token.
- The PIN is read without echo and wiped from memory right after the single
  login. It is never printed or written to the log.
- **But** the log *does* contain the VERIFY command, which encodes the PIN.
  Treat the log as a secret: send it only to yourself, and delete it when
  the analysis is done. Changing the token PIN afterwards is a reasonable
  precaution.

## Build

Build for the same architecture as the vendor DLL. Most CA drivers are
32-bit, so start with 32-bit. If the program reports **error 193**, the DLL is
the other architecture: rebuild as 64-bit. Error 193 happens before the
token is touched, so it costs nothing.

**Option A: Visual Studio Build Tools.** Open the *"x86 Native Tools Command
Prompt for VS"* (or *"x64 Native Tools…"* for a 64-bit DLL), then run:

```bat
cl /W4 /MT castle_capture.c /link winscard.lib shell32.lib
```

This produces `castle_capture.exe`.

**Option B: MinGW-w64.**

```bat
i686-w64-mingw32-gcc   -O2 -Wall castle_capture.c -o ovnp-castle-capture.exe -lwinscard -lshell32
x86_64-w64-mingw32-gcc -O2 -Wall castle_capture.c -o ovnp-castle-capture.exe -lwinscard -lshell32
```

The first line builds 32-bit and the second builds 64-bit.

## Run

1. Plug in the token. Close the vendor Token Manager, browser signing
   plugins and anything else that might hold the card.
2. Find the vendor PKCS#11 DLL. It is installed with the Token Manager, for
   example under `C:\Program Files (x86)\MATBAO-CA\...` or in
   `C:\Windows\SysWOW64\`. Its name usually contains `p11` or `pkcs11`.
3. Open a Command Prompt in the folder holding the exe, and run it with the
   DLL's full path in quotes:

   ```bat
   castle_capture.exe "C:\full\path\to\vendor_pkcs11.dll"
   ```

4. Read the token info it prints. Check the line
   `hooks (before C_Initialize): N import entries patched` and the count
   `APDUs captured so far`. If that count is **0**, press Enter on the empty
   PIN prompt to stop, and send the log. We need a different capture
   method, and no login is spent.
5. Otherwise, type the PIN once and press Enter.
6. The log is written to your Desktop (the OneDrive Desktop too) as
   `ovnp-castle-capture-YYYYMMDD-HHMMSS.log`. If the Desktop can't be used,
   it goes in the current folder. The program prints the exact path.
   Copy the log back to the Mac privately.

## What the log contains

- The token label, manufacturer, model and flags.
- Every command sent to the card (`>> C-APDU`) and every reply
  (`<< R-APDU`), in hex, with a hint for known commands. This includes the
  secure-messaging setup and the VERIFY command.
- The private key's attributes `CKA_ID`, `CKA_LABEL`, `0x80000100`,
  `CKA_CONTAINER_NAME` and `CKA_REAL_KEY_INDEX`, if the driver reports them.
- The test signature over the fixed text
  `OVNP Castle capture - single test signature`.
