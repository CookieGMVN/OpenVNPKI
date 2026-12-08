# ovnp-castle-capture (Windows)

A one-shot diagnostic. It records the card commands that a Feitian Castle PKCS#11 driver (MATBAO-CA, VNPT-CA, …) sends while it logs in once and signs once. We wrote it to learn two things a read-only open adapter can't guess: how the driver presents the PIN to the token, and which key reference the token signs with. What one run on a MATBAO-CA token showed is in [docs/research/feitian-castle-epass2003.md](../../docs/research/feitian-castle-epass2003.md).

## Read this before you run it

Your token locks after a few wrong PINs, and you probably don't have a spare. The program is built around that.

It calls `C_Login` exactly once, from one place in the code. There's no retry loop: if the login fails, it logs the error and stops. Before you type the PIN, it checks the token's PIN counter and refuses to go on if the token is locked, is on its final try, or has no user PIN. If the counter is already low, it warns you and makes you type `YES`. If it can't create the log file, it stops before touching the token, so a login is never spent without a recording. Pressing Enter on an empty PIN stops it safely without logging in.

If the vendor driver opens its own PIN window at any point, press Cancel. Typing the PIN there would be a second attempt.

The session is read-only. The program never initialises, writes, creates, deletes or changes anything on the token. It reads the PIN without echo, wipes it from memory right after the single login, and never prints it or writes it to the log.

The log does contain the command that presents the PIN, though: a VERIFY on some tokens, or, on MATBAO-CA's, an EXTERNAL AUTHENTICATE cryptogram derived from the PIN. Either one can give the PIN away. Treat the log as a secret: send it only to yourself, and delete it when the analysis is done. Changing the token's PIN afterwards is a reasonable precaution.

## Build

Build for the same architecture as the vendor DLL. Most CA drivers are 32-bit, so start with that. If the program reports error 193, the DLL is the other architecture and you need to rebuild as 64-bit. Error 193 happens before the token is touched, so it costs nothing.

With Visual Studio Build Tools, open the "x86 Native Tools Command Prompt for VS" (or "x64 Native Tools…" for a 64-bit DLL) and run:

```bat
cl /W4 /MT castle_capture.c /link winscard.lib shell32.lib
```

That produces `castle_capture.exe`.

With MinGW-w64, the first line builds 32-bit and the second builds 64-bit:

```bat
i686-w64-mingw32-gcc   -O2 -Wall castle_capture.c -o ovnp-castle-capture.exe -lwinscard -lshell32
x86_64-w64-mingw32-gcc -O2 -Wall castle_capture.c -o ovnp-castle-capture.exe -lwinscard -lshell32
```

## Run

1. Plug in the token. Close the vendor Token Manager, browser signing plugins and anything else that might hold the card.
2. Find the vendor PKCS#11 DLL. It's installed with the Token Manager, for example under `C:\Program Files (x86)\MATBAO-CA\...` or in `C:\Windows\SysWOW64\`. Its name usually contains `p11` or `pkcs11`.
3. Open a Command Prompt in the folder with the exe, and run it with the DLL's full path in quotes:

   ```bat
   castle_capture.exe "C:\full\path\to\vendor_pkcs11.dll"
   ```

4. Read the token info it prints. Look at the line `hooks (before C_Initialize): N import entries patched` and at the `APDUs captured so far` count. If that count is 0, press Enter at the empty PIN prompt to stop, and send us the log. It means we need a different capture method, and you haven't spent a login.
5. Otherwise, type the PIN once and press Enter.
6. The log is written to your Desktop (the OneDrive Desktop works too) as `ovnp-castle-capture-YYYYMMDD-HHMMSS.log`. If the Desktop can't be used, it goes in the current folder; the program prints the exact path. Copy the log back to the Mac privately.

## What the log contains

- The token label, manufacturer, model and flags.
- Every command sent to the card (`>> C-APDU`) and every reply (`<< R-APDU`), in hex, with a hint for known commands. That includes the secure-messaging setup and the command that presents the PIN.
- The private key's attributes `CKA_ID`, `CKA_LABEL`, `0x80000100`, `CKA_CONTAINER_NAME` and `CKA_REAL_KEY_INDEX`, if the driver reports them.
- The test signature over the fixed text `OVNP Castle capture - single test signature`.
