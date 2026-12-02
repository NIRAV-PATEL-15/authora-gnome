# Authora for GNOME: Design

## Intent
A 2FA authenticator living in the GNOME top bar, styled after the gnome-clipboard indicator the user already runs.
Clicking the 🛡 icon drops down a menu. When locked, it shows six PIN boxes that unlock on the 6th digit with no Enter.
When unlocked, it shows the accounts with live codes, and a click copies one. The user wants it **smooth, with no jerks**:
nothing may ever freeze the top bar or the mouse.
It is a separate project from the VS Code extension. It has its own vault and is for the user's own desktop.

## Target and constraints
- **GNOME Shell 42 on X11** (Ubuntu 22.04, gjs 1.72): legacy extension API (`imports.ui.*`, `ExtensionUtils`, no ES modules).
  `metadata.json` declares `"shell-version": ["42"]`.
- **Python 3.10 helper** (system `python3`). Its dependencies are `argon2-cffi` (apt `python3-argon2`), `cryptography`
  (apt `python3-cryptography`, preinstalled) and libsecret through PyGObject (`gi.repository.Secret`, preinstalled).
  All three are present on the user's machine today.
- `zenity` is available for file open/save dialogs, since GNOME Shell has none.
- No QR library is installed (`zbarimg`, `pyzbar` are absent). See "Adding accounts".

## Goals
1. **Top-bar indicator:** a shield icon in the panel's right area. Clicking it opens a drop-down (~340 px wide), matching the
   approved mockup (`authora/.superpowers/brainstorm/*/content/gnome-topbar.html`).
2. **First run, once:**
   - (a) **Create a master password**, used only for recovery. Rules: ≥10 characters, at least one capital, one small letter, one
     digit and one symbol (any non-alphanumeric); not a common password (`rules.py` COMMON_WORDS) and not containing the PIN.
     These apply to new passwords only (setup, change); an existing shorter password keeps unlocking. A live checklist ticks each rule. The password is typed twice, and
     **Continue** is enabled only when all rules pass and both entries match.
   - (b) **Choose a 6-digit PIN**, then confirm it in six boxes. It saves automatically on a match. Weak PINs are rejected with
     "Too easy to guess" (same rule as the VS Code version: all digits the same, straight runs, `ababab`/`abcabc`/`aabbcc`).
3. **Daily unlock:** six PIN boxes, auto-submit on the 6th digit, a shake and clear on a wrong PIN.
   - The link **"Forgot PIN? Use master password"** switches to a password field.
   - A master-password unlock then asks for a new PIN (skippable).
4. **Wrong-PIN rules** (same as the VS Code version):
   - 3 wrong → 1-minute PIN lock with a live countdown;
   - 9 wrong → the PIN is erased and the master password is required;
   - the master password always works.
   - Master-password attempts are throttled: 3 free, then 5 s doubling to 5 min; after 20 wrong in a row, 1 hour per attempt.
     The count is kept in state.json, so restarting the helper or logging out does not reset it.
   - All counters survive a shell restart.
5. **Unlocked view:**
   - search box (focused on open, filters as you type, Enter copies the first match);
   - account rows: coloured avatar letter, issuer, account, code in large mono digits, a countdown ring (red in the last 5 s);
   - click a row to copy: "COPIED" flash and a desktop notification;
   - the bottom row has **Add**, **Lock** and **Settings**.
   - Codes refresh exactly at period boundaries with a short flip animation.
6. **Clipboard:** the code is copied to the CLIPBOARD selection and cleared after 30 s, but only if it is still there.
7. **Locking:**
   - manual (Lock button);
   - after **15 min** without interaction with the menu (setting);
   - when the screen locks (session mode `unlock-dialog`);
   - when the extension is disabled or the shell restarts.
   - The vault always starts locked.
8. **Settings (a sub-view inside the drop-down):**
   - Change PIN (needs the current PIN or the master password);
   - Change master password (needs the current one);
   - Export encrypted backup;
   - Import;
   - Auto-lock minutes (1, 5, 15, 30, 60, never);
   - Clipboard clear seconds (15, 30, 60, never).
9. **Adding accounts (Add sub-view):**
   - paste an `otpauth://` or `otpauth-migration://` link;
   - QR image from the clipboard;
   - manual entry (issuer, account, secret, plus advanced: type TOTP/HOTP/Steam, SHA1/256/512, digits 6–8, period);
   - import from a file.
   - Edit (rename) and delete come from a row's context menu (right-click or long-press), with a confirm before delete.
10. **OTP coverage:** all six Authora types: `totp`, `hotp`, `battle`, `steam`, `hex`, `hhex`; SHA1/256/512; 1–10 digits; custom period.
    The behaviour must equal `authora/src/core/otp.ts`, so an Authora backup imports with working codes for every
    entry. HOTP/hhex rows get a "next code" action. Manual entry offers TOTP/HOTP/Steam; the other types arrive only by import
    *(designer's call)*.

## Non-goals
- GNOME 43+/45+ (ES-module API), publishing on extensions.gnome.org. (Wayland on GNOME 42 is supported since 1.1.0: nothing in the code is X11-specific; `make test-wayland` loads it in a headless Wayland-only shell.)
- Sharing or syncing with the VS Code Authora vault. It can be *imported* once from an Authora backup file.
- Cloud backup, autofill, a global keyboard shortcut, a preferences window (`prefs.js`).

## Anti-goals (failure even if it works)
- Any freeze or stutter of the shell: Argon2, file I/O, QR decoding and dialogs must never run on the shell's main loop.
- Secrets **kept** in the gnome-shell process. What the user types (PIN boxes, password fields, manual secret,
  pasted `otpauth` links) passes through the shell only long enough to send one request. The field is cleared right after
  sending, and the shell never stores, caches or logs it. Keys, the DEK, the pepper and stored secrets live only in the
  helper. Nothing secret is written to logs or `journalctl` *(designer's call)*.
- A vault file that can be cracked through the PIN alone, if copied off the machine.
- Losing the vault because of wrong PINs or a missing keyring.

## Approaches considered
- **A. GJS extension + long-running Python helper (chosen).** Fast native Argon2 (about 0.5 s), keeps secrets out of the shell,
  and works on this machine today. One-time `apt install python3-argon2` on other machines.
- **B. GJS extension + pure-JS crypto helper under `gjs`.** No dependencies, but Argon2 takes 2–4 s per unlock, which is
  "not smooth", and there's more crypto code to own.
- **C. Everything inside the extension.** Rejected: Argon2 on the shell main loop freezes the whole desktop.
- (Reusing the VS Code extension's Node code was rejected: Node exists only via nvm and isn't visible to GNOME Shell.)

## Architecture
```
gnome-shell ── extension.js (St/Clutter UI, PanelMenu.Button)
                   │  JSON lines over stdin/stdout (Gio.Subprocess, async reads only)
                   ▼
              authora-helper (python3) ── vault.json, state.json   (~/.local/share/authora-gnome/, 0700 dir, 0600 files)
                   └── GNOME Keyring (libsecret), in-memory *session* collection only: PIN pepper
```
- The extension spawns the helper on `enable()` and kills it on `disable()`. If the helper dies, the UI shows "locked" and
  respawns it on the next open.
- **Protocol** (one JSON object per line; requests carry an `id` and responses echo it):
  - `status` → `{state: "setup" | "locked" | "unlocked", pin: {available, lockedMs, failures}, masterThrottleMs}`
  - `setup {password, pin}`, `unlockPin {pin}`, `unlockPassword {password}`, `lock`
  - `list` → `[{id, issuer, account, type, digits, period, code, counterBased}]`
    - The helper computes the codes. The extension calls `list` when the menu opens and at each period boundary.
  - `copy {id}` → `{code}` (the code goes to the shell clipboard; the helper never touches the clipboard)
  - `add {entry}`, `addUri {text}`, `addQr {pngBase64}`, `update {id, issuer, account}`, `delete {id}`, `next {id}`
  - `setPin {pin}`, `changePassword {old, new}`, `export {path, password}`, `import {path, password?}`, `settings get/set`
  - Errors: `{id, error: {code, message, waitMs?, triesBeforeLock?, erased?}}`
- **Smoothness rules:**
  - every request is async; the UI never waits synchronously;
  - while a request runs, the relevant widget shows a busy state (e.g. the lock orb pulses);
  - animations use `actor.ease({ duration: 150–220, mode: EASE_OUT_QUAD })` for the drop/fade between views, the PIN shake
    (`translation_x`), the "COPIED" flash and the code flip;
  - countdown rings are `St.DrawingArea`s repainted once per second by a single shared timer, which only runs while the
    menu is open.

## Vault format (`vault.json`, versioned)
```
{ "v": 1,
  "data":   { "iv", "ct" },                       // AES-256-GCM over JSON {entries:[…], createdAt, pinPepper?} with a random 32-byte DEK
  "master": { "kdf": {argon2id, salt, m, t, p}, "iv", "ct" },   // DEK wrapped by Argon2id(master password)
  "pin":    { "kdf": {…}, "iv", "ct" } | null }  // DEK wrapped by Argon2id(PIN ‖ pepper)
```
- **KDF:** Argon2id with `m=65536` (64 MiB), `t=3`, `p=1`, a 16-byte salt and a 32-byte output for both slots.
- **Pepper:** 32 random bytes, never stored on disk in the clear. It is kept in two places:
  - inside the encrypted `data` (`pinPepper`, base64), so only the DEK can reveal it;
  - for the current login session only, in GNOME Keyring's in-memory **session** collection (`Secret.COLLECTION_SESSION`;
    libsecret schema `org.authora.gnome`, attribute `kind=pin-pepper`). That collection is never locked and is wiped at
    logout and reboot. Lookups read only that collection and never unlock anything, so they can't prompt.
  - **The PIN only works within a login session.** After a reboot or logout the session copy is gone, the PIN is
    unavailable, and the master password is needed once; that unlock puts the pepper back into the session collection,
    and the same PIN works again until logout. A stolen powered-off disk (vault, state and login keyring) therefore holds
    no pepper and can only be attacked through the master password.
  - Older versions kept the pepper in the persistent login keyring. The helper deletes any such copy (skipping locked
    items, which are retried at the next start). A vault without `pinPepper` in its data has its PIN slot erased at the
    next master-password unlock, and the user is offered a new PIN.
  - A missing pepper is never an error that loses data, and it doesn't count as a wrong PIN.
- **Writes** are atomic (temp file + fsync + rename), and the previous good file is kept as `vault.json.bak`, as in Authora.
- **Changing the PIN** writes the new PIN slot and the new pepper (inside the data) to disk first, twice so the old slot
  leaves `vault.json.bak`, and only then gives the pepper to the session keyring. **Changing the master password** rewraps
  the DEK in a new master slot without re-encrypting the data.
- **Erasing the PIN** (9 failures) sets `"pin": null`, removes `pinPepper` from the data when unlocked (otherwise at the
  next master-password unlock), deletes the session pepper, and writes twice.
- **`state.json`** holds the attempt counters `{pinFailures, pinLockedAt, pwFailures, pwBlockedUntil}` and settings
  `{autoLockMinutes: 15, clipboardClearSeconds: 30}`.

## Backups and import
- **Export:**
  - a `zenity --file-selection --save` dialog;
  - the user re-enters the master password;
  - the file is in **Authora's VS Code envelope format** (`{v:1, kdf:{alg:"argon2id",salt,m,t,p}, iv, ct}` over `{entries}`),
    so either app can import it.
  - An export is offered right after first-run setup ("Keep a backup: forgetting both secrets loses every account").
- **Import:** Authora backups (asks for the backup password), andOTP / 2FAS / Aegis **plain** JSON, and `otpauth` /
  `otpauth-migration` lines. **Not supported:** CryptoJS-encrypted formats (encrypted Chrome-Authenticator backups,
  encrypted 2FAS). The import shows "Encrypted backups from this app aren't supported. Import them into Authora for
  VS Code and export from there" *(designer's call)*.
  Entries get fresh ids, and duplicates (same secret + issuer + account) are skipped.
  Port the logic of `authora/src/core/importers.ts` and `migration.ts`.

## Adding by QR
- `St.Clipboard` gives the image (`image/png`), which is sent to the helper as `addQr {pngBase64}`.
- The **helper** runs the decoder, a short-lived `gjs` subprocess with vendored `jsQR` (the same library the VS Code
  version uses), and adds the decoded `otpauth` entries itself. The decoded secret never re-enters the shell.
  The response is only `{added, duplicates, failed}` *(designer's call)*.
- If the clipboard has no image, the button says "Copy a QR screenshot first".

## Testing
- **Helper:** stdlib `unittest`, run with `python3 -m unittest`. Cover:
  - OTP vectors (RFC 4226/6238 and Steam), matching Authora's `test/otp.test.ts` values;
  - vault setup and unlock with the PIN, the master password, and pepper missing;
  - PIN and password rules;
  - attempt limits (3 → 60 s, 9 → erase, persisted, parallel requests serialised);
  - slot rewrap on PIN or password change;
  - export/import round-trip with the VS Code envelope;
  - importers; protocol error shapes.
  - Use cheap KDF parameters in tests.
- **Extension:** a manual checklist on the real desktop:
  - install, enable, first run, PIN unlock, wrong PINs, forgot-PIN, copy plus clipboard clear;
  - auto-lock, screen-lock lock, add (URI/QR/manual), import, export;
  - shell restart (Alt+F2 `r`).
- A `make install` target copies the extension to `~/.local/share/gnome-shell/extensions/authora@niravpatel15/`.

## Calls made by the designer (the user can override)
- UUID `authora@niravpatel15`, project folder `~/workspace/extentions/authora-gnome`, data in `~/.local/share/authora-gnome/`.
- The Settings and Add screens are sub-views inside the drop-down, not separate windows.
- Desktop notification on copy; clipboard clear after 30 s.
- Exports use the VS Code Authora backup format.
- No global keyboard shortcut in v1.

## Left to the builder
- File and module layout inside the extension and the helper.
- Exact St widget structure and CSS (follow the mockup's look: rounded 14 px menu, Adwaita-dark colours, accent `#3584e4`).
- How `jsQR` is vendored for `gjs` (wrap it as a legacy `imports` module).
- Handling of a helper crash mid-request (fail the request, respawn, show locked).
