# Authora for GNOME Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A GNOME Shell 42 (X11) top-bar 2FA authenticator. It unlocks with a 6-digit PIN (master password for recovery), and a Python helper holds all secrets and crypto.

**Architecture:** `extension.js` (legacy GJS imports API) draws an indicator and drop-down with St/Clutter. It talks to a long-running `python3` helper over JSON lines on stdin/stdout through `Gio.Subprocess` with async reads. The helper owns the vault: a random DEK wrapped by a master slot and a PIN slot (PIN ‖ keyring pepper), with Argon2id and AES-256-GCM. It also owns the attempt state, OTP generation, import/export and QR decoding (through a `gjs` + jsQR subprocess).

**Tech Stack:** GJS 1.72 / GNOME Shell 42 (St, Clutter, Gio, PanelMenu, PopupMenu), Python 3.10 stdlib + `argon2-cffi` + `cryptography` + PyGObject `Secret` (libsecret), `zenity`, vendored `jsQR` 1.4.0, `unittest`.

**Spec:** `docs/superpowers/specs/2026-12-02-authora-gnome-design.md`

## Global Constraints
- `metadata.json`: uuid `authora@niravpatel15`, `"shell-version": ["42"]`. Legacy `imports` API only, with no ES modules.
- Data dir `~/.local/share/authora-gnome/` (mode 0700). Files `vault.json`, `vault.json.bak`, `state.json` (mode 0600).
- Argon2id `m=65536, t=3, p=1`, salt 16 bytes, output 32 bytes. AES-256-GCM with a 12-byte IV; `ct` = ciphertext‖tag, base64.
- The password is normalised NFKC before Argon2 (matches Authora `envelope.ts`).
- Master password rules: ≥6 chars, ≥1 `[A-Z]`, ≥1 `[a-z]`, ≥1 digit, ≥1 non-alphanumeric.
- PIN: `^\d{6}$`, not weak (all same; ±1 runs; `ababab`, `abcabc`, `aabbcc`). Rejection text "Too easy to guess".
- PIN attempts: every 3rd failure → 60 000 ms lock; the 9th → PIN slot null + pepper deleted. Attempts are counted *before* checking the PIN (reserve-then-verify).
  - A lock stamped in the future is ignored.
- Master-password attempts: 3 free, then a 5 s wait doubling to 300 s.
- Defaults: auto-lock 15 min, clipboard clear 30 s.
- The extension never stores, caches or logs secrets. Input fields are cleared right after a request is sent.
- No synchronous I/O or subprocess waits on the shell main loop. UI transitions use `ease()` with 150–220 ms and `EASE_OUT_QUAD`.
- Error and UI copy, verbatim:
  - "Wrong PIN · N tries before a 1-minute lock"
  - "PIN locked · try again in m:ss"
  - "Too many wrong PINs. PIN erased. Unlock with your master password."
  - "Forgot PIN? Use master password"
  - "Copy a QR screenshot first"
  - "Encrypted backups from this app aren't supported. Import them into Authora for VS Code and export from there"

## Review Focus
1. Keyring locked or pepper missing → the PIN is unavailable and the master password unlocks with no data loss (Task 3 test `test_missing_pepper_falls_back_to_master`).
2. A helper crash or kill mid-session → the extension shows locked and respawns without a shell error (Task 6 manual check M6).
3. `vault.json` corrupt but `.bak` good → unlock uses `.bak` (Task 3 test `test_corrupt_main_uses_bak`).
4. A malformed request line or unknown op → an error response, and the helper keeps running (Task 5 test `test_bad_lines_do_not_kill_helper`).
5. An Authora backup containing battle/hex/hhex entries → all import with codes identical to Authora's (Task 4 test `test_imports_authora_fixture_all_types`).

---

### Task 1: OTP core, base32, otpauth URIs, migration (Python)

**Files:**
- Create: `helper/authora_helper/__init__.py`, `otp.py`, `b32.py`, `uri.py`, `migration.py`
- Test: `helper/tests/test_otp.py`, `helper/tests/test_uri.py`

**Interfaces:**
- Produces:
  - `Entry` (`@dataclass`): `id: str, type: str, issuer: str, account: str, secret: str, period: int, digits: int, algorithm: str, counter: int, pinned: bool`
  - `new_entry(**partial) -> Entry` (same defaults and clamping as `otp.ts newEntry`)
  - `validate_secret(e) -> None` (raises `ValueError`)
  - `generate_code(e, now_ms: int, offset_sec: int = 0) -> str`
  - `remaining_seconds(period, now_ms, offset_sec=0) -> int`
  - `b32decode(s) -> bytes`, `b32encode(b) -> str`
  - `split_label(s) -> (issuer|None, account)`, `parse_otpauth(uri) -> Entry`, `to_otpauth(e) -> str`
  - `parse_migration(uri) -> list[Entry]`
  - `Entry.to_dict()` / `Entry.from_dict(d)`

- [ ] **Step 1:** Write `test_otp.py` with the vectors from `authora/test/otp.test.ts`:
  - RFC 6238 SHA1/256/512 at t=59 000 → `94287082`, `46119246`, `90693936`
  - the offset case → `07081804`
  - `remaining_seconds(30, 59000) == 1`, `remaining_seconds(30, 60000) == 30`
  - HOTP counter 0..2 → `755224`, `287082`, `359152`
  - hhex → `755224`
  - battle → `94287082`
  - steam matches `^[23456789BCDFGHJKMNPQRTVWXY]{5}$`
  - base32 round-trip, tolerating spaces, lowercase and padding; `"ABC1"` raises
- [ ] **Step 2:** Write `test_uri.py`:
  - parse `otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=8&period=60` → issuer `GitHub`, account `me`, digits 8, period 60
  - `encoder=steam` → type `steam`
  - a missing secret raises
  - `to_otpauth` → `parse_otpauth` round-trip
  - `parse_migration`: build the payload in the test from protobuf bytes (field 1 → {1: secret, 2: "me", 3: "Acme", 4: 1, 5: 1, 6: 2}) → one TOTP entry, issuer `Acme`
- [ ] **Step 3:** Run `cd helper && python3 -m unittest -v`. Expected: ImportError failures.
- [ ] **Step 4:** Implement it as a straight port of `authora/src/core/{otp,base32,uri,migration}.ts`. Use `hmac`/`hashlib` and `urllib.parse`.
- [ ] **Step 5:** Run `python3 -m unittest -v`. Expected: all pass.
- [ ] **Step 6:** Commit: `feat(helper): OTP, base32, otpauth and migration parsing`.

### Task 2: Envelope crypto, rules, state with attempt limits

**Files:**
- Create: `helper/authora_helper/crypto.py`, `rules.py`, `state.py`
- Create fixture: `helper/tests/fixtures/authora-backup.json`, generated once by Authora's own `makeBackup` with `FAST_KDF_FOR_TESTS` and password `Fixture#1`, with one entry of each of the 6 types; plus `helper/tests/fixtures/authora-backup.codes.json` holding the codes at `now=59000` from Authora's `generateCode`. The generator script goes in `helper/tests/fixtures/make_fixture.mjs`, run with Node from the sibling `authora` checkout.
- Test: `helper/tests/test_crypto.py`, `test_rules.py`, `test_state.py`

**Interfaces:**
- Produces:
  - `crypto.KdfParams` (dict `{alg, salt, m, t, p}`)
  - `crypto.DEFAULT_KDF = {"m": 65536, "t": 3, "p": 1}`, `crypto.FAST_KDF = {"m": 1024, "t": 1, "p": 1}`
  - `derive_key(secret: bytes, kdf) -> bytes`
  - `seal_with_key(obj, key, kdf=None) -> dict`, `open_with_key(env, key) -> obj`
  - `seal(obj, password: str, cost) -> dict` (Authora envelope `{v:1,kdf,iv,ct}`), `open_envelope(env, password) -> obj`
  - `is_envelope(x) -> bool` (with `KDF_LIMITS` as in `envelope.ts`)
  - `WrongPasswordError`
  - `rules.password_problems(pw) -> list[str]` (empty = ok; items from `"length","upper","lower","digit","symbol"`)
  - `rules.is_pin_format(s)`, `rules.is_weak_pin(s)`
  - `state.State(path, now=time_ms)`:
    - `.settings() -> dict`, `.set_setting(k, v)`
    - `.pin_status() -> {lockedMs, failures}`
    - `.reserve_pin_attempt() -> int` (raises `PinLocked(wait_ms)`)
    - `.reset_pin()`, `.release_pin_attempt()`
    - `.check_password_throttle()` (raises `Throttled(wait_ms)`)
    - `.password_failed()`, `.password_ok()`
  - Writes are atomic under `fcntl.flock` on `state.json.lock`.

- [ ] **Step 1: Tests.**
  - `test_opens_authora_backup_fixture`: `open_envelope(fixture, "Fixture#1")["entries"]` has 6 entries.
  - `test_seal_open_roundtrip`, and a wrong password raises `WrongPasswordError`.
  - `test_is_envelope_rejects_huge_m` (`m=10**9`).
  - Rules: `"Ab1!xy"` ok; `"abcdef"` → `["upper","digit","symbol"]`; `"Ab1!x"` → `["length"]`; the weak PIN set from the Global Constraints.
  - State, with a fake clock:
    - three `reserve_pin_attempt` calls, then `PinLocked`;
    - after +60 001 ms it is allowed again;
    - a lock stamped 1 h in the future → `lockedMs == 0`;
    - a corrupt `state.json` → defaults;
    - password throttle: 3 free, the 4th within 5 s raises `Throttled`.
- [ ] **Step 2:** Generate the fixture: `node helper/tests/fixtures/make_fixture.mjs` (it imports `../../../../authora/dist`, or uses `npx tsx` on `authora/src/core`). Then run `python3 -m unittest`. Expected: FAIL (modules missing).
- [ ] **Step 3:** Implement. Use `argon2.low_level.hash_secret_raw(type=Type.ID, hash_len=32)` and `cryptography...AESGCM`.
- [ ] **Step 4:** Run `python3 -m unittest -v`. Expected: pass.
- [ ] **Step 5:** Commit: `feat(helper): Authora-compatible envelope, rules, attempt state`.

### Task 3: Vault with DEK, master slot, PIN slot and keyring pepper

**Files:**
- Create: `helper/authora_helper/keyring.py`, `vault.py`
- Test: `helper/tests/test_vault.py`

**Interfaces:**
- Consumes: Task 2 crypto, rules and state; Task 1 `Entry`.
- Produces:
  - `keyring.PepperStore` protocol: `get() -> bytes|None`, `set(b)`, `delete()`
  - `keyring.SecretPepperStore()`: libsecret schema `org.authora.gnome`, attribute `kind=pin-pepper`, sync calls (they run in the helper)
  - `keyring.MemoryPepperStore()` for tests
  - `vault.Vault(dir, pepper: PepperStore, state: State, cost=DEFAULT_KDF)`, with:
    - `exists() -> bool`, `is_unlocked`, `has_pin() -> bool` (pin slot present and pepper available)
    - `setup(password, pin)`: validates both; raises `ValueError(code)` with codes `"password_rules"` / `"pin_format"` / `"weak_pin"`
    - `unlock_pin(pin)`: reserve → derive → open the slot. Raises `WrongPin(tries_before_lock, failures, erased)` / `PinLocked` / `PinUnavailable`.
    - `unlock_password(pw)`: raises `WrongPasswordError` / `Throttled`
    - `lock()`
    - `entries() -> list[Entry]`, `add(*entries)`, `update(id, issuer, account)`, `delete(id)`, `next_counter(id)`
    - `set_pin(pin)` (while unlocked), `change_password(old, new)`
    - `export_backup(password) -> str` (Authora envelope JSON of `{entries}`; the password must equal the master password, otherwise `WrongPasswordError`)
  - Files are written atomically with fsync, and the previous version kept as `.bak` (as in `authora/src/core/vault.ts writeEnvelope`).

- [ ] **Step 1: Tests** (`FAST_KDF`, `MemoryPepperStore`, temp dir, fake clock):
  - `test_setup_then_unlock_with_pin_and_password`
  - `test_vault_file_has_no_plaintext` (`"JBSWY3DP" not in raw file`)
  - `test_wrong_pin_counts_then_locks_then_erases` (3 → `PinLocked`; after 9 failures across waits, `has_pin()` is False and the pepper is deleted; the password still unlocks)
  - `test_missing_pepper_falls_back_to_master` (delete the pepper → `has_pin()` False → `unlock_pin` raises `PinUnavailable` → `unlock_password` works, the entries are intact)
  - `test_copied_file_without_pepper_cannot_use_pin` (a new `Vault` on a copy of the files with a fresh `MemoryPepperStore` → `PinUnavailable`)
  - `test_change_pin_and_password_rewrap_without_reencrypting_data` (`data.ct` unchanged)
  - `test_corrupt_main_uses_bak`
  - `test_export_backup_opens_with_authora_envelope` (`open_envelope(json.loads(out), pw)`)
- [ ] **Step 2:** Run `python3 -m unittest tests.test_vault -v`. Expected: FAIL.
- [ ] **Step 3:** Implement. The PIN-slot secret is `pin.encode() + pepper` (32 bytes). Setup creates a 32-byte DEK and a 32-byte pepper. The vault data JSON is `{"entries": [...], "createdAt": ms}`.
- [ ] **Step 4:** Run `python3 -m unittest -v`. Expected: pass.
- [ ] **Step 5:** Commit: `feat(helper): vault with master and PIN key slots`.

### Task 4: Importers

**Files:**
- Create: `helper/authora_helper/importers.py`
- Test: `helper/tests/test_import.py`

**Interfaces:**
- Consumes: Tasks 1–2.
- Produces:
  - `import_any(text: str, password: str|None) -> ImportResult(entries, failed, needs_password: bool, format: str)`
  - `dedupe(existing, incoming) -> (added, duplicates)`
  - `UnsupportedEncrypted(Exception)` with the exact message from the Global Constraints

- [ ] **Step 1: Tests.**
  - `test_imports_authora_fixture_all_types`: no password → `needs_password`; with `Fixture#1` → 6 entries, and the codes at 59 000 equal `authora-backup.codes.json`.
  - Plain andOTP, 2FAS and Aegis samples (copy the samples from `authora/test/import.test.ts`).
  - otpauth lines plus a migration line.
  - An encrypted 2FAS (`servicesEncrypted`) and an encrypted Chrome (`"encrypted": true`) → `UnsupportedEncrypted`.
  - Dedupe on secret + issuer + account.
  - Imported entries get fresh ids.
- [ ] **Step 2:** Run and see it fail.
- [ ] **Step 3:** Port `authora/src/core/importers.ts`, minus the CryptoJS paths.
- [ ] **Step 4:** Run and see it pass.
- [ ] **Step 5:** Commit: `feat(helper): importers`.

### Task 5: Helper server, protocol and QR decode

**Files:**
- Create:
  - `helper/authora_helper/server.py`, `helper/authora_helper/qr.py`, `helper/authora-helper` (an executable `#!/usr/bin/env python3` shim that adds its dir to `sys.path` and calls `server.main()`)
  - `extension/qr/decode.js` (a gjs script: reads PNG bytes from a file argument, decodes with `GdkPixbuf`, runs jsQR, prints the text or nothing)
  - `extension/vendor/jsQR.js` (jsQR 1.4.0 `dist/jsQR.js` UMD, copied from `authora/node_modules/jsqr/dist/jsQR.js`, with a one-line legacy-imports export shim appended)
- Test: `helper/tests/test_server.py`, `helper/tests/test_qr.py`

**Interfaces:**
- Consumes: Tasks 1–4.
- Produces (wire protocol):
  - Request: `{"id": int, "op": str, ...args}`
  - Response: `{"id", "ok": true, "result": {...}}` or `{"id", "ok": false, "error": {"code", "message", "waitMs"?, "triesBeforeLock"?, "failures"?, "erased"?}}`
  - Ops and results:
    - `status` → `{state, pin: {available, lockedMs, failures}, passwordWaitMs}`
    - `setup{password,pin}`, `unlockPin{pin}`, `unlockPassword{password}`, `lock` → `{}`
    - `list` → `{entries: [{id, issuer, account, type, digits, period, counterBased, code, remaining}], now}`
    - `copy{id}` → `{code}`
    - `addManual{entry}` / `addUri{text}` → `{added, duplicates, failed}`
    - `addQr{pngBase64}` → same shape, or error `no_qr`
    - `update{id,issuer,account}`, `delete{id}`, `next{id}`
    - `setPin{pin}`, `changePassword{old,new}`
    - `export{path,password}` → `{path}`; `import{path,password?}` → `{added,duplicates,failed}` or error `needs_password`
    - `getSettings` / `setSetting{key,value}` (keys `autoLockMinutes` ∈ {1,5,15,30,60,0}, `clipboardClearSeconds` ∈ {15,30,60,0})
  - Error codes: `locked`, `wrong_pin`, `pin_locked`, `pin_unavailable`, `wrong_password`, `throttled`, `password_rules`, `pin_format`, `weak_pin`, `bad_request`, `unknown_op`, `not_found`, `unsupported_encrypted`, `needs_password`, `no_qr`, `internal`.
  - `qr.decode_png(png: bytes, gjs="gjs", script=<path to decode.js>) -> str|None` runs the subprocess with a 5 s timeout.
- Rules: requests are processed sequentially. stdout carries only protocol lines, and logs go to stderr without secrets. An `internal` error never includes the exception text when the request carried secret fields.

- [ ] **Step 1: Tests.** Spawn the real helper with env `AUTHORA_DATA_DIR=<tmp>`, `AUTHORA_FAST_KDF=1`, `AUTHORA_MEMORY_KEYRING=1`.
  - `test_full_flow`: status=setup → setup → list empty → addUri → list has a code matching `^\d{6}$` → lock → `unlockPin` wrong ×3 → `pin_locked` with `waitMs` → `unlockPassword` ok.
  - `test_bad_lines_do_not_kill_helper`: send `"nonsense\n"`, `{}` and `{"id":1,"op":"zzz"}` → error responses, then `status` still answers.
  - `test_qr_decodes_png`: a PNG generated with Python `qrcode`? *(not installed)* → use the fixture `helper/tests/fixtures/qr-otpauth.png`, generated once with Node `qrcode` from the `authora` node_modules. Then `decode_png` returns the otpauth text.
- [ ] **Step 2:** Run and see it fail.
- [ ] **Step 3:** Implement. Env flags only switch to test doubles when explicitly set.
- [ ] **Step 4:** Run `python3 -m unittest -v`. Expected: pass.
- [ ] **Step 5:** Commit: `feat(helper): JSON-lines server, QR decode`.

### Task 6: Extension: indicator, helper client, setup and lock screens

**Files:**
- Create:
  - `extension/metadata.json`, `extension/extension.js`, `extension/client.js`, `extension/pinBoxes.js`, `extension/views/setup.js`, `extension/views/locked.js`, `extension/stylesheet.css`
  - `Makefile` (`install`: rsync `extension/` → `~/.local/share/gnome-shell/extensions/authora@niravpatel15/` and copy `helper/` into `<ext>/helper/`; `test`: `cd helper && python3 -m unittest`; `zip`)

**Interfaces:**
- Consumes: the Task 5 protocol.
- Produces:
  - `client.HelperClient(helperPath)`: `.request(op, args) -> Promise<result>` (rejects with `{code, message, ...}`), `.destroy()`, `onDied` callback. Async line reads via `Gio.DataInputStream.read_line_async`. It respawns on the next request after a death.
  - `pinBoxes.PinBoxes({onComplete})`: an `St.BoxLayout` of 6 `St.Entry` (max length 1, password char `●`) with auto-advance, Backspace back, paste fill and auto-complete on the 6th digit. Methods `clear(shake)`, `setDisabled(b)`, `focus()`. `shake` is `ease translation_x` ±7 px over 3×60 ms.
  - Views share the interface `{actor, onShow(), destroy()}`. `extension.js` swaps views with a fade (`opacity` 0→255 plus `translation_y` 6→0, 180 ms).

- [ ] **Step 1:** Write `metadata.json`, `client.js`, `pinBoxes.js`, the setup view and the locked view, matching the approved mockup.
  - Setup: master password ×2 with a live rules checklist driven by a JS mirror of `rules.password_problems`, then PIN plus confirm, then a backup reminder line.
  - Locked: PIN boxes; the "Forgot PIN? Use master password" link switches to a password entry plus an Unlock button; countdown text while `pin.lockedMs > 0`; password throttle countdown.
  - Unlock success → the unlocked placeholder view (Task 7).
- [ ] **Step 2:** Run `make test && make install`. Then on X11 run `busctl --user call org.gnome.Shell /org/gnome/Shell org.gnome.Shell Eval s 'Meta.restart("Restarting…")'`, or ask the user to press Alt+F2 → `r`. Then `gnome-extensions enable authora@niravpatel15`.
  Expected: `journalctl --user -b -o cat /usr/bin/gnome-shell | grep -i authora` shows no errors.
- [ ] **Step 3: Manual checks:**
  - M1: first run, setup;
  - M2: PIN unlock on the 6th digit;
  - M3: 3 wrong PINs → countdown;
  - M4: forgot PIN → password unlock → offered a new PIN;
  - M5: the shell doesn't stutter during unlock (the orb pulses);
  - M6: `pkill -f authora-helper` while the menu is open → it shows locked, and the next unlock works.
- [ ] **Step 4:** Commit: `feat(extension): indicator, helper client, setup and lock views`.

### Task 7: Extension: unlocked list, copy, add, settings, auto-lock

**Files:**
- Create: `extension/views/list.js`, `extension/views/add.js`, `extension/views/settings.js`, `extension/ring.js`, `extension/dialogs.js` (async zenity open/save)
- Modify: `extension/extension.js` (auto-lock timer, screen-lock hook, clipboard clear)

**Interfaces:**
- Consumes: Task 6 `HelperClient`, `PinBoxes`, the view interface.
- Produces: `ring.Ring(size)` (`St.DrawingArea`, `.setProgress(frac, low)`); `dialogs.openFile(title) -> Promise<path|null>`, `dialogs.saveFile(title, defaultName) -> Promise<path|null>`.

- [ ] **Step 1: List view.**
  - Search entry (focused on open; Enter copies the first match).
  - Rows: avatar with hue from the issuer hash, issuer, account, code `xxx xxx`, and a ring that turns red when ≤5 s remain.
  - Click → `copy`, then `St.Clipboard.set_text(CLIPBOARD)`, the "COPIED" overlay fade, and `Main.notify("Authora", "Copied <issuer> code")`. Then clear after `clipboardClearSeconds`, only if the clipboard still equals the code.
  - Right-click menu: Rename, Delete (confirm), Next code (counter-based only).
  - One shared 1 s timer while the menu is open: rings update every second; at the earliest `remaining` boundary, call `list` again and flip the changed codes (opacity 255→0→255, 300 ms).
- [ ] **Step 2: Add view.**
  - Paste URI.
  - "From QR in clipboard": `St.Clipboard.get_content(CLIPBOARD, "image/png")` → `addQr`. With no image, show "Copy a QR screenshot first".
  - Manual form (issuer, account, secret, advanced type/algorithm/digits/period).
  - Import file (zenity → `import`; on `needs_password` ask for the backup password inline).
- [ ] **Step 3: Settings view.** Change PIN (new plus confirm, via `setPin`), Change master password, Export backup (zenity save plus the master password), Auto-lock and Clipboard clear selectors, Lock.
- [ ] **Step 4: Locking.**
  - The menu's `captured-event` and key presses reset the idle timer.
  - At `autoLockMinutes`, send `lock` and show the locked view.
  - `Main.sessionMode.connect("updated")` with `Main.sessionMode.isLocked` → lock.
  - `disable()` → lock, kill the helper, destroy the indicator.
- [ ] **Step 5:** Run `make test && make install`, restart the shell, then the manual checks:
  - M7: copy and clipboard clear;
  - M8: codes refresh with a flip at the boundary;
  - M9: search and Enter;
  - M10: add by URI, QR and manual;
  - M11: import the Authora fixture;
  - M12: export, then import it into VS Code Authora;
  - M13: auto-lock (set to 1 min);
  - M14: Super+L locks;
  - M15: no shell log errors.
- [ ] **Step 6:** Write a README (install: `sudo apt install python3-argon2` on other machines, `make install`, Alt+F2 `r`, enable; security notes; backup advice). Then commit: `feat(extension): codes list, add, settings, auto-lock`.
