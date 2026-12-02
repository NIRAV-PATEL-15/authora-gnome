# Authora for GNOME

Two-factor (2FA) codes in your GNOME top bar. Click the 🛡 icon, type your 6-digit PIN, and click an account to copy its
code. Your secrets are encrypted on your machine: no account, no cloud, no telemetry.

It's the GNOME companion to [Authora for VS Code](https://github.com/NIRAV-PATEL-15/authora). The two apps keep separate
vaults, but each can import the other's encrypted backup.

## Features
- **Top-bar menu** with search, live codes and a countdown ring that shows the seconds left. Click a row to copy.
  The clipboard clears itself after 30 s.
- **Quick unlock with a 6-digit PIN.** It unlocks on the 6th digit, so there's no Enter to press.
- **Master password for recovery.** You set it once, the first time you open Authora. Use it with "Forgot PIN?".
- **Code types:** TOTP, HOTP, Steam Guard, Battle.net and hex secrets; SHA-1/256/512; 6–8 digits; custom periods.
- **Add accounts** from a QR screenshot in your clipboard, an `otpauth://` link (Google Authenticator export links work too),
  by typing the details, or by importing a backup.
- **Import** from Authora (VS Code or GNOME), andOTP, 2FAS, Aegis (unencrypted exports), Chrome Authenticator (unencrypted)
  and `otpauth` text files.
- **Encrypted backup export** that also opens in Authora for VS Code.
- **Locks itself** after a period without use (15 min by default), whenever the screen locks, and when GNOME restarts.

## Requirements
- **GNOME Shell 42, on Wayland or X11.** This is Ubuntu 22.04, with either the default "Ubuntu" (Wayland) session
  or "Ubuntu on Xorg".
  - Check with `gnome-shell --version`; `echo $XDG_SESSION_TYPE` tells you which session you're in.
  - Newer GNOME versions (43+, e.g. Ubuntu 24.04) are not supported yet.
- Python 3 with `argon2`, `cryptography` and PyGObject, plus `zenity` for file dialogs. On Ubuntu:

  ```bash
  sudo apt install python3-argon2 python3-cryptography python3-gi gir1.2-secret-1 zenity
  ```

  Ubuntu already includes everything except `python3-argon2`.

  The helper always runs with the system interpreter, `/usr/bin/python3` (never whatever `python3` is first on
  `PATH`), and ignores `PYTHONPATH` and the other `PYTHON*` variables, so these packages must be importable by
  `/usr/bin/python3` itself.

## Install
**From source:**

```bash
git clone https://github.com/NIRAV-PATEL-15/authora-gnome.git
cd authora-gnome
make install
```

Then:
1. Load it into GNOME Shell:
   - **Wayland** (Ubuntu's default): log out and log back in.
   - **X11** ("Ubuntu on Xorg"): press **Alt+F2**, type **`r`**, press **Enter**. Your windows stay open.
2. Enable the extension. You can also use the Extensions app.

   ```bash
   gnome-extensions enable authora@niravpatel15
   ```

The 🛡 icon appears in the top bar.

**From a release zip:** download `authora@niravpatel15.zip` from
[Releases](https://github.com/NIRAV-PATEL-15/authora-gnome/releases), then:

```bash
gnome-extensions install --force authora@niravpatel15.zip
```

Load it (Wayland: log out and back in; X11: Alt+F2 → `r`) and enable it as above.

**Update:** `git pull && make install`, then log out and back in (Wayland) or Alt+F2 → `r` (X11).

**Uninstall:**
```bash
gnome-extensions disable authora@niravpatel15
make uninstall              # or: rm -rf ~/.local/share/gnome-shell/extensions/authora@niravpatel15
rm -rf ~/.local/share/authora-gnome   # deletes your vault. Export a backup first!
```

## First run
1. **Create a master password.** It needs 10+ characters with a capital letter, a small letter, a digit and a symbol,
   and it can't be a common password (like `Password123!`) or contain your PIN.
   It's your recovery key and there is **no way to reset it**.
2. **Choose a 6-digit PIN** and type it again to confirm. Easy PINs like `123456` or `111111` are refused.
3. **Export a backup** (⚙ Settings → Backup → Export) and keep it somewhere safe.

## Daily use
| To… | Do this |
|---|---|
| Open Authora from the keyboard | **Ctrl+Shift+1**, then type your PIN (or search and press Enter to copy). Esc closes |
| Unlock | Click 🛡 and type your PIN |
| Copy a code | Click the account, or type in search and press Enter |
| Add an account | ＋ Add → QR from clipboard / Paste a link / Enter manually / Import file |
| Add from a QR on screen | Take an area screenshot of the QR **to the clipboard**, then ＋ Add → QR from clipboard |
| Rename or delete | Right-click the account |
| Get the next HOTP code | Click ↻ on the account |
| Lock now | 🔒 Lock |
| Change PIN or password, export, timings | ⚙ Settings |

**Change the shortcut** (it takes effect immediately; Settings shows the current one):
```bash
gsettings --schemadir ~/.local/share/gnome-shell/extensions/authora@niravpatel15/schemas \
  set org.gnome.shell.extensions.authora toggle-menu "['<Super><Alt>a']"
# turn it off: ... toggle-menu "[]"      back to the default: ... reset ... toggle-menu
```

**Wrong PINs:** 3 wrong PINs lock the PIN for 1 minute. After 9 wrong PINs in a row, the PIN is erased and you
unlock with your master password, then choose a new PIN. The master password always works. Repeated wrong passwords are
slowed down (5 s, doubling up to 5 min; after 20 wrong in a row, one try per hour). Restarting doesn't reset this.

## Moving from another authenticator
| From | How |
|---|---|
| Authora for VS Code | VS Code: Authora → Backup & export → **Export encrypted backup**. Here: ＋ Add → Import file, then enter that backup's password |
| Google Authenticator | Transfer accounts → screenshot the QR → ＋ Add → QR from clipboard |
| andOTP / 2FAS / Aegis | Export an **unencrypted** JSON backup → ＋ Add → Import file |
| Encrypted Chrome Authenticator / 2FAS backups | Import them into Authora for VS Code first, then export from there |

## How it keeps your secrets safe
- **GNOME Shell never stores your secrets.** A small Python helper process holds the secrets and does all the crypto.
  The top-bar menu only ever receives account names and the current codes. A secret you type or paste in (a secret
  key, an `otpauth://` link, a QR screenshot, a password or PIN) passes through the shell only for the one request
  that hands it to the helper and is never kept there. After you add an account from the clipboard, Authora clears the
  clipboard if it still holds that QR image or link. All communication is asynchronous, so the desktop never freezes
  while Argon2 runs.
- **The vault** (`~/.local/share/authora-gnome/vault.json`, owner-only permissions) is encrypted with AES-256-GCM using a
  random key. That key is stored twice:
  - locked with your **master password** (Argon2id, 64 MiB, 3 passes);
  - locked with your **PIN plus a random 32-byte secret (the "PIN key")**.

  The PIN key is never written to disk in the clear. It's stored inside the encrypted vault (only your master password
  or PIN can reveal it) and, while you're logged in, in GNOME Keyring's in-memory *session* store, which is wiped when
  you log out or shut down.
- **The PIN only works within a login session**, like a phone that asks for its passcode after a restart. After
  restarting or logging in, unlock once with your master password; then your PIN works until you log out. So a stolen
  laptop that's powered off, a disk image or a backup of your home folder (even including your login keyring) can only
  be attacked through the master password, never through the 1,000,000 possible PINs. That's why the master password
  must be strong and unique.
- **Full-disk encryption is still recommended** (on Ubuntu: "Encrypt the new Ubuntu installation" / LUKS at install time).
  Authora's vault is safe on an unencrypted disk, but the rest of your system isn't, and someone who can tamper with an
  unencrypted disk could plant software that captures what you type the next time you log in.
- **If GNOME Keyring is unavailable,** the PIN simply isn't offered and you use the master password. Nothing is lost.
- **Wrong-PIN attempts are counted before the PIN is checked,** and the count is stored on disk, so restarting doesn't
  reset it.
- **Network:** none. Authora for GNOME makes no network requests.

**Limits you should know:**
- While you're logged in, anyone who can run programs as you can read the PIN key from the session keyring and try all
  1,000,000 PINs offline. That's the same trust level as your logged-in session itself (such a program could also just
  watch you type). Lock your screen when you step away.
- There's **no recovery** if you forget both the PIN and the master password. Keep an exported backup.

## Troubleshooting
- **No 🛡 icon after enabling:** load the new code: log out and back in on Wayland, or Alt+F2 → `r` on X11. Then check
  `gnome-extensions info authora@niravpatel15` and the logs:
  `journalctl --user -b -o cat /usr/bin/gnome-shell | grep -i authora`.
- **"Authora could not start":** install `python3-argon2` (see Requirements), then reopen the menu.
- **"Copy a QR screenshot first":** the screenshot must go to the clipboard, not just to a file. Or open the saved image,
  copy it, and try again.
- **PIN not offered:** your keyring may be locked (for example with auto-login). Unlock with the master password.

## Develop
```bash
make test        # helper unit tests (python3 -m unittest)
make test-gjs    # runs the real extension client against the real helper under gjs
make check       # JavaScript syntax check
make install     # copy into ~/.local/share/gnome-shell/extensions (then log out/in, or Alt+F2 → r on X11)
make test-wayland # load the extension in a hidden Wayland-only GNOME Shell sandbox and check it enables cleanly
make zip         # build build/authora@niravpatel15.zip for a release
```

**Layout:**
- `extension/`: GNOME Shell extension (GJS, legacy `imports` API for Shell 42)
  - `extension.js`: the indicator
  - `client.js`: talks to the helper
  - `views/`: screens
  - `qr/decode.js` and `vendor/jsQR.js`: QR decoding
- `helper/`: Python helper
  - `authora_helper/server.py`: JSON-lines protocol on stdin/stdout
  - `vault.py`, `crypto.py`, `state.py`, `otp.py`, `importers.py`: the logic
  - `tests/`: unit tests and fixtures
- `docs/superpowers/`: design and implementation plan.

Logs and debugging: `journalctl --user -f -o cat /usr/bin/gnome-shell`.

## Publishing
- **GitHub release:** `make zip`, then attach `build/authora@niravpatel15.zip` to a release.
- **extensions.gnome.org:** possible, but review is stricter. It requires a GNOME version matching your target, no bundled
  binaries, and a clear explanation of the Python helper. The zip from `make zip` is the upload format.

## License
MIT. See [LICENSE](LICENSE). Bundles [jsQR](https://github.com/cozmo/jsQR) 1.4.0 (Apache-2.0) in `extension/vendor/`.
