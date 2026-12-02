# Keyboard shortcut: Design (small change)

**Intent:** open Authora from the keyboard. Approved in chat on 2026-12-02. The user uninstalled Authora for VS Code,
so its Ctrl+Alt+2 no longer conflicts.

- **Default: Ctrl+Shift+1 (the user's choice; originally Ctrl+Alt+2).** It toggles the 🛡 menu.
  - Locked: focus goes straight to the PIN boxes.
  - Unlocked: focus goes to search; Enter copies the first match.
  - Esc closes.
- Works on Wayland and X11, in normal mode, the overview and while another popup is open.
- **Changeable** via GSettings key `toggle-menu` in schema `org.gnome.shell.extensions.authora`, shipped in
  `extension/schemas/` and compiled at install/zip time. Mutter picks up changes live. The README documents the
  `gsettings` command, and Settings shows the current shortcut (read-only, no in-menu key recorder).
- **Approaches considered:**
  - Built-in keybinding via `Main.wm.addKeybinding` (chosen).
  - A GNOME custom shortcut running a command. Rejected: it still needs an extension-side entry point, and per-machine
    manual setup.
- **Test:** the Wayland sandbox test still reports ENABLED. A missing or invalid schema would put the extension in the
  ERROR state.
