'use strict';
// Authora for GNOME: 2FA codes in the top bar. All secrets live in the Python helper.
const { GObject, St, GLib, Meta, Shell } = imports.gi;
const Main = imports.ui.main;
const PanelMenu = imports.ui.panelMenu;
const PopupMenu = imports.ui.popupMenu;
const ExtensionUtils = imports.misc.extensionUtils;
const Me = ExtensionUtils.getCurrentExtension();
const ui = Me.imports.ui;
const { HelperClient } = Me.imports.client;
const { fadeIn } = Me.imports.anim;
const { Life } = Me.imports.life;
const { SetupView } = Me.imports.views.setup;
const { LockedView } = Me.imports.views.locked;
const { ListView } = Me.imports.views.list;
const { AddView } = Me.imports.views.add;
const { SettingsView } = Me.imports.views.settings;
const { PinSetupView } = Me.imports.views.pinSetup;

const Indicator = GObject.registerClass(
class AuthoraIndicator extends PanelMenu.Button {
    _init(client) {
        super._init(0.0, 'Authora', false);
        this._client = client;
        this._life = new Life();
        this._view = null;
        this._lastActivity = Date.now();
        this._unlocked = false;
        this._settings = { autoLockMinutes: 15, clipboardClearSeconds: 30 };
        this._clipTimer = 0;
        this._clipClear = null;
        this._pending = null;

        this.add_child(ui.icon('authora-symbolic.svg', 16, 'system-status-icon'));
        this._host = new St.BoxLayout({ vertical: true, style_class: 'authora-menu', x_expand: true });
        const item = new PopupMenu.PopupBaseMenuItem({ reactive: true, activate: false, hover: false, can_focus: false, style_class: 'authora-item' });
        item.add_child(this._host);
        this.menu.addMenuItem(item);
        this.menu.actor.add_style_class_name('authora-popup');
        this.menu.connect('open-state-changed', (_m, open) => (open ? this._onOpen() : this._onClose()));
        this.menu.actor.connect('captured-event', () => {
            this._lastActivity = Date.now();
            return false;
        });

        // Views may call back after an await; once the indicator is destroyed every call is a no-op.
        const live = fn => (...args) => (this._life.dead ? undefined : fn(...args));
        this.ctx = {
            client,
            route: live(() => this._route()),
            unlocked: live(opts => this._afterUnlock(opts)),
            showList: live(() => this._show(new ListView(this.ctx))),
            showAdd: live(() => this._show(new AddView(this.ctx))),
            showSettings: live(() => this._show(new SettingsView(this.ctx))),
            lockNow: live(() => this.lockNow()),
            copyCode: live((code, name) => this._copy(code, name)),
            notify: live(text => Main.notify('Authora', text)),
            touch: live(() => (this._lastActivity = Date.now())),
            settingsChanged: live(s => (this._settings = s)),
            /** Reopen the menu straight into a view (e.g. after a zenity dialog closed it). */
            openWith: live(factory => {
                this._pending = factory;
                this.menu.open();
            }),
            markUnlocked: live(() => {
                this._unlocked = true;
                this._lastActivity = Date.now();
            }),
        };

        client.onDied = answered => {
            if (this._life.dead)
                return;
            this._unlocked = false;
            // A helper that died before answering (e.g. python3-argon2 missing) already shows the
            // error view via the failed request; re-routing would respawn it in a tight loop.
            if (answered && this.menu.isOpen)
                this._route();
        };
        this._idleTimer = this._life.timeout(15_000, () => {
            this._checkIdle();
            return GLib.SOURCE_CONTINUE;
        });
        this._sessionId = Main.sessionMode.connect('updated', () => {
            if (Main.sessionMode.isLocked)
                this.lockNow();
        });
    }

    _show(view) {
        if (this._view) {
            this._view.onHide && this._view.onHide();
            this._view.destroy();
        }
        this._view = view;
        this._host.add_child(view.actor);
        fadeIn(view.actor);
        // Focus after the menu has laid out (keyboard goes straight into the PIN boxes / search).
        this._life.timeout(30, () => {
            if (this._view === view && view.onShow)
                view.onShow();
            return GLib.SOURCE_REMOVE;
        });
    }

    async _route() {
        let st;
        try {
            st = await this._client.request('status');
        } catch (e) {
            if (this._life.dead)
                return undefined;
            const box = ui.vbox('authora-view');
            box.add_child(ui.orb('dialog-error-symbolic'));
            box.add_child(ui.centered(ui.label('Authora could not start', 'authora-title')));
            box.add_child(ui.centered(ui.label(e.message || 'Check that python3-argon2 is installed.', 'authora-sub')));
            return this._show({ actor: box, destroy: () => box.destroy() });
        }
        if (this._life.dead)
            return undefined;
        this._unlocked = st.state === 'unlocked';
        const pending = this._pending;
        this._pending = null;
        if (pending && st.state === 'unlocked')
            return this._show(pending());
        if (st.state === 'setup')
            this._show(new SetupView(this.ctx));
        else if (st.state === 'locked')
            this._show(new LockedView(this.ctx, st));
        else
            this._show(new ListView(this.ctx));
        this._client.request('getSettings').then(s => {
            if (!this._life.dead)
                this._settings = s;
        }).catch(() => {});
    }

    _afterUnlock({ offerNewPin = false } = {}) {
        this._unlocked = true;
        this._lastActivity = Date.now();
        if (!offerNewPin)
            return this._show(new ListView(this.ctx));
        this._show(new PinSetupView(this.ctx, {
            title: 'Set a new PIN',
            subtitle: 'You unlocked with your master password. Choose the PIN you\'ll use from now on.',
            save: pin => this._client.request('setPin', { pin }),
            onDone: () => {
                Main.notify('Authora', 'PIN set');
                this.ctx.showList();
            },
            onSkip: () => this.ctx.showList(),
        }));
    }

    _onOpen() {
        this._checkIdle();
        this._lastActivity = Date.now();
        this._route();
    }

    _onClose() {
        if (this._view && this._view.onHide)
            this._view.onHide();
    }

    _checkIdle() {
        const mins = this._settings.autoLockMinutes;
        if (this._unlocked && mins > 0 && Date.now() - this._lastActivity > mins * 60_000)
            this.lockNow();
    }

    lockNow() {
        this._unlocked = false;
        this._client.request('lock').catch(() => {});
        if (this.menu.isOpen)
            this._route();
    }

    _copy(code, name) {
        const cb = St.Clipboard.get_default();
        cb.set_text(St.ClipboardType.CLIPBOARD, code);
        const secs = this._settings.clipboardClearSeconds;
        Main.notify('Authora', `Copied ${name} code${secs ? ` · clears in ${secs}s` : ''}`);
        if (this._clipTimer)
            GLib.source_remove(this._clipTimer);
        this._clipTimer = 0;
        this._clipClear = null;
        if (secs > 0) {
            // Clear only if the clipboard still holds our code (never wipe something the user copied since).
            this._clipClear = () => {
                this._clipClear = null;
                cb.get_text(St.ClipboardType.CLIPBOARD, (_c, text) => {
                    if (text === code)
                        cb.set_text(St.ClipboardType.CLIPBOARD, '');
                });
            };
            this._clipTimer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, secs, () => {
                this._clipTimer = 0;
                if (this._clipClear)
                    this._clipClear();
                return GLib.SOURCE_REMOVE;
            });
        }
    }

    _onDestroy() {
        this._life.end(); // removes the idle check and any pending focus callback
        if (this._clipTimer) {
            // Disabled (or the shell is restarting) before the timer fired: clear the code now instead.
            GLib.source_remove(this._clipTimer);
            this._clipTimer = 0;
            if (this._clipClear)
                this._clipClear();
        }
        if (this._sessionId)
            Main.sessionMode.disconnect(this._sessionId);
        if (this._view)
            this._view.destroy();
        this._view = null;
        super._onDestroy();
    }
});

class Extension {
    enable() {
        const helper = Me.dir.get_child('helper').get_child('authora-helper').get_path();
        this._client = new HelperClient(helper);
        this._indicator = new Indicator(this._client);
        Main.panel.addToStatusArea('authora', this._indicator);
        // Global shortcut (default Ctrl+Shift+1) toggles the menu; views focus the PIN boxes or search on open.
        this._settings = ExtensionUtils.getSettings();
        Main.wm.addKeybinding('toggle-menu', this._settings, Meta.KeyBindingFlags.NONE,
            Shell.ActionMode.NORMAL | Shell.ActionMode.OVERVIEW | Shell.ActionMode.POPUP,
            () => this._indicator && this._indicator.menu.toggle());
    }

    disable() {
        Main.wm.removeKeybinding('toggle-menu');
        this._settings = null;
        // Lock and stop the helper: nothing stays decrypted when the extension is off or the screen locks.
        if (this._indicator)
            this._indicator.destroy();
        this._indicator = null;
        if (this._client)
            this._client.destroy();
        this._client = null;
    }
}

function init() {
    return new Extension();
}
