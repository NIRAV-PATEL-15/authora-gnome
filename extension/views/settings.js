'use strict';
// Settings: change PIN / master password, export backup, auto-lock and clipboard timing.
const { GLib } = imports.gi;
const Me = imports.misc.extensionUtils.getCurrentExtension();
const ui = Me.imports.ui;
const dialogs = Me.imports.dialogs;
const { PASSWORD_RULES, passwordOk } = Me.imports.rules;
const { PinBoxes } = Me.imports.pinBoxes;
const { PinSetupView } = Me.imports.views.pinSetup;
const { fadeIn, shake } = Me.imports.anim;
const { Life } = Me.imports.life;

/** The toggle-menu accelerator as people write it, e.g. "<Control><Alt>2" → "Ctrl+Alt+2". */
function shortcutText() {
    let accels = [];
    try {
        accels = imports.misc.extensionUtils.getSettings().get_strv('toggle-menu');
    } catch (e) { /* schema missing */ }
    if (!accels.length || !accels[0])
        return 'None';
    const names = { Control: 'Ctrl', Primary: 'Ctrl', Alt: 'Alt', Super: 'Super', Shift: 'Shift', Meta: 'Meta' };
    const a = accels[0];
    const mods = [...a.matchAll(/<([^>]+)>/g)].map(m => names[m[1]] || m[1]);
    const key = a.replace(/<[^>]+>/g, '');
    return [...mods, key.length === 1 ? key.toUpperCase() : key].join('+');
}

const LOCK = [1, 5, 15, 30, 60, 0];
const CLIP = [15, 30, 60, 0];

var SettingsView = class SettingsView {
    /** opts.exportTo: open straight on the master-password form for exporting to that (already chosen) path. */
    constructor(ctx, opts = {}) {
        this._ctx = ctx;
        this._life = new Life();
        this._focusOnShow = null;
        this.actor = ui.vbox('authora-view');
        if (opts.exportTo)
            this._exportPassword(opts.exportTo);
        else
            this._main();
    }

    _swap(children, back) {
        this.actor.destroy_all_children();
        const box = ui.vbox('authora-stack');
        box.add_child(ui.button('‹ Back', 'authora-link authora-back', back));
        children.forEach(c => c && box.add_child(c));
        this.actor.add_child(box);
        fadeIn(box);
        return box;
    }

    _row(title, sub, control) {
        const line = ui.hbox('authora-setting');
        const t = ui.vbox('');
        t.add_child(ui.label(title, 'authora-issuer'));
        if (sub)
            t.add_child(ui.label(sub, 'authora-account'));
        line.add_child(t);
        line.add_child(control);
        return line;
    }

    async _main() {
        let s = { autoLockMinutes: 15, clipboardClearSeconds: 30 };
        try {
            s = await this._ctx.client.request('getSettings');
        } catch (e) { /* defaults */ }
        if (this._life.dead)
            return;
        const cyc = (key, values, fmt) => {
            const b = ui.button(fmt(s[key]), 'authora-btn small', async () => {
                const v = values[(values.indexOf(s[key]) + 1) % values.length];
                try {
                    s = await this._ctx.client.request('setSetting', { key, value: v });
                    if (this._life.dead)
                        return;
                    b.label = fmt(s[key]);
                    this._ctx.settingsChanged(s);
                } catch (e) { /* ignore */ }
            });
            return b;
        };
        const act = (text, fn) => ui.button(text, 'authora-btn small', fn);
        this._swap([
            ui.centered(ui.label('Settings', 'authora-title')),
            this._row('Daily PIN', '6 digits, unlocks without Enter', act('Change', () => this._changePin())),
            this._row('Master password', 'Recovery if you forget the PIN', act('Change', () => this._changePassword())),
            this._row('Backup', 'Encrypted file, opens with your master password', act('Export', () => this._export())),
            this._row('Auto-lock', 'After no use', cyc('autoLockMinutes', LOCK, v => (v ? (v < 60 ? `${v} min` : '1 hour') : 'Never'))),
            this._row('Clear copied code', 'From the clipboard', cyc('clipboardClearSeconds', CLIP, v => (v ? `${v} s` : 'Never'))),
            this._row('Keyboard shortcut', 'Opens this menu (change it with gsettings, see README)', ui.label(shortcutText(), 'authora-shortcut')),
        ], () => this._ctx.showList());
    }

    // ---- change PIN: confirm the current PIN (or master password), then choose a new one ----
    async _changePin() {
        let status;
        try {
            status = await this._ctx.client.request('status');
        } catch (e) {
            return;
        }
        if (this._life.dead)
            return;
        if (!status.pin.available)
            return this._verifyPassword('Confirm it\'s you', () => this._newPin());
        const msg = ui.centered(ui.label('', 'authora-msg'));
        const boxes = new PinBoxes(async pin => {
            try {
                await this._ctx.client.request('unlockPin', { pin });
                if (!this._life.dead)
                    this._newPin();
            } catch (e) {
                if (this._life.dead)
                    return;
                boxes.clear(true);
                msg.text = e.code === 'wrong_pin' ? (e.erased ? e.message : 'Wrong PIN') : e.message;
                if (e.code === 'pin_locked' || e.erased)
                    this._verifyPassword('Use your master password instead', () => this._newPin());
            }
        });
        this._swap([ui.centered(ui.label('Enter your current PIN', 'authora-title')), boxes.actor, msg,
            ui.centered(ui.button('Use master password instead', 'authora-link', () =>
                this._verifyPassword('Confirm it\'s you', () => this._newPin())))], () => this._main());
        boxes.focus();
    }

    _verifyPassword(title, then) {
        const pw = ui.entry('Master password', { password: true, onActivate: () => go() });
        const msg = ui.centered(ui.label('', 'authora-msg'));
        const go = async () => {
            const password = pw.text;
            ui.wipe(pw);
            if (!password)
                return;
            try {
                await this._ctx.client.request('unlockPassword', { password });
                if (!this._life.dead)
                    then();
            } catch (e) {
                if (this._life.dead)
                    return;
                msg.text = e.code === 'wrong_password' ? 'Wrong password' : e.message;
                shake(pw);
            }
        };
        this._swap([ui.centered(ui.label(title, 'authora-title')), pw, msg, ui.button('Continue', 'authora-btn primary', go)],
            () => this._main());
        ui.focus(pw);
    }

    _newPin() {
        const v = new PinSetupView(this._ctx, {
            title: 'Choose a new PIN',
            save: pin => this._ctx.client.request('setPin', { pin }),
            onDone: () => {
                this._ctx.notify('PIN changed');
                if (!this._life.dead)
                    this._main();
            },
            onBack: () => this._main(),
        });
        this.actor.destroy_all_children();
        this.actor.add_child(v.actor);
        fadeIn(v.actor);
        v.onShow();
    }

    // ---- change master password ----
    _changePassword() {
        const old = ui.entry('Current master password', { password: true });
        const nw = ui.entry('New master password', { password: true });
        const again = ui.entry('Repeat new password', { password: true, onActivate: () => go() });
        const rules = ui.label('', 'authora-sub');
        const msg = ui.centered(ui.label('', 'authora-msg'));
        const update = () => {
            const miss = PASSWORD_RULES.filter(([, , t]) => !t(nw.text)).map(([, text]) => text.toLowerCase());
            rules.text = nw.text ? (miss.length ? `Needs: ${miss.join(', ')}` : '✓ Strong enough') : '10+ characters with a capital, small letter, digit and symbol';
        };
        nw.clutter_text.connect('text-changed', update);
        update();
        const go = async () => {
            if (!passwordOk(nw.text))
                return void (msg.text = 'The new password doesn\'t meet the rules');
            if (nw.text !== again.text)
                return void (msg.text = 'New passwords don\'t match');
            const args = { old: old.text, new: nw.text };
            ui.wipe(old, nw, again);
            try {
                await this._ctx.client.request('changePassword', args);
                this._ctx.notify('Master password changed');
                if (!this._life.dead)
                    this._main();
            } catch (e) {
                if (this._life.dead)
                    return;
                msg.text = e.code === 'wrong_password' ? 'Current password is wrong' : e.message;
            }
        };
        this._swap([ui.centered(ui.label('Change master password', 'authora-title')), old, nw, rules, again, msg,
            ui.button('Change password', 'authora-btn primary', go)], () => this._main());
        ui.focus(old);
    }

    // ---- export: choose the file first, then ask for the master password (never held across the dialog) ----
    _export() {
        const choose = async () => {
            const d = new Date();
            const name = `authora-backup-${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}.authora`;
            const path = await dialogs.saveFile('Save Authora backup', name);
            if (!path)
                return;
            // The file dialog closed the menu: reopen it on the password form for this path.
            this._ctx.openWith(() => new SettingsView(this._ctx, { exportTo: path }));
        };
        this._swap([ui.centered(ui.label('Export backup', 'authora-title')),
            ui.centered(ui.label('The file is encrypted with your master password. Authora for VS Code can import it too.', 'authora-sub')),
            ui.button('Choose file…', 'authora-btn primary', choose)], () => this._main());
    }

    _exportPassword(path) {
        const pw = ui.entry('Master password', { password: true, onActivate: () => go() });
        const msg = ui.centered(ui.label('', 'authora-msg'));
        const go = async () => {
            const password = pw.text;
            ui.wipe(pw);
            if (!password)
                return;
            try {
                await this._ctx.client.request('export', { path, password });
                this._ctx.notify('Encrypted backup saved');
                if (!this._life.dead)
                    this._main();
            } catch (e) {
                if (this._life.dead)
                    return;
                msg.text = e.code === 'wrong_password' ? 'Wrong master password' : `Export failed: ${e.message}`;
                shake(pw);
            }
        };
        this._swap([ui.centered(ui.label('Export backup', 'authora-title')),
            ui.centered(ui.label(GLib.path_get_basename(path), 'authora-sub')), pw, msg,
            ui.button('Save backup', 'authora-btn primary', go)], () => this._main());
        this._focusOnShow = pw;
    }

    onShow() {
        if (this._focusOnShow)
            ui.focus(this._focusOnShow);
        this._focusOnShow = null;
    }

    onHide() {}

    destroy() {
        this._life.end();
        this.actor.destroy();
    }
};
