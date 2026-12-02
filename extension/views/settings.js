'use strict';
// Settings: change PIN / master password, export backup, auto-lock and clipboard timing.
const Me = imports.misc.extensionUtils.getCurrentExtension();
const ui = Me.imports.ui;
const dialogs = Me.imports.dialogs;
const { PASSWORD_RULES, passwordOk } = Me.imports.rules;
const { PinBoxes } = Me.imports.pinBoxes;
const { PinSetupView } = Me.imports.views.pinSetup;
const { fadeIn, shake } = Me.imports.anim;

const LOCK = [1, 5, 15, 30, 60, 0];
const CLIP = [15, 30, 60, 0];

var SettingsView = class SettingsView {
    constructor(ctx) {
        this._ctx = ctx;
        this.actor = ui.vbox('authora-view');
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
        const cyc = (key, values, fmt) => {
            const b = ui.button(fmt(s[key]), 'authora-btn small', async () => {
                const v = values[(values.indexOf(s[key]) + 1) % values.length];
                try {
                    s = await this._ctx.client.request('setSetting', { key, value: v });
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
        if (!status.pin.available)
            return this._verifyPassword('Confirm it\'s you', () => this._newPin());
        const msg = ui.centered(ui.label('', 'authora-msg'));
        const boxes = new PinBoxes(async pin => {
            try {
                await this._ctx.client.request('unlockPin', { pin });
                this._newPin();
            } catch (e) {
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
                then();
            } catch (e) {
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
                this._main();
            } catch (e) {
                msg.text = e.code === 'wrong_password' ? 'Current password is wrong' : e.message;
            }
        };
        this._swap([ui.centered(ui.label('Change master password', 'authora-title')), old, nw, rules, again, msg,
            ui.button('Change password', 'authora-btn primary', go)], () => this._main());
        ui.focus(old);
    }

    // ---- export ----
    _export() {
        const pw = ui.entry('Master password', { password: true, onActivate: () => go() });
        const msg = ui.centered(ui.label('', 'authora-msg'));
        const go = async () => {
            const password = pw.text;
            ui.wipe(pw);
            if (!password)
                return;
            const d = new Date();
            const name = `authora-backup-${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}.authora`;
            const path = await dialogs.saveFile('Save Authora backup', name);
            if (!path)
                return;
            try {
                await this._ctx.client.request('export', { path, password });
                this._ctx.notify('Encrypted backup saved');
            } catch (e) {
                this._ctx.notify(e.code === 'wrong_password' ? 'Export failed: wrong master password' : `Export failed: ${e.message}`);
            }
        };
        this._swap([ui.centered(ui.label('Export backup', 'authora-title')),
            ui.centered(ui.label('The file is encrypted with your master password. Authora for VS Code can import it too.', 'authora-sub')),
            pw, msg, ui.button('Choose file…', 'authora-btn primary', go)], () => this._main());
        ui.focus(pw);
    }

    onShow() {}

    onHide() {}

    destroy() {
        this.actor.destroy();
    }
};
