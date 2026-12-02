'use strict';
// Add accounts: QR from the clipboard, a pasted link, manual entry, or an import file.
const { St, GLib } = imports.gi;
const Me = imports.misc.extensionUtils.getCurrentExtension();
const ui = Me.imports.ui;
const dialogs = Me.imports.dialogs;
const { fadeIn } = Me.imports.anim;
const { Life } = Me.imports.life;

function summary(r, clipboardCleared = false) {
    const parts = [`Added ${r.added} account${r.added === 1 ? '' : 's'}`];
    if (r.duplicates)
        parts.push(`${r.duplicates} already there`);
    if (r.failed)
        parts.push(`${r.failed} invalid`);
    if (clipboardCleared)
        parts.push('clipboard cleared');
    return parts.join(' · ');
}

const CLIPBOARD = St.ClipboardType.CLIPBOARD;

/** The QR image / link we just added from holds the account's secret. If the clipboard still holds
 * exactly that (the user hasn't copied anything since), clear it. Calls done(cleared). */
function clearClipboardIfStill(kind, original, done) {
    const cb = St.Clipboard.get_default();
    const finish = same => {
        if (same)
            cb.set_text(CLIPBOARD, '');
        done(same);
    };
    if (kind === 'image')
        cb.get_content(CLIPBOARD, 'image/png', (_c, now) => finish(!!(now && now.get_size() && now.equal(original))));
    else
        cb.get_text(CLIPBOARD, (_c, now) => finish(!!now && now.trim() === original));
}

var AddView = class AddView {
    /** opts.passwordFor = { path, message }: open straight on the backup-password form. */
    constructor(ctx, opts = {}) {
        this._ctx = ctx;
        this._life = new Life();
        this.actor = ui.vbox('authora-view');
        if (opts.passwordFor)
            this._askBackupPassword(opts.passwordFor.path, opts.passwordFor.message);
        else
            this._menu();
    }

    _swap(children, back) {
        this.actor.destroy_all_children();
        const box = ui.vbox('authora-stack');
        box.add_child(ui.button('‹ Back', 'authora-link authora-back', back));
        children.forEach(c => c && box.add_child(c));
        this.actor.add_child(box);
        fadeIn(box);
    }

    _done(r, clipboardCleared = false) {
        // The result is worth a notification even if this view was replaced meanwhile (e.g. a long import).
        this._ctx.notify(summary(r, clipboardCleared));
        if (!this._life.dead)
            this._ctx.showList();
    }

    _menu() {
        this._msg = ui.centered(ui.label('', 'authora-msg'));
        const item = (iconName, title, sub, fn) => {
            const line = ui.hbox('authora-menu-line');
            line.add_child(ui.icon(iconName, 18));
            const t = ui.vbox('');
            t.add_child(ui.label(title, 'authora-issuer'));
            t.add_child(ui.label(sub, 'authora-account'));
            line.add_child(t);
            const b = new St.Button({ style_class: 'authora-row', child: line, x_expand: true, can_focus: true, track_hover: true });
            b.connect('clicked', fn);
            return b;
        };
        this._swap([
            ui.centered(ui.label('Add account', 'authora-title')),
            item('camera-photo-symbolic', 'QR from clipboard', 'Take a screenshot of the QR code first (Ctrl+Shift+PrtSc)', () => this._qr()),
            item('insert-link-symbolic', 'Paste a link', 'otpauth:// or Google Authenticator export link', () => this._uri()),
            item('document-edit-symbolic', 'Enter manually', 'Issuer, account and secret key', () => this._manual()),
            item('document-open-symbolic', 'Import file', 'Authora, andOTP, 2FAS, Aegis backups', () => this._import()),
            this._msg,
        ], () => this._ctx.showList());
    }

    _qr() {
        this._msg.text = 'Reading clipboard…';
        St.Clipboard.get_default().get_content(CLIPBOARD, 'image/png', async (_c, bytes) => {
            if (this._life.dead)
                return;
            const data = bytes && bytes.get_size() ? bytes.get_data() : null;
            if (!data) {
                this._msg.text = 'Copy a QR screenshot first';
                return;
            }
            let r;
            try {
                r = await this._ctx.client.request('addQr', { pngBase64: GLib.base64_encode(data) });
            } catch (e) {
                if (this._life.dead)
                    return;
                this._msg.text = e.code === 'no_qr' ? 'No QR code found in that image' : e.message;
                return;
            }
            clearClipboardIfStill('image', bytes, cleared => this._done(r, cleared));
        });
    }

    _uri() {
        const text = ui.entry('otpauth://… or otpauth-migration://…', { onActivate: () => go() });
        const msg = ui.centered(ui.label('', 'authora-msg'));
        const go = async () => {
            const t = text.text.trim();
            if (!t)
                return;
            ui.wipe(text);
            let r;
            try {
                r = await this._ctx.client.request('addUri', { text: t });
            } catch (e) {
                if (!this._life.dead)
                    msg.text = e.message;
                return;
            }
            // Prefilled or pasted: if the clipboard still holds this link, it came from there.
            clearClipboardIfStill('text', t, cleared => this._done(r, cleared));
        };
        this._swap([ui.centered(ui.label('Paste a link', 'authora-title')), text, msg,
            ui.button('Add', 'authora-btn primary', go)], () => this._menu());
        St.Clipboard.get_default().get_text(CLIPBOARD, (_c, t) => {
            if (!this._life.dead && t && /^otpauth(-migration)?:\/\//i.test(t.trim()) && !text.text)
                text.text = t.trim();
        });
        ui.focus(text);
    }

    _manual() {
        const issuer = ui.entry('Issuer (e.g. GitHub)');
        const account = ui.entry('Account (e.g. you@example.com)');
        const secret = ui.entry('Secret key', { password: true, onActivate: () => go() });
        const msg = ui.centered(ui.label('', 'authora-msg'));
        const opts = { type: 'totp', algorithm: 'SHA1', digits: 6, period: 30 };
        const cycle = (key, values, labelFn) => {
            const b = ui.button(labelFn(opts[key]), 'authora-btn small', () => {
                opts[key] = values[(values.indexOf(opts[key]) + 1) % values.length];
                b.label = labelFn(opts[key]);
            });
            return b;
        };
        const adv = ui.hbox('authora-adv');
        adv.add_child(cycle('type', ['totp', 'hotp', 'steam'], v => ({ totp: 'Time-based', hotp: 'Counter', steam: 'Steam' })[v]));
        adv.add_child(cycle('algorithm', ['SHA1', 'SHA256', 'SHA512'], v => v));
        adv.add_child(cycle('digits', [6, 7, 8], v => `${v} digits`));
        adv.add_child(cycle('period', [30, 60], v => `${v}s`));
        const go = async () => {
            const entry = { issuer: issuer.text, account: account.text, secret: secret.text, ...opts };
            if (!entry.secret.trim()) {
                msg.text = 'Enter the secret key';
                return;
            }
            ui.wipe(secret);
            try {
                this._done(await this._ctx.client.request('addManual', { entry }));
            } catch (e) {
                if (!this._life.dead)
                    msg.text = e.message;
            }
        };
        this._swap([ui.centered(ui.label('Enter manually', 'authora-title')), issuer, account, secret, adv, msg,
            ui.button('Add account', 'authora-btn primary', go)], () => this._menu());
        ui.focus(issuer);
    }

    async _import() {
        const path = await dialogs.openFile('Import backup into Authora');
        if (!path)
            return;
        this._importPath(path, null);
    }

    async _importPath(path, password) {
        try {
            this._done(await this._ctx.client.request('import', password ? { path, password } : { path }));
        } catch (e) {
            // No early return when this view is gone: the user chose the file, so still report back
            // (ctx calls are no-ops once the indicator itself is destroyed).
            if (e.code === 'needs_password' || e.code === 'wrong_password') {
                const message = e.code === 'wrong_password' ? 'Wrong backup password' : '';
                // The zenity dialog closed the menu: reopen it on the password form.
                return this._ctx.openWith(() => new AddView(this._ctx, { passwordFor: { path, message } }));
            }
            this._ctx.notify(e.message || 'Import failed');
        }
    }

    _askBackupPassword(path, message) {
        const pw = ui.entry('Backup password', { password: true, onActivate: () => go() });
        const go = () => {
            const p = pw.text;
            ui.wipe(pw);
            if (p)
                this._importPath(path, p);
        };
        this._swap([ui.centered(ui.label('Encrypted backup', 'authora-title')),
            ui.centered(ui.label(GLib.path_get_basename(path), 'authora-sub')), pw,
            ui.centered(ui.label(message, 'authora-msg')), ui.button('Import', 'authora-btn primary', go)], () => this._menu());
        this._focusPw = pw;
    }

    onShow() {
        if (this._focusPw)
            ui.focus(this._focusPw);
    }

    onHide() {}

    destroy() {
        this._life.end();
        this.actor.destroy();
    }
};
