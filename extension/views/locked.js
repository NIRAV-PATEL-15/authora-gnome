'use strict';
// Locked: PIN boxes (auto-submit), or the master password after "Forgot PIN?".
const { GLib } = imports.gi;
const Me = imports.misc.extensionUtils.getCurrentExtension();
const ui = Me.imports.ui;
const { PinBoxes } = Me.imports.pinBoxes;
const { pulse, fadeIn, shake } = Me.imports.anim;
const { mmss } = Me.imports.rules;
const { Life } = Me.imports.life;

// The PIN key is kept only for the current login session (see README, "How it keeps your secrets safe").
const SESSION_NOTE = 'After restarting or logging in, unlock once with your master password; then your PIN works until you log out.';

var LockedView = class LockedView {
    /** status: the helper's `status` result */
    constructor(ctx, status, { message = '' } = {}) {
        this._ctx = ctx;
        this._status = status;
        this._timer = 0;
        this._life = new Life();
        this.actor = ui.vbox('authora-view');
        if (status.pin.available)
            this._showPin(message);
        else
            this._showPassword(message || (status.pin.configured ? SESSION_NOTE : ''), { forgot: false });
    }

    _swap(actor) {
        this._stopTimer();
        this.actor.destroy_all_children();
        this.actor.add_child(actor);
        fadeIn(actor);
    }

    _header(sub) {
        const box = ui.vbox('authora-stack');
        this._orb = ui.orb('changes-prevent-symbolic');
        box.add_child(this._orb);
        box.add_child(ui.centered(ui.label('Authora is locked', 'authora-title')));
        box.add_child(ui.centered(ui.label(sub, 'authora-sub')));
        return box;
    }

    _countdown(label, ms, text, onDone) {
        const until = GLib.get_monotonic_time() / 1000 + ms;
        const tick = () => {
            const left = until - GLib.get_monotonic_time() / 1000;
            if (left <= 0) {
                this._timer = 0;
                label.text = '';
                onDone();
                return GLib.SOURCE_REMOVE;
            }
            label.text = text(mmss(left));
            return GLib.SOURCE_CONTINUE;
        };
        this._stopTimer();
        tick();
        this._timer = this._life.timeout(250, tick);
    }

    _stopTimer() {
        this._life.remove(this._timer);
        this._timer = 0;
    }

    _showPin(message) {
        const box = this._header('Enter your PIN');
        const msg = ui.centered(ui.label(message, 'authora-msg'));
        const boxes = new PinBoxes(pin => this._unlockPin(pin, boxes, msg));
        box.add_child(boxes.actor);
        box.add_child(msg);
        box.add_child(ui.centered(ui.button('Forgot PIN? Use master password', 'authora-link', () => this._showPassword(''))));
        this._swap(box);
        this._boxes = boxes;
        this._focus = () => boxes.focus();
        const locked = this._status.pin.lockedMs;
        if (locked > 0)
            this._lockBoxes(boxes, msg, locked);
    }

    _lockBoxes(boxes, msg, ms, note = '') {
        boxes.setDisabled(true);
        this._countdown(msg, ms, t => `PIN locked · try again in ${t}${note}`, () => {
            boxes.setDisabled(false);
            boxes.focus();
        });
    }

    async _unlockPin(pin, boxes, msg) {
        const busy = pulse(this._orb);
        boxes.setDisabled(true);
        try {
            await this._ctx.client.request('unlockPin', { pin });
            if (this._life.dead)
                return;
            busy.stop();
            boxes.setSuccess();
            this._ctx.unlocked();
        } catch (e) {
            if (this._life.dead)
                return;
            busy.stop();
            boxes.setDisabled(false);
            boxes.clear(true);
            if (e.code === 'wrong_pin' && e.erased)
                return this._showPassword(e.message, { forgot: true });
            if (e.code === 'pin_unavailable')
                return this._showPassword(`PIN unlock is unavailable. ${SESSION_NOTE}`, { forgot: false });
            if (e.code === 'pin_locked')
                return this._lockBoxes(boxes, msg, e.waitMs);
            if (e.code === 'wrong_pin') {
                const left = 9 - e.failures;
                const eraseNote = e.failures >= 6 ? ` · ${left} more wrong PIN${left === 1 ? '' : 's'} will erase it` : '';
                if (e.triesBeforeLock === 0)
                    return this._lockBoxes(boxes, msg, 60000, eraseNote);
                msg.text = e.failures >= 6 ? `Wrong PIN${eraseNote}`
                    : `Wrong PIN · ${e.triesBeforeLock} tr${e.triesBeforeLock === 1 ? 'y' : 'ies'} before a 1-minute lock`;
                return;
            }
            msg.text = e.message || 'Something went wrong';
        }
    }

    /** forgot: the user said they forgot the PIN (or it was erased), so offer a new one even if it still works. */
    _showPassword(message, { forgot = true } = {}) {
        const box = this._header('Enter your master password');
        const pw = ui.entry('Master password', { password: true, onActivate: () => go() });
        const msg = ui.centered(ui.label(message, 'authora-msg'));
        const btn = ui.button('Unlock', 'authora-btn primary', () => go());
        const go = async () => {
            if (!pw.text || !btn.reactive)
                return;
            const password = pw.text;
            ui.wipe(pw);
            const busy = pulse(this._orb);
            btn.reactive = false;
            try {
                const { pinAvailable } = await this._ctx.client.request('unlockPassword', { password });
                if (this._life.dead)
                    return;
                busy.stop();
                // Used "Forgot PIN", or there's no usable PIN after this unlock: offer a new PIN before the codes.
                // (After a restart the same PIN works again once the master password has been entered.)
                this._ctx.unlocked({ offerNewPin: forgot || !pinAvailable });
            } catch (e) {
                if (this._life.dead)
                    return;
                busy.stop();
                btn.reactive = true;
                if (e.code === 'throttled') {
                    btn.reactive = false;
                    this._countdown(msg, e.waitMs, t => `Too many attempts · try again in ${t}`, () => {
                        btn.reactive = true;
                        ui.focus(pw);
                    });
                } else {
                    msg.text = e.code === 'wrong_password' ? 'Wrong password' : e.message || 'Something went wrong';
                    shake(pw);
                    ui.focus(pw);
                }
            }
        };
        [pw, msg, btn].forEach(a => box.add_child(a));
        if (this._status.pin.available)
            box.add_child(ui.centered(ui.button('Use PIN', 'authora-link', () => {
                this._status.pin.lockedMs = 0;
                this._showPin('');
                this.onShow();
            })));
        this._swap(box);
        this._focus = () => ui.focus(pw);
        if (this._status.passwordWaitMs > 0) {
            btn.reactive = false;
            this._countdown(msg, this._status.passwordWaitMs, t => `Too many attempts · try again in ${t}`, () => {
                btn.reactive = true;
            });
            this._status.passwordWaitMs = 0;
        }
        this.onShow();
    }

    onShow() {
        if (this._focus)
            this._focus();
    }

    onHide() {}

    destroy() {
        this._life.end();
        this.actor.destroy();
    }
};
