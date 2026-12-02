'use strict';
// Choose a PIN, confirm it, then hand it to `save(pin)` (a Promise). Used by first run, forgot-PIN and Settings.
const Me = imports.misc.extensionUtils.getCurrentExtension();
const ui = Me.imports.ui;
const { PinBoxes } = Me.imports.pinBoxes;
const { isWeakPin } = Me.imports.rules;
const { Life } = Me.imports.life;

var PinSetupView = class PinSetupView {
    /** opts: { title, subtitle, save(pin) -> Promise, onDone(), onSkip?, skipLabel?, onBack? } */
    constructor(ctx, opts) {
        this._opts = opts;
        this._life = new Life();
        this.actor = ui.vbox('authora-view');
        // Embedded in other views, which may destroy the actor directly: end with it.
        this.actor.connect('destroy', () => this._life.end());
        if (opts.onBack)
            this.actor.add_child(ui.button('‹ Back', 'authora-link authora-back', () => opts.onBack()));
        this.actor.add_child(ui.centered(ui.icon('authora-symbolic.svg', 40, 'authora-brand')));
        this._title = ui.centered(ui.label(opts.title || 'Choose your daily PIN', 'authora-title'));
        this._sub = ui.centered(ui.label(opts.subtitle || '6 digits. Unlocks Authora without Enter.', 'authora-sub'));
        this._step = ui.centered(ui.label('Choose a 6-digit PIN', 'authora-step'));
        this._boxes = new PinBoxes(pin => this._complete(pin));
        this._msg = ui.centered(ui.label('', 'authora-msg'));
        this.actor.add_child(this._title);
        this.actor.add_child(this._sub);
        this.actor.add_child(this._step);
        this.actor.add_child(this._boxes.actor);
        this.actor.add_child(this._msg);
        if (opts.onSkip)
            this.actor.add_child(ui.centered(ui.button(opts.skipLabel || 'Skip for now', 'authora-link muted', () => opts.onSkip())));
        this._first = null;
    }

    onShow() {
        this._boxes.focus();
    }

    _restart(msg) {
        this._first = null;
        this._step.text = 'Choose a 6-digit PIN';
        this._msg.text = msg;
        this._boxes.clear(true);
    }

    async _complete(pin) {
        if (this._first === null) {
            if (isWeakPin(pin))
                return this._restart('Too easy to guess. Choose another PIN.');
            this._first = pin;
            this._msg.text = '';
            this._step.text = 'Confirm your PIN';
            this._boxes.clear();
            return;
        }
        if (pin !== this._first)
            return this._restart("PINs don't match. Start again.");
        this._first = null;
        this._boxes.setDisabled(true);
        try {
            await this._opts.save(pin);
            if (this._life.dead)
                return;
            this._boxes.setSuccess();
            this._opts.onDone();
        } catch (e) {
            if (this._life.dead)
                return;
            this._boxes.setDisabled(false);
            this._restart(e.message || 'Could not save the PIN');
        }
    }

    destroy() {
        this._life.end();
        this.actor.destroy();
    }
};
