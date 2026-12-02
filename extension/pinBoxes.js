'use strict';
// Six single-digit boxes. Auto-advance, Backspace steps back, paste fills, completes on the 6th digit.
const { St, Clutter, GLib } = imports.gi;
const Me = imports.misc.extensionUtils.getCurrentExtension();
const { shake } = Me.imports.anim;
const { Life } = Me.imports.life;

var PinBoxes = class PinBoxes {
    constructor(onComplete) {
        this._onComplete = onComplete;
        this._busy = false;
        this._syncing = false;
        this._life = new Life();
        this.actor = new St.BoxLayout({ style_class: 'authora-pin', x_align: Clutter.ActorAlign.CENTER });
        this.actor.connect('destroy', () => this._life.end());
        this._boxes = [];
        for (let i = 0; i < 6; i++) {
            const e = new St.Entry({ style_class: 'authora-pin-box', can_focus: true });
            const t = e.clutter_text;
            t.set_password_char('●');
            t.x_align = Clutter.ActorAlign.CENTER;
            t.connect('text-changed', () => this._changed(i));
            t.connect('key-press-event', (_a, ev) => this._key(i, ev));
            this._boxes.push(e);
            this.actor.add_child(e);
        }
    }

    _value() {
        return this._boxes.map(b => b.text).join('');
    }

    _changed(i) {
        if (this._syncing)
            return;
        const box = this._boxes[i];
        const digits = box.text.replace(/\D/g, '');
        this._syncing = true;
        // Distribute typed or pasted digits across this box and the following ones.
        box.text = digits.slice(0, 1);
        let j = i + 1;
        for (const d of digits.slice(1)) {
            if (j >= 6)
                break;
            this._boxes[j++].text = d;
        }
        this._syncing = false;
        this._boxes.forEach(b => (b.text ? b.add_style_class_name('filled') : b.remove_style_class_name('filled')));
        if (digits) {
            const next = this._boxes.findIndex(b => !b.text);
            if (next >= 0)
                global.stage.set_key_focus(this._boxes[next].clutter_text);
        }
        const v = this._value();
        if (v.length === 6 && /^\d{6}$/.test(v) && !this._busy) {
            this._busy = true;
            // Let the last dot paint before work starts.
            this._life.idle(() => {
                this._onComplete(v);
                return GLib.SOURCE_REMOVE;
            });
        }
    }

    _key(i, ev) {
        const sym = ev.get_key_symbol();
        if (sym === Clutter.KEY_BackSpace && !this._boxes[i].text && i > 0) {
            this._boxes[i - 1].text = '';
            global.stage.set_key_focus(this._boxes[i - 1].clutter_text);
            return Clutter.EVENT_STOP;
        }
        if (sym === Clutter.KEY_Left && i > 0) {
            global.stage.set_key_focus(this._boxes[i - 1].clutter_text);
            return Clutter.EVENT_STOP;
        }
        if (sym === Clutter.KEY_Right && i < 5) {
            global.stage.set_key_focus(this._boxes[i + 1].clutter_text);
            return Clutter.EVENT_STOP;
        }
        return Clutter.EVENT_PROPAGATE;
    }

    /** Empty all boxes (always done right after the PIN was sent). */
    clear(doShake = false) {
        this._syncing = true;
        this._boxes.forEach(b => {
            b.text = '';
            b.remove_style_class_name('filled');
        });
        this._syncing = false;
        this._busy = false;
        if (doShake)
            shake(this.actor);
        this.focus();
    }

    setSuccess() {
        this._boxes.forEach(b => b.add_style_class_name('ok'));
    }

    setDisabled(d) {
        this._boxes.forEach(b => {
            b.reactive = !d;
            b.can_focus = !d;
            b.clutter_text.editable = !d;
            if (d)
                b.add_style_class_name('disabled');
            else
                b.remove_style_class_name('disabled');
        });
    }

    focus() {
        const first = this._boxes.find(b => !b.text) || this._boxes[0];
        if (first.reactive)
            global.stage.set_key_focus(first.clutter_text);
    }
};
