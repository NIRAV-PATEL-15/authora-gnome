'use strict';
// First run: master password (recovery) → daily PIN → done.
const Me = imports.misc.extensionUtils.getCurrentExtension();
const ui = Me.imports.ui;
const { PASSWORD_RULES, passwordOk } = Me.imports.rules;
const { PinSetupView } = Me.imports.views.pinSetup;
const { fadeIn } = Me.imports.anim;
const { Life } = Me.imports.life;

var SetupView = class SetupView {
    constructor(ctx) {
        this._ctx = ctx;
        this.actor = ui.vbox('authora-view');
        this._life = new Life();
        this._password = null;
        this._showPassword();
    }

    _swap(actor) {
        this.actor.destroy_all_children();
        this.actor.add_child(actor);
        fadeIn(actor);
    }

    _showPassword() {
        const box = ui.vbox('authora-stack');
        box.add_child(ui.centered(ui.label('Step 1 of 2', 'authora-step')));
        box.add_child(ui.centered(ui.label('Create a master password', 'authora-title')));
        box.add_child(ui.centered(ui.label('Used only if you forget your PIN. There is no recovery if you lose it.', 'authora-sub')));
        const pw = ui.entry('Master password', { password: true });
        const pw2 = ui.entry('Repeat password', { password: true, onActivate: () => go() });
        const checks = ui.vbox('authora-rules');
        const items = PASSWORD_RULES.map(([, text]) => ui.label(`○  ${text}`, 'authora-rule'));
        const match = ui.label('○  Both match', 'authora-rule');
        [...items, match].forEach(l => checks.add_child(l));
        const next = ui.button('Continue', 'authora-btn primary', () => go());
        const update = () => {
            const v = pw.text;
            PASSWORD_RULES.forEach(([, text, test], i) => {
                const ok = test(v);
                items[i].text = `${ok ? '●' : '○'}  ${text}`;
                ok ? items[i].add_style_class_name('ok') : items[i].remove_style_class_name('ok');
            });
            const m = !!v && v === pw2.text;
            match.text = `${m ? '●' : '○'}  Both match`;
            m ? match.add_style_class_name('ok') : match.remove_style_class_name('ok');
            const all = passwordOk(v) && m;
            next.reactive = all;
            all ? next.remove_style_class_name('disabled') : next.add_style_class_name('disabled');
        };
        const go = () => {
            if (!next.reactive)
                return;
            this._password = pw.text;
            ui.wipe(pw, pw2);
            this._showPin();
        };
        pw.clutter_text.connect('text-changed', update);
        pw2.clutter_text.connect('text-changed', update);
        pw.clutter_text.connect('activate', () => ui.focus(pw2));
        [pw, checks, pw2, next].forEach(a => box.add_child(a));
        update();
        this._swap(box);
        this._focus = pw;
    }

    _showPin() {
        const v = new PinSetupView(this._ctx, {
            title: 'Choose your daily PIN',
            subtitle: 'Step 2 of 2 · 6 digits, unlocks Authora without Enter.',
            save: pin => {
                const password = this._password;
                if (password === null) // cleared when the menu closed
                    return Promise.reject({ message: 'Go back and enter your master password again' });
                return this._ctx.client.request('setup', { password, pin }).then(() => {
                    this._password = null;
                    this._ctx.markUnlocked(); // arm auto-lock even if the menu closes on "All set"
                });
            },
            onDone: () => !this._life.dead && this._showDone(),
            onBack: () => {
                this._password = null;
                this._showPassword();
                this.onShow();
            },
        });
        this._swap(v.actor);
        this._focus = null;
        v.onShow();
    }

    _showDone() {
        const box = ui.vbox('authora-stack');
        box.add_child(ui.orb('emblem-ok-symbolic'));
        box.add_child(ui.centered(ui.label('All set', 'authora-title')));
        box.add_child(ui.centered(ui.label('Keep a backup: forgetting both your PIN and master password loses every account. Settings → Export backup.', 'authora-sub')));
        box.add_child(ui.button('Open Authora', 'authora-btn primary', () => this._ctx.route()));
        this._swap(box);
    }

    onShow() {
        if (this._focus)
            ui.focus(this._focus);
    }

    /** Menu closed: don't keep the master password in the shell. Reopening starts again at step 1. */
    onHide() {
        this._password = null;
    }

    destroy() {
        this._password = null;
        this._life.end();
        this.actor.destroy();
    }
};
