'use strict';
// Tiny widget helpers so views read like the mockup.
const { St, Clutter, Gio } = imports.gi;
const Me = imports.misc.extensionUtils.getCurrentExtension();

function vbox(style_class = '', props = {}) {
    return new St.BoxLayout(Object.assign({ vertical: true, style_class, x_expand: true }, props));
}

function hbox(style_class = '', props = {}) {
    return new St.BoxLayout(Object.assign({ vertical: false, style_class, x_expand: true }, props));
}

function label(text, style_class = '', props = {}) {
    const l = new St.Label(Object.assign({ text, style_class }, props));
    l.clutter_text.line_wrap = true;
    return l;
}

function button(text, style_class, onClick, props = {}) {
    const b = new St.Button(Object.assign({ label: text, style_class, can_focus: true, reactive: true, track_hover: true }, props));
    b.connect('clicked', () => onClick(b));
    return b;
}

function entry(hint, { password = false, onActivate = null, style_class = 'authora-entry' } = {}) {
    const e = new St.Entry({ hint_text: hint, style_class, can_focus: true, x_expand: true });
    if (password)
        e.clutter_text.set_password_char('●');
    if (onActivate)
        e.clutter_text.connect('activate', () => onActivate(e));
    return e;
}

function icon(name, size = 16, style_class = '') {
    const gicon = name.endsWith('.svg')
        ? Gio.icon_new_for_string(Me.dir.get_child('icons').get_child(name).get_path())
        : new Gio.ThemedIcon({ name });
    return new St.Icon({ gicon, icon_size: size, style_class });
}

function orb(iconName) {
    const b = new St.Bin({ style_class: 'authora-orb', x_align: Clutter.ActorAlign.CENTER });
    b.set_child(icon(iconName, 24));
    return b;
}

function centered(actor) {
    actor.x_align = Clutter.ActorAlign.CENTER;
    return actor;
}

function focus(actor) {
    const target = actor.clutter_text || actor;
    global.stage.set_key_focus(target);
}

/** Clear an entry's text (used right after a secret has been sent). */
function wipe(...entries) {
    for (const e of entries)
        if (e)
            e.text = '';
}
