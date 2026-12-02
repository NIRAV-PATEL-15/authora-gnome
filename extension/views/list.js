'use strict';
// Unlocked: search, account rows with live codes + countdown rings, Add / Lock / Settings.
const { St, Clutter, GLib } = imports.gi;
const Me = imports.misc.extensionUtils.getCurrentExtension();
const ui = Me.imports.ui;
const { Ring } = Me.imports.ring;
const { flip, fadeIn } = Me.imports.anim;
const { Life } = Me.imports.life;

// Rendering thousands of rows would stall the shell; search narrows the rest.
const MAX_ROWS = 200;

function hue(s) {
    let x = 0;
    for (const c of s)
        x = (x * 31 + c.charCodeAt(0)) >>> 0;
    return x % 360;
}

function hslHex(h, s, l) {
    s /= 100;
    l /= 100;
    const k = n => (n + h / 30) % 12;
    const a = s * Math.min(l, 1 - l);
    const f = n => Math.round(255 * (l - a * Math.max(-1, Math.min(k(n) - 3, Math.min(9 - k(n), 1)))));
    return `#${[f(0), f(8), f(4)].map(v => v.toString(16).padStart(2, '0')).join('')}`;
}

function fmt(code) {
    if (!code)
        return '— — —';
    if (/^\d{6}$/.test(code))
        return `${code.slice(0, 3)} ${code.slice(3)}`;
    if (/^\d{8}$/.test(code))
        return `${code.slice(0, 4)} ${code.slice(4)}`;
    return code;
}

var ListView = class ListView {
    constructor(ctx) {
        this._ctx = ctx;
        this._entries = [];
        this._rows = new Map();
        this._timer = 0;
        this._query = '';
        this._life = new Life();
        this.actor = ui.vbox('authora-view');

        this._search = ui.entry('Search accounts', { style_class: 'authora-entry authora-search' });
        this._search.set_primary_icon(ui.icon('edit-find-symbolic', 14));
        this._search.clutter_text.connect('text-changed', () => {
            this._query = this._search.text.trim().toLowerCase();
            this._render();
        });
        this._search.clutter_text.connect('activate', () => {
            const first = this._visible()[0];
            if (first)
                this._copy(first);
        });
        this._list = ui.vbox('authora-list');
        this._scroll = new St.ScrollView({ style_class: 'authora-scroll', hscrollbar_policy: St.PolicyType.NEVER,
            vscrollbar_policy: St.PolicyType.AUTOMATIC, overlay_scrollbars: true, x_expand: true });
        this._scroll.add_actor(this._list);
        this._more = ui.centered(ui.label('', 'authora-sub'));
        this._more.visible = false;
        this._empty = ui.centered(ui.label('No accounts yet. Click Add to scan a QR or paste a link.', 'authora-sub'));

        const actions = ui.hbox('authora-actions');
        actions.add_child(ui.button('＋  Add', 'authora-act', () => this._ctx.showAdd(), { x_expand: true }));
        actions.add_child(ui.button('🔒  Lock', 'authora-act', () => this._ctx.lockNow(), { x_expand: true }));
        actions.add_child(ui.button('⚙  Settings', 'authora-act', () => this._ctx.showSettings(), { x_expand: true }));
        [this._search, this._scroll, this._more, this._empty, new St.Widget({ style_class: 'authora-sep', x_expand: true }), actions]
            .forEach(a => this.actor.add_child(a));
        this._load();
    }

    async _load(flipChanged = false) {
        let res;
        try {
            res = await this._ctx.client.request('list');
        } catch (e) {
            if (this._life.dead)
                return;
            if (e.code === 'locked' || e.code === 'helper_died')
                return this._ctx.route();
            return;
        }
        if (this._life.dead)
            return;
        const before = new Map(this._entries.map(e => [e.id, e.code]));
        this._entries = res.entries.sort((a, b) => Number(b.pinned) - Number(a.pinned));
        this._render(flipChanged ? before : null);
    }

    _visible() {
        const q = this._query;
        return q ? this._entries.filter(e => `${e.issuer} ${e.account}`.toLowerCase().includes(q)) : this._entries;
    }

    _render(before = null) {
        const matching = this._visible();
        const vis = matching.slice(0, MAX_ROWS);
        const keep = new Set(vis.map(e => e.id));
        for (const [id, row] of this._rows) {
            if (!keep.has(id)) {
                row.actor.destroy();
                this._rows.delete(id);
            }
        }
        vis.forEach((e, i) => {
            let row = this._rows.get(e.id);
            if (!row) {
                row = this._makeRow(e);
                this._rows.set(e.id, row);
                this._list.insert_child_at_index(row.actor, i);
                fadeIn(row.actor, 160);
            } else {
                this._list.set_child_at_index(row.actor, i);
                row.issuer.text = e.issuer || e.account || 'Unnamed';
                row.account.text = e.issuer ? e.account : '';
                if (before && before.get(e.id) !== e.code)
                    flip(row.code, fmt(e.code));
                else if (row.code.text !== fmt(e.code) && !row.flashing)
                    row.code.text = fmt(e.code);
            }
            row.entry = e;
        });
        this._more.visible = matching.length > MAX_ROWS;
        if (this._more.visible)
            this._more.text = `Showing ${MAX_ROWS} of ${matching.length} — search to find more`;
        this._empty.visible = this._entries.length === 0;
        this._scroll.visible = vis.length > 0;
        this._tick();
    }

    _makeRow(e) {
        const name = e.issuer || e.account || 'Unnamed';
        const av = new St.Bin({ style_class: 'authora-avatar', style: `background-color: ${hslHex(hue(name), 62, 46)};` });
        av.set_child(new St.Label({ text: name[0].toUpperCase(), style_class: 'authora-avatar-text', y_align: Clutter.ActorAlign.CENTER }));
        const meta = ui.vbox('authora-meta', { y_align: Clutter.ActorAlign.CENTER });
        const issuer = new St.Label({ text: name, style_class: 'authora-issuer' });
        const account = new St.Label({ text: e.issuer ? e.account : '', style_class: 'authora-account' });
        meta.add_child(issuer);
        meta.add_child(account);
        const code = new St.Label({ text: fmt(e.code), style_class: 'authora-code', y_align: Clutter.ActorAlign.CENTER });
        const ring = new Ring(28);
        ring.actor.y_align = Clutter.ActorAlign.CENTER;
        const line = ui.hbox('authora-row-line');
        [av, meta, code].forEach(a => line.add_child(a));
        if (e.counterBased) {
            const next = ui.button('↻', 'authora-mini', () => this._next(row));
            next.y_align = Clutter.ActorAlign.CENTER;
            line.add_child(next);
        } else {
            line.add_child(ring.actor);
        }
        const btn = new St.Button({ style_class: 'authora-row', child: line, x_expand: true, can_focus: true, reactive: true,
            track_hover: true, button_mask: St.ButtonMask.ONE | St.ButtonMask.THREE });
        const wrap = ui.vbox('authora-row-wrap');
        wrap.add_child(btn);
        const row = { actor: wrap, btn, issuer, account, code, ring, entry: e, tools: null, flashing: false };
        btn.connect('clicked', (_b, button) => (button === 3 ? this._toggleTools(row) : this._copy(row.entry, row)));
        return row;
    }

    async _copy(e, row = this._rows.get(e.id)) {
        this._ctx.touch();
        try {
            const { code } = await this._ctx.client.request('copy', { entryId: e.id });
            if (this._life.dead)
                return;
            this._ctx.copyCode(code, e.issuer || e.account || 'Account');
            if (row && !row.flashing) {
                row.flashing = true;
                row.btn.add_style_class_name('copied');
                flip(row.code, 'COPIED');
                this._life.timeout(900, () => {
                    row.flashing = false;
                    row.btn.remove_style_class_name('copied');
                    if (row.code.get_stage())
                        flip(row.code, fmt(row.entry.code));
                    return GLib.SOURCE_REMOVE;
                });
            }
        } catch (err) {
            if (!this._life.dead && err.code === 'locked')
                this._ctx.route();
        }
    }

    async _next(row) {
        try {
            await this._ctx.client.request('next', { entryId: row.entry.id });
            if (!this._life.dead)
                await this._load(true);
        } catch (e) { /* ignore */ }
    }

    _toggleTools(row) {
        if (row.tools) {
            row.tools.destroy();
            row.tools = null;
            return;
        }
        const tools = ui.hbox('authora-tools');
        const rename = () => {
            tools.destroy_all_children();
            const is = ui.entry('Issuer');
            const ac = ui.entry('Account', { onActivate: () => save() });
            is.text = row.entry.issuer;
            ac.text = row.entry.account;
            const save = async () => {
                try {
                    await this._ctx.client.request('update', { entryId: row.entry.id, issuer: is.text, account: ac.text });
                } catch (e) { /* shown by reload */ }
                if (this._life.dead)
                    return;
                this._toggleTools(row);
                this._load();
            };
            [is, ac, ui.button('Save', 'authora-btn small primary', save)].forEach(a => tools.add_child(a));
            ui.focus(is);
        };
        const del = () => {
            tools.destroy_all_children();
            tools.add_child(ui.label(`Delete ${row.entry.issuer || row.entry.account}? Turn off 2FA on the site first.`, 'authora-warn'));
            tools.add_child(ui.button('Delete', 'authora-btn small danger', async () => {
                try {
                    await this._ctx.client.request('delete', { entryId: row.entry.id });
                } catch (e) { /* ignore */ }
                if (!this._life.dead)
                    this._load();
            }));
            tools.add_child(ui.button('Cancel', 'authora-btn small', () => this._toggleTools(row)));
        };
        tools.add_child(ui.button('Rename', 'authora-btn small', rename));
        tools.add_child(ui.button('Delete', 'authora-btn small danger', del));
        row.actor.add_child(tools);
        row.tools = tools;
        fadeIn(tools, 150);
    }

    /** Once a second while shown: move the rings; at a period boundary fetch fresh codes. */
    _tick() {
        const now = Date.now() / 1000;
        let boundary = false;
        for (const row of this._rows.values()) {
            const e = row.entry;
            if (e.counterBased)
                continue;
            const rem = e.period - (Math.floor(now) % e.period);
            row.ring.setProgress(rem / e.period, rem <= 5, rem);
            const counter = Math.floor(now / e.period);
            if (row.counter !== undefined && row.counter !== counter)
                boundary = true;
            row.counter = counter;
        }
        if (boundary)
            this._load(true);
    }

    onShow() {
        if (!this._timer) {
            this._timer = this._life.timeout(1000, () => {
                this._tick();
                return GLib.SOURCE_CONTINUE;
            });
        }
        this._load(true);
        ui.focus(this._search);
    }

    onHide() {
        this._life.remove(this._timer);
        this._timer = 0;
        this._search.text = '';
    }

    destroy() {
        this.onHide();
        this._life.end();
        this.actor.destroy();
    }
};
