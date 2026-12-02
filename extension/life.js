'use strict';
// The lifetime of a view or of the indicator. Every GLib source it schedules is tracked and removed by end(),
// and async continuations check `dead` before touching widgets, so nothing runs after disable() or after a
// view was replaced.
const { GLib } = imports.gi;

var Life = class Life {
    constructor() {
        this.dead = false;
        this._sources = new Set();
    }

    _add(id, ref) {
        ref.id = id;
        this._sources.add(id);
        return id;
    }

    _wrap(ref, fn) {
        return () => {
            if (this.dead) {
                this._sources.delete(ref.id);
                return GLib.SOURCE_REMOVE;
            }
            const again = fn() === GLib.SOURCE_CONTINUE;
            if (!again)
                this._sources.delete(ref.id);
            return again ? GLib.SOURCE_CONTINUE : GLib.SOURCE_REMOVE;
        };
    }

    /** Like GLib.timeout_add; fn may return GLib.SOURCE_CONTINUE to repeat. Returns the source id. */
    timeout(ms, fn) {
        if (this.dead)
            return 0;
        const ref = {};
        return this._add(GLib.timeout_add(GLib.PRIORITY_DEFAULT, ms, this._wrap(ref, fn)), ref);
    }

    idle(fn) {
        if (this.dead)
            return 0;
        const ref = {};
        return this._add(GLib.idle_add(GLib.PRIORITY_DEFAULT_IDLE, this._wrap(ref, fn)), ref);
    }

    remove(id) {
        if (id && this._sources.delete(id))
            GLib.source_remove(id);
    }

    pending() {
        return this._sources.size;
    }

    end() {
        this.dead = true;
        for (const id of this._sources)
            GLib.source_remove(id);
        this._sources.clear();
    }
};
