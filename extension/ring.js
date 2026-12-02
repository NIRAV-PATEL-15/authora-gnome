'use strict';
// A small countdown ring drawn with Cairo; repainted once a second by the list view's shared timer.
const { St } = imports.gi;

var Ring = class Ring {
    constructor(size = 22) {
        this._frac = 1;
        this._low = false;
        this.actor = new St.DrawingArea({ width: size, height: size, style_class: 'authora-ring' });
        this.actor.connect('repaint', area => this._paint(area));
    }

    setProgress(frac, low) {
        this._frac = Math.max(0, Math.min(1, frac));
        this._low = low;
        this.actor.queue_repaint();
    }

    _paint(area) {
        const cr = area.get_context();
        const [w, h] = area.get_surface_size();
        const r = Math.min(w, h) / 2 - 2;
        cr.setLineWidth(3);
        cr.setSourceRGBA(1, 1, 1, 0.15);
        cr.arc(w / 2, h / 2, r, 0, 2 * Math.PI);
        cr.stroke();
        if (this._low)
            cr.setSourceRGBA(0.88, 0.11, 0.14, 1);
        else
            cr.setSourceRGBA(0.21, 0.52, 0.89, 1);
        cr.arc(w / 2, h / 2, r, -Math.PI / 2, -Math.PI / 2 + 2 * Math.PI * this._frac);
        cr.stroke();
        cr.$dispose();
    }
};
