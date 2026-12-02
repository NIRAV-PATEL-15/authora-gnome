'use strict';
// A small countdown ring drawn with Cairo; repainted once a second by the list view's shared timer.
const { St } = imports.gi;

var Ring = class Ring {
    constructor(size = 28) {
        this._frac = 1;
        this._low = false;
        this.actor = new St.DrawingArea({ width: size, height: size, style_class: 'authora-ring' });
        this.actor.connect('repaint', area => this._paint(area));
    }

    setProgress(frac, low, seconds = null) {
        this._seconds = seconds;
        this._frac = Math.max(0, Math.min(1, frac));
        this._low = low;
        this.actor.queue_repaint();
    }

    _paint(area) {
        const cr = area.get_context();
        const [w, h] = area.get_surface_size();
        const r = Math.min(w, h) / 2 - 2.5;
        cr.setLineWidth(3);
        cr.setSourceRGBA(1, 1, 1, 0.32);
        cr.arc(w / 2, h / 2, r, 0, 2 * Math.PI);
        cr.stroke();
        if (this._low)
            cr.setSourceRGBA(0.88, 0.11, 0.14, 1);
        else
            cr.setSourceRGBA(0.21, 0.52, 0.89, 1);
        cr.arc(w / 2, h / 2, r, -Math.PI / 2, -Math.PI / 2 + 2 * Math.PI * this._frac);
        cr.stroke();
        if (this._seconds !== null) {
            const text = String(this._seconds);
            cr.selectFontFace('Sans', 0, 1); // normal slant, bold
            cr.setFontSize(Math.round(h * 0.4));
            const ext = cr.textExtents(text);
            cr.setSourceRGBA(1, 1, 1, 0.95);
            cr.moveTo(w / 2 - ext.width / 2 - ext.xBearing, h / 2 - ext.height / 2 - ext.yBearing);
            cr.showText(text);
        }
        cr.$dispose();
    }
};
