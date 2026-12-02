'use strict';
// Small, consistent animations. Everything eases on the compositor; nothing blocks.
const { Clutter } = imports.gi;
const MODE = Clutter.AnimationMode.EASE_OUT_QUAD;

function fadeIn(actor, duration = 180) {
    actor.opacity = 0;
    actor.translation_y = 6;
    actor.ease({ opacity: 255, translation_y: 0, duration, mode: MODE });
}

function shake(actor) {
    const steps = [-7, 7, -5, 5, 0];
    const next = i => {
        if (i >= steps.length || !actor.get_stage())
            return;
        actor.ease({ translation_x: steps[i], duration: 45, mode: Clutter.AnimationMode.LINEAR, onComplete: () => next(i + 1) });
    };
    next(0);
}

/** Pulse opacity until stop() is called (busy indicator). */
function pulse(actor) {
    let on = true;
    const go = down => {
        if (!on || !actor.get_stage()) {
            actor.opacity = 255;
            return;
        }
        actor.ease({ opacity: down ? 110 : 255, duration: 450, mode: Clutter.AnimationMode.EASE_IN_OUT_SINE, onComplete: () => go(!down) });
    };
    go(true);
    return { stop() { on = false; actor.remove_all_transitions(); actor.opacity = 255; } };
}

/** Fade a label out, swap its text, fade back in. */
function flip(label, text) {
    label.ease({
        opacity: 0, translation_y: -4, duration: 140, mode: MODE,
        onComplete: () => {
            label.text = text;
            label.translation_y = 4;
            label.ease({ opacity: 255, translation_y: 0, duration: 160, mode: MODE });
        },
    });
}
