'use strict';
// Mirrors helper/authora_helper/rules.py for instant feedback. The helper enforces the real rules.

var PASSWORD_RULES = [
    ['length', '6+ characters', pw => pw.length >= 6],
    ['upper', 'Capital letter', pw => /[A-Z]/.test(pw)],
    ['lower', 'Small letter', pw => /[a-z]/.test(pw)],
    ['digit', 'Digit', pw => /\d/.test(pw)],
    ['symbol', 'Symbol', pw => /[^A-Za-z0-9]/.test(pw)],
];

function passwordOk(pw) {
    return PASSWORD_RULES.every(([, , test]) => test(pw));
}

function isWeakPin(pin) {
    const d = [...pin].map(Number);
    const steps = d.slice(1).map((x, i) => x - d[i]);
    return steps.every(s => s === 0) || steps.every(s => s === 1) || steps.every(s => s === -1) ||
        pin === pin.slice(0, 2).repeat(3) || pin === pin.slice(0, 3).repeat(2) ||
        (pin[0] === pin[1] && pin[2] === pin[3] && pin[4] === pin[5]);
}

function mmss(ms) {
    const t = Math.ceil(ms / 1000);
    return `${Math.floor(t / 60)}:${String(t % 60).padStart(2, '0')}`;
}
