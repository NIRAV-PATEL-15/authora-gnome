'use strict';
// Mirrors helper/authora_helper/rules.py for instant feedback. The helper enforces the real rules.

// Same list and normalisation as COMMON_WORDS / is_common_password in rules.py.
const COMMON_WORDS = new Set(`
password passwort passwd pass qwerty qwertz azerty qwertyuiop asdf asdfgh asdfghjkl zxcvbn zxcvbnm
welcome letmein iloveyou admin administrator root login master monkey dragon football baseball soccer
sunshine princess shadow superman batman trustno changeme abc abcd abcde abcdef abcdefg abcdefgh
test tester testing guest user hello freedom whatever starwars pokemon computer internet
authora authenticator google ubuntu linux gnome summer winter spring autumn
`.split(/\s+/).filter(Boolean));
const LEET = { '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', '@': 'a', '$': 's' };

function isCommonPassword(pw) {
    let core = pw.toLowerCase().replace(/[^a-z]+$/, '').replace(/^[^a-z@$]+/, '');
    core = [...core].map(c => LEET[c] || c).join('').replace(/[^a-z]/g, '');
    return COMMON_WORDS.has(core);
}

var PASSWORD_RULES = [
    ['length', '10+ characters', pw => pw.length >= 10],
    ['upper', 'Capital letter', pw => /[A-Z]/.test(pw)],
    ['lower', 'Small letter', pw => /[a-z]/.test(pw)],
    ['digit', 'Digit', pw => /\d/.test(pw)],
    ['symbol', 'Symbol', pw => /[^A-Za-z0-9]/.test(pw)],
    ['common', 'Not a common password', pw => pw.length > 0 && !isCommonPassword(pw)],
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
