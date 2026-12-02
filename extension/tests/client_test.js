// Runs the real HelperClient under plain gjs against the real helper (test keyring, fast KDF).
// Usage: gjs -I extension extension/tests/client_test.js
imports.searchPath.unshift('extension');
const { GLib } = imports.gi;
// client.js only needs imports.gi; stub logError for plain gjs.
globalThis.logError = (e, m) => printerr(`${m}: ${e}`);
const { HelperClient } = imports.client;

const dir = GLib.dir_make_tmp('authora-it-XXXXXX');
GLib.setenv('AUTHORA_DATA_DIR', dir, true);
// Stray knobs in the session environment must never reach the helper...
GLib.setenv('AUTHORA_FAST_KDF', '1', true);
GLib.setenv('AUTHORA_QR_SCRIPT', '/tmp/evil.js', true);
// ...only what the caller passes explicitly (tests) does.
const testEnv = { AUTHORA_TESTING: '1', AUTHORA_FAST_KDF: '1', AUTHORA_MEMORY_KEYRING: '1' };

const loop = new GLib.MainLoop(null, false);
const c = new HelperClient(GLib.build_filenamev([GLib.get_current_dir(), 'helper', 'authora-helper']), { env: testEnv });
let failed = false;
const assert = (ok, msg) => { if (!ok) throw new Error(`FAIL: ${msg}`); print(`ok - ${msg}`); };

const sleep = ms => new Promise(r => GLib.timeout_add(GLib.PRIORITY_DEFAULT, ms, () => { r(); return false; }));

// Started from inside the loop, so a failure before the first await can still quit it.
GLib.idle_add(GLib.PRIORITY_DEFAULT, () => void main() || GLib.SOURCE_REMOVE);
async function main() {
    try {
        // Life: the view/indicator lifetime guard. Nothing it scheduled may run after end().
        const { Life } = imports.life;
        const life = new Life();
        let fired = 0, repeats = 0;
        life.timeout(20, () => { fired++; });
        life.timeout(10, () => (++repeats < 3 ? GLib.SOURCE_CONTINUE : GLib.SOURCE_REMOVE));
        const late = life.timeout(400, () => { fired += 100; });
        life.idle(() => { fired += 10; });
        await sleep(100);
        assert(fired === 11 && repeats === 3 && life.pending() === 1, 'timeouts, repeats and idles run while alive');
        life.remove(late);
        assert(life.pending() === 0, 'remove() drops a source');
        const later = new Life();
        let ran = false;
        later.timeout(10, () => { ran = true; });
        later.idle(() => { ran = true; });
        later.end();
        await sleep(60);
        assert(!ran && later.dead && later.pending() === 0 && later.timeout(1, () => {}) === 0, 'nothing runs after end()');
        life.end();
        // Checked first, against a stand-in helper, so the real one is never started without the test env.
        const probe = new HelperClient(GLib.build_filenamev([GLib.get_current_dir(), 'extension', 'tests', 'env_probe.py']));
        const p = await probe.request('status');
        probe.destroy();
        assert(p.executable === '/usr/bin/python3' && p.ignoreEnvironment === 1, 'helper runs under /usr/bin/python3, ignoring PYTHON* env');
        assert(JSON.stringify(Object.keys(p.env)) === '["AUTHORA_DATA_DIR"]', 'inherited AUTHORA_* knobs are stripped (data dir kept)');
        const probe2 = new HelperClient(GLib.build_filenamev([GLib.get_current_dir(), 'extension', 'tests', 'env_probe.py']), { env: testEnv });
        const p2 = await probe2.request('status');
        probe2.destroy();
        assert(p2.env.AUTHORA_TESTING === '1' && p2.env.AUTHORA_MEMORY_KEYRING === '1' && !p2.env.AUTHORA_QR_SCRIPT, 'explicit test env is passed');
        // Fire several requests at once: replies must match their requests.
        const [s1, s2] = await Promise.all([c.request('status'), c.request('getSettings')]);
        assert(s1.state === 'setup' && s2.autoLockMinutes === 15, 'parallel requests matched');
        await c.request('setup', { password: 'Secret#1234', pin: '482913' });
        await c.request('addUri', { text: 'otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP&issuer=GitHub' });
        const { entries } = await c.request('list');
        assert(entries.length === 1 && /^\d{6}$/.test(entries[0].code), 'list returns codes');
        const { code } = await c.request('copy', { entryId: entries[0].id });
        assert(code === entries[0].code, 'copy by entryId');
        await c.request('lock');
        const err = await c.request('unlockPin', { pin: '000001' }).catch(e => e);
        assert(err.code === 'wrong_pin' && err.triesBeforeLock === 2, 'error objects reach the caller');
        await c.request('unlockPin', { pin: '482913' });
        assert((await c.request('status')).state === 'unlocked', 'PIN unlock');
        // Helper death: pending requests reject, onDied fires, next request respawns.
        let died = false, lastAnswered = null;
        c.onDied = answered => { died = true; lastAnswered = answered; };
        c._proc.force_exit();
        await new Promise(r => GLib.timeout_add(GLib.PRIORITY_DEFAULT, 300, () => { r(); return false; }));
        assert(died, 'onDied fired');
        assert((await c.request('status')).state === 'locked', 'respawned helper starts locked');
        // A helper that dies before answering must not be reported as a mid-session crash
        // (the indicator would re-route and respawn it in a tight loop).
        const bad = new HelperClient('/nonexistent/authora-helper');
        let answeredBeforeDeath = null;
        bad.onDied = answered => (answeredBeforeDeath = answered);
        const e2 = await bad.request('status').catch(e => e);
        await new Promise(r => GLib.timeout_add(GLib.PRIORITY_DEFAULT, 300, () => { r(); return false; }));
        assert(e2.code === 'helper_died' && answeredBeforeDeath === false, 'startup death reported as answered=false');
        bad.destroy();
        assert(died === true && lastAnswered === true, 'mid-session death reported as answered=true');
        const after = await c.request('status').catch(e => e);
        c.destroy();
        const refused = await c.request('status').catch(e => e);
        assert(after.state === 'locked' && refused.code === 'closed', 'destroyed client refuses requests');
        print('ALL PASSED');
    } catch (e) {
        printerr(e.message || JSON.stringify(e));
        failed = true;
    } finally {
        c.destroy();
        loop.quit();
    }
}
loop.run();
// Exit outside the promise: system.exit() from inside an async callback doesn't stop the main loop.
if (failed)
    imports.system.exit(1);
