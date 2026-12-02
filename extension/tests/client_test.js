// Runs the real HelperClient under plain gjs against the real helper (test keyring, fast KDF).
// Usage: gjs -I extension extension/tests/client_test.js
imports.searchPath.unshift('extension');
const { GLib } = imports.gi;
// client.js only needs imports.gi; stub logError for plain gjs.
globalThis.logError = (e, m) => printerr(`${m}: ${e}`);
const { HelperClient } = imports.client;

const dir = GLib.dir_make_tmp('authora-it-XXXXXX');
GLib.setenv('AUTHORA_DATA_DIR', dir, true);
GLib.setenv('AUTHORA_FAST_KDF', '1', true);
GLib.setenv('AUTHORA_MEMORY_KEYRING', '1', true);

const loop = new GLib.MainLoop(null, false);
const c = new HelperClient(GLib.build_filenamev([GLib.get_current_dir(), 'helper', 'authora-helper']));
const assert = (ok, msg) => { if (!ok) throw new Error(`FAIL: ${msg}`); print(`ok - ${msg}`); };

(async () => {
    try {
        // Fire several requests at once: replies must match their requests.
        const [s1, s2] = await Promise.all([c.request('status'), c.request('getSettings')]);
        assert(s1.state === 'setup' && s2.autoLockMinutes === 15, 'parallel requests matched');
        await c.request('setup', { password: 'Secret#1', pin: '482913' });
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
        let died = false;
        c.onDied = () => (died = true);
        c._proc.force_exit();
        await new Promise(r => GLib.timeout_add(GLib.PRIORITY_DEFAULT, 300, () => { r(); return false; }));
        assert(died, 'onDied fired');
        assert((await c.request('status')).state === 'locked', 'respawned helper starts locked');
        print('ALL PASSED');
    } catch (e) {
        printerr(e.message || JSON.stringify(e));
        imports.system.exit(1);
    } finally {
        c.destroy();
        loop.quit();
    }
})();
loop.run();
