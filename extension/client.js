'use strict';
// Talks to the Python helper over JSON lines. All I/O is asynchronous: the shell never waits.
const { Gio, GLib } = imports.gi;
const ByteArray = imports.byteArray;

// The system interpreter by absolute path, never whatever `python3` PATH finds first. -E ignores
// PYTHONPATH / PYTHONSTARTUP / PYTHONHOME and friends from the session environment.
const PYTHON = ['/usr/bin/python3', '-E'];
// Only the data-directory override may be inherited; test knobs must be passed explicitly (`env` option).
const KEEP_ENV = new Set(['AUTHORA_DATA_DIR']);

var HelperClient = class HelperClient {
    /** @param {string} helperPath  @param {{env?: Object<string,string>}} [opts] env: extra variables (tests only). */
    constructor(helperPath, { env = {} } = {}) {
        this._path = helperPath;
        this._env = env;
        this._proc = null;
        this._pending = new Map();
        this._queue = [];
        this._writing = false;
        this._nextId = 1;
        this._destroyed = false;
        this._answered = false;
        /** onDied(answered): answered=false means it died before replying (e.g. python3-argon2 missing). */
        this.onDied = null;
    }

    _spawn() {
        const launcher = new Gio.SubprocessLauncher({ flags: Gio.SubprocessFlags.STDIN_PIPE | Gio.SubprocessFlags.STDOUT_PIPE });
        for (const name of GLib.listenv()) {
            if (name.startsWith('AUTHORA_') && !KEEP_ENV.has(name))
                launcher.unsetenv(name);
        }
        for (const [name, value] of Object.entries(this._env))
            launcher.setenv(name, value, true);
        const proc = launcher.spawnv([...PYTHON, this._path]);
        this._proc = proc;
        this._answered = false;
        this._cancel = new Gio.Cancellable();
        this._stdin = proc.get_stdin_pipe();
        this._stdout = new Gio.DataInputStream({ base_stream: proc.get_stdout_pipe(), close_base_stream: true });
        this._read(proc);
        proc.wait_async(null, () => this._onExit(proc));
    }

    _read(proc) {
        this._stdout.read_line_async(GLib.PRIORITY_DEFAULT, this._cancel, (stream, res) => {
            let line;
            try {
                [line] = stream.read_line_finish_utf8(res);
            } catch (e) {
                return; // cancelled or pipe closed; _onExit handles the rest
            }
            if (line === null || proc !== this._proc)
                return;
            let msg = null;
            try {
                msg = JSON.parse(line);
            } catch (e) {
                logError(e, 'Authora: bad line from helper');
            }
            if (msg)
                this._answered = true;
            const p = msg && this._pending.get(msg.id);
            if (p) {
                this._pending.delete(msg.id);
                if (msg.ok)
                    p.resolve(msg.result);
                else
                    p.reject(msg.error || { code: 'internal', message: 'Something went wrong' });
            }
            this._read(proc);
        });
    }

    _onExit(proc) {
        if (proc !== this._proc)
            return;
        this._proc = null;
        this._queue = [];
        this._writing = false;
        for (const p of this._pending.values())
            p.reject({ code: 'helper_died', message: 'The Authora helper stopped. Unlock again.' });
        this._pending.clear();
        if (this.onDied)
            this.onDied(this._answered);
    }

    request(op, args = {}) {
        if (this._destroyed)
            return Promise.reject({ code: 'closed', message: 'closed' });
        if (!this._proc) {
            try {
                this._spawn();
            } catch (e) {
                logError(e, 'Authora: could not start helper');
                return Promise.reject({ code: 'helper_missing', message: 'Could not start the Authora helper (python3).' });
            }
        }
        const id = this._nextId++;
        return new Promise((resolve, reject) => {
            this._pending.set(id, { resolve, reject });
            this._queue.push(JSON.stringify(Object.assign({}, args, { id, op })) + '\n');
            this._flush();
        });
    }

    _flush() {
        if (this._writing || !this._queue.length || !this._proc)
            return;
        this._writing = true;
        const bytes = new GLib.Bytes(ByteArray.fromString(this._queue.shift()));
        this._stdin.write_bytes_async(bytes, GLib.PRIORITY_DEFAULT, null, (stream, res) => {
            try {
                stream.write_bytes_finish(res);
            } catch (e) {
                logError(e, 'Authora: write to helper failed');
            }
            this._writing = false;
            this._flush();
        });
    }

    destroy() {
        this._destroyed = true;
        const proc = this._proc;
        this._proc = null;
        this.onDied = null;
        if (this._cancel)
            this._cancel.cancel();
        for (const p of this._pending.values())
            p.reject({ code: 'closed', message: 'closed' });
        this._pending.clear();
        if (proc)
            proc.force_exit();
    }
};
