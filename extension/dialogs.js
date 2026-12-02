'use strict';
// File dialogs via zenity (GNOME Shell has none). Fully async.
const { Gio, GLib } = imports.gi;

function _zenity(args) {
    return new Promise(resolve => {
        let proc;
        try {
            proc = Gio.Subprocess.new(['zenity', '--file-selection', ...args],
                Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_SILENCE);
        } catch (e) {
            logError(e, 'Authora: zenity unavailable');
            resolve(null);
            return;
        }
        proc.communicate_utf8_async(null, null, (p, res) => {
            try {
                const [, out] = p.communicate_utf8_finish(res);
                resolve(p.get_successful() && out.trim() ? out.trim() : null);
            } catch (e) {
                resolve(null);
            }
        });
    });
}

function openFile(title) {
    return _zenity([`--title=${title}`, '--file-filter=Backups | *.authora *.json *.txt *.2fas', '--file-filter=All files | *']);
}

function saveFile(title, defaultName) {
    const path = GLib.build_filenamev([GLib.get_home_dir(), defaultName]);
    return _zenity(['--save', '--confirm-overwrite', `--title=${title}`, `--filename=${path}`]);
}
