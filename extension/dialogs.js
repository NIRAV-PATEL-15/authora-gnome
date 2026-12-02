'use strict';
// File dialogs via zenity (GNOME Shell has none). Fully async.
const { Gio, GLib } = imports.gi;

const Main = imports.ui.main;

let _zenityPath;

/** Absolute path of zenity, looked up once; null if it isn't installed. */
function _zenityBin() {
    if (_zenityPath === undefined)
        _zenityPath = GLib.find_program_in_path('zenity');
    return _zenityPath;
}

function _zenity(args) {
    return new Promise(resolve => {
        const bin = _zenityBin();
        if (!bin) {
            Main.notify('Authora', 'File dialogs need zenity. Install it (sudo apt install zenity) and try again.');
            resolve(null);
            return;
        }
        let proc;
        try {
            proc = Gio.Subprocess.new([bin, '--file-selection', ...args],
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
