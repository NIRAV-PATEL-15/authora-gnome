// Decode a QR code from a PNG on stdin and print its text (nothing if none found).
// Usage: gjs decode.js < image.png  (stdin, so the image, which holds the secret, never touches the disk).
// Runs as a short-lived subprocess of the helper, never inside GNOME Shell.
imports.gi.versions.GdkPixbuf = '2.0';
const { GdkPixbuf, GLib, Gio } = imports.gi;

const here = Gio.File.new_for_path(imports.system.programInvocationName).get_parent();
imports.searchPath.unshift(here.get_parent().get_path());
const jsQR = imports.vendor.jsQR.jsQR;

// Same cap as the helper checks before spawning us; enforced again here from the decoder's own view.
const MAX_SIDE = 4096;
const CHUNK = 64 * 1024;

const PNG_MAGIC = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

/** Width and height from the IHDR chunk, or null if this isn't a PNG. */
function pngSize(b) {
    if (b.length < 24 || PNG_MAGIC.some((v, i) => b[i] !== v) || String.fromCharCode(...b.subarray(12, 16)) !== 'IHDR')
        return null;
    const be32 = o => ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3];
    return [be32(16), be32(20)];
}

/** PNG only (no other gdk-pixbuf loader ever sees the bytes), and never more than MAX_SIDE per side.
 * The size is checked before the loader sees any bytes: the PNG loader allocates the whole pixbuf as soon
 * as it has read the header, so size-prepared alone comes too late to stop a decompression bomb. */
function loadPng(bytes) {
    const size = pngSize(bytes);
    if (!size || size.some(n => n <= 0 || n > MAX_SIDE))
        return null;
    const loader = GdkPixbuf.PixbufLoader.new_with_type('png');
    let tooBig = false;
    loader.connect('size-prepared', (_l, w, h) => {
        if (w <= 0 || h <= 0 || w > MAX_SIDE || h > MAX_SIDE)
            tooBig = true;
    });
    try {
        for (let off = 0; off < bytes.length && !tooBig; off += CHUNK)
            loader.write(bytes.subarray(off, off + CHUNK));
    } catch (e) {
        tooBig = true;
    }
    try {
        loader.close();
    } catch (e) {
        return null;
    }
    return tooBig ? null : loader.get_pixbuf();
}

const MAX_INPUT = 20 * 1024 * 1024;

function readStdin() {
    const stdin = new Gio.UnixInputStream({ fd: 0, close_fd: false });
    const parts = [];
    let total = 0;
    for (;;) {
        const chunk = stdin.read_bytes(CHUNK, null).toArray();
        if (chunk.length === 0)
            break;
        total += chunk.length;
        if (total > MAX_INPUT)
            throw new Error('input too large');
        parts.push(chunk);
    }
    const bytes = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
        bytes.set(p, off);
        off += p.length;
    }
    return bytes;
}

function main() {
    let pb;
    try {
        pb = loadPng(readStdin());
    } catch (e) {
        return 0;
    }
    if (!pb)
        return 0;
    if (!pb.get_has_alpha())
        pb = pb.add_alpha(false, 0, 0, 0);
    // Large screenshots decode slowly; QR codes survive downscaling well.
    const max = 1600;
    if (Math.max(pb.get_width(), pb.get_height()) > max) {
        const k = max / Math.max(pb.get_width(), pb.get_height());
        pb = pb.scale_simple(Math.round(pb.get_width() * k), Math.round(pb.get_height() * k), GdkPixbuf.InterpType.BILINEAR);
    }
    const w = pb.get_width(), h = pb.get_height(), stride = pb.get_rowstride();
    const src = pb.get_pixels();
    const data = new Uint8ClampedArray(w * h * 4);
    for (let y = 0; y < h; y++)
        data.set(src.subarray(y * stride, y * stride + w * 4), y * w * 4);
    const r = jsQR(data, w, h, { inversionAttempts: 'attemptBoth' });
    if (r && r.data)
        print(r.data);
    return 0;
}

main();
