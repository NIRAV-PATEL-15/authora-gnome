// Decode a QR code from an image file and print its text (nothing if none found).
// Usage: gjs decode.js <image-path>. Runs as a short-lived subprocess of the helper, never inside GNOME Shell.
imports.gi.versions.GdkPixbuf = '2.0';
const { GdkPixbuf, GLib, Gio } = imports.gi;

const here = Gio.File.new_for_path(imports.system.programInvocationName).get_parent();
imports.searchPath.unshift(here.get_parent().get_path());
const jsQR = imports.vendor.jsQR.jsQR;

function main([path]) {
    let pb;
    try {
        pb = GdkPixbuf.Pixbuf.new_from_file(path);
    } catch (e) {
        return 0;
    }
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

main(ARGV);
