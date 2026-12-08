#!/usr/bin/env python3
"""Verify a `grim` capture is the ffimzo GUI's own surface, not the desktop.

`scripts/gui_capture.sh` grabs the whole Wayland output with `grim`. On a shared
live session that grab can race the window mapping and capture the *desktop*
(the wallpaper, the file manager, an editor) while the GUI process is alive — the
process-alive check alone cannot tell the two apart. This checker fails loudly in
that case.

It reads a PPM (P6) file, which `grim -t ppm` writes without compression or PNG
row filters, so no third-party imaging library is needed (stdlib only). The gate:

* the whole-output modal (most common) colour must be one of egui's panel greys
  for the shot's theme -- `(27, 27, 27)` for dark, `(248, 248, 248)` for light
  (`egui::Color32::from_gray`, the window/panel fill the app paints over the full
  maximised surface); and
* that modal colour must cover at least `--min-fraction` (default 0.80) of the
  sampled pixels; and
* the bottom-right pixel must also be that panel grey.

This is a host-calibrated heuristic, not window authentication: a different
window with matching colours could pass. Human inspection of each published
image is still required. Real positive/negative checks are recorded under
`docs/security/evidence/wo23/`; see `docs/evidence/gui/README.md`.

Usage:
    gui_shot_check.py check <file.ppm> <dark|light> [--min-fraction F]
    gui_shot_check.py to-png <in.ppm> <out.png>

`check` prints a one-line summary and exits 0 (it is the app surface) or 1 (it is
not). `to-png` converts a verified PPM to an 8-bit RGB PNG so the committed
artifact is the exact frame that was verified.
"""

import struct
import sys
import zlib

# egui::Color32::from_gray(...) window/panel fill, per theme. The app is
# maximised, so it paints this over the whole output.
THEME_BG = {"dark": (27, 27, 27), "light": (248, 248, 248)}
TOL = 2  # +/- per channel, to absorb any lossless round-trip drift


def read_ppm(path):
    """Parse a binary P6 PPM. Returns (width, height, rgb_bytes)."""
    with open(path, "rb") as f:
        data = f.read()
    if not data.startswith(b"P6"):
        raise SystemExit(f"{path}: not a P6 PPM (grim -t ppm)")
    # Header: P6 <w> <h> <maxval>, with whitespace/comments between tokens.
    pos = 2
    fields = []
    while len(fields) < 3:
        while pos < len(data) and data[pos : pos + 1].isspace():
            pos += 1
        if data[pos : pos + 1] == b"#":
            while pos < len(data) and data[pos : pos + 1] not in (b"\n", b"\r"):
                pos += 1
            continue
        start = pos
        while pos < len(data) and not data[pos : pos + 1].isspace():
            pos += 1
        fields.append(int(data[start:pos]))
    pos += 1  # single whitespace byte after maxval
    w, h, maxval = fields
    if w <= 0 or h <= 0:
        raise SystemExit(f"{path}: invalid dimensions {w}x{h}")
    if maxval != 255:
        raise SystemExit(f"{path}: unexpected maxval {maxval} (want 255)")
    need = w * h * 3
    rgb = data[pos : pos + need]
    if len(rgb) != need:
        raise SystemExit(f"{path}: truncated ({len(rgb)} of {need} bytes)")
    return w, h, rgb


def check(ppm_path, theme, min_fraction=0.80):
    if theme not in THEME_BG:
        raise SystemExit(f"unknown theme {theme!r} (want dark|light)")
    want = THEME_BG[theme]
    w, h, rgb = read_ppm(ppm_path)

    # Sample on a coarse grid; the app fills the window, so a 4-pixel stride
    # keeps the modal colour and its fraction stable while staying fast.
    counts = {}
    total = 0
    stride = 4
    for y in range(0, h, stride):
        row = y * w * 3
        for x in range(0, w, stride):
            i = row + x * 3
            c = (rgb[i], rgb[i + 1], rgb[i + 2])
            counts[c] = counts.get(c, 0) + 1
            total += 1
    modal, modal_n = max(counts.items(), key=lambda kv: kv[1])
    frac = modal_n / total
    br = (rgb[(h - 1) * w * 3 + (w - 1) * 3], rgb[(h - 1) * w * 3 + (w - 1) * 3 + 1], rgb[(h - 1) * w * 3 + (w - 1) * 3 + 2])

    def near(c):
        return all(abs(a - b) <= TOL for a, b in zip(c, want))

    ok = near(modal) and frac >= min_fraction and near(br)
    verdict = "PASS" if ok else "FAIL"
    print(
        f"{verdict} surface-check {ppm_path}: theme={theme} "
        f"modal={modal} frac={frac:.3f} bottom-right={br} "
        f"(want {want} +/-{TOL}, frac>={min_fraction:.2f}); {w}x{h}"
    )
    return 0 if ok else 1


def write_png(path, w, h, rgb):
    """Write an 8-bit RGB (colour type 2), non-interlaced PNG. Filter type 0
    (None) on every row keeps this pure-stdlib and fast."""
    stride = w * 3
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        raw += rgb[y * stride : (y + 1) * stride]

    def chunk(typ, data):
        return (
            struct.pack(">I", len(data))
            + typ
            + data
            + struct.pack(">I", zlib.crc32(typ + data) & 0xFFFFFFFF)
        )

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw), 6))
        + chunk(b"IEND", b"")
    )
    with open(path, "wb") as f:
        f.write(png)


def to_png(ppm_path, png_path):
    w, h, rgb = read_ppm(ppm_path)
    write_png(png_path, w, h, rgb)
    print(f"wrote {png_path} ({w}x{h})")


def main(argv):
    if len(argv) < 3:
        raise SystemExit(__doc__)
    mode = argv[1]
    if mode == "check":
        theme = argv[3] if len(argv) > 3 else "dark"
        min_fraction = 0.80
        if "--min-fraction" in argv:
            min_fraction = float(argv[argv.index("--min-fraction") + 1])
        return check(argv[2], theme, min_fraction)
    if mode == "to-png":
        to_png(argv[2], argv[3])
        return 0
    raise SystemExit(f"unknown mode {mode!r}")


if __name__ == "__main__":
    sys.exit(main(sys.argv))
