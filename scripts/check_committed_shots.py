#!/usr/bin/env python3
"""Score every committed GUI image with the surface checker (positive control).

Needs PNG -> PPM. Uses `grim` only for grabs, so decode the PNGs with a tiny
stdlib PNG reader instead: the checker works on PPM, so convert by re-encoding
the committed PNG bytes we can decode (no zlib filters beyond common types).

Simpler and honest: use Python's zlib to decode the committed PNGs (they are
written by scripts/gui_shot_check.py with filter 0, or by grim with standard
filters), then run the same modal-colour test on the decoded RGB.
"""
from pathlib import Path
import struct
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gui_shot_check as check  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SHOTS = ROOT / "docs/evidence/gui"


def decode_png(path):
    raw = path.read_bytes()
    assert raw.startswith(b"\x89PNG\r\n\x1a\n"), path
    position, chunks, header = 8, {}, None
    while position < len(raw):
        length = struct.unpack(">I", raw[position:position + 4])[0]
        kind = raw[position + 4:position + 8]
        body = raw[position + 8:position + 8 + length]
        position += 12 + length
        if kind == b"IHDR":
            header = struct.unpack(">IIBBBBB", body)
        elif kind == b"IDAT":
            chunks.setdefault("idat", []).append(body)
        elif kind == b"IEND":
            break
    width, height, depth, colour, _, _, _ = header
    assert depth == 8 and colour == 2, (path, header)
    data = zlib.decompress(b"".join(chunks["idat"]))
    stride = width * 3
    out = bytearray()
    previous = bytearray(stride)
    position = 0
    for _ in range(height):
        kind = data[position]
        line = bytearray(data[position + 1:position + 1 + stride])
        position += 1 + stride
        if kind == 1:
            for index in range(3, stride):
                line[index] = (line[index] + line[index - 3]) & 0xFF
        elif kind == 2:
            for index in range(stride):
                line[index] = (line[index] + previous[index]) & 0xFF
        elif kind == 3:
            for index in range(stride):
                left = line[index - 3] if index >= 3 else 0
                line[index] = (line[index] + ((left + previous[index]) >> 1)) & 0xFF
        elif kind == 4:
            for index in range(stride):
                left = line[index - 3] if index >= 3 else 0
                up = previous[index]
                upleft = previous[index - 3] if index >= 3 else 0
                estimate = left + up - upleft
                distances = (abs(estimate - left), abs(estimate - up), abs(estimate - upleft))
                line[index] = (line[index] + (left, up, upleft)[distances.index(min(distances))]) & 0xFF
        elif kind != 0:
            raise SystemExit(f"{path}: unsupported filter {kind}")
        out += line
        previous = line
    return width, height, bytes(out)


def main():
    for path in sorted(SHOTS.glob("*.png")):
        theme = "dark" if path.name.startswith("dark") else "light"
        width, height, rgb = decode_png(path)
        want = check.THEME_BG[theme]
        counts, total = {}, 0
        for y in range(0, height, 4):
            row = y * width * 3
            for x in range(0, width, 4):
                index = row + x * 3
                colour = (rgb[index], rgb[index + 1], rgb[index + 2])
                counts[colour] = counts.get(colour, 0) + 1
                total += 1
        modal, modal_n = max(counts.items(), key=lambda item: item[1])
        corner = (rgb[(height - 1) * width * 3 + (width - 1) * 3],
                  rgb[(height - 1) * width * 3 + (width - 1) * 3 + 1],
                  rgb[(height - 1) * width * 3 + (width - 1) * 3 + 2])
        near = all(abs(a - b) <= check.TOL for a, b in zip(modal, want))
        corner_near = all(abs(a - b) <= check.TOL for a, b in zip(corner, want))
        verdict = "PASS" if near and modal_n / total >= 0.80 and corner_near else "FAIL"
        print(f"{verdict} {path.name}: theme={theme} modal={modal} frac={modal_n/total:.3f} "
              f"bottom-right={corner} (want {want}) {width}x{height}")


if __name__ == "__main__":
    main()
