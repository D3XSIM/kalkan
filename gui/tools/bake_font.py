#!/usr/bin/env python3
"""Bakes the desktop's fonts into coverage atlases (gui/src/fontdata/).

The desktop process has no heap and no file system, so its text is not
rasterised at run time: every face is drawn here once, at the exact pixel size
it is used at, and the 8-bit coverage of its printable ASCII glyphs goes into
`gui/src/fontdata/<face>.cov`; `gui/src/fontdata/mod.rs` holds the metrics.

    python gui/tools/bake_font.py ROBOTO_REGULAR ROBOTO_MEDIUM ROBOTO_MONO_VF

where the three arguments are paths of

  * Roboto-Regular.ttf           (Roboto 2.137, Apache-2.0, Google)
  * Roboto-Medium.ttf            (Roboto 2.137, Apache-2.0, Google)
  * RobotoMono-VariableFont_wght.ttf   (Roboto Mono 3.0, Apache-2.0, Google)

The fonts' licence is in gui/src/fontdata/NOTICE. Needs Pillow and fontTools.
"""

import os
import sys

from fontTools.ttLib import TTFont
from PIL import Image, ImageDraw, ImageFont

OUT = os.path.join(os.path.dirname(__file__), "..", "src", "fontdata")

# name, source (index into the arguments), pixel size, cell height, baseline
# (rows from the top of the cell), coverage gamma (< 1 makes light text on a
# dark ground a little heavier), variable-font weight.
FACES = [
    ("ui", 0, 13.0, 16, 13, 0.80, None),
    ("ui_bold", 1, 13.0, 16, 13, 0.80, None),
    ("mono", 2, 40.0 / 3.0, 16, 13, 0.80, 400),
    ("display2", 1, 28.0, 32, 26, 0.90, None),
    ("display3", 1, 42.0, 48, 39, 0.90, None),
]

FIRST, LAST = 0x20, 0x7E


def bake(name, path, size, cell, baseline, gamma, weight):
    font = ImageFont.truetype(path, size, layout_engine=ImageFont.Layout.BASIC)
    if weight is not None:
        font.set_variation_by_axes([weight])
    tt = TTFont(path)
    upem = tt["head"].unitsPerEm
    cmap = tt.getBestCmap()
    hmtx = tt["hmtx"]
    lut = [round(255 * (i / 255) ** gamma) for i in range(256)]

    blob = bytearray()
    rows = []
    for code in range(FIRST, LAST + 1):
        ch = chr(code)
        advance = round(hmtx[cmap[code]][0] * size / upem * 16)
        x0, y0, x1, y1 = font.getbbox(ch, anchor="ls")
        w, h = x1 - x0, y1 - y0
        at = len(blob)
        if w > 0 and h > 0 and ch != " ":
            img = Image.new("L", (w, h), 0)
            ImageDraw.Draw(img).text((-x0, -y0), ch, font=font, fill=255, anchor="ls")
            blob += bytes(lut[v] for v in img.tobytes())
        else:
            w = h = 0
            x0 = y0 = 0
        rows.append((x0, -y0, w, h, advance, at))
    with open(os.path.join(OUT, f"{name}.cov"), "wb") as f:
        f.write(blob)
    return rows, len(blob)


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    sources = sys.argv[1:]
    os.makedirs(OUT, exist_ok=True)
    out = [
        "//! The desktop's fonts, baked by `gui/tools/bake_font.py` from Roboto and",
        "//! Roboto Mono (Apache-2.0, see `NOTICE`). Generated: do not edit.",
        "",
        "/// One glyph: where its bitmap goes and how far the pen moves after it.",
        "#[derive(Clone, Copy)]",
        "pub struct Glyph {",
        "    /// Columns from the pen to the bitmap's left edge.",
        "    pub left: i8,",
        "    /// Rows from the baseline up to the bitmap's top edge.",
        "    pub top: i8,",
        "    /// Bitmap width.",
        "    pub w: u8,",
        "    /// Bitmap height.",
        "    pub h: u8,",
        "    /// Pen movement, in sixteenths of a pixel.",
        "    pub advance: u16,",
        "    /// Where the bitmap starts in the face's coverage.",
        "    pub at: u32,",
        "}",
        "",
        "/// A face at one size.",
        "pub struct Face {",
        "    /// The glyphs of `' '..='~'`.",
        "    pub glyphs: [Glyph; 95],",
        "    /// 8-bit coverage of every bitmap, row by row.",
        "    pub coverage: &'static [u8],",
        "    /// Rows from the top of the line to the baseline.",
        "    pub baseline: i32,",
        "}",
        "",
    ]
    total = 0
    for name, src, size, cell, baseline, gamma, weight in FACES:
        rows, n = bake(name, sources[src], size, cell, baseline, gamma, weight)
        total += n
        out.append(f"/// {name}: {size:g} px.")
        out.append(f"pub static {name.upper()}: Face = Face {{")
        out.append("    glyphs: [")
        for left, top, w, h, adv, at in rows:
            out.append(
                f"        Glyph {{ left: {left}, top: {top}, w: {w}, h: {h}, "
                f"advance: {adv}, at: {at} }},"
            )
        out.append("    ],")
        out.append(f'    coverage: include_bytes!("{name}.cov"),')
        out.append(f"    baseline: {baseline},")
        out.append("};")
        out.append("")
    with open(os.path.join(OUT, "mod.rs"), "w", newline="\n") as f:
        f.write("\n".join(out))
    print(f"{len(FACES)} faces, {total} bytes of coverage")


if __name__ == "__main__":
    main()
