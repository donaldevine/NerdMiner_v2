#!/usr/bin/env python3
"""
Bake a text label into a MinerScreen bitmap in one of the src/media/images_*.h
files (RGB565 C arrays). Used to add the "BLAKE2b" line under the NERD MINER
wordmark for the POW_BLAKE2B build without a runtime overlay.

Requires: pillow, numpy, and a TTF font.

    python tools/bake_logo_label.py \
        --file src/media/images_320_170.h --array MinerScreen -W 320 -H 170 \
        --text BLAKE2b --xy 21 71 --size 15 --color 216,204,8 \
        --font "C:/Windows/Fonts/ARIALNB.TTF" [--preview out.png] [--write]

Without --write it only renders a preview (default: bake_preview.png).
The array is rewritten in place, preserving the file's 16-values-per-line
"0xXXXX,   // 0xADDR (N)" formatting.
"""
import argparse
import re

import numpy as np
from PIL import Image, ImageDraw, ImageFont

ap = argparse.ArgumentParser()
ap.add_argument("--file", required=True)
ap.add_argument("--array", default="MinerScreen")
ap.add_argument("-W", type=int, required=True)
ap.add_argument("-H", type=int, required=True)
ap.add_argument("--text", required=True)
ap.add_argument("--xy", type=int, nargs=2, required=True)
ap.add_argument("--size", type=int, default=15)
ap.add_argument("--color", default="216,204,8", help="R,G,B (default = the MINER yellow)")
ap.add_argument("--font", default="C:/Windows/Fonts/ARIALNB.TTF")
ap.add_argument("--preview", default="bake_preview.png")
ap.add_argument("--write", action="store_true")
a = ap.parse_args()

lines = open(a.file, encoding="utf-8", errors="replace").read().splitlines()
s = next(i for i, l in enumerate(lines) if f"{a.array}[" in l and "PROGMEM" in l)
e = next(i for i in range(s + 1, len(lines)) if "};" in lines[i])

vals = []
for l in lines[s + 1:e + 1]:
    code = l.split("//", 1)[0].split("};", 1)[0]
    vals += re.findall(r"0x[0-9a-fA-F]{1,4}", code)
arr = np.array([int(v, 16) for v in vals], dtype=np.uint16)
if arr.size != a.W * a.H:
    raise SystemExit(f"{a.array}: {arr.size} values, expected {a.W * a.H}")

p = arr.reshape(a.H, a.W)
r = ((p >> 11) & 0x1F) << 3
g = ((p >> 5) & 0x3F) << 2
b = (p & 0x1F) << 3
img = Image.fromarray(np.dstack([r, g, b]).astype(np.uint8))

d = ImageDraw.Draw(img)
d.text(tuple(a.xy), a.text, font=ImageFont.truetype(a.font, a.size),
       fill=tuple(int(c) for c in a.color.split(",")))

rgb = np.asarray(img).astype(np.uint16)
enc = (((rgb[:, :, 0] >> 3) & 0x1F) << 11 |
       ((rgb[:, :, 1] >> 2) & 0x3F) << 5 |
       ((rgb[:, :, 2] >> 3) & 0x1F)).astype(np.uint16).ravel()

img.resize((a.W * 3, a.H * 3), Image.NEAREST).save(a.preview)
print("preview ->", a.preview)

if a.write:
    rows = []
    for i in range(0, enc.size, 16):
        row = ", ".join(f"0x{v:04X}" for v in enc[i:i + 16]) + ","
        rows.append(f"{row}   // 0x{i + 16:04X} ({i + 16})")
    new = lines[:s] + [lines[s] + " "] + rows + ["};"] + lines[e + 1:]
    open(a.file, "w", encoding="utf-8", newline="\n").write("\n".join(new) + "\n")
    print("wrote", a.file)
