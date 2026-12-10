"""Recolor every image to the deck palette (gradient map on luminance:
navy -> ocean -> pearl), resize and encode as WebP."""
import sys
from pathlib import Path
from PIL import Image, ImageOps, ImageFilter, ImageEnhance

SRC = Path(sys.argv[1])
OUT = Path(sys.argv[2])
NAVY, OCEAN, PEARL = (11, 34, 54), (46, 110, 142), (242, 239, 232)

def lerp(a, b, t):
    return tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3))

# 256-entry lookup: dark half navy->ocean, light half ocean->pearl, with a
# gentle S-curve so midtones keep contrast.
lut = []
for v in range(256):
    t = v / 255
    t = t * t * (3 - 2 * t) * 0.6 + t * 0.4
    lut.append(lerp(NAVY, OCEAN, t / 0.55) if t < 0.55 else lerp(OCEAN, PEARL, (t - 0.55) / 0.45))
r_lut = [c[0] for c in lut]; g_lut = [c[1] for c in lut]; b_lut = [c[2] for c in lut]

JOBS = {
    # name: (file, max width, contrast)
    "crypto": ("pexels-markus-winkler-1430818-12231822.jpg", 1600, 1.15),
    "binary": ("pexels-ron-lach-9757552.jpg", 900, 1.1),
    "monument": ("pexels-banananardini-9152409.jpg", 1600, 1.2),
    "neo": ("500_333.jpeg", 900, 1.25),
    "hackerman": ("images4.jpg", 700, 1.1),
    "shrek": ("images.jpg", 900, 1.1),
    "shrek_wow": ("images2.jpg", 800, 1.1),
    "shrek_roar": ("image3s.jpg", 900, 1.1),
}

for name, (file, width, contrast) in JOBS.items():
    im = Image.open(SRC / file).convert("RGB")
    im = ImageOps.exif_transpose(im)
    if im.width > width:
        im = im.resize((width, round(im.height * width / im.width)), Image.LANCZOS)
    gray = ImageOps.autocontrast(im.convert("L"), cutoff=1)
    gray = ImageEnhance.Contrast(gray).enhance(contrast)
    if im.width < 800:
        gray = gray.filter(ImageFilter.SMOOTH_MORE)  # small sources: hide JPEG blocks
    out = Image.merge("RGB", (gray.point(r_lut), gray.point(g_lut), gray.point(b_lut)))
    path = OUT / f"{name}.webp"
    out.save(path, "WEBP", quality=74, method=6)
    print(f"{name:11s} {out.size[0]}x{out.size[1]}  {path.stat().st_size // 1024} KB  (src {(SRC / file).stat().st_size // 1024} KB)")
