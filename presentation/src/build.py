# Usage: python3 build.py <deck.html> <img-dir> <output.html> -- inlines every %%IMG:name%% as a WebP data URI.
import base64, re, sys
from pathlib import Path
src = Path(sys.argv[1]).read_text()
def data(m):
    f = Path(sys.argv[2]) / f"{m.group(1)}.webp"
    return "data:image/webp;base64," + base64.b64encode(f.read_bytes()).decode()
out = re.sub(r"%%IMG:(\w+)%%", data, src)
assert "%%IMG" not in out
Path(sys.argv[3]).parent.mkdir(parents=True, exist_ok=True)
Path(sys.argv[3]).write_text(out)
print(sys.argv[3], len(out) // 1024, "KB")
