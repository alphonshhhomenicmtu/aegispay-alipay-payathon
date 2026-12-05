#!/usr/bin/env bash
# Build dist-static/ as a ModelScope Static Studio root for AegisPay.
# Copies the judge page, pitch deck, and 2-minute demo. Does not touch docs/, src/, or tests/.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/dist-static"
DOCS="$ROOT/docs"

rm -rf "$OUT"
mkdir -p "$OUT"

cp "$DOCS/index.html" "$OUT/index.html"
cp "$DOCS/demo-sandbox.html" "$OUT/demo-sandbox.html"
cp "$DOCS/aegispay-finals-deck-2026.pdf" "$OUT/aegispay-finals-deck-2026.pdf"
cp "$DOCS/aegispay-pitch-deck.pdf" "$OUT/aegispay-pitch-deck.pdf"
cp "$DOCS/aegispay-demo-2min-1080p.mp4" "$OUT/aegispay-demo-2min-1080p.mp4"

python3 - "$OUT/index.html" << 'PY'
import sys
from pathlib import Path
path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
icon = '  <link rel="icon" href="data:," />\n'
# Chrome requests /favicon.ico over HTTP and logs a 404.
# docs/index.html already has this link. Insert it if a copied page does not.
if 'rel="icon"' not in text:
    needle = "<title>"
    if needle not in text:
        raise SystemExit("title tag missing in exported index.html")
    text = text.replace(needle, icon + needle, 1)
    path.write_text(text, encoding="utf-8")
PY

cat > "$OUT/ms_deploy.json" << 'EOF'
{
  "$schema": "https://modelscope.cn/api/v1/studios/deploy_schema.json",
  "sdk_type": "static",
  "resource_configuration": "platform/2v-cpu-16g-mem",
  "base_image": "ubuntu22.04-py311-torch2.9.1-modelscope1.35.0"
}
EOF

python3 - "$OUT" << 'PY'
import json, sys
from pathlib import Path
out = Path(sys.argv[1])
need = [
    "index.html",
    "demo-sandbox.html",
    "aegispay-finals-deck-2026.pdf",
    "aegispay-pitch-deck.pdf",
    "aegispay-demo-2min-1080p.mp4",
    "ms_deploy.json",
]
missing = [name for name in need if not (out / name).is_file()]
if missing:
    raise SystemExit("missing: " + ", ".join(missing))
cfg = json.loads((out / "ms_deploy.json").read_text(encoding="utf-8"))
if cfg.get("sdk_type") != "static" or "base_image" not in cfg or "port" in cfg or "sdk_version" in cfg:
    raise SystemExit("static ms_deploy.json failed local schema shape check")
html = (out / "index.html").read_text(encoding="utf-8")
if 'rel="icon"' not in html:
    raise SystemExit("exported index.html has no favicon data URI")
print("dist-static ready:", out)
PY
