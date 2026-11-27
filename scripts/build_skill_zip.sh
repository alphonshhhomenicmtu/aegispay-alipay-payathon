#!/usr/bin/env bash
# Package a minimal Alipay Skill Pay ZIP. skill.md sits at the archive root.
# Includes skill.md, package.json, README.md, src/*.mjs, and web/index.html, app.js, styles.css.
# Never packs node_modules, .env, tests, docs, or a private key.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
ZIP="$DIST/aegispay-skill.zip"
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/aegispay-skill.XXXXXX")"
cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT

need=(
  "$ROOT/skill.md"
  "$ROOT/package.json"
  "$ROOT/README.md"
  "$ROOT/web/index.html"
  "$ROOT/web/app.js"
  "$ROOT/web/styles.css"
)
for path in "${need[@]}"; do
  if [[ ! -f "$path" ]]; then
    echo "missing required file: $path" >&2
    exit 1
  fi
done
shopt -s nullglob
sources=("$ROOT"/src/*.mjs)
shopt -u nullglob
if [[ ${#sources[@]} -eq 0 ]]; then
  echo "src/ has no .mjs files" >&2
  exit 1
fi

pack="$STAGE/pack"
mkdir -p "$pack/src" "$pack/web"
cp "$ROOT/skill.md" "$ROOT/package.json" "$ROOT/README.md" "$pack/"
cp "${sources[@]}" "$pack/src/"
cp "$ROOT/web/index.html" "$ROOT/web/app.js" "$ROOT/web/styles.css" "$pack/web/"

python3 - "$pack" << 'PY'
import sys
from pathlib import Path
root = Path(sys.argv[1])
banned_names = {".env", ".env.local", "node_modules", "credentials.json", "secrets.json"}
banned_suffix = {".pem", ".key", ".p12", ".pfx"}
bad = []
for path in root.rglob("*"):
    if path.name in banned_names or path.suffix.lower() in banned_suffix:
        bad.append(str(path.relative_to(root)))
    if path.is_file():
        text = path.read_bytes()
        # Source may mention the PEM header while wrapping an env key.
        # A real key has a base64 body between the markers.
        if b"-----BEGIN PRIVATE KEY-----\n" in text or b"-----BEGIN RSA PRIVATE KEY-----\n" in text:
            bad.append(str(path.relative_to(root)) + " (embedded private key)")
if bad:
    raise SystemExit("refusing to pack:\n" + "\n".join(bad))
allowed = {"skill.md", "package.json", "README.md", "web/index.html", "web/app.js", "web/styles.css"}
allowed.update("src/" + p.name for p in (root / "src").glob("*.mjs"))
found = sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())
extra = [name for name in found if name not in allowed]
missing = sorted(allowed - set(found))
if extra or missing:
    raise SystemExit(f"pack shape mismatch extra={extra} missing={missing}")
print(f"pack files: {len(found)}")
PY

mkdir -p "$DIST"
rm -f "$ZIP"
(
  cd "$pack"
  zip -X -D -r "$ZIP" skill.md package.json README.md src web/index.html web/app.js web/styles.css
)

python3 - "$ZIP" << 'PY'
import sys, zipfile
from pathlib import Path
zip_path = Path(sys.argv[1])
with zipfile.ZipFile(zip_path) as archive:
    names = archive.namelist()
    bad = [
        name for name in names
        if name.startswith("node_modules/")
        or "/.env" in f"/{name}"
        or name.endswith(".pem")
        or name.endswith(".key")
        or name.endswith("/")
    ]
    required = ["skill.md", "package.json", "README.md", "web/index.html", "web/app.js", "web/styles.css"]
    missing = [name for name in required if name not in names]
    sources = [name for name in names if name.startswith("src/") and name.endswith(".mjs")]
    if bad or missing or not sources:
        raise SystemExit(f"zip check failed bad={bad} missing={missing} sources={sources}")
    web_ok = {"web/index.html", "web/app.js", "web/styles.css"}
    if any(
        not (
            name in {"skill.md", "package.json", "README.md"}
            or name.startswith("src/")
            or name in web_ok
        )
        for name in names
    ):
        raise SystemExit("zip has a path outside the skill allowlist: " + ", ".join(names))
print(f"zip ok: {zip_path} ({zip_path.stat().st_size} bytes, {len(names)} entries)")
for name in names:
    print(f"  {name}")
PY
