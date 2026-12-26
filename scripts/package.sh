#!/usr/bin/env bash
# Build the load-unpacked extension ZIP.
# Includes only files the extension needs at runtime. Excludes backend, demo,
# ML tooling, tests, docs, fonts license? (license is included), archive, node_modules.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERSION="$(node -p "require('./manifest.json').version")"
OUT_DIR="$ROOT/download"
OUT="$OUT_DIR/shivax-intent-firewall-$VERSION.zip"
mkdir -p "$OUT_DIR"
rm -f "$OUT"

# Runtime files and folders only.
FILES=(
  manifest.json
  background.js
  content.js
  interceptor.js
  api.js
  popup.html
  popup.css
  popup.js
  engine
  icons
  audio
  fonts/OFL.txt
  fonts/NotoSansDevanagari.woff2
)

if command -v zip >/dev/null 2>&1; then
  zip -r -q -X "$OUT" "${FILES[@]}" -x "*.DS_Store" -x "*__MACOSX*"
else
  python3 - "$OUT" "${FILES[@]}" <<'PY'
import os, sys, zipfile
out = sys.argv[1]
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    for item in sys.argv[2:]:
        if os.path.isdir(item):
            for base, dirs, files in os.walk(item):
                dirs[:] = sorted(d for d in dirs if d not in ('__MACOSX',))
                for f in sorted(files):
                    if f == '.DS_Store':
                        continue
                    z.write(os.path.join(base, f))
        else:
            z.write(item)
PY
fi

# Verify the ZIP against manifest.json and the allowed file set.
node - "$OUT" <<'NODE'
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const zipPath = process.argv[2];
let names;
try {
  names = execFileSync('unzip', ['-Z1', zipPath], { encoding: 'utf8' }).split('\n').filter(Boolean);
} catch (e) {
  names = execFileSync('python3', ['-c', 'import sys,zipfile;print("\\n".join(zipfile.ZipFile(sys.argv[1]).namelist()))', zipPath], { encoding: 'utf8' }).split('\n').filter(Boolean);
}
const set = new Set(names);
const manifest = JSON.parse(fs.readFileSync('manifest.json', 'utf8'));
const required = [manifest.background.service_worker, manifest.action.default_popup, ...Object.values(manifest.icons), ...manifest.content_scripts[0].js];
for (const ref of required) {
  if (!set.has(ref)) { console.error('MISSING from ZIP: ' + ref); process.exit(1); }
}
for (const extra of ['voice-mismatch-en.mp3', 'voice-warning-en.mp3', 'voice-safe-en.mp3']) {
  const ref = 'audio/' + extra;
  if (!set.has(ref)) { console.error('MISSING from ZIP: ' + ref); process.exit(1); }
}
if (!set.has('fonts/NotoSansDevanagari.woff2') || !set.has('fonts/OFL.txt')) { console.error('MISSING bundled font or its license'); process.exit(1); }
const forbidden = names.filter(function (n) {
  return /^(backend|demo|ml|tests|docs|download|archive|node_modules|scripts)\//.test(n) ||
    /(^|\/)(package(-lock)?\.json|README\.md|\.env|Dockerfile|render\.yaml)$/.test(n) ||
    /\.test\.js$|browser\/run\.js$/.test(n);
});
if (forbidden.length) { console.error('FORBIDDEN files in ZIP:\n' + forbidden.join('\n')); process.exit(1); }
const size = fs.statSync(zipPath).size;
console.log('ZIP OK: ' + zipPath);
console.log('Files: ' + names.length + ', size: ' + (size / 1024).toFixed(1) + ' KB, version: ' + manifest.version);
NODE
