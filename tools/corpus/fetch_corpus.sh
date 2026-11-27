#!/usr/bin/env bash
# Rebuilds the comparison corpus from PyPI Windows wheels.
# Writes corpus_list.txt with one absolute path per PE file.
# Requires: pip, python3 (for zipfile extraction).
set -euo pipefail
OUT="${1:-corpus}"
mkdir -p "$OUT/wheels64" "$OUT/wheels32" "$OUT/bins"
pip download -q --no-deps --only-binary=:all: --platform win_amd64 --python-version 3.12 \
    -d "$OUT/wheels64" numpy==2.1.3 pillow==11.0.0 cryptography==43.0.3 pywin32==308
pip download -q --no-deps --only-binary=:all: --platform win32 --python-version 3.12 \
    -d "$OUT/wheels32" numpy==2.1.3 pillow==11.0.0
for w in "$OUT"/wheels64/*.whl "$OUT"/wheels32/*.whl; do
    d="$OUT/bins/$(basename "$w" .whl)"
    mkdir -p "$d"
    python3 -m zipfile -e "$w" "$d" >/dev/null
done
find "$(cd "$OUT" && pwd)/bins" \( -iname '*.dll' -o -iname '*.pyd' -o -iname '*.exe' \) | sort > "$OUT/corpus_list.txt"
echo "PE files: $(wc -l < "$OUT/corpus_list.txt")  list: $OUT/corpus_list.txt"
