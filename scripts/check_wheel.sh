#!/usr/bin/env bash
# Build the wheel, install it in a fresh venv and test what was installed (DECISIONS §39 item 7).
# Works on a copy of the committed tree in a temporary directory; the checkout is not changed.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mkdir "$work/tree"
git -C "$repo" archive HEAD | tar -x -C "$work/tree"

python3 -m venv "$work/build"
"$work/build/bin/pip" install -q build==1.6.1
"$work/build/bin/python" -m build --outdir "$work/dist" "$work/tree"

# LICENSE and NOTICE must be in both archives.
python3 - "$work"/dist/*.whl "$work"/dist/*.tar.gz <<'PY'
import sys, tarfile, zipfile
wheel, sdist = sys.argv[1:]
for path, names in ((wheel, zipfile.ZipFile(wheel).namelist()), (sdist, tarfile.open(sdist).getnames())):
    for want in ("LICENSE", "NOTICE"):
        if not any(n.rsplit("/", 1)[-1] == want for n in names):
            sys.exit(f"{path}: no {want}")
    print(f"{path.rsplit('/', 1)[-1]}: {len(names)} entries, LICENSE and NOTICE present")
PY

# No pins here on purpose: pip resolves the newest packaging the wheel's own range allows.
python3 -m venv "$work/venv"
"$work/venv/bin/pip" install -q "$work"/dist/*.whl pytest==8.3.4
"$work/venv/bin/pip" list

cd "$work"
"$work/venv/bin/reachability" --help
version="$("$work/venv/bin/reachability" --version)"
want="reachability $(python3 -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["project"]["version"])' "$work/tree/pyproject.toml")"
echo "$version"
[ "$version" = "$want" ] || { echo "error: --version says '$version', pyproject says '$want'" >&2; exit 1; }

# The tests put src/ on sys.path, so point src/reachability at the installed files: every import and every
# subprocess in tests/scan then runs the wheel's code.
installed="$("$work/venv/bin/python" -I -c 'import pathlib, reachability; print(pathlib.Path(reachability.__file__).parent)')"
rm -rf "$work/tree/src/reachability"
ln -s "$installed" "$work/tree/src/reachability"
cd "$work/tree"
"$work/venv/bin/python" -m pytest -q tests/scan
