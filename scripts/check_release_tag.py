#!/usr/bin/env python3
"""Fail a tag build whose tag is not `v` plus the pyproject.toml version (DECISIONS §39 item 4).

    python scripts/check_release_tag.py v1.2.3

A release tag is exactly vX.Y.Z, so a pre-release or .dev version can never be released by a tag.
"""

import re
import sys
import tomllib
from pathlib import Path

PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"
_NUMBER = r"(?:0|[1-9][0-9]*)"
RELEASE_TAG = re.compile(rf"v{_NUMBER}\.{_NUMBER}\.{_NUMBER}")


def main(argv: list[str], pyproject: Path = PYPROJECT) -> int:
    if len(argv) != 1:
        print("usage: check_release_tag.py vX.Y.Z", file=sys.stderr)
        return 2
    tag = argv[0]
    version = tomllib.loads(pyproject.read_text())["project"]["version"]
    if not RELEASE_TAG.fullmatch(tag):
        print(f"error: {tag!r} is not a release tag of the form vX.Y.Z (pyproject version {version})", file=sys.stderr)
        return 1
    if tag != f"v{version}":
        print(f"error: tag {tag} does not match pyproject version {version}", file=sys.stderr)
        return 1
    print(f"tag {tag} matches pyproject version {version}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
