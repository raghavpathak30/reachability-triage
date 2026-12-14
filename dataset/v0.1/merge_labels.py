"""Merge the per-batch label files into labels.json, one list sorted by id.

    python dataset/v0.1/merge_labels.py           write labels.json
    python dataset/v0.1/merge_labels.py --check   exit 1 if labels.json differs
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def merged_text() -> str:
    labels = []
    for f in sorted((HERE / "labels").glob("*.json")):
        labels.extend(json.loads(f.read_text()))
    labels.sort(key=lambda x: x["id"])
    return json.dumps(labels, indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str]) -> int:
    target = HERE / "labels.json"
    text = merged_text()
    if argv == ["--check"]:
        if not target.exists() or target.read_text() != text:
            print("labels.json differs from the merge of labels/*.json", file=sys.stderr)
            return 1
        return 0
    if argv:
        print("usage: merge_labels.py [--check]", file=sys.stderr)
        return 2
    target.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
