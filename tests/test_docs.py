import json
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATASET = Path(__file__).resolve().parent.parent / "dataset" / "v0.1"


def test_labels_json_is_the_merge_of_the_batches():
    labels = []
    for f in sorted((DATASET / "labels").glob("*.json")):
        labels.extend(json.loads(f.read_text()))
    assert len(labels) == 25
    assert len({x["id"] for x in labels}) == 25
    assert all(x["changed_on_check"] is False for x in labels)
    merged = json.loads((DATASET / "labels.json").read_text())
    assert [x["id"] for x in merged] == sorted(x["id"] for x in labels)
    assert merged == sorted(labels, key=lambda x: x["id"])


def test_readme_links_are_absolute():
    # PyPI shows the README outside GitHub, so a relative link or an in-page anchor breaks there.
    targets = re.findall(r"\]\(([^)\s]*)\)", (ROOT / "README.md").read_text())
    assert targets, "the README has no links at all"
    bad = [t for t in targets if not t.startswith(("https://", "mailto:"))]
    assert bad == []


def test_readme_precision_is_only_high_target():
    lines = (ROOT / "README.md").read_text().splitlines()
    hits = [line for line in lines if "precision" in line.lower()]
    assert hits, "the README must state the high-target precision of the dataset comparison"
    assert all("high-target" in line.lower() for line in hits)


def _citation_text() -> str:
    return (ROOT / "CITATION.cff").read_text()


def test_citation_version_equals_pyproject():
    top = re.search(r"^version:\s*\"?([^\s\"#]+)\"?\s*$", _citation_text(), re.MULTILINE)
    assert top is not None
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert top.group(1) == project["version"]


def test_citation_has_the_required_keys_and_no_tabs():
    text = _citation_text()
    assert "\t" not in text
    for key in ("cff-version", "message", "title", "authors"):
        assert re.search(rf"^{key}:", text, re.MULTILINE), key
