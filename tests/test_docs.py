import json
from pathlib import Path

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
