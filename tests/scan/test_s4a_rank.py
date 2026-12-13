import json
from reachability.scan.rank import group_of, ranked


def f(dist, adv="A-1", verdict="unknown", level="module_imported_by_app", code="NO_PATH_FOUND", unseen=None):
    return {"advisory_id": adv, "dist": dist, "version": "1", "verdict": verdict,
            "evidence_level": level, "reason_code": code,
            "evidence": {"possible_unseen_importers": unseen} if unseen is not None else None}


def test_group_order_basic():
    items = [
        f("g5", level="no_target_symbol", code="NO_CANDIDATE"),
        f("g4"),
        f("g3", code="PATH_TO_UNCONFIRMED_TARGET"),
        f("g2", verdict="reachable_only_from_tests", level="path_proven", code=None),
        f("g1", verdict="reachable", level="path_proven", code=None),
        f("g6", level="package_installed_not_imported", code="NOT_IMPORTED_BY_APP_CODE"),
    ]
    out = ranked(items)
    assert [x["dist"] for x in out] == ["g1", "g2", "g3", "g4", "g5", "g6"]
    assert [group_of(x) for x in out] == [1, 2, 3, 4, 5, 6]


import copy
import random

from reachability.scan.rank import group_counts


def _g6(dist, adv="A-1", unseen=None):
    return f(dist, adv, level="package_installed_not_imported", code="NOT_IMPORTED_BY_APP_CODE", unseen=unseen)


def test_six_groups_in_order():
    items = [
        _g6("g6"),
        f("g5", level="no_target_symbol", code="NO_CANDIDATE"),
        f("g4"),
        f("g3", code="PATH_TO_UNCONFIRMED_TARGET"),
        f("g2", verdict="reachable_only_from_tests", level="path_proven", code=None),
        f("g1", verdict="reachable", level="path_proven", code=None),
    ]
    assert [x["dist"] for x in ranked(items)] == ["g1", "g2", "g3", "g4", "g5", "g6"]


def test_level2_with_unseen_importers_first():
    items = [_g6("a"), _g6("b", unseen=[{"dist": "x"}]), _g6("c", unseen=[])]
    assert [x["dist"] for x in ranked(items)] == ["b", "a", "c"]


def test_level2_null_dependency_graph_counts_as_without():
    items = [_g6("z", unseen=[{"dist": "x"}]), _g6("a", unseen=None), _g6("b", unseen=[])]
    assert [x["dist"] for x in ranked(items)] == ["z", "a", "b"]


def test_none_level_goes_last_without_crash():
    weird = {"advisory_id": None, "dist": None, "version": None, "verdict": None, "evidence_level": None,
             "reason_code": None, "evidence": 5}
    out = ranked([weird, _g6("a"), {}])
    assert out[0]["dist"] == "a" and group_of(out[-1]) == 7
    assert dict(group_counts([weird])).get("group 7 other") == 1


def test_ties_dist_then_id_then_version():
    a = f("Foo_Bar", "B-2")
    b = f("foo-bar", "A-9")
    c = dict(f("foo-bar", "A-9"), version="10")
    d = dict(f("foo-bar", "A-9"), version="2")
    assert ranked([a, d, c, b]) == [b, c, d, a]  # canonical dist, then id, then version as a string


def _population():
    kinds = [
        dict(verdict="reachable", level="path_proven", code=None),
        dict(verdict="reachable_only_from_tests", level="path_proven", code=None),
        dict(verdict="unknown", level="module_imported_by_app", code="PATH_TO_UNCONFIRMED_TARGET"),
        dict(verdict="unknown", level="module_imported_by_app", code="NO_PATH_FOUND"),
        dict(verdict="unknown", level="no_target_symbol", code="NO_CANDIDATE"),
        dict(verdict="unknown", level="package_installed_not_imported", code="NOT_IMPORTED_BY_APP_CODE"),
    ]
    items = []
    for i in range(30):
        k = kinds[i % 6]
        item = f(["a", "b", "A"][i % 3], ["X-1", "X-2"][i % 2], **k)
        item["version"] = ["1", "2", "10"][i % 3]
        item["detail"] = str(i % 4)
        if k["level"] == "package_installed_not_imported":
            item["evidence"] = {"possible_unseen_importers": [{"d": 1}] if i % 5 == 0 else []}
        items.append(item)
    items += [copy.deepcopy(items[i]) for i in (0, 7, 13)]  # exact duplicates
    return items


def test_permutation_gives_same_order():
    items = _population()
    expected = ranked(items)
    rng = random.Random(0)
    for _ in range(200):
        shuffled = items[:]
        rng.shuffle(shuffled)
        assert ranked(shuffled) == expected


def test_rank_does_not_mutate_input():
    items = _population()
    snapshot = copy.deepcopy(items)
    ranked(items)
    assert items == snapshot


def _perm_result(tmp_path):
    import dataclasses

    from reachability.scan.models import Gap
    from tests.scan.s1_support import simple_lib_scan
    from tests.scan.test_s1_target_codes import _run

    base = _run(simple_lib_scan(tmp_path))
    mal = [{"advisory_id": f"MAL-{i % 3}", "aliases": [], "dist": d, "version": v, "signal": "mal_prefix"}
           for i, (d, v) in enumerate([("Evil_B", "1.0"), ("evil-b", "1.0"), ("evil-a", "2.0"), ("evil-a", "10"),
                                       ("evil-c", "1.0"), ("evil-c", "1.0")])]
    pkgs = [{"dist": d, "version": v, "status": "pinned", "wheel_status": w}
            for d, v, w in [("zed", "1", "fetched"), ("Alpha", "2", "no_wheel"), ("alpha", "10", "fetched"),
                            ("mid", "1", "fetched"), ("mid", "1", "no_wheel"), ("beta", "1", "fetched")]]
    gaps = [Gap("no_wheel", "zed", "x"), Gap("budget", "zed", "y"), Gap("no_wheel", "Alpha", "x"),
            Gap("unparsed_file", None, "a.py"), Gap("unparsed_file", None, "b.py"), Gap("no_wheel", "alpha", "z"),
            Gap("link_error", "mid", "m")]
    return dataclasses.replace(base, malicious=mal, packages=pkgs, gaps=gaps)


def test_json_lists_independent_of_input_order(tmp_path):
    import dataclasses

    from reachability.scan.render import render_json, render_text

    base = _perm_result(tmp_path)
    want_json, want_text = render_json(base), render_text(base)
    rng = random.Random(7)
    for _ in range(10):
        m, p, g = list(base.malicious), list(base.packages), list(base.gaps)
        rng.shuffle(m), rng.shuffle(p), rng.shuffle(g)
        r = dataclasses.replace(base, malicious=m, packages=p, gaps=g)
        assert render_json(r) == want_json
        assert render_text(r) == want_text


def test_sorting_keeps_content_and_duplicates(tmp_path):
    from reachability.scan.render import to_json_dict

    base = _perm_result(tmp_path)
    d = to_json_dict(base)
    key = lambda x: json.dumps(x, sort_keys=True)  # noqa: E731
    assert sorted(map(key, d["malicious"])) == sorted(map(key, base.malicious))
    assert sorted(map(key, d["inventory"]["packages"])) == sorted(map(key, base.packages))
    assert sorted(map(key, d["gaps"])) == sorted(key(g.to_dict()) for g in base.gaps)
    assert [m["dist"] for m in d["malicious"]][:2] == ["evil-a", "evil-a"]
