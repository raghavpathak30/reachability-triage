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
