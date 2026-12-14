"""S5 (DECISIONS §42 item 5): the target Python version, where it comes from and what it decides."""

import json

import pytest

from reachability import cli
from reachability.scan.distmeta import depended_on_by, read_dist_meta
from reachability.scan.fetch import LocalDirFetcher, OfflineFetcher, fetch_dist
from reachability.scan.inventory import Status, build_inventory
from reachability.scan.pipeline import run_scan
from reachability.scan.render import render_json, render_text
from reachability.scan.target import TargetPython
from reachability.scan.wheel_select import Candidate, choose_wheel, rank_wheel
from tests.conftest import write_tree
from tests.scan.s1_support import APP_CALLS_F, advisory, lib_files, make_scan, mat

UV_ROOT = '[[package]]\nname = "app"\nversion = "0"\nsource = { virtual = "." }\n'
REQ = "foo==1.0\n"


def _uv(requires=None):
    line = f"requires-python = {requires}\n" if requires else ""
    return "version = 1\n" + line + UV_ROOT


def _poetry(versions):
    return f'[[package]]\nname = "foo"\nversion = "1.0"\n\n[metadata]\npython-versions = {versions}\n'


def _target(root, files, **kw):
    write_tree(root, files)
    return build_inventory(root, **kw).target


@pytest.mark.parametrize(
    "spec,version",
    [
        (">=3.11, <3.13.0", "3.12"),
        (">= 3.11, < 3.13.0a1", "3.12"),
        ("==3.11.*", "3.11"),
        (">=3.11,<3.12", "3.11"),
        (">=3.11", "3.14"),
        (">=3.9", "3.14"),
        ("<3.10", "3.9"),
        (">=3.11,!=3.14.*", "3.13"),
        ("~=3.10", "3.14"),
        ("~=3.10.2", "3.10"),
        ("==3.12.4", "3.12"),
    ],
)
def test_highest_version_the_uv_lock_allows(scan_root, spec, version):
    t = _target(scan_root, {"uv.lock": _uv(f'"{spec}"')})
    assert t.version == version
    assert t.source == f'uv.lock requires-python "{spec}"'
    assert t.name == f"cp3{version[2:]}-manylinux_x86_64"


@pytest.mark.parametrize(
    "spec,version",
    [
        ("^3.11", "3.14"),
        ("^3.9,<3.13", "3.12"),
        ("~3.11", "3.11"),
        ("~3.11.2", "3.11"),
        ("3.10.*", "3.10"),
        ("*", "3.14"),
        (">=3.9,<3.9.7 || >3.9.7,<3.12", "3.11"),
        (">=3.9 <3.11", "3.10"),
        (">= 3.9, < 3.11", "3.10"),
        ("~=3.12.0", "3.12"),
    ],
)
def test_poetry_constraint_syntax(scan_root, spec, version):
    t = _target(scan_root, {"poetry.lock": _poetry(f'"{spec}"')})
    assert (t.version, t.source) == (version, f'poetry.lock python-versions "{spec}"')


def test_pyproject_project_table_for_requirements_input(scan_root):
    t = _target(scan_root, {"requirements.txt": REQ, "pyproject.toml": '[project]\nrequires-python = ">=3.10,<3.12"\n'})
    assert (t.version, t.source) == ("3.11", 'pyproject.toml requires-python ">=3.10,<3.12"')


def test_pyproject_poetry_table_is_the_last_source(scan_root):
    py = '[tool.poetry.dependencies]\npython = "^3.10,<3.13"\n'
    t = _target(scan_root, {"requirements.txt": REQ, "pyproject.toml": py})
    assert (t.version, t.source) == ("3.12", 'pyproject.toml poetry python "^3.10,<3.13"')
    t = _target(scan_root, {"pyproject.toml": '[project]\nrequires-python = "==3.11.*"\n' + py})
    assert t.version == "3.11"


def test_lockfile_constraint_wins_over_pyproject(scan_root):
    t = _target(scan_root, {"uv.lock": _uv('"==3.12.*"'), "pyproject.toml": '[project]\nrequires-python = ">=3.9"\n'})
    assert t.version == "3.12"


def test_lockfile_without_a_constraint_falls_to_pyproject(scan_root):
    t = _target(scan_root, {"uv.lock": _uv(), "pyproject.toml": '[project]\nrequires-python = "==3.10.*"\n'})
    assert t.version == "3.10"


def test_no_constraint_is_3_13_and_says_so(scan_root):
    t = _target(scan_root, {"requirements.txt": REQ})
    assert (t.version, t.source) == ("3.13", "default: no Python constraint found")
    assert t.marker_env["python_full_version"] == "3.13.15"


@pytest.mark.parametrize(
    "files,source",
    [
        ({"uv.lock": _uv('"three"')}, 'default: uv.lock requires-python "three" cannot be parsed'),
        ({"uv.lock": _uv("3")}, "default: uv.lock requires-python cannot be parsed"),
        ({"uv.lock": _uv('">=3.15"')}, 'default: uv.lock requires-python ">=3.15" allows none of 3.9-3.14'),
        ({"poetry.lock": _poetry('"^3.x"')}, 'default: poetry.lock python-versions "^3.x" cannot be parsed'),
        ({"requirements.txt": REQ, "pyproject.toml": "[project\n"}, "default: pyproject.toml cannot be parsed"),
        ({"requirements.txt": REQ, "pyproject.toml": "project = 3\ntool = 4\n"}, "default: no Python constraint found"),
    ],
)
def test_unusable_constraint_is_3_13_and_says_why(scan_root, files, source):
    t = _target(scan_root, files)
    assert (t.version, t.source) == ("3.13", source)


def test_unparsable_first_source_is_not_skipped_for_the_next(scan_root):
    t = _target(scan_root, {"uv.lock": _uv('"three"'), "pyproject.toml": '[project]\nrequires-python = "==3.11.*"\n'})
    assert t.version == "3.13"


def test_symlinked_pyproject_is_not_followed(scan_root, tmp_path):
    outside = tmp_path / "outside.toml"
    outside.write_text('[project]\nrequires-python = "==3.11.*"\n')
    (scan_root / "requirements.txt").write_text(REQ)
    (scan_root / "pyproject.toml").symlink_to(outside)
    assert build_inventory(scan_root).target.source == "default: pyproject.toml cannot be read"


def test_explicit_python_wins(scan_root):
    t = _target(scan_root, {"uv.lock": _uv('"==3.11.*"')}, python="3.10")
    assert (t.version, t.source) == ("3.10", "--python")


def test_full_version_is_a_patch_the_constraint_allows(scan_root):
    assert _target(scan_root, {"uv.lock": _uv('"==3.12.4"')}).marker_env["python_full_version"] == "3.12.4"
    assert _target(scan_root, {"uv.lock": _uv('">=3.11,<3.11.5"')}).marker_env["python_full_version"] == "3.11.4"


def test_markers_of_every_input_use_the_target(scan_root):
    write_tree(scan_root, {
        "requirements.txt": 'old==1.0; python_version < "3.12"\nnew==1.0; python_version >= "3.12"\n',
        "pyproject.toml": '[project]\nrequires-python = "==3.11.*"\n',
    })
    status = {e.dist: e.status for e in build_inventory(scan_root).entries}
    assert status == {"old": Status.PINNED, "new": Status.MARKER_SKIPPED}
    status = {e.dist: e.status for e in build_inventory(scan_root, python="3.12").entries}
    assert status == {"old": Status.MARKER_SKIPPED, "new": Status.PINNED}


def test_uv_and_poetry_markers_use_the_target(tmp_path):
    dep = ('dependencies = [{ name = "old", marker = "python_full_version < \'3.12\'" }]\n'
           '[[package]]\nname = "old"\nversion = "1.0"\nsource = { registry = "https://pypi.org/simple" }\n')
    uv = write_tree(tmp_path / "uv", {"uv.lock": _uv('"==3.11.*"') + dep})
    po = write_tree(tmp_path / "po", {"poetry.lock": '[[package]]\nname = "old"\nversion = "1.0"\nmarkers = "python_version < \'3.12\'"\n'
                                                     '[metadata]\npython-versions = "~3.11"\n'})
    for root in (uv, po):
        assert [e.status for e in build_inventory(root).entries] == [Status.PINNED]
        [e] = build_inventory(root, python="3.13").entries
        assert e.status is Status.MARKER_SKIPPED
        assert any("cp313-manylinux_x86_64" in n for n in e.notes)


def test_requires_dist_evidence_uses_the_target(tmp_path):
    write_tree(tmp_path, {"a-1.dist-info/METADATA": "Name: a\nRequires-Dist: lib; python_version < '3.12'\n"})
    metas = {"a": read_dist_meta(tmp_path)}
    assert depended_on_by("lib", metas) == []
    assert depended_on_by("lib", metas, TargetPython(11, 18, "--python").marker_env) == ["a"]


# ---- wheel tags -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "filename,minor,ok",
    [
        ("a-1-cp311-cp311-manylinux2014_x86_64.whl", 11, True),
        ("a-1-cp313-cp313-manylinux2014_x86_64.whl", 11, False),
        ("a-1-cp311-cp311-manylinux2014_x86_64.whl", 13, False),
        ("a-1-cp39-abi3-manylinux2014_x86_64.whl", 11, True),
        ("a-1-cp312-abi3-manylinux2014_x86_64.whl", 11, False),
        ("a-1-cp314-cp314t-manylinux2014_x86_64.whl", 14, False),
        ("a-1-py311-none-any.whl", 11, True),
        ("a-1-py313-none-any.whl", 11, False),
        ("a-1-py3-none-any.whl", 9, True),
    ],
)
def test_wheel_tags_follow_the_target(filename, minor, ok):
    assert (rank_wheel(filename, minor) is not None) is ok


def test_choose_wheel_takes_the_native_wheel_of_the_target():
    cands = [Candidate(f"a-1-cp3{m}-cp3{m}-manylinux2014_x86_64.whl", "u", "x") for m in (11, 12, 13, 14)]
    assert [choose_wheel(cands, m).filename[:9] for m in (11, 14)] == ["a-1-cp311", "a-1-cp314"]


def _native(tmp_path, minors):
    """One dist with a different wheel per Python version; the module names the version."""
    wheels = tmp_path / "native"
    wheels.mkdir()
    for m in minors:
        mat.build_wheel_zip("nat", "1.0", {"nat/__init__.py": f"V = {m}\n"}, wheels)
        made = wheels / "nat-1.0-py3-none-any.whl"
        new = wheels / f"nat-1.0-cp3{m}-cp3{m}-manylinux2014_x86_64.whl"
        made.rename(new)
        side = wheels / (made.name + ".sha256")
        side.rename(wheels / (new.name + ".sha256"))
    return wheels


def test_offline_takes_the_cached_wheel_of_the_target_version(tmp_path):
    wheels, store = _native(tmp_path, (11, 13)), tmp_path / "st"
    for m in (11, 13):
        fd, _ = fetch_dist("nat", "1.0", LocalDirFetcher(wheels), store, python=m)
        assert fd.wheel_filename.startswith(f"nat-1.0-cp3{m}")
    for m in (11, 13):
        fd, gaps = fetch_dist("nat", "1.0", OfflineFetcher(), store, python=m, offline=True)
        assert fd.status == "fetched" and (fd.root / "nat/__init__.py").read_text() == f"V = {m}\n"
    fd, _ = fetch_dist("nat", "1.0", OfflineFetcher(), store, python=12, offline=True)
    assert fd.status == "not_fetched_offline"


def test_cached_entry_without_a_recorded_name_still_hits_offline(tmp_path):
    wheels, store = _native(tmp_path, (13,)), tmp_path / "st"
    fetch_dist("nat", "1.0", LocalDirFetcher(wheels), store)
    [entry] = [p for p in store.iterdir() if p.name.startswith("nat-")]
    (entry / "WHEEL").unlink()
    assert fetch_dist("nat", "1.0", OfflineFetcher(), store, offline=True)[0].status == "fetched"


# ---- through the scan and the CLI ---------------------------------------------------------------


def _scan_setup(tmp_path, pyproject='[project]\nrequires-python = "==3.11.*"\n'):
    s = make_scan(
        tmp_path, app_files={"main.py": APP_CALLS_F, **({"pyproject.toml": pyproject} if pyproject else {})},
        pins={"lib": "1.0"}, wheels={("lib", "1.0"): lib_files(), ("lib", "2.0"): lib_files()},
        advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib")],
    )
    for whl in list(s["wheels"].glob("lib-*.whl")):
        new = whl.name.replace("py3-none-any", "cp311-cp311-manylinux2014_x86_64")
        (whl.parent / (whl.name + ".sha256")).rename(whl.parent / (new + ".sha256"))
        whl.rename(whl.parent / new)
    return s


def test_scan_picks_wheels_for_the_app_python_version(tmp_path):
    s = _scan_setup(tmp_path)
    res = run_scan(s["app"], s["snapshot"], s["sha256"], LocalDirFetcher(s["wheels"]))
    assert res.findings[0].reason_code != "NO_WHEEL"
    doc = json.loads(render_json(res))
    assert doc["target_env"] == "cp311-manylinux_x86_64"
    assert doc["stats"]["python_version"] == "3.11"
    assert doc["stats"]["python_version_source"] == 'pyproject.toml requires-python "==3.11.*"'
    lines = render_text(res).splitlines()
    at = next(i for i, line in enumerate(lines) if line.startswith("advisories as of"))
    assert lines[at + 1] == 'target Python 3.11 (pyproject.toml requires-python "==3.11.*")'
    res = run_scan(s["app"], s["snapshot"], s["sha256"], LocalDirFetcher(s["wheels"]), python="3.13")
    assert res.findings[0].reason_code == "NO_WHEEL"


def _cli(s, *extra):
    return cli.main(["scan", str(s["app"]), "--snapshot", str(s["snapshot"]), "--snapshot-sha256", s["sha256"],
                     "--wheel-dir", str(s["wheels"]), "--fail-on", "never", *extra])


def test_python_flag(tmp_path, capsys):
    s = _scan_setup(tmp_path, pyproject=None)
    assert _cli(s) == 0
    assert "target Python 3.13 (default: no Python constraint found)" in capsys.readouterr().out
    assert _cli(s, "--python", "3.11") == 0
    assert "target Python 3.11 (--python)" in capsys.readouterr().out


@pytest.mark.parametrize("bad", ["3.8", "3.15", "3", "3.11.2", "py311", "2.7", "", "3.011", "٣.11"])
def test_python_flag_refuses_other_values(tmp_path, capsys, bad):
    s = _scan_setup(tmp_path)
    assert _cli(s, "--python", bad) == 2
    assert "3.9" in capsys.readouterr().err


def test_untrusted_constraint_text_cannot_inject_lines(scan_root):
    t = _target(scan_root, {"uv.lock": _uv('">=3.9\\n\\u001b[31mgroup 1 reachable: 0"' )})
    assert t.version == "3.13" and "\n" not in t.source and "\x1b" not in t.source
    t = _target(scan_root, {"uv.lock": _uv('"' + "x" * 5000 + '"')})
    assert len(t.source) < 200
