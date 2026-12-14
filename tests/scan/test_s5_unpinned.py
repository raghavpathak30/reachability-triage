"""S5 (DECISIONS §42 item 6): the unpinned summary does not depend on indexing."""

import pytest

from reachability import cli
from reachability.scan import combined as cmb
from tests.scan.s1_support import advisory, make_scan

LEAD = "2 packages are not pinned; they have 1 known advisories (any version). Pin them to check."
CALLS = "def f():\n    print()\n"


def _setup(tmp_path):
    # ComfyUI's shape: unpinned requirements, one pinned dist, and comfy/utils.py beside utils/__init__.py
    s = make_scan(
        tmp_path,
        app_files={
            "main.py": "import utils\n",
            "utils/__init__.py": "",
            "comfy/utils.py": "import os\n\n\n" + CALLS,
            "comfy/sub/__init__.py": "",
        },
        pins={"lib": "1.0"},
        wheels={("lib", "1.0"): {"lib/__init__.py": CALLS}},
        advisories=[advisory("GHSA-aaaa-bbbb-0001", "torch")],
    )
    with (s["app"] / "requirements.txt").open("a") as f:
        f.write("torch\neinops\n")
    return s


def _cli(s, *extra):
    return cli.main(["scan", str(s["app"]), "--snapshot", str(s["snapshot"]), "--snapshot-sha256", s["sha256"],
                     "--wheel-dir", str(s["wheels"]), *extra])


def test_comfyui_shape_exits_0_with_the_summary_first(tmp_path, capsys):
    assert _cli(_setup(tmp_path)) == 0
    out, err = capsys.readouterr()
    assert out.splitlines()[0] == LEAD and err == ""


def _poison(monkeypatch, name):
    real = cmb.build_repo_index

    def fake(root):
        if name is None or (root / name).exists():
            raise RuntimeError("broken")
        return real(root)

    monkeypatch.setattr(cmb, "build_repo_index", fake)


@pytest.mark.parametrize("name", ["lib", "main.py"])
def test_summary_is_printed_when_a_dist_or_an_app_file_fails(tmp_path, monkeypatch, capsys, name):
    s = _setup(tmp_path)
    _poison(monkeypatch, name)
    assert _cli(s) == 0
    assert capsys.readouterr().out.splitlines()[0] == LEAD


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_summary_goes_to_stderr_when_the_scan_cannot_finish(tmp_path, monkeypatch, capsys, fmt):
    s = _setup(tmp_path)
    _poison(monkeypatch, None)
    assert _cli(s, "--format", fmt) == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert err.splitlines()[0] == LEAD and err.splitlines()[1].startswith("error: CombinedIndexError")


def test_no_summary_line_on_error_when_everything_is_pinned(tmp_path, monkeypatch, capsys):
    s = make_scan(tmp_path, app_files={"main.py": CALLS}, pins={"lib": "1.0"},
                  wheels={("lib", "1.0"): {"lib/__init__.py": ""}})
    _poison(monkeypatch, None)
    assert _cli(s) == 2
    assert len(capsys.readouterr().err.splitlines()) == 1
