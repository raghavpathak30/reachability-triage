import json

from reachability import cli
from tests.scan.s1_support import simple_lib_scan

LIB_CALL_TEST = (
    "import mock\n"
    "from lib.core import f\n\n\n"
    "@mock.patch('os.getcwd')\n"
    "def test_it(m):\n"
    "    f(1)\n"
)
FAKEAPP = (
    "from lib.core import f\n\n\n"
    "@app.get('/x')\n"
    "def handler():\n"
    "    return f(1)\n"
)


def _a(s, *extra):
    return ["scan", str(s["app"]), "--snapshot", str(s["snapshot"]), "--snapshot-sha256", s["sha256"],
            "--wheel-dir", str(s["wheels"]), "--format", "json", *extra]


def _verdict(capsys):
    return json.loads(capsys.readouterr().out)["findings"][0]["verdict"]


def test_mock_patch_test_only_path_is_tests_only(tmp_path, capsys):
    s = simple_lib_scan(tmp_path, app_files={"tests/test_app.py": LIB_CALL_TEST})
    assert cli.main(_a(s)) == 0
    assert _verdict(capsys) == "reachable_only_from_tests"
    assert cli.main(_a(s, "--fail-on", "reachable-or-tests")) == 1
def test_route_in_nested_tests_dir_without_tests_init_is_tests_only(tmp_path, capsys):
    s = simple_lib_scan(
        tmp_path,
        app_files={
            "tests/integration/__init__.py": "",
            "tests/integration/fakeapp.py": FAKEAPP,
        },
    )
    assert cli.main(_a(s)) == 0
    assert _verdict(capsys) == "reachable_only_from_tests"


def test_make_context_marks_app_start_points_in_test_paths_as_test(tmp_path):
    from reachability.scan.combined import build_combined
    from reachability.scan.query import get_batch, make_context

    app = tmp_path / "app"
    (app / "tests" / "integration").mkdir(parents=True)
    (app / "tests" / "integration" / "__init__.py").write_text("")
    (app / "tests" / "integration" / "fakeapp.py").write_text("@app.get('/x')\ndef h():\n    return 1\n")
    (app / "real.py").write_text("@app.get('/y')\ndef r():\n    return 1\n")
    c = build_combined(app, {}, tmp_path)
    try:
        ctx = make_context(c)
        by_module = {ep.module: ep.is_test for ep in ctx.entrypoints}
        assert by_module == {"integration.fakeapp": True, "real": False}
        assert "integration.fakeapp:h" in ctx.paths_test
        assert "integration.fakeapp:h" not in ctx.paths_non_test
        assert get_batch(ctx)._entrypoints == ctx.entrypoints
    finally:
        c.close()
