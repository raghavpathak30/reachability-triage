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
