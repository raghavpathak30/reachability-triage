"""B7 (DECISIONS §43): the opaque call a finding cites is the first by (file, line, column, callee name)."""

import json
import os
import subprocess
import sys

import pytest

from reachability.index import compute_reachability
from reachability.triage.index_adapter import build_repo_index
from tests.conftest import write_tree
from tests.scan.s1_support import REPO_ROOT, advisory, make_scan

HEAD = "def main():\n"
TAIL = "\n\nif __name__ == '__main__':\n    main()\n"


def _cited(root, files):
    idx = build_repo_index(write_tree(root, files))
    res = compute_reachability("nowhere", "target", idx.entrypoints, idx.edges, idx.report)
    last = res.path[-1]
    return last.file.relative_to(root).as_posix(), last.lineno, last.callee_id, res


def test_line_decides_before_column_and_callee(tmp_path):
    # exec is first in the file, `?:<dynamic>` first by name
    body = HEAD + "    if 1:\n        exec('')\n    eval('')\n    getattr(1, 'x')()" + TAIL
    assert _cited(tmp_path, {"m.py": body})[:3] == ("m.py", 3, "ext:builtins.exec")


def test_file_path_decides_first(tmp_path):
    files = {
        "m.py": "import b\nfrom a.z import go\n\n\ndef main():\n    b.go()\n    go()" + TAIL,
        "a/__init__.py": "",
        "a/z.py": "\n\n\n\ndef go():\n    eval('')\n",
        "b.py": "def go():\n    exec('')\n",
    }
    path, line, callee, res = _cited(tmp_path, files)
    assert (path, line, callee) == ("a/z.py", 6, "ext:builtins.eval")
    # the cited path is the search's path to the caller and then the cited call
    assert [e.callee_id for e in res.path] == ["m:main", "a.z:go", "ext:builtins.eval"]
    assert f"({callee}) at {tmp_path / 'a/z.py'}:6 " in res.reason


def test_column_decides_on_one_line(tmp_path):
    assert _cited(tmp_path, {"m.py": HEAD + "    exec(''); eval('')" + TAIL})[2] == "ext:builtins.exec"
    assert _cited(tmp_path, {"m.py": HEAD + "    print(exec(''), eval(''))" + TAIL})[2] == "ext:builtins.exec"


def test_callee_name_decides_when_two_calls_start_together(tmp_path):
    assert _cited(tmp_path, {"m.py": HEAD + "    eval('')()" + TAIL})[2] == "?:<dynamic>"


def test_two_calls_to_one_callee_also_follow_the_rule(tmp_path):
    # the search reaches z.py first, so its own path to eval goes through z.py
    files = {
        "m.py": "import a\nimport z\n\n\ndef main():\n    z.go()\n    a.go()" + TAIL,
        "a.py": "def go():\n    eval('')\n",
        "z.py": "def go():\n    eval('')\n",
    }
    assert _cited(tmp_path, files)[0] == "a.py"


def test_call_in_unreached_code_is_not_cited(tmp_path):
    files = {"a.py": "def unused():\n    eval('')\n", "m.py": HEAD + "    exec('')" + TAIL}
    assert _cited(tmp_path, files)[:3] == ("m.py", 2, "ext:builtins.exec")


# ---- the same scan in separate processes -------------------------------------------------------

DRIVER = """
import sys, time
time.monotonic = lambda: 0.0  # the timings in stats are real time; nothing else may differ
from pathlib import Path
from reachability.scan.fetch import LocalDirFetcher
from reachability.scan.pipeline import run_scan
from reachability.scan.render import render_json
app, snapshot, sha, wheels = sys.argv[1:]
sys.stdout.write(render_json(run_scan(Path(app), Path(snapshot), sha, LocalDirFetcher(Path(wheels)))))
"""

APP = """import lib.core
import other


def handler():
    getattr(other, input())()


def main():
    exec('')
    eval('')
    handler()
    other.run()


if __name__ == '__main__':
    main()
"""


def _setup(tmp_path):
    core = "def f(x):\n    return x + %d\n\n\ndef g(x):\n    return x - %d\n\n\ndef boot():\n    eval('')\n"
    return make_scan(
        tmp_path,
        app_files={"main.py": APP, "x/__init__.py": "", "x.py": "def q():\n    pass\n"},
        pins={"lib": "1.0", "other": "1.0", "unused": "1.0"},
        wheels={
            ("lib", "1.0"): {"lib/__init__.py": "", "lib/core.py": core % (1, 1)},
            ("lib", "2.0"): {"lib/__init__.py": "", "lib/core.py": core % (2, 2)},
            ("other", "1.0"): {"other/__init__.py": "def run():\n    exec('')\n    getattr(1, 'a')()\n"},
            ("unused", "1.0"): {"unused/__init__.py": "def h():\n    return 1\n"},
            ("unused", "2.0"): {"unused/__init__.py": "def h():\n    return 2\n"},
        },
        advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib"), advisory("GHSA-aaaa-bbbb-dddd", "unused", references=())],
    )


def _scan(s, seed):
    env = {**os.environ, "PYTHONHASHSEED": str(seed), "PYTHONPATH": str(REPO_ROOT / "src")}
    args = [str(s[k]) for k in ("app", "snapshot", "sha256", "wheels")]
    done = subprocess.run([sys.executable, "-c", DRIVER, *args], env=env, capture_output=True, check=True)
    return done.stdout


@pytest.fixture(scope="module")
def outputs(tmp_path_factory):
    s = _setup(tmp_path_factory.mktemp("b7"))
    return [_scan(s, seed) for seed in range(6)]


def test_json_is_byte_identical_under_every_hash_seed(outputs):
    assert len(set(outputs)) == 1


def test_the_scanned_fixture_really_cites_an_opaque_call(outputs):
    [f] = [f for f in json.loads(outputs[0])["findings"] if f["dist"] == "lib"]
    assert f["reason_code"] == "OPAQUE_CALL"
    last = f["partial_path"][-1]
    assert (last["file"], last["lineno"], last["callee"]) == ("app/main.py", 6, "?:<dynamic>")
