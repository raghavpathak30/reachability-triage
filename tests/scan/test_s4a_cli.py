import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from reachability import cli
from tests.scan.s1_support import mat

REPO_ROOT = Path(__file__).resolve().parents[2]


def _env():
    return dict(os.environ, PYTHONPATH=str(REPO_ROOT / "src"))


def _cache_with_snapshot(tmp_path, r, name="cache"):
    cache = tmp_path / name
    cache.mkdir()
    shutil.copy(r["snapshot"], cache / r["snapshot"].name)
    (cache / (r["snapshot"].name + ".sha256")).write_text(r["sha256"] + "\n")
    return cache


def test_scan_uses_newest_cached_snapshot(tmp_path, capsys):
    r = mat.materialize_e1b(tmp_path)
    cache = _cache_with_snapshot(tmp_path, r)
    rc = cli.main(["scan", str(r["app"]), "--cache-dir", str(cache), "--wheel-dir", str(r["wheels"]), "--format", "json"])
    assert rc in (0, 1)
    d = json.loads(capsys.readouterr().out)
    assert d["snapshot"] == {"date": "2026-11-12", "sha256": r["sha256"]}


def test_scan_without_snapshot_and_empty_cache_exits_2_with_hint(tmp_path, capsys):
    r = mat.materialize_e1b(tmp_path)
    empty = tmp_path / "empty"
    empty.mkdir()
    assert cli.main(["scan", str(r["app"]), "--cache-dir", str(empty), "--wheel-dir", str(r["wheels"])]) == 2
    assert "run `reachability db update` first" in capsys.readouterr().err


def _scan_args(r, *extra):
    return ["scan", str(r["app"]), "--snapshot", str(r["snapshot"]), "--snapshot-sha256", r["sha256"],
            "--wheel-dir", str(r["wheels"]), *extra]


def test_render_failure_exits_2_not_1(tmp_path, monkeypatch, capsys):
    r = mat.materialize_e1b(tmp_path)

    def boom(*a, **k):
        raise ValueError("render broke")

    monkeypatch.setattr(cli, "render_text", boom)
    assert cli.main(_scan_args(r)) == 2
    err = capsys.readouterr().err
    assert err.startswith("error: unexpected ValueError") and err.count("\n") == 1


def test_closed_stdout_pipe_exits_2(tmp_path):
    r = mat.materialize_e1b(tmp_path)
    rd, wr = os.pipe()
    os.close(rd)
    p = subprocess.run([sys.executable, "-m", "reachability.cli", *_scan_args(r, "--format", "json")],
                       env=_env(), stdout=wr, stderr=subprocess.PIPE, text=True)
    os.close(wr)
    assert p.returncode == 2, p.stderr
    assert "Traceback" not in p.stderr


def test_keyboard_interrupt_exits_2(tmp_path, monkeypatch, capsys):
    r = mat.materialize_e1b(tmp_path)

    def boom(*a, **k):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "run_scan", boom)
    assert cli.main(_scan_args(r)) == 2
    err = capsys.readouterr().err
    assert err.startswith("error:") and err.count("\n") == 1


def test_ascii_stdout_with_non_ascii_output_still_completes(tmp_path):
    r = mat.materialize_e1b(tmp_path)
    code = (
        "import reachability.cli as c, sys\n"
        "c.render_text = lambda res, **kw: 'caf\\u00e9\\n'\n"
        f"sys.exit(c.main({_scan_args(r)!r}))\n"
    )
    env = dict(_env(), PYTHONIOENCODING="ascii")
    p = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
    assert p.returncode in (0, 1), p.stderr
    assert p.stdout == "caf\\xe9\n"


def test_home_lookup_failure_exits_2(tmp_path, monkeypatch, capsys):
    def no_home():
        raise RuntimeError("no home")

    monkeypatch.setattr(Path, "home", staticmethod(no_home))
    r = mat.materialize_e1b(tmp_path)
    assert cli.main(["scan", str(r["app"])]) == 2
    assert capsys.readouterr().err.startswith("error:")


def test_abbreviated_flag_rejected(tmp_path, capsys):
    assert cli.main(["scan", str(tmp_path), "--snapshot-sha", "x"]) == 2
    assert "unrecognized arguments" in capsys.readouterr().err


def test_reference_constant_removed():
    assert not hasattr(cli, "REFERENCE_SHA256")


class _Resp:
    def __init__(self, data):
        import io

        self.buf = io.BytesIO(data)

    def read(self, n=-1):
        return self.buf.read(n)

    read1 = read

    def geturl(self):
        from reachability.osvdb import OSV_URL

        return OSV_URL

    def close(self):
        pass


class _Opener:
    def __init__(self, data):
        self.data = data

    def open(self, req, timeout=None):
        return _Resp(self.data)


def _fixed_osvdb_clock(monkeypatch, osvdb):
    from datetime import datetime, timezone

    class FixedDT(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 12, 13, 1, 0, tzinfo=timezone.utc)

    monkeypatch.setattr(osvdb, "datetime", FixedDT)


def test_thin_slice_db_update_then_scan_ranked_exit_1(tmp_path, monkeypatch, capsys):
    from reachability import osvdb

    r = mat.materialize_e1b(tmp_path)
    monkeypatch.setattr(osvdb, "build_opener", lambda *a, **k: _Opener(r["snapshot"].read_bytes()))
    _fixed_osvdb_clock(monkeypatch, osvdb)
    cache = tmp_path / "cache"
    assert cli.main(["db", "update", "--cache-dir", str(cache)]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out == [str(cache / "osv-pypi-2026-12-13.zip"), "2026-12-13", r["sha256"]]
    rc = cli.main(["scan", str(r["app"]), "--cache-dir", str(cache), "--wheel-dir", str(r["wheels"]), "--format", "json"])
    assert rc == 1
    d = json.loads(capsys.readouterr().out)
    assert d["snapshot"] == {"date": "2026-12-13", "sha256": r["sha256"]}
    groups = [cli_group(f) for f in d["findings"]]
    assert groups == sorted(groups) and groups[0] == 1


def cli_group(f):
    from reachability.scan.rank import group_of

    return group_of(f)


def test_scan_never_imports_osvdb():
    code = (
        f"import sys; sys.path.insert(0, {str(REPO_ROOT / 'src')!r}); import reachability.cli\n"
        "assert 'reachability.osvdb' not in sys.modules\n"
    )
    p = subprocess.run([sys.executable, "-I", "-c", code], env=_env(), capture_output=True, text=True)
    assert p.returncode == 0, p.stderr


def _record_run_scan(monkeypatch):
    from reachability.scan.inventory import ScanError

    seen = {}

    def fake(*a, **k):
        seen.update(k)
        raise ScanError("stop")

    monkeypatch.setattr(cli, "run_scan", fake)
    return seen


def test_default_cache_used_for_wheels_without_wheel_dir(tmp_path, monkeypatch):
    seen = _record_run_scan(monkeypatch)
    cli.main(["scan", str(tmp_path), "--snapshot", "s/osv-pypi-2026-11-12.zip", "--snapshot-sha256", "a" * 64])
    assert seen["cache_dir"] == Path(os.environ["XDG_CACHE_HOME"]) / "reachability"


def test_explicit_cache_dir_used_for_wheels_with_wheel_dir(tmp_path, monkeypatch):
    seen = _record_run_scan(monkeypatch)
    cli.main(["scan", str(tmp_path), "--snapshot", "s/osv-pypi-2026-11-12.zip", "--snapshot-sha256", "a" * 64,
              "--wheel-dir", str(tmp_path), "--cache-dir", str(tmp_path / "c")])
    assert seen["cache_dir"] == tmp_path / "c"


def test_wheel_dir_without_cache_dir_leaves_user_cache_empty(tmp_path, monkeypatch):
    real_run_scan = cli.run_scan
    seen = _record_run_scan(monkeypatch)
    cli.main(["scan", str(tmp_path), "--snapshot", "s/osv-pypi-2026-11-12.zip", "--snapshot-sha256", "a" * 64,
              "--wheel-dir", str(tmp_path)])
    assert seen["cache_dir"] is None
    r = mat.materialize_e1b(tmp_path / "real")
    monkeypatch.setattr(cli, "run_scan", real_run_scan)
    cli.main(["scan", str(r["app"]), "--snapshot", str(r["snapshot"]), "--snapshot-sha256", r["sha256"],
              "--wheel-dir", str(r["wheels"]), "--format", "json"])
    assert not (Path(os.environ["XDG_CACHE_HOME"]) / "reachability").exists()


def test_cache_dir_shared_with_db_update(tmp_path, capsys):
    r = mat.materialize_e1b(tmp_path)
    cache = _cache_with_snapshot(tmp_path, r)
    cli.main(["scan", str(r["app"]), "--cache-dir", str(cache), "--wheel-dir", str(r["wheels"]), "--format", "json"])
    names = sorted(p.name for p in cache.iterdir())
    assert r["snapshot"].name in names and r["snapshot"].name + ".sha256" in names
    assert any(n.startswith("anyio-") and n.endswith("-r2") for n in names)
