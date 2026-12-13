#!/usr/bin/env python3
"""Materialise the S1 scan fixtures that cannot hold `.py` files in the repo.

`tests/fixtures/app_scan/` may not contain Python files (hygiene test), so the E1
app is stored as `.py.txt` and the stand-in wheels are built here. Stdlib only.

    python scripts/materialize_scan_fixture.py OUTDIR

writes OUTDIR/app, OUTDIR/wheels/*.whl (+ .sha256 sidecars) and
OUTDIR/osv-pypi-2026-11-12.zip, and prints the snapshot sha256.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
E1_DIR = REPO_ROOT / "tests" / "fixtures" / "app_scan" / "eval" / "E1"
E1B_DIR = REPO_ROOT / "tests" / "fixtures" / "app_scan" / "eval" / "E1b"
FIXED_DATE_TIME = (2026, 1, 1, 0, 0, 0)
SNAPSHOT_NAME = "osv-pypi-2026-11-12.zip"
SNAPSHOT_NAME_S3 = "osv-pypi-2026-12-12.zip"  # rows whose records come from that snapshot (DECISIONS §35)


def _record_hash(data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"sha256={digest}"


def build_wheel_zip(
    dist: str,
    version: str,
    files: dict[str, bytes | str],
    out_dir: Path,
    *,
    tag: str = "py3-none-any",
    sidecar: bool = True,
    metadata_requires: tuple[str, ...] = (),
    entry_points: dict[str, dict[str, str]] | None = None,
) -> Path:
    """Write a deterministic wheel with a RECORD; returns its path.

    `metadata_requires` adds `Requires-Dist:` lines to METADATA; `entry_points`
    ({group: {name: target}}) writes `<dist-info>/entry_points.txt`. With both left at
    their defaults the bytes are identical to what this function always wrote.
    """
    norm = dist.replace("-", "_")
    dist_info = f"{norm}-{version}.dist-info"
    members: dict[str, bytes] = {
        name: (data.encode() if isinstance(data, str) else data) for name, data in files.items()
    }
    members[f"{dist_info}/METADATA"] = (
        f"Metadata-Version: 2.1\nName: {dist}\nVersion: {version}\n"
        + "".join(f"Requires-Dist: {req}\n" for req in metadata_requires)
    ).encode()
    if entry_points:
        members[f"{dist_info}/entry_points.txt"] = "".join(
            f"[{group}]\n" + "".join(f"{name} = {target}\n" for name, target in items.items()) + "\n"
            for group, items in entry_points.items()
        ).encode()
    members[f"{dist_info}/WHEEL"] = (
        f"Wheel-Version: 1.0\nGenerator: materialize_scan_fixture\nRoot-Is-Purelib: true\nTag: {tag}\n".encode()
    )
    lines = [f"{n},{_record_hash(d)},{len(d)}" for n, d in sorted(members.items())]
    lines.append(f"{dist_info}/RECORD,,")
    members[f"{dist_info}/RECORD"] = ("\n".join(lines) + "\n").encode()
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{norm}-{version}-{tag}.whl"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in sorted(members.items()):
            info = zipfile.ZipInfo(name, date_time=FIXED_DATE_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, data)
    if sidecar:
        path.with_name(path.name + ".sha256").write_text(hashlib.sha256(path.read_bytes()).hexdigest() + "\n")
    return path


_BASE_1_1_13 = '''\
from __future__ import annotations


def _count_tokens(text):
    return len(text.split())


def _url_to_size(image_source):
    """Fetch the image and return its size (vulnerable: resolves DNS twice)."""
    return _count_tokens(image_source)


class ChatOpenAI:
    def get_num_tokens_from_messages(self, messages):
        return sum(_count_tokens(m) for m in messages)
'''

_BASE_1_1_14 = '''\
from __future__ import annotations


def _count_tokens(text):
    return len(text.split()) + 0


def _get_ssrf_safe_client(url):
    return ("pinned", url)


def _url_to_size(image_source):
    """Fetch the image and return its size (fixed: pinned client)."""
    client = _get_ssrf_safe_client(image_source)
    return _count_tokens(client[1])


class ChatOpenAI:
    def get_num_tokens_from_messages(self, messages):
        return sum(_count_tokens(m) for m in messages)
'''


def e1_wheel_files(version: str) -> dict[str, str]:
    base = _BASE_1_1_13 if version == "1.1.13" else _BASE_1_1_14
    return {
        "langchain_openai/__init__.py": "from langchain_openai.chat_models.base import ChatOpenAI\n",
        "langchain_openai/chat_models/__init__.py": "",
        "langchain_openai/chat_models/base.py": base,
    }


def materialize_e1(outdir: Path) -> dict[str, Path | str]:
    outdir = Path(outdir)
    app = outdir / "app"
    if app.exists():
        shutil.rmtree(app)
    app.mkdir(parents=True)
    shutil.copy(E1_DIR / "requirements.txt", app / "requirements.txt")
    for src in sorted((E1_DIR / "app").rglob("*.py.txt")):
        rel = src.relative_to(E1_DIR / "app")
        dest = app / rel.with_name(rel.name[: -len(".txt")])
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(src, dest)
    wheels = outdir / "wheels"
    for version in ("1.1.13", "1.1.14"):
        build_wheel_zip("langchain-openai", version, e1_wheel_files(version), wheels)
    snapshot = outdir / SNAPSHOT_NAME
    with zipfile.ZipFile(snapshot, "w") as z:
        for rec in sorted((E1_DIR / "advisories").glob("*.json")):
            z.writestr(rec.name, rec.read_bytes())
    sha = hashlib.sha256(snapshot.read_bytes()).hexdigest()
    return {"app": app, "wheels": wheels, "snapshot": snapshot, "sha256": sha}


def materialize_e1b(outdir: Path) -> dict[str, Path | str]:
    """E1b: real anyio wheels, the verbatim GHSA-3w57 record and its fix-commit diff."""
    outdir = Path(outdir)
    app = outdir / "app"
    if app.exists():
        shutil.rmtree(app)
    app.mkdir(parents=True)
    shutil.copy(E1B_DIR / "requirements.txt", app / "requirements.txt")
    for src in sorted((E1B_DIR / "app").rglob("*.py.txt")):
        rel = src.relative_to(E1B_DIR / "app")
        dest = app / rel.with_name(rel.name[: -len(".txt")])
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(src, dest)
    wheels = outdir / "wheels"
    if wheels.exists():
        shutil.rmtree(wheels)
    shutil.copytree(E1B_DIR / "wheels", wheels)
    (wheels / "NOTICE").unlink()
    for whl in sorted(wheels.glob("*.whl")):
        whl.with_name(whl.name + ".sha256").write_text(hashlib.sha256(whl.read_bytes()).hexdigest() + "\n")
    snapshot = outdir / SNAPSHOT_NAME
    with zipfile.ZipFile(snapshot, "w") as z:
        for rec in sorted((E1B_DIR / "advisories").glob("*.json")):
            z.writestr(rec.name, rec.read_bytes())
    sha = hashlib.sha256(snapshot.read_bytes()).hexdigest()
    return {"app": app, "wheels": wheels, "snapshot": snapshot, "sha256": sha}


EVAL_DIR = REPO_ROOT / "tests" / "fixtures" / "app_scan" / "eval"
ADVISORY_DIR = REPO_ROOT / "tests" / "fixtures" / "app_scan" / "advisories"


STANDIN_DIR = REPO_ROOT / "tests" / "fixtures" / "app_scan" / "standins"
FIXCOMMIT_DIR = REPO_ROOT / "tests" / "fixtures" / "app_scan" / "fixcommits"


def standin_wheel(dist: str, version: str, base: str | None = None) -> tuple[str, str, dict[str, str], dict]:
    """A `_stage` wheel entry from `standins/<dist>-<version>/`, written by scripts/build_scan_standins.py.

    A first-fixed version holds only the modules that differ; `base` names the version that has the rest.
    """
    files: dict[str, str] = {}
    for v in (base, version):
        if v is not None:
            root = STANDIN_DIR / f"{dist}-{v}"
            for src in sorted(root.rglob("*.py.txt")):
                files[src.relative_to(root).as_posix()[: -len(".txt")]] = src.read_text()
    info = json.loads((STANDIN_DIR / f"{dist}-{version}" / "wheel.json").read_text())
    kwargs = {"metadata_requires": tuple(info["requires_dist"]), "entry_points": info["entry_points"]}
    return dist, version, files, kwargs


def _copy_fix_commits(wheel_out: Path, repo: str) -> None:
    """Put the committed diffs of `<owner>/<repo>` where LocalDiffDir reads them."""
    shutil.copytree(FIXCOMMIT_DIR / repo, wheel_out / "fix-commits" / repo)


def _stage(outdir: Path, row: str, *, requirements: Path | str, wheels=(), records=(), app_dir: Path | None = None,
           wheel_dir: bool = True, snapshot_name: str = SNAPSHOT_NAME) -> dict[str, Path | str]:
    """Common layout: OUTDIR/app (from `<row>/app/*.py.txt` + requirements), OUTDIR/wheels, a snapshot zip."""
    outdir = Path(outdir)
    app = outdir / "app"
    if app.exists():
        shutil.rmtree(app)
    app.mkdir(parents=True)
    src_app = app_dir or (EVAL_DIR / row / "app")
    for src in sorted(src_app.rglob("*.py.txt")):
        rel = src.relative_to(src_app)
        dest = app / rel.with_name(rel.name[: -len(".txt")])
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(src, dest)
    wheel_out = outdir / "wheels"
    if wheel_out.exists():
        shutil.rmtree(wheel_out)
    wheel_out.mkdir(parents=True)
    built = [build_wheel_zip(dist, version, files, wheel_out, **kwargs) for dist, version, files, kwargs in wheels]
    if isinstance(requirements, Path):
        shutil.copy(requirements, app / "requirements.txt")
    elif callable(requirements):
        (app / "requirements.txt").write_text(requirements(built))
    else:
        (app / "requirements.txt").write_text(requirements)
    snapshot = outdir / snapshot_name
    with zipfile.ZipFile(snapshot, "w") as z:
        for rec in sorted(records, key=lambda p: p.name):
            z.writestr(rec.name, rec.read_bytes())
    sha = hashlib.sha256(snapshot.read_bytes()).hexdigest()
    return {"app": app, "wheels": wheel_out, "snapshot": snapshot, "sha256": sha}


def materialize_e2(outdir: Path) -> dict[str, Path | str]:
    """E2: E1's record and stand-in wheels (layout copied from langchain-openai 1.1.13 / 1.1.14); the app never imports it."""
    return _stage(
        outdir, "E2", requirements=E1_DIR / "requirements.txt",
        wheels=[("langchain-openai", v, e1_wheel_files(v), {}) for v in ("1.1.13", "1.1.14")],
        records=sorted((E1_DIR / "advisories").glob("*.json")),
    )


SYNTH_DIR = ADVISORY_DIR / "synthetic"


def _synth(*numbers: int) -> list[Path]:
    return [SYNTH_DIR / f"SYNTH-{n:04d}.json" for n in numbers]


def materialize_e4(outdir: Path) -> dict[str, Path | str]:
    """E4: vanna 0.5.5 stand-in, layout copied from the real vanna 0.5.5 wheel (package `vanna`, `vanna/base/base.py`
    with `VannaBase.ask`); the record is the verbatim GHSA-7735-w2jp-gvg6 (no fixed version)."""
    files = {
        "vanna/__init__.py": "from vanna.base.base import VannaBase\n\n\ndef ask(question, visualize=True):\n"
                             "    return VannaBase().ask(question, visualize)\n",
        "vanna/base/__init__.py": "",
        "vanna/base/base.py": "class VannaBase:\n    def ask(self, question, visualize=True):\n        return question\n",
    }
    return _stage(outdir, "E4", requirements=EVAL_DIR / "E4" / "requirements.txt",
                  wheels=[("vanna", "0.5.5", files, {})],
                  records=sorted((EVAL_DIR / "E4" / "advisories").glob("*.json")))


def materialize_e4w(outdir: Path) -> dict[str, Path | str]:
    """E4w: dkimpy 1.1.8 is sdist-only on PyPI, so the wheel directory holds no dkimpy wheel."""
    return _stage(outdir, "E4w", requirements=EVAL_DIR / "E4w" / "requirements.txt", records=_synth(1))


def materialize_t5(outdir: Path) -> dict[str, Path | str]:
    """T5: `emails` 1.1.3 (cut from the real wheel) requires and imports dkimpy, which is sdist-only (no wheel)."""
    return _stage(outdir, "T5", requirements=EVAL_DIR / "T5" / "requirements.txt",
                  wheels=[standin_wheel("emails", "1.1.3")], records=_synth(1))


def materialize_t1(outdir: Path) -> dict[str, Path | str]:
    """T1: layouts copied from fastapi 0.115.6, starlette 0.41.3, uvicorn 0.32.1 (METADATA `Requires-Dist:
    httptools>=0.6.3; extra == "standard"` and the `uvicorn = uvicorn.main:main` console script) and httptools 0.6.4."""
    wheels = [
        ("fastapi", "0.115.6", {"fastapi/__init__.py": "from starlette.applications import Starlette\n\n\nclass FastAPI(Starlette):\n    pass\n"},
         {"metadata_requires": ("starlette>=0.40.0,<0.42.0",)}),
        ("starlette", "0.41.3", {"starlette/__init__.py": "", "starlette/applications.py": "class Starlette:\n    pass\n"}, {}),
        ("uvicorn", "0.32.1", {"uvicorn/__init__.py": "from uvicorn.main import main, run\n",
                               "uvicorn/main.py": "def run(app):\n    return app\n\n\ndef main():\n    return run(None)\n"},
         {"metadata_requires": ("click>=7.0", 'httptools>=0.6.3; extra == "standard"'),
          "entry_points": {"console_scripts": {"uvicorn": "uvicorn.main:main"}}}),
        ("httptools", "0.6.4", {"httptools/__init__.py": "", "httptools/parser/__init__.py": ""}, {}),
    ]
    return _stage(outdir, "T1", requirements=EVAL_DIR / "T1" / "requirements.txt", wheels=wheels, records=_synth(2))


def materialize_t2(outdir: Path) -> dict[str, Path | str]:
    """T2: tzdata 2024.2 layout (package `tzdata`, data packages `tzdata.zoneinfo.<Region>`), loaded by zoneinfo at run time."""
    files = {"tzdata/__init__.py": "", "tzdata/zoneinfo/__init__.py": "", "tzdata/zoneinfo/America/__init__.py": ""}
    return _stage(outdir, "T2", requirements=EVAL_DIR / "T2" / "requirements.txt",
                  wheels=[("tzdata", "2024.2", files, {})], records=_synth(3))


def materialize_t3(outdir: Path) -> dict[str, Path | str]:
    """T3: SQLAlchemy 2.0.36 loads `sqlalchemy.dialects.<name>` from the URL string with importlib, and its
    `dialects/postgresql/psycopg.py` imports psycopg inside a function; layout copied from the real 2.0.36 wheel."""
    sqla = {
        "sqlalchemy/__init__.py": "from sqlalchemy.engine import create_engine\n",
        "sqlalchemy/engine/__init__.py": "from sqlalchemy.engine.create import create_engine\n",
        "sqlalchemy/engine/create.py": (
            "import importlib\n\n\ndef create_engine(url, **kw):\n"
            "    name = url.split(\"://\")[0].replace(\"+\", \".\")\n"
            "    return importlib.import_module(\"sqlalchemy.dialects.\" + name)\n"
        ),
        "sqlalchemy/dialects/__init__.py": "",
        "sqlalchemy/dialects/postgresql/__init__.py": "",
        "sqlalchemy/dialects/postgresql/psycopg.py": "def import_dbapi():\n    import psycopg\n\n    return psycopg\n",
    }
    return _stage(outdir, "T3", requirements=EVAL_DIR / "T3" / "requirements.txt",
                  wheels=[("sqlalchemy", "2.0.36", sqla, {}), ("psycopg", "3.2.3", {"psycopg/__init__.py": ""}, {})],
                  records=_synth(4))


def materialize_t4(outdir: Path) -> dict[str, Path | str]:
    """T4: Django 4.2.17 imports INSTALLED_APPS entries with import_module (django/apps/registry.py);
    djangorestframework 3.15.2 has `rest_framework/__init__.py` and `apps.py`; layouts copied from those wheels."""
    django = {
        "django/__init__.py": "",
        "django/conf/__init__.py": "settings = None\n",
        "django/apps/__init__.py": "",
        "django/apps/registry.py": "from importlib import import_module\n\n\ndef populate(app_names):\n"
                                   "    return [import_module(name) for name in app_names]\n",
    }
    drf = {"rest_framework/__init__.py": "", "rest_framework/apps.py": "class RestFrameworkConfig:\n    name = 'rest_framework'\n"}
    return _stage(outdir, "T4", requirements=EVAL_DIR / "T4" / "requirements.txt",
                  wheels=[("django", "4.2.17", django, {}),
                          ("djangorestframework", "3.15.2", drf, {"metadata_requires": ("django>=4.2",)})],
                  records=_synth(5))


def _e2_like(outdir: Path, row: str) -> dict[str, Path | str]:
    return _stage(outdir, row, requirements=E1_DIR / "requirements.txt",
                  wheels=[("langchain-openai", v, e1_wheel_files(v), {}) for v in ("1.1.13", "1.1.14")],
                  records=sorted((E1_DIR / "advisories").glob("*.json")), app_dir=EVAL_DIR / "E2" / "app")


def materialize_t6(outdir: Path) -> dict[str, Path | str]:
    """T6: E2 plus one app module with a SyntaxError (`broken.py.txt`)."""
    r = _e2_like(outdir, "T6")
    shutil.copy(EVAL_DIR / "T6" / "app" / "broken.py.txt", Path(r["app"]) / "broken.py")
    return r


def materialize_t7(outdir: Path) -> dict[str, Path | str]:
    """T7: E2 plus an app file that is a symlink (created here, never committed)."""
    r = _e2_like(outdir, "T7")
    (Path(r["app"]) / "linked.py").symlink_to("main.py")
    return r


_CLICK = ("click", "8.1.7", {"click/__init__.py": "from click.core import Command\n",
                             "click/core.py": "class Command:\n    pass\n"}, {})
LOCKFILE_DIR = REPO_ROOT / "tests" / "fixtures" / "app_scan" / "lockfiles"


def materialize_t9(outdir: Path, click_sha256: str | None = None) -> dict[str, Path | str]:
    """T9: inventory row. click 8.1.7 stand-in (layout of click 8.1.7: `click/__init__.py`, `click/core.py`); the first
    bogus `--hash` of click is rewritten in the materialised copy only, to the stand-in wheel's sha256 or to
    `click_sha256` (the real wheel's, for the real-wheel lane)."""
    lock = (LOCKFILE_DIR / "T9" / "requirements.txt").read_text()

    def requirements(built: list[Path]) -> str:
        digest = click_sha256 or hashlib.sha256(built[0].read_bytes()).hexdigest()
        return lock.replace("a" * 64, digest, 1)

    return _stage(outdir, "T9", requirements=requirements, wheels=[_CLICK],
                  records=[ADVISORY_DIR / "GHSA-4j2p-28q2-5m79.json", ADVISORY_DIR / "PYSEC-2026-3804.json"])


def materialize_t10(outdir: Path) -> dict[str, Path | str]:
    """T10: jinja2 and werkzeug unpinned; the records are every live member of their 25 advisory groups."""
    return _stage(outdir, "T10", requirements=LOCKFILE_DIR / "T10" / "requirements.txt", wheels=[_CLICK],
                  records=sorted((EVAL_DIR / "T10" / "advisories").glob("*.json")), snapshot_name=SNAPSHOT_NAME_S3)


def materialize_m1(outdir: Path) -> dict[str, Path | str]:
    """M1: a malicious record; the package is gone from PyPI, so there is no wheel."""
    return _stage(outdir, "M1", requirements=LOCKFILE_DIR / "M1" / "requirements.txt",
                  records=[ADVISORY_DIR / "MAL-2023-10.json"])


def _standin_row(outdir: Path, row: str, pins, *, record_row: str | None = None, fix_repo: str | None = None):
    """A row whose wheels are cut from the real ones. `pins`: (dist, installed, first fixed or None)."""
    wheels = []
    for dist, installed, fixed in pins:
        wheels.append(standin_wheel(dist, installed))
        if fixed is not None:
            wheels.append(standin_wheel(dist, fixed, base=installed))
    r = _stage(outdir, row, requirements=EVAL_DIR / row / "requirements.txt", wheels=wheels,
               records=sorted((EVAL_DIR / (record_row or row) / "advisories").glob("*.json")),
               snapshot_name=SNAPSHOT_NAME if record_row == "E1" else SNAPSHOT_NAME_S3)
    if fix_repo is not None:
        _copy_fix_commits(Path(r["wheels"]), fix_repo)
    return r


def materialize_e1r(outdir: Path) -> dict[str, Path | str]:
    """E1r: E1's record; the app builds a ChatOpenAI and counts the tokens of a message with an image URL."""
    return _standin_row(outdir, "E1r", [("langchain-openai", "1.1.13", "1.1.14")], record_row="E1")


def materialize_e3(outdir: Path) -> dict[str, Path | str]:
    """E3: the app only signs (XMLSigner)."""
    return _standin_row(outdir, "E3", [("signxml", "4.0.3", "4.0.4")], fix_repo="xml-security/signxml")


def materialize_e3r(outdir: Path) -> dict[str, Path | str]:
    """E3r: E3's record; the app verifies (XMLVerifier().verify)."""
    return _standin_row(outdir, "E3r", [("signxml", "4.0.3", "4.0.4")], record_row="E3", fix_repo="xml-security/signxml")


def materialize_e5(outdir: Path) -> dict[str, Path | str]:
    """E5: the app calls django.utils.html.urlize."""
    return _standin_row(outdir, "E5", [("django", "4.2.13", "4.2.14")], fix_repo="django/django")


def materialize_e6(outdir: Path) -> dict[str, Path | str]:
    """E6: the app mounts StaticFiles; its record names no fix commit."""
    return _standin_row(outdir, "E6", [("starlette", "1.0.1", "1.1.0")])


def materialize_t8(outdir: Path) -> dict[str, Path | str]:
    """T8: a Flask view reads request.form."""
    return _standin_row(outdir, "T8", [("flask", "3.0.3", None), ("werkzeug", "3.0.5", "3.0.6")],
                        fix_repo="pallets/werkzeug")


ROWS = {
    "E2": materialize_e2, "E4": materialize_e4, "E4w": materialize_e4w, "T1": materialize_t1,
    "T2": materialize_t2, "T3": materialize_t3, "T4": materialize_t4, "T5": materialize_t5,
    "T6": materialize_t6, "T7": materialize_t7, "T9": materialize_t9,
    "E1r": materialize_e1r, "E3": materialize_e3, "E3r": materialize_e3r, "E5": materialize_e5, "E6": materialize_e6,
    "M1": materialize_m1, "T8": materialize_t8, "T10": materialize_t10,
}
ALL_ROWS = {"E1": materialize_e1, "E1b": materialize_e1b, **ROWS}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("outdir")
    parser.add_argument("--fixture", choices=list(ALL_ROWS), default="E1")
    args = parser.parse_args()
    fn = ALL_ROWS[args.fixture]
    result = fn(Path(args.outdir))
    sys.stdout.write(
        f"app: {result['app']}\nwheels: {result['wheels']}\nsnapshot: {result['snapshot']}\nsha256: {result['sha256']}\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
