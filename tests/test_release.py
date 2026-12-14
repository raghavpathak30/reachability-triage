"""Release rules of DECISIONS §39 items 4-7: version, tag check, licence files, workflows."""

import re
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_release_tag as crt  # noqa: E402

WORKFLOWS = ROOT / ".github" / "workflows"


def _pyproject(tmp_path, version):
    path = tmp_path / "pyproject.toml"
    path.write_text(f'[project]\nname = "x"\nversion = "{version}"\n')
    return path


def test_matching_tag_passes(tmp_path):
    assert crt.main(["v1.2.3"], _pyproject(tmp_path, "1.2.3")) == 0


@pytest.mark.parametrize(
    ("tag", "version"),
    [
        ("v1.2.4", "1.2.3"),
        ("v0.8.0", "0.8.0.dev0"),
        ("v0.8.0.dev0", "0.8.0.dev0"),
        ("v1.2.3rc1", "1.2.3rc1"),
        ("1.2.3", "1.2.3"),
        ("v1.2", "1.2"),
        ("v1.2.3\n", "1.2.3"),
        ("v01.2.3", "01.2.3"),
        ("", "1.2.3"),
    ],
)
def test_any_other_tag_fails(tmp_path, capsys, tag, version):
    assert crt.main([tag], _pyproject(tmp_path, version)) == 1
    assert "error:" in capsys.readouterr().err


def test_default_pyproject_is_the_repo_one(capsys):
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    assert crt.main(["v999.0.0"]) == 1
    assert version in capsys.readouterr().err


def test_licence_metadata_and_files():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["license"] == "Apache-2.0"
    assert project["license-files"] == ["LICENSE", "NOTICE"]
    text = (ROOT / "LICENSE").read_text()
    assert "Apache License" in text and "Version 2.0, January 2004" in text
    assert "END OF TERMS AND CONDITIONS" in text
    assert "Copyright 2026 Raghav Pathak" in text and "[yyyy]" not in text
    notice = (ROOT / "NOTICE").read_text()
    for needed in ("Copyright 2026 Raghav Pathak", "OSV", "GitHub Advisory Database", "CC-BY-4.0"):
        assert needed in notice


def _jobs(name):
    text = (WORKFLOWS / name).read_text()
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([\w-]+):\n", body, flags=re.M)
    return text, dict(zip(parts[1::2], parts[2::2]))


def test_release_publishes_by_trusted_publishing_only():
    text, jobs = _jobs("release.yml")
    assert "secrets." not in text and "password" not in text
    assert set(jobs) == {"build", "test", "publish-pypi", "publish-testpypi"}
    for name, env, event in (
        ("publish-pypi", "pypi", "github.event_name == 'push'"),
        ("publish-testpypi", "testpypi", "github.event_name == 'workflow_dispatch'"),
    ):
        job = jobs[name]
        assert f"environment: {env}\n" in job and f"if: {event}" in job
        assert "needs: [build, test]" in job and "id-token: write" in job
        assert re.search(r"uses: pypa/gh-action-pypi-publish@[0-9a-f]{40}\b", job)
        assert ("repository-url: https://test.pypi.org/legacy/" in job) is (env == "testpypi")
    for name in ("build", "test"):
        assert "id-token" not in jobs[name]
    assert "scripts/check_release_tag.py" in jobs["build"]


def test_workflows_name_no_removed_script():
    for path in WORKFLOWS.glob("*.yml"):
        for script in re.findall(r"\bscripts/[\w.]+", path.read_text()):
            assert (ROOT / script).is_file(), (path.name, script)
