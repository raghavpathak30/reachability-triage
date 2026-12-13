import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _pyproject():
    return tomllib.loads((ROOT / "pyproject.toml").read_text())


def test_pyproject_metadata():
    p = _pyproject()
    proj = p["project"]
    assert proj["name"] == "reachability-triage"
    assert proj["version"] == "0.7.0.dev0"
    assert proj["requires-python"] == ">=3.11"
    assert proj["scripts"] == {"reachability": "reachability.cli:main"}
    assert "hatchling>=1.27,<2" in p["build-system"]["requires"]
    assert "packaging>=26.3,<27" in proj["dependencies"]


def test_no_pytest_section_and_pytest_ini_present():
    assert "pytest" not in _pyproject().get("tool", {})
    assert (ROOT / "pytest.ini").is_file()


def test_main_importable_at_declared_path():
    from reachability.cli import main

    assert callable(main)
