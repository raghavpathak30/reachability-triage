from packaging.requirements import Requirement

from reachability.scan.distmeta import (
    DistMeta,
    depended_on_by,
    dist_entry_points,
    read_dist_meta,
    requirement_applies,
)


def _root(tmp_path, metadata=None, entry_points=None, name="d-1.0.dist-info"):
    info = tmp_path / name
    info.mkdir()
    if metadata is not None:
        (info / "METADATA").write_text(metadata)
    if entry_points is not None:
        (info / "entry_points.txt").write_text(entry_points)
    return tmp_path


def test_requires_dist_extra_clause_treated_true():
    assert requirement_applies(Requirement('httptools>=0.6.3; extra == "standard"'))
    assert requirement_applies(Requirement('a; python_version >= "3.8" and extra == "x"'))
    assert requirement_applies(Requirement("plain>=1"))


def test_requires_dist_false_marker_excluded():
    assert not requirement_applies(Requirement('pywin32; sys_platform == "win32"'))
    assert not requirement_applies(Requirement('old; python_version < "3.8"'))
    assert not requirement_applies(Requirement('colorama; sys_platform == "win32" and extra == "color"'))


def test_malformed_requires_and_entry_points_lines_skipped_and_counted(tmp_path):
    root = _root(
        tmp_path,
        "Metadata-Version: 2.1\nName: d\nRequires-Dist: good>=1\nRequires-Dist: !!bad??\n\nbody\nRequires-Dist: ignored\n",
        "orphan = line\n[console_scripts]\nok = pkg:main\nnonsense\n# comment\n[gui_scripts]\ng = pkg:g\n",
    )
    meta = read_dist_meta(root)
    assert [r.name for r in meta.requires] == ["good"]
    assert meta.entry_points == [("console_scripts", "ok"), ("gui_scripts", "g")]
    assert meta.malformed == 3  # one bad Requires-Dist, one line before a section, one line without "="


def test_dist_entry_points_format_and_includes_dependents():
    metas = {
        "httptools": DistMeta(),
        "uvicorn": DistMeta(entry_points=[("console_scripts", "uvicorn")]),
    }
    assert dist_entry_points("httptools", ["uvicorn"], metas) == ["uvicorn:console_scripts:uvicorn"]
    assert dist_entry_points("uvicorn", [], metas) == ["uvicorn:console_scripts:uvicorn"]
    assert dist_entry_points("httptools", [], metas) == []


def test_depended_on_by_excludes_self_and_uses_canonical_names():
    metas = {
        "Uvicorn": DistMeta(requires=[Requirement('Http_Tools>=0.6; extra == "standard"')]),
        "http-tools": DistMeta(requires=[Requirement("http.tools")]),  # itself, canonically
        "other": DistMeta(requires=[Requirement('http-tools; sys_platform == "win32"')]),
    }
    assert depended_on_by("http-tools", metas) == ["Uvicorn"]


def test_missing_metadata_is_not_found(tmp_path):
    assert read_dist_meta(tmp_path).found is False
