from pathlib import Path

import packaging
import pytest
from packaging.markers import Marker
from packaging.version import Version

from reachability.scan import inventory


def _vars(text):
    return inventory._marker_variables(Marker(text))


def test_literal_values_are_not_variables():
    assert _vars('sys_platform == "linux"') == {"sys_platform"}
    assert _vars('platform_system == "os_name"') == {"platform_system"}


def test_quote_styles():
    assert _vars("""'a "b" c' in platform_release""") == {"platform_release"}
    assert _vars("""sys_platform == 'li"nux'""") == {"sys_platform"}
    assert _vars('''"it's" in platform_release''') == {"platform_release"}


def test_extra_literal_not_counted():
    assert _vars('"x" == extra') == {"extra"}
    assert _vars("extra == 'x'") == {"extra"}


def test_in_and_not_in_not_variables():
    assert _vars('"a" in platform_release') == {"platform_release"}
    assert _vars('os_name not in "posix nt"') == {"os_name"}


def test_nested_parentheses():
    m = 'os_name == "posix" and (("a" in platform_release or (python_version >= "3" and extra == "e")))'
    assert _vars(m) == {"os_name", "platform_release", "python_version", "extra"}


def test_python_implementation_alias():
    assert _vars('python_implementation == "CPython" and implementation_name == "cpython"') == {
        "platform_python_implementation", "implementation_name"}  # packaging normalises the alias


def test_no_private_packaging_import():
    text = Path(inventory.__file__).read_text()
    assert "packaging._parser" not in text and "Variable" not in text


@pytest.mark.xfail(
    Version(packaging.__version__) >= Version("26.4"),
    reason="packaging 26.4 rejects more than 200 nested levels with InvalidRequirement, not RecursionError, so the "
    "note wrongly blames the version. The entry is still unsupported (test_scan_crafted_input.py). DECISIONS §39.",
    strict=True,
)
def test_deep_marker_still_maps_to_recursion_error_path(scan_root):
    n = 3000
    deep = "(" * n + "python_version >= '3'" + ")" * n
    (scan_root / "requirements.txt").write_text(f"Foo_Bar==1.0; {deep}\nbaz==2.0\n")
    d, baz = inventory.build_inventory(scan_root).entries
    assert d.status is inventory.Status.UNSUPPORTED and d.notes[0] == "marker is nested too deeply"
    assert (baz.dist, baz.status) == ("baz", inventory.Status.PINNED)
