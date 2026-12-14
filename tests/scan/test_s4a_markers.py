from pathlib import Path

import pytest
from packaging.markers import Marker
from packaging.requirements import InvalidRequirement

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


def _deep(n):
    return "(" * n + "python_version >= '3'" + ")" * n


def test_deep_marker_note_names_the_nesting(scan_root):
    (scan_root / "requirements.txt").write_text(f"Foo_Bar==1.0; {_deep(3000)}\nbaz==2.0\n")
    d, baz = inventory.build_inventory(scan_root).entries
    assert d.status is inventory.Status.UNSUPPORTED and d.notes[0] == "marker is nested too deeply"
    assert (baz.dist, baz.status) == ("baz", inventory.Status.PINNED)


@pytest.mark.parametrize("spec", ["foo==1.0", "foo[a]==1.0", "foo==1.*", "foo===1.0"])
def test_nesting_refused_by_packaging_names_the_nesting(scan_root, spec):
    # Runs on whichever packaging is installed: RecursionError on 26.3, InvalidRequirement on 26.4.
    (scan_root / "requirements.txt").write_text(f"{spec}; {_deep(3000)}\n")
    (d,) = inventory.build_inventory(scan_root).entries
    assert d.status is inventory.Status.UNSUPPORTED
    assert d.dist == "foo"
    assert d.notes[0] == "marker is nested too deeply"


def test_26_4_message_is_recognised_on_any_packaging(scan_root, monkeypatch):
    def refuse(text):
        raise InvalidRequirement("Marker expression is nested more than 200 levels deep\n    " + text)

    monkeypatch.setattr(inventory, "Requirement", refuse)
    (scan_root / "requirements.txt").write_text("foo==1.0; python_version >= '3'\n")
    (d,) = inventory.build_inventory(scan_root).entries
    assert (d.status, d.dist, d.notes[0]) == (inventory.Status.UNSUPPORTED, "foo", "marker is nested too deeply")


def test_bad_version_keeps_the_version_note_with_a_deep_marker(scan_root):
    (scan_root / "requirements.txt").write_text(f"foo==not_a_version; {_deep(3000)}\n")
    (d,) = inventory.build_inventory(scan_root).entries
    assert d.dist == "foo"
    assert d.notes[0] == "version 'not_a_version' is not valid PEP 440"


def test_error_text_quoting_the_phrase_is_not_enough(scan_root):
    phrase = "Marker expression is nested more than 200 levels deep"
    (scan_root / "requirements.txt").write_text(f"foo==not_a_version; python_version >= '{phrase}'\n")
    (d,) = inventory.build_inventory(scan_root).entries
    assert d.notes[0] == "version 'not_a_version' is not valid PEP 440"
