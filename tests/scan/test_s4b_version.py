"""`reachability --version` (DECISIONS §39 item 4)."""

import importlib.metadata

import pytest

from reachability import cli


def test_version_is_read_from_the_installed_distribution(monkeypatch, capsys):
    asked = []

    def version(name):
        asked.append(name)
        return "9.8.7"

    monkeypatch.setattr(importlib.metadata, "version", version)
    assert cli.main(["--version"]) == 0
    out = capsys.readouterr()
    assert (out.out, out.err) == ("reachability 9.8.7\n", "")
    assert asked == ["reachability-triage"]


def test_version_without_an_installed_distribution_names_no_number(monkeypatch, capsys):
    def version(name):
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", version)
    assert cli.main(["--version"]) == 0
    assert capsys.readouterr().out == "reachability (source tree, not installed)\n"


@pytest.mark.parametrize("argv", [["scan", "--help"], ["--help"]])
def test_other_commands_do_not_read_the_metadata(monkeypatch, capsys, argv):
    monkeypatch.setattr(importlib.metadata, "version", lambda name: pytest.fail("metadata read"))
    assert cli.main(argv) == 0
    assert "usage: reachability" in capsys.readouterr().out
