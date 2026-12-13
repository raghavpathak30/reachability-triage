import string

import pytest

from reachability.scan.reasons import (
    INCOMPLETE_CLOSURE_SENTENCE,
    PATH_PROVEN_TEMPLATES,
    TEMPLATES,
    UNSEEN_IMPORTER_SENTENCE,
    ReasonCode,
    render_message,
    render_proven_message,
)
from tests.scan.s1_support import advisory, lib_files, make_scan, simple_lib_scan
from tests.scan.test_s1_target_codes import _run

BANNED = ("unreachable", "not reachable", "never called", "safe")


def _fields(template):
    return {n for _, n, _, _ in string.Formatter().parse(template) if n}


def test_every_reason_code_has_template():
    assert set(TEMPLATES) == set(ReasonCode)


def test_banned_words_absent_from_templates_with_neutral_fill():
    texts = [render_message(c, **{n: "X" for n in _fields(TEMPLATES[c])}) for c in ReasonCode]
    texts += [render_proven_message(k, target="X", path="X") for k in PATH_PROVEN_TEMPLATES]
    texts.append(INCOMPLETE_CLOSURE_SENTENCE)
    texts.append(UNSEEN_IMPORTER_SENTENCE.format(first="X"))
    for text in texts:
        assert not any(w in text.lower() for w in BANNED), text
        assert "{" not in text and "}" not in text


def test_control_characters_stripped_from_filled_values():
    text = render_message(ReasonCode.LOW_CONFIDENCE_PATH, target="a\x1b[31mb\x00c")
    assert "\x1b" not in text and "\x00" not in text


def test_message_is_exact_not_imported_sentence():
    assert render_message(ReasonCode.NOT_IMPORTED_BY_APP_CODE, dist="lib") == (
        "Your code does not import `lib`. The server that runs your app, a plugin, or a setting that names it "
        "as a string (for example a database URL) can still load it, so we cannot rule out that it runs.")


def test_incomplete_closure_sentence_only_on_not_imported():
    assert render_message(ReasonCode.NOT_IMPORTED_BY_APP_CODE, closure_complete=False, dist="d").endswith(
        " Some packages or files could not be analysed (see gaps), so an import may have been missed.")
    assert render_message(ReasonCode.NO_APP_ENTRYPOINTS, closure_complete=False) == TEMPLATES[ReasonCode.NO_APP_ENTRYPOINTS]


def test_every_finding_has_message_and_no_placeholder_or_banned_word(tmp_path):
    scans = [simple_lib_scan(tmp_path / "a")]
    scans.append(make_scan(tmp_path / "b", app_files={"main.py": "x = 1\n"}, pins={"lib": "1.0"},
                           wheels={("lib", "1.0"): lib_files()}, advisories=[advisory("GHSA-aaaa-bbbb-cccc", "lib")]))
    for s in scans:
        for f in _run(s).findings:
            assert f.message and "{" not in f.message and "}" not in f.message
            stripped = f.message
            for value in (f.dist, f.version, f.advisory_id, "lib.core:f", "lib.core"):
                stripped = stripped.replace(value, "")
            if f.path:
                stripped = stripped.replace("; ".join(f"{e.file}:{e.lineno} {e.caller} -> {e.callee}" for e in f.path), "")
            assert not any(w in stripped.lower() for w in BANNED), stripped


def test_dist_name_containing_safe_is_allowed():
    text = render_message(ReasonCode.NOT_IMPORTED_BY_APP_CODE, dist="markupsafe")
    assert "`markupsafe`" in text
    assert not any(w in text.replace("markupsafe", "").lower() for w in BANNED)
