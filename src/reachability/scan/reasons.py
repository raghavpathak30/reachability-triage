import re
from enum import Enum

from reachability.index.reachability import (
    LOW_CONFIDENCE_REASON_PREFIX,
    NAME_ESCAPE_REASON_TEMPLATE,
    NO_ENTRYPOINTS_REASON,
    OPAQUE_CALL_REASON_PREFIX,
)


class ReasonCode(str, Enum):
    NOT_IMPORTED_BY_APP_CODE = "NOT_IMPORTED_BY_APP_CODE"
    NO_PATH_FOUND = "NO_PATH_FOUND"
    LOW_CONFIDENCE_PATH = "LOW_CONFIDENCE_PATH"
    OPAQUE_CALL = "OPAQUE_CALL"
    NAME_ESCAPE = "NAME_ESCAPE"
    NO_APP_ENTRYPOINTS = "NO_APP_ENTRYPOINTS"
    NO_FIX_VERSION = "NO_FIX_VERSION"
    NO_WHEEL_FOR_FIX = "NO_WHEEL_FOR_FIX"
    NATIVE_ONLY_CHANGE = "NATIVE_ONLY_CHANGE"
    DEPENDENCY_PIN_FIX = "DEPENDENCY_PIN_FIX"
    NO_CANDIDATE = "NO_CANDIDATE"
    NO_WHEEL = "NO_WHEEL"
    SCAN_BUDGET = "SCAN_BUDGET"
    PATH_TO_UNCONFIRMED_TARGET = "PATH_TO_UNCONFIRMED_TARGET"


class EvidenceLevel(str, Enum):
    PATH_PROVEN = "path_proven"
    MODULE_IMPORTED_BY_APP = "module_imported_by_app"
    NO_TARGET_SYMBOL = "no_target_symbol"
    PACKAGE_INSTALLED_NOT_IMPORTED = "package_installed_not_imported"


_IMPORTED = EvidenceLevel.MODULE_IMPORTED_BY_APP
_NO_SYMBOL = EvidenceLevel.NO_TARGET_SYMBOL

# Spec section 2.5: which evidence levels a code is allowed at (S2a assigns the level of every finding).
ALLOWED_LEVELS: dict[ReasonCode, frozenset[EvidenceLevel]] = {
    ReasonCode.NOT_IMPORTED_BY_APP_CODE: frozenset({EvidenceLevel.PACKAGE_INSTALLED_NOT_IMPORTED}),
    ReasonCode.NO_PATH_FOUND: frozenset({_IMPORTED}),
    ReasonCode.LOW_CONFIDENCE_PATH: frozenset({_IMPORTED}),
    ReasonCode.OPAQUE_CALL: frozenset({_IMPORTED}),
    ReasonCode.NAME_ESCAPE: frozenset({_IMPORTED}),
    ReasonCode.NO_APP_ENTRYPOINTS: frozenset({_IMPORTED}),
    ReasonCode.NO_FIX_VERSION: frozenset({_NO_SYMBOL}),
    ReasonCode.NO_WHEEL_FOR_FIX: frozenset({_NO_SYMBOL}),
    ReasonCode.NATIVE_ONLY_CHANGE: frozenset({_NO_SYMBOL}),
    ReasonCode.DEPENDENCY_PIN_FIX: frozenset({_IMPORTED, _NO_SYMBOL}),
    ReasonCode.NO_CANDIDATE: frozenset({_NO_SYMBOL}),
    ReasonCode.NO_WHEEL: frozenset({_NO_SYMBOL}),
    ReasonCode.SCAN_BUDGET: frozenset({_IMPORTED, _NO_SYMBOL}),
    ReasonCode.PATH_TO_UNCONFIRMED_TARGET: frozenset({_IMPORTED}),
}

# Codes the scan emits: all of them since S2b (DECISIONS §34).
S1_EMITTED = frozenset(ReasonCode)

# Aggregation over one advisory's targets: first match wins.
REASON_PRIORITY = (
    ReasonCode.LOW_CONFIDENCE_PATH,
    ReasonCode.OPAQUE_CALL,
    ReasonCode.NAME_ESCAPE,
    ReasonCode.NO_PATH_FOUND,
)

_prefix, _suffix = NAME_ESCAPE_REASON_TEMPLATE.split("{target_symbol}")
_NAME_ESCAPE_RE = re.compile(re.escape(_prefix) + r".*" + re.escape(_suffix), re.DOTALL)


def classify_engine_reason(reason: str | None) -> ReasonCode | None:
    """Map an engine UNKNOWN reason string to a code, or None if it is not recognised."""
    if reason is None:
        return None
    if reason == NO_ENTRYPOINTS_REASON:
        return ReasonCode.NO_APP_ENTRYPOINTS
    if reason.startswith(LOW_CONFIDENCE_REASON_PREFIX):
        return ReasonCode.LOW_CONFIDENCE_PATH
    if reason.startswith(OPAQUE_CALL_REASON_PREFIX):
        return ReasonCode.OPAQUE_CALL
    if _NAME_ESCAPE_RE.fullmatch(reason):
        return ReasonCode.NAME_ESCAPE
    return None


def aggregate_reasons(codes: list[ReasonCode]) -> ReasonCode:
    for code in REASON_PRIORITY:
        if code in codes:
            return code
    return ReasonCode.NO_PATH_FOUND


# One sentence per reason code (PHASE_APP_SCAN §2.5 as amended by DECISIONS §32 item 4).
TEMPLATES: dict[ReasonCode, str] = {
    ReasonCode.NOT_IMPORTED_BY_APP_CODE: (
        "Your code does not import `{dist}`. The server that runs your app, a plugin, or a setting that "
        "names it as a string (for example a database URL) can still load it, so we cannot rule out "
        "that it runs."
    ),
    ReasonCode.NO_PATH_FOUND: (
        "Your app imports `{module}`, but we found no call path to `{target}`. Frameworks often call such "
        "code for you (for example when you read `request.form`), which we cannot see."
    ),
    ReasonCode.LOW_CONFIDENCE_PATH: "A path to `{target}` exists only through calls we could not resolve.",
    ReasonCode.OPAQUE_CALL: "Code on the way to `{target}` makes a call whose target is computed at runtime.",
    ReasonCode.NAME_ESCAPE: "`{target}` is passed around by name, so it may be called indirectly.",
    ReasonCode.NO_APP_ENTRYPOINTS: (
        "We found no start points in your app (no `__main__`, routes, CLI or console scripts)."
    ),
    ReasonCode.NO_FIX_VERSION: "The advisory lists no fixed version, so we cannot tell which function it is about.",
    ReasonCode.NO_WHEEL_FOR_FIX: "The fixed version has no wheel to compare against.",
    ReasonCode.NATIVE_ONLY_CHANGE: "The fix changed only compiled or non-Python files.",
    ReasonCode.DEPENDENCY_PIN_FIX: "The fix only changed a dependency requirement, not code.",
    ReasonCode.NO_CANDIDATE: "Neither the advisory text nor the fix points to a Python function.",
    ReasonCode.NO_WHEEL: "`{dist}=={version}` has no wheel; we never build source packages.",
    ReasonCode.SCAN_BUDGET: "The scan hit its time or size budget before finishing this advisory.",
    ReasonCode.PATH_TO_UNCONFIRMED_TARGET: (
        "Your code calls `{target}`, but the advisory does not both name it and change it in the fix, "
        "so we do not claim the vulnerable function is reached: `{path}`."
    ),
}

# path_proven (no reason code): by target confidence, named, changed.
PATH_PROVEN_TEMPLATES: dict[str, str] = {
    "high": "Your code calls `{target}`, which the advisory names and the fix changed: `{path}`.",
    "named": "Your code calls `{target}`, which the advisory names (the fix did not change it): `{path}`.",
    "changed": (
        "Your code calls `{target}`, which the fix changed; the advisory does not name it, "
        "so it may not be the vulnerable function: `{path}`."
    ),
}

# Used only for a wheel missing from the cache under --offline; the NO_CANDIDATE sentence would be false there.
OFFLINE_MISS_MESSAGE = "The wheel needed to check this advisory was not in the cache, and the scan ran with --offline."

# A dist the index could not read; the NO_CANDIDATE sentence would be false there too (DECISIONS §42 item 4).
INDEX_FAILED_PREFIX = "index failed: "
INDEX_FAILED_MESSAGE = "`{dist}` could not be indexed ({error}), so this advisory was not checked."

INCOMPLETE_CLOSURE_SENTENCE = (
    " Some packages or files could not be analysed (see gaps), so an import may have been missed."
)
UNSEEN_IMPORTER_SENTENCE = (
    " `{first}`, which we could not analyse, depends on it, so it may be imported by code we did not see."
)


def _fill(template: str, fields: dict[str, str]) -> str:
    from reachability.scan.textsafe import strip_control

    return template.format(**{k: strip_control(str(v)) for k, v in fields.items()})


def render_message(
    code: ReasonCode, *, closure_complete: bool = True, unseen_importer: str | None = None, **fields: str
) -> str:
    """The registry sentence for `code`, placeholders filled with control-stripped values."""
    text = _fill(TEMPLATES[code], fields)
    if code is ReasonCode.NOT_IMPORTED_BY_APP_CODE and not closure_complete:
        text += INCOMPLETE_CLOSURE_SENTENCE
    if code is ReasonCode.NOT_IMPORTED_BY_APP_CODE and unseen_importer:
        text += _fill(UNSEEN_IMPORTER_SENTENCE, {"first": unseen_importer})
    return text


def render_index_failed(dist: str, error: str) -> str:
    return _fill(INDEX_FAILED_MESSAGE, {"dist": dist, "error": error})


def render_proven_message(kind: str, **fields: str) -> str:
    return _fill(PATH_PROVEN_TEMPLATES[kind], fields)
