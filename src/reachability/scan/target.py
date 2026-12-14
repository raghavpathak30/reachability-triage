"""The Python version a scan resolves markers and picks wheels for (DECISIONS §42 item 5)."""

import re
from dataclasses import dataclass

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion

from reachability.scan.textsafe import strip_control_line

# A late patch release of each supported minor, for `python_full_version`. 3.13.15 predates this table (§27).
PATCHES = {9: 25, 10: 22, 11: 18, 12: 16, 13: 15, 14: 10}
DEFAULT_MINOR = 13
SUPPORTED = "3.9-3.14"
_MAX_PATCH = 99
_MAX_SHOWN = 100


@dataclass(frozen=True)
class TargetPython:
    minor: int
    patch: int
    source: str

    @property
    def version(self) -> str:
        return f"3.{self.minor}"

    @property
    def name(self) -> str:
        return f"cp3{self.minor}-manylinux_x86_64"

    @property
    def marker_env(self) -> dict[str, str]:
        return {
            "python_version": self.version,
            "python_full_version": f"{self.version}.{self.patch}",
            "sys_platform": "linux",
            "platform_system": "Linux",
            "platform_machine": "x86_64",
            "os_name": "posix",
            "implementation_name": "cpython",
            "platform_python_implementation": "CPython",
        }


def default_target(why: str) -> TargetPython:
    return TargetPython(DEFAULT_MINOR, PATCHES[DEFAULT_MINOR], f"default: {why}")


DEFAULT_TARGET = default_target("no Python constraint found")


def explicit_target(version: str) -> TargetPython:
    """`--python X.Y`; ValueError outside 3.9-3.14."""
    for minor, patch in PATCHES.items():
        if version == f"3.{minor}":
            return TargetPython(minor, patch, "--python")
    raise ValueError(f"{version!r} is not a supported Python version ({SUPPORTED})")


_POETRY_PART = re.compile(r"(\^|~=|~|>=|<=|!=|==|>|<|=)?\s*([0-9]+(?:\.[0-9]+)*(?:\.\*|[a-z]+[0-9]+)?|\*)[\s,]*")


def _poetry_part(op: str, version: str) -> str:
    if version == "*":
        if op:
            raise ValueError("operator before *")
        return ""
    if op not in ("^", "~"):
        return ("==" if op in ("", "=") else op) + version
    nums = [int(n) for n in version.split(".")]  # ValueError on a wildcard or a pre-release
    if op == "^" or len(nums) == 1:
        if nums[0] == 0:
            raise ValueError("not a Python version")
        return f">={version},<{nums[0] + 1}"
    return f">={version},<{nums[0]}.{nums[1] + 1}"


def _poetry_specifiers(text: str) -> list[SpecifierSet]:
    """Poetry's constraint syntax: `^`, `~`, bare and wildcard versions, `,` or space for and, `||` for or."""
    out = []
    for alternative in re.split(r"\|\|?", text):
        rest, parts = alternative.strip(), []
        while rest:
            m = _POETRY_PART.match(rest)
            if m is None:
                raise ValueError("not a version constraint")
            parts.append(_poetry_part(m.group(1) or "", m.group(2)))
            rest = rest[m.end():]
        if not parts:
            raise ValueError("empty alternative")
        out.append(SpecifierSet(",".join(p for p in parts if p)))
    return out


def target_from_constraint(value: object, label: str, poetry: bool = False) -> TargetPython:
    """The highest supported version `value` allows, else the default and the reason."""
    if not isinstance(value, str):
        return default_target(f"{label} cannot be parsed")
    shown = strip_control_line(value)
    shown = f'{label} "{shown if len(shown) <= _MAX_SHOWN else shown[:_MAX_SHOWN] + "..."}"'
    try:
        specs = _poetry_specifiers(value) if poetry else [SpecifierSet(value)]
        for minor in sorted(PATCHES, reverse=True):
            late = PATCHES[minor]
            for patch in (*range(late, -1, -1), *range(late + 1, _MAX_PATCH + 1)):
                if any(s.contains(f"3.{minor}.{patch}") for s in specs):
                    return TargetPython(minor, patch, shown)
    except (InvalidSpecifier, InvalidVersion, ValueError):
        return default_target(f"{shown} cannot be parsed")
    return default_target(f"{shown} allows none of {SUPPORTED}")
