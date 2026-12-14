from pathlib import Path, PurePath

from .models import ModuleKind, ModuleRecord, ShadowedModule

EXCLUDED_DIR_NAMES = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    "node_modules",
    "build",
    "dist",
}


def _is_excluded_dir(name: str) -> bool:
    return name in EXCLUDED_DIR_NAMES or name.endswith(".egg-info")


def _is_under_excluded_dir(path: Path, root: Path) -> bool:
    rel = path.relative_to(root)
    return any(_is_excluded_dir(part) for part in rel.parts[:-1])


def module_name(rel: PurePath) -> tuple[str, ModuleKind]:
    """Dotted name and kind of a `.py` file, from its path relative to the import root."""
    if rel.name == "__init__.py":
        return ".".join(rel.parts[:-1]), ModuleKind.PACKAGE
    return ".".join([*rel.parts[:-1], rel.name[: -len(".py")]]), ModuleKind.MODULE


def import_rank(path: PurePath, dotted_name: str, kind: ModuleKind) -> tuple[bool, bool]:
    """Orders the files that share `dotted_name`; the lowest is the one Python imports.

    A file whose path does not spell the name (`a.b.py` for `a.b`) is never found by the import
    system, and a package directory is found before a `.py` file of the same name.
    """
    parts = path.parts[:-1] if kind is ModuleKind.PACKAGE else (*path.parts[:-1], path.name[: -len(".py")])
    wanted = tuple(dotted_name.split(".")) if dotted_name else ()
    return parts[len(parts) - len(wanted):] != wanted, kind is not ModuleKind.PACKAGE


def drop_shadowed(modules: list[ModuleRecord]) -> tuple[list[ModuleRecord], list[ShadowedModule]]:
    """One record per dotted name, in the given order, plus the files that lost to another file."""
    by_name: dict[str, list[ModuleRecord]] = {}
    for m in modules:
        by_name.setdefault(m.dotted_name, []).append(m)
    kept = {
        name: min(ms, key=lambda m: (import_rank(m.file_path, m.dotted_name, m.kind), m.file_path.as_posix()))
        for name, ms in by_name.items()
    }
    shadowed = [
        ShadowedModule(m.dotted_name, m.file_path, kept[m.dotted_name].file_path)
        for m in modules
        if m is not kept[m.dotted_name]
    ]
    return [m for m in modules if m is kept[m.dotted_name]], sorted(shadowed, key=lambda s: s.file_path.as_posix())


def discover_modules(repo_root: Path) -> list[ModuleRecord]:
    src_dir = repo_root / "src"
    root = src_dir if src_dir.is_dir() else repo_root

    modules: list[ModuleRecord] = []
    for py_file in root.rglob("*.py"):
        if _is_under_excluded_dir(py_file, root):
            continue

        rel = py_file.relative_to(root)
        dotted_name, kind = module_name(rel)
        package = dotted_name if kind is ModuleKind.PACKAGE else ".".join(rel.parts[:-1])

        modules.append(
            ModuleRecord(
                dotted_name=dotted_name,
                file_path=py_file,
                kind=kind,
                package=package,
            )
        )

    return modules
