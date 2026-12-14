import argparse
import math
import os
import sys
from contextlib import nullcontext
from pathlib import Path

from reachability.cachedir import default_cache_dir
from reachability.cachelock import CacheLockError, shared
from reachability.scan.fetch import LocalDirFetcher, OfflineFetcher, PyPIFetcher
from reachability.scan.fixcommit import GitHubDiffFetcher, LocalDiffDir
from reachability.scan.inventory import ScanError
from reachability.scan.pipeline import run_scan
from reachability.scan.render import render_json, render_text
from reachability.scan.textsafe import strip_control_line
from reachability.scan.target import explicit_target
from reachability.snapshot_select import select_snapshot


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not an integer") from None
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def _positive_seconds(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a number") from None
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError("must be a finite number above 0")
    return value


def _python_version(text: str) -> str:
    try:
        return explicit_target(text).version
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


class _VersionAction(argparse.Action):
    """`--version`: the installed distribution's version, looked up only when asked for."""

    def __init__(self, option_strings, dest, **kwargs):
        super().__init__(option_strings, argparse.SUPPRESS, nargs=0, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        import importlib.metadata

        try:
            line = f"reachability {importlib.metadata.version('reachability-triage')}\n"
        except importlib.metadata.PackageNotFoundError:
            line = "reachability (source tree, not installed)\n"
        try:
            _write_stdout(line)
        except (OSError, ValueError, AttributeError) as exc:
            raise SystemExit(_error(exc)) from None
        parser.exit()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="reachability", allow_abbrev=False)
    parser.add_argument("--version", action=_VersionAction, help="show the installed version and exit")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser(
        "scan", allow_abbrev=False, help="scan an application directory against an OSV snapshot"
    )
    scan.add_argument("dir")
    scan.add_argument("--snapshot", default=None)
    scan.add_argument("--snapshot-sha256", default=None)
    scan.add_argument("--member", default=None)
    scan.add_argument(
        "--python",
        type=_python_version,
        default=None,
        metavar="X.Y",
        help="Python version (3.9-3.14) to pick wheels and evaluate markers for; default: the highest one the "
        "lockfile's or pyproject.toml's Python constraint allows, else 3.13",
    )
    scan.add_argument("--format", choices=["text", "json"], default="text")
    scan.add_argument("--cache-dir", default=None)
    scan.add_argument("--all", action="store_true", help="list every finding in text output (JSON always does)")
    scan.add_argument(
        "--fail-on",
        choices=["reachable", "reachable-or-tests", "never"],
        default="reachable",
        help="exit 1 when a finding has this verdict (reachable, or also reachable_only_from_tests); "
        "any malicious-package entry also gives exit 1 unless never",
    )
    scan.add_argument("--verbose", action="store_true", help="write progress lines to stderr")
    scan.add_argument("--offline", action="store_true", help="make no network request; use only the cache")
    scan.add_argument("--max-deps", type=_positive_int, default=None, help="distribution cap (default 150)")
    scan.add_argument(
        "--timeout",
        type=_positive_seconds,
        default=None,
        metavar="SECONDS",
        help="cap on the analysis in seconds (default 600); covers closure, targets and queries, not downloads",
    )
    scan.add_argument("--wheel-dir", default=None, help="offline wheel source (testing)")
    db = sub.add_parser("db", allow_abbrev=False, help="manage the local advisory snapshot")
    db_sub = db.add_subparsers(dest="db_command", required=True)
    update = db_sub.add_parser("update", allow_abbrev=False, help="download the OSV PyPI snapshot into the cache")
    update.add_argument("--cache-dir", default=None)
    cache = sub.add_parser("cache", allow_abbrev=False, help="manage the local wheel and fix-commit cache")
    cache_sub = cache.add_subparsers(dest="cache_command", required=True)
    clear = cache_sub.add_parser("clear", allow_abbrev=False, help="delete cached wheels and fix-commit diffs")
    clear.add_argument("--cache-dir", default=None)
    return parser


def _exit_code(result, fail_on: str) -> int:
    if fail_on == "never":
        return 0
    if result.malicious:
        return 1
    matching = {"reachable"} if fail_on == "reachable" else {"reachable", "reachable_only_from_tests"}
    return 1 if any(f.verdict in matching for f in result.findings) else 0


def _error(exc: BaseException, unexpected: bool = False) -> int:
    kind = "unexpected " if unexpected else ""
    try:
        sys.stderr.write(strip_control_line(f"error: {kind}{type(exc).__name__}: {exc}") + "\n")
    except (OSError, ValueError, AttributeError):
        pass
    return 2


def _write_stdout(text: str) -> None:
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is not None:
        reconfigure(errors="backslashreplace")
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except OSError:
        # Point fd 1 at devnull so the interpreter's shutdown flush cannot turn the exit code into 120.
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        except OSError:
            pass
        raise


def _user_cache_dir() -> Path:
    return default_cache_dir(os.environ, sys.platform, Path.home())


def _db_update(args: argparse.Namespace) -> int:
    from reachability.osvdb import update_snapshot

    cache_dir = Path(args.cache_dir) if args.cache_dir else _user_cache_dir()
    snap = update_snapshot(cache_dir)
    _write_stdout(f"{snap.path}\n{snap.date}\n{snap.sha256}\n")
    return 0


def _cache_clear(args: argparse.Namespace) -> int:
    from reachability.cacheclear import clear_cache

    cache_dir = Path(args.cache_dir) if args.cache_dir else _user_cache_dir()
    counts = clear_cache(cache_dir)
    _write_stdout(f"removed {counts.wheels} wheel entries and {counts.diffs} fix-commit diffs\n")
    return 0


def _progress(text: str) -> None:
    # A broken or closed stderr must not end a good scan.
    try:
        sys.stderr.write(strip_control_line(text) + "\n")
    except (OSError, ValueError, AttributeError):
        pass


def _limits(args: argparse.Namespace) -> dict:
    limits: dict = {}
    if args.max_deps is not None:
        limits["max_deps"] = args.max_deps
    if args.timeout is not None:
        limits["analysis_seconds"] = args.timeout
    return limits


def _scan(args: argparse.Namespace) -> int:
    explicit = Path(args.cache_dir) if args.cache_dir else None
    # --wheel-dir without --cache-dir keeps a scratch wheel store: stand-in wheels must never enter the user cache.
    cache_dir = explicit if explicit is not None else (None if args.wheel_dir else _user_cache_dir())
    snapshot_dir = None
    if args.snapshot is None:
        snapshot_dir = explicit if explicit is not None else _user_cache_dir()
    lock_dir = cache_dir if cache_dir is not None else snapshot_dir
    if args.wheel_dir:
        fetcher = LocalDirFetcher(Path(args.wheel_dir))
        diff_fetcher = LocalDiffDir(Path(args.wheel_dir) / "fix-commits")
    elif args.offline:
        fetcher, diff_fetcher = OfflineFetcher(), None
    else:
        fetcher, diff_fetcher = PyPIFetcher(), GitHubDiffFetcher()
    create = cache_dir is not None and not args.offline
    leads: list[str] = []
    try:
        with shared(lock_dir, create=create) if lock_dir is not None else nullcontext():
            snapshot, sha = select_snapshot(
                snapshot_dir, Path(args.snapshot).expanduser() if args.snapshot else None, args.snapshot_sha256
            )
            result = run_scan(
                Path(args.dir),
                snapshot,
                sha,
                fetcher,
                member=args.member,
                cache_dir=cache_dir,
                **_limits(args),
                offline=args.offline,
                python=args.python,
                progress=_progress if args.verbose else None,
                diff_fetcher=diff_fetcher,
                on_lead=leads.append,
            )
        _write_stdout(render_json(result) if args.format == "json" else render_text(result, show_all=args.all))
        return _exit_code(result, args.fail_on)
    except Exception:
        for lead in leads:
            _progress(lead)
        raise


def main(argv: list[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 2)
    try:
        if args.command == "db":
            return _db_update(args)
        if args.command == "cache":
            return _cache_clear(args)
        return _scan(args)
    except KeyboardInterrupt:
        return _error(KeyboardInterrupt("interrupted"))
    except (ScanError, OSError, CacheLockError) as exc:
        return _error(exc)
    except Exception as exc:
        return _error(exc, unexpected=True)


if __name__ == "__main__":
    raise SystemExit(main())
