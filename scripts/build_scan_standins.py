#!/usr/bin/env python3
"""Cut the miniature-lane stand-ins of the S3 rows out of the real wheels (DECISIONS §35).

    python scripts/build_scan_standins.py WHEEL_DIR

WHEEL_DIR holds the wheels pinned in tests/fixtures/app_scan/eval/real_wheels.json. Every line
written comes from a real wheel file: a module is copied whole, or copied without its docstrings and
without the functions, classes and methods that are not in its keep list. Source is parsed with `ast`, never imported.

Output, under tests/fixtures/app_scan/standins/<dist>-<version>/: `<module path>.py.txt` files and
`wheel.json` (Requires-Dist and entry points of the real METADATA). A first-fixed version holds only
the modules that differ from the installed version. Licence files go to standins/licenses/.
Stdlib only.
"""

from __future__ import annotations

import ast
import configparser
import hashlib
import json
import shutil
import sys
import zipfile
from email.parser import HeaderParser
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PINS = REPO_ROOT / "tests" / "fixtures" / "app_scan" / "eval" / "real_wheels.json"
OUT = REPO_ROOT / "tests" / "fixtures" / "app_scan" / "standins"

WHOLE = None  # keep list value: copy the module unchanged

_LANGCHAIN = {
    "langchain_openai/__init__.py": WHOLE,
    "langchain_openai/chat_models/__init__.py": WHOLE,
    "langchain_openai/chat_models/base.py": {
        "BaseChatOpenAI.validate_temperature", "BaseChatOpenAI._get_encoding_model",
        "BaseChatOpenAI.get_num_tokens_from_messages", "ChatOpenAI.lc_secrets",
        "_convert_message_to_dict", "_format_message_content", "_get_ssrf_safe_client", "_url_to_size",
        "_count_image_tokens", "_is_url", "_is_b64", "_resize",
    },
}
_SIGNXML = {
    f"signxml/{m}": WHOLE
    for m in ("__init__.py", "algorithms.py", "exceptions.py", "processor.py", "signer.py", "verifier.py",
              "util/__init__.py")
}
_DJANGO = {
    "django/__init__.py": WHOLE,
    "django/utils/__init__.py": WHOLE,
    "django/utils/html.py": WHOLE,
    "django/utils/safestring.py": WHOLE,
    "django/utils/functional.py": {
        "cached_property.__init__", "cached_property.__set_name__", "cached_property.__get__", "cached_property.func",
        "Promise", "lazy", "keep_lazy", "keep_lazy_text",
    },
    "django/utils/encoding.py": {"punycode"},
    "django/utils/regex_helper.py": {"_lazy_re_compile"},
    # the other functions 4.2.14 changes, the modules that import them from html.py, and
    # Model.asave, which passes `self.save` by reference
    "django/utils/text.py": set(),
    "django/utils/translation/__init__.py": {"Trans"},
    "django/utils/translation/trans_real.py": {"get_supported_language_variant", "parse_accept_lang_header"},
    "django/core/__init__.py": WHOLE,
    "django/core/serializers/__init__.py": set(),
    "django/core/serializers/base.py": set(),
    "django/core/files/__init__.py": WHOLE,
    "django/core/files/utils.py": {"validate_file_name"},
    "django/core/files/storage/__init__.py": WHOLE,
    "django/core/files/storage/base.py": {"Storage.save"},
    "django/db/__init__.py": WHOLE,
    "django/db/models/__init__.py": WHOLE,
    "django/db/models/base.py": {"Model.save", "Model.asave"},
    "django/db/models/fields/__init__.py": set(),
    "django/db/models/fields/files.py": {"FieldFile.save"},
    "django/contrib/__init__.py": WHOLE,
    "django/contrib/auth/__init__.py": set(),
    "django/contrib/auth/hashers.py": {"check_password"},
}
_STARLETTE = {
    f"starlette/{m}": WHOLE
    for m in ("__init__.py", "applications.py", "routing.py", "staticfiles.py", "responses.py", "endpoints.py",
              "exceptions.py")
}
_WERKZEUG = {
    "werkzeug/__init__.py": WHOLE,
    "werkzeug/formparser.py": WHOLE,
    "werkzeug/wrappers/__init__.py": WHOLE,
    "werkzeug/wrappers/request.py": WHOLE,
    "werkzeug/sansio/__init__.py": WHOLE,
    "werkzeug/sansio/multipart.py": WHOLE,
    "werkzeug/sansio/request.py": {"Request.__init__"},
    "werkzeug/local.py": {"LocalProxy.__init__", "_ProxyLookup"},
    "werkzeug/utils.py": {"cached_property"},
    "werkzeug/security.py": {"safe_join"},
}
_FLASK = {
    "flask/__init__.py": WHOLE,
    "flask/globals.py": WHOLE,
    "flask/wrappers.py": WHOLE,
    "flask/app.py": {"Flask.__init__", "Flask.run", "Flask.full_dispatch_request", "Flask.dispatch_request",
                     "Flask.wsgi_app", "Flask.__call__", "Flask.request_context"},
    "flask/sansio/app.py": {"App.__init__", "App.add_url_rule"},
    "flask/sansio/scaffold.py": {"setupmethod", "Scaffold.__init__", "Scaffold.route", "Scaffold._method_route",
                                 "Scaffold.add_url_rule"},
}
_EMAILS = {
    "emails/__init__.py": WHOLE,
    "emails/exc.py": WHOLE,
    "emails/signers.py": WHOLE,
    "emails/message.py": {"BaseMessage.__init__", "MessageSignMixin", "Message", "html"},
}

# (installed version, first-fixed version or None, modules)
SPEC = {
    "langchain-openai": ("1.1.13", "1.1.14", _LANGCHAIN),
    "signxml": ("4.0.3", "4.0.4", _SIGNXML),
    "django": ("4.2.13", "4.2.14", _DJANGO),
    "starlette": ("1.0.1", "1.1.0", _STARLETTE),
    "werkzeug": ("3.0.5", "3.0.6", _WERKZEUG),
    "flask": ("3.0.3", None, _FLASK),
    "emails": ("1.1.3", None, _EMAILS),
}

_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def trim(source: str, keep: set[str]) -> tuple[str, set[str]]:
    """Drop module-level defs and direct class members not named in `keep`, and every bare string statement.

    Keeping `C` keeps the whole class; keeping `C.m` keeps the class with its non-function statements
    and only the named methods. Bare strings (docstrings, field notes) go when their block has another
    statement. All other lines stay as they are. Returns the text and the keep names that were found.
    """
    lines = source.splitlines(keepends=True)
    drop: set[int] = set()
    found: set[str] = set()

    def span(node) -> range:
        first = min([node.lineno, *(d.lineno for d in node.decorator_list)])
        return range(first, node.end_lineno + 1)

    tree = ast.parse(source)
    for node in tree.body:
        if not isinstance(node, _DEFS):
            continue
        if node.name in keep:
            found.add(node.name)
            continue
        members = {k.split(".", 1)[1] for k in keep if k.startswith(node.name + ".")}
        if not isinstance(node, ast.ClassDef) or not members:
            drop.update(span(node))
            continue
        for child in node.body:
            if isinstance(child, _DEFS):
                if child.name in members:
                    found.add(f"{node.name}.{child.name}")
                else:
                    drop.update(span(child))
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, *_DEFS)):
            strings = [n for n in node.body if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)
                       and isinstance(n.value.value, str)]
            if len(strings) < len(node.body):
                for n in strings:
                    drop.update(range(n.lineno, n.end_lineno + 1))
    text = "".join(line for i, line in enumerate(lines, 1) if i not in drop)
    ast.parse(text)
    return text, found


def read_wheel(path: Path) -> tuple[dict[str, str], dict, dict[str, bytes]]:
    """(python sources, wheel.json content, licence files) of one wheel."""
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        py = {n: z.read(n).decode() for n in names if n.endswith(".py")}
        info = next(n.split("/")[0] for n in names if n.endswith(".dist-info/METADATA"))
        meta = HeaderParser().parsestr(z.read(f"{info}/METADATA").decode())
        eps: dict[str, dict[str, str]] = {}
        if f"{info}/entry_points.txt" in names:
            cp = configparser.ConfigParser(delimiters=("=",))
            cp.optionxform = str
            cp.read_string(z.read(f"{info}/entry_points.txt").decode())
            eps = {s: dict(cp[s]) for s in cp.sections()}
        licences = {
            n.rsplit("/", 1)[-1]: z.read(n)
            for n in names if n.startswith(info + "/") and n.rsplit("/", 1)[-1].upper().startswith(("LICEN", "COPYING", "NOTICE"))
        }
    return py, {"requires_dist": meta.get_all("Requires-Dist") or [], "entry_points": eps}, licences


def build(wheel_dir: Path) -> None:
    pins = json.loads(PINS.read_text())["wheels"]
    if OUT.exists():
        for child in OUT.iterdir():
            if child.is_dir():
                shutil.rmtree(child)
    for dist, (installed, fixed, modules) in SPEC.items():
        base: dict[str, str] = {}
        seen: dict[str, set[str]] = {rel: set() for rel in modules}
        for version in (installed, fixed):
            if version is None:
                continue
            pin = pins[f"{dist}=={version}"]
            wheel = wheel_dir / pin["filename"]
            digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
            if digest != pin["sha256"]:
                raise SystemExit(f"{wheel.name}: sha256 {digest} is not the pinned one")
            py, info, licences = read_wheel(wheel)
            out = OUT / f"{dist}-{version}"
            out.mkdir(parents=True)
            (out / "wheel.json").write_text(json.dumps(info, indent=1) + "\n")
            for rel, keep in modules.items():
                text = py[rel]
                if keep is not None:
                    text, found = trim(text, keep)
                    seen[rel] |= found
                if version == installed:
                    base[rel] = text
                elif base[rel] == text:
                    continue
                dest = out / (rel + ".txt")
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(text)
            for name, data in licences.items():
                lic = OUT / "licenses" / dist / name
                lic.parent.mkdir(parents=True, exist_ok=True)
                lic.write_bytes(data)
        for rel, keep in modules.items():
            if keep is not None and keep - seen[rel]:
                raise SystemExit(f"{dist} {rel}: keep names not found: {sorted(keep - seen[rel])}")


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        sys.stderr.write("usage: build_scan_standins.py WHEEL_DIR\n")
        return 2
    build(Path(argv[0]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
