"""Dependencies inferred from source-code imports (Python, JavaScript/TypeScript, Go).

Imports reveal *names*, never versions: these dependencies cannot be checked against OSV, but they
are still checked for typosquatting, and reveal packages missing from every manifest.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import PurePosixPath

from ..models import Dependency, normalize_name

# ------------------------------------------------------------------ Python

PY_STDLIB = set(getattr(sys, "stdlib_module_names", ())) | {"__future__", "__main__"}

# import name -> PyPI distribution, for the common cases where they differ
PY_IMPORT_TO_DIST = {
    "yaml": "pyyaml", "PIL": "pillow", "cv2": "opencv-python", "sklearn": "scikit-learn",
    "skimage": "scikit-image", "bs4": "beautifulsoup4", "dateutil": "python-dateutil", "jwt": "pyjwt",
    "Crypto": "pycryptodome", "Cryptodome": "pycryptodomex", "dotenv": "python-dotenv", "attr": "attrs",
    "OpenSSL": "pyopenssl", "magic": "python-magic", "serial": "pyserial", "usb": "pyusb",
    "docx": "python-docx", "pptx": "python-pptx", "git": "gitpython", "zmq": "pyzmq",
    "MySQLdb": "mysqlclient", "jose": "python-jose", "multipart": "python-multipart",
    "googleapiclient": "google-api-python-client", "telegram": "python-telegram-bot", "slugify": "python-slugify",
    "fitz": "pymupdf", "win32api": "pywin32", "win32con": "pywin32", "pythoncom": "pywin32",
    "lxml": "lxml", "dns": "dnspython", "Levenshtein": "levenshtein", "markdown": "markdown",
    "pkg_resources": "setuptools", "faiss": "faiss-cpu", "tensorflow": "tensorflow", "torch": "torch",
}
_GOOGLE = {"protobuf": "protobuf", "auth": "google-auth", "api_core": "google-api-core", "genai": "google-genai",
           "oauth2": "google-auth"}


def _python_modules(text: str) -> set[str]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        found = set(re.findall(r"^\s*from\s+([A-Za-z_][\w.]*)\s+import\b", text, re.M))
        for group in re.findall(r"^\s*import\s+([A-Za-z_][\w.]*(?:\s*,\s*[A-Za-z_][\w.]*)*)", text, re.M):
            found |= {g.strip() for g in group.split(",")}
        return found
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.add(node.module)
    return found


def pypi_distribution(module: str) -> str | None:
    parts = module.split(".")
    top = parts[0]
    if not top or top in PY_STDLIB or top.startswith("_"):
        return None
    if top == "google":
        if len(parts) > 2 and parts[1] == "cloud":
            return f"google-cloud-{parts[2]}".replace("_", "-")
        return _GOOGLE.get(parts[1]) if len(parts) > 1 else None
    if top == "azure" and len(parts) > 1:
        return normalize_name("PyPI", "azure-" + "-".join(parts[1:3]))
    return normalize_name("PyPI", PY_IMPORT_TO_DIST.get(top, top))

# ------------------------------------------------------------------ JavaScript / TypeScript

NODE_BUILTINS = set("""assert async_hooks buffer child_process cluster console constants crypto dgram
    diagnostics_channel dns domain events fs http http2 https inspector module net os path perf_hooks process
    punycode querystring readline repl stream string_decoder sys test timers tls trace_events tty url util v8 vm
    wasi worker_threads zlib""".split())
_JS_IMPORT = re.compile(r"""(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)(['"])([^'"\n]+)\1""")
_NPM_NAME = re.compile(r"^(?:@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$")


def npm_package(spec: str) -> str | None:
    if spec.startswith((".", "/", "#", "~", "@/", "node:", "bun:", "virtual:", "data:")) or "://" in spec:
        return None
    parts = spec.split("/")
    name = "/".join(parts[:2]) if spec.startswith("@") else parts[0]
    if name in NODE_BUILTINS or not _NPM_NAME.fullmatch(name):
        return None
    return name


def _js_modules(text: str) -> set[str]:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"^\s*//.*$", "", text, flags=re.M)
    return {m.group(2) for m in _JS_IMPORT.finditer(text)}

# ------------------------------------------------------------------ Go

_GO_SINGLE = re.compile(r'^\s*import\s+(?:[\w.]+\s+)?"([^"]+)"', re.M)
_GO_BLOCK = re.compile(r"^\s*import\s*\((.*?)\)", re.M | re.S)
_GO_LINE = re.compile(r'^\s*(?:[\w.]+\s+)?"([^"]+)"', re.M)
_THREE_PART_HOSTS = ("github.com", "gitlab.com", "bitbucket.org")


def go_module(path: str) -> str | None:
    parts = path.split("/")
    if "." not in parts[0]:
        return None  # standard library (and cgo's "C")
    n = 3 if parts[0] in _THREE_PART_HOSTS or parts[:2] == ["golang.org", "x"] else 2
    module = "/".join(parts[:n])
    if len(parts) > n and re.fullmatch(r"v\d+", parts[n]):
        module += "/" + parts[n]  # major-version suffix: github.com/x/y/v2
    return module


def _go_imports(text: str) -> set[str]:
    found = set(_GO_SINGLE.findall(text))
    for block in _GO_BLOCK.findall(text):
        found |= set(_GO_LINE.findall(block))
    return found

# ------------------------------------------------------------------ entry points


def is_test_file(path: str) -> bool:
    p = PurePosixPath(path.replace("\\", "/"))
    return bool(re.search(r"(^test_.*\.py$|_test\.(py|go)$|\.(test|spec)\.[cm]?[jt]sx?$)", p.name)) or \
        any(seg in ("test", "tests", "__tests__", "spec", "testing") for seg in p.parts[:-1])


def _inferred(names: set[str | None], ecosystem: str, source: str) -> list[Dependency]:
    dev = is_test_file(source)
    return [Dependency(n, None, ecosystem, direct=True, dev=dev, source=source, pinned=False, inferred=True)
            for n in sorted(n for n in names if n)]


def parse_python_source(content: str, source: str = "main.py") -> list[Dependency]:
    return _inferred({pypi_distribution(m) for m in _python_modules(content)}, "PyPI", source)


def parse_js_source(content: str, source: str = "index.js") -> list[Dependency]:
    return _inferred({npm_package(s) for s in _js_modules(content)}, "npm", source)


def parse_go_source(content: str, source: str = "main.go") -> list[Dependency]:
    return _inferred({go_module(p) for p in _go_imports(content)}, "Go", source)
