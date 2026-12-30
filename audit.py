#!/usr/bin/env python3
"""model-asset-audit: what else is in the room if one credential is compromised?

Inventories a directory (model testing / serving folder) and flags model
weights, code, data and credentials that sit together. Secret values are never
stored or printed: a hit records only file, line, pattern type and length.

Python 3 standard library only. No network access.
"""

import argparse
import html
import json
import os
import re
import stat
import subprocess
import sys
import tempfile

VERSION = "0.1.0"
MAX_SCAN_BYTES = 1024 * 1024  # only text files smaller than this are read

CATEGORIES = ("weights", "code", "data", "credentials", "other")
WEIGHT_EXTS = {".safetensors", ".gguf", ".bin", ".pt", ".pth", ".ckpt", ".onnx", ".npz"}
CODE_EXTS = {".py", ".js", ".ts", ".sh", ".yaml", ".yml", ".toml"}
DATA_EXTS = {".parquet", ".jsonl", ".csv", ".arrow"}
TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist")
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}

SEVERITIES = ("info", "medium", "high", "critical")  # ascending
RANK = {name: i for i, name in enumerate(SEVERITIES)}

# ---------------------------------------------------------------- patterns

PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----")
TOKEN_PATTERNS = (
    ("aws_access_key_id", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])")),
    ("huggingface_token", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{30,}")),
    ("github_token", re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{36,}")),
)

# The keyword must END the identifier, so `max_tokens`, `tokenizer` and
# `password_file` do not match. The identifier's prefix is read separately
# (see _key_prefix): putting it in the regex makes long lines quadratic.
ASSIGN_RE = re.compile(
    r"""(?P<kw>api[_-]?key|secret(?:[_-]?access)?(?:[_-]?key)?|token|passw(?:or)?d)
        (?![A-Za-z0-9_-])
        \\?["']?[ \t]{0,8}\]?[ \t]{0,8}
        (?::[ \t]{0,8}[A-Za-z_][\w.]{0,40}(?:\[[^\]\n]{0,60}\])?[ \t]{0,8}=   # typed: x: str =
          |:=|=>|[:=])
        [ \t]{0,16}""",
    re.IGNORECASE | re.VERBOSE,
)
QUOTED_RE = re.compile(r"""[rbfuRBFU]{0,2}(?P<q>["'`])(?P<v>(?:(?!(?P=q)).){0,4096})(?P=q)""")
BARE_RE = re.compile(r"""[^\s"'`]{1,4096}""")

# Tokenizer configs are full of `eos_token` etc. -- common in model folders.
TOKENIZER_PREFIX_RE = re.compile(r"(?:^|[_.-])(?:bos|eos|pad|unk|sep|cls|mask|sos|eot|additional_special)[_-]$", re.I)
PLACEHOLDER_RE = re.compile(
    r"""x+|\*+|\.+|-+|none|null|nil|true|false|undefined|empty
        |change[_-]?me|placeholder|redacted|secret|password|token|example|todo|tbd|dummy
        |(?:your|replace|insert|put)[_ -].*
        |<.*>|\{\{.*|\$\{.*|\$\(.*|\$[A-Z_][A-Z0-9_]*|%.*%|%\(.*
        |(?:/run/|/etc/|\./|\.\./|~/).*""",
    re.IGNORECASE | re.VERBOSE,
)
# Unquoted values that are clearly expressions or references, not literals.
EXPRESSION_RE = re.compile(
    r"""[$!*&\[{(|>].*
        |[A-Za-z_][\w.]*[(\[].*
        |(?:os|process|env|settings|config|vault|secrets|self|args)\..*""",
    re.VERBOSE,
)
# In these file types a bare word after `=` is a variable, not a literal.
QUOTES_REQUIRED_EXTS = {".py", ".js", ".ts", ".md", ".ipynb"}


def _key_prefix(line, start):
    return re.search(r"[A-Za-z0-9_.-]*$", line[max(0, start - 64):start]).group()


def _assignment_lengths(line, needs_quotes):
    """Yield the length of each non-placeholder secret assigned on this line."""
    for match in ASSIGN_RE.finditer(line):
        keyword = match.group("kw").lower()
        if keyword == "token" and TOKENIZER_PREFIX_RE.search(_key_prefix(line, match.start())):
            continue
        quoted = QUOTED_RE.match(line, match.end())
        if quoted:
            value = quoted.group("v")
        else:
            bare = None if needs_quotes else BARE_RE.match(line, match.end())
            if not bare:
                continue
            value = bare.group().rstrip(",;)}")
            if EXPRESSION_RE.fullmatch(value):
                continue
        if len(value) < 6 or PLACEHOLDER_RE.fullmatch(value):
            continue
        if keyword == "token" and value.isdigit():
            continue
        yield len(value)


def scan_text(text, filename):
    """Return redacted hits: [{"line", "type", "length"}]. Values are discarded."""
    ext = os.path.splitext(filename)[1].lower()
    needs_quotes = ext in QUOTES_REQUIRED_EXTS
    hits = []
    for number, line in enumerate(text.split("\n"), 1):
        if ext == ".ipynb":  # notebook source is a JSON string: undo \" escaping
            line = line.replace('\\"', '"')
        found = []
        for match in PRIVATE_KEY_RE.finditer(line):
            found.append(("private_key_header", len(match.group())))
        for kind, pattern in TOKEN_PATTERNS:
            found.extend((kind, len(m.group())) for m in pattern.finditer(line))
        specific = {length for _, length in found}
        for length in _assignment_lengths(line.rstrip("\r"), needs_quotes):
            if length not in specific:  # a recognised token is not reported twice
                found.append(("secret_assignment", length))
        hits.extend({"line": number, "type": kind, "length": length} for kind, length in found)
    return hits


# ---------------------------------------------------------- classification

def is_env_file(name):
    low = name.lower()
    if low.endswith(TEMPLATE_SUFFIXES):
        return False
    return low == ".env" or low.startswith(".env.") or low.endswith(".env")


def is_credential_name(name):
    low = name.lower()
    if low.endswith(TEMPLATE_SUFFIXES) or low.endswith(".pub"):
        return False
    return (
        is_env_file(name)
        or low.endswith((".pem", ".key", ".p12"))
        or low.startswith("id_rsa")
        or (low.startswith("credentials") and low.endswith(".json"))
    )


def is_private_key_name(name):
    """Names that imply a private key. A .pem may be only a public certificate,
    so it needs a header match to count."""
    low = name.lower()
    return is_credential_name(name) and (low.endswith((".key", ".p12")) or low.startswith("id_rsa"))


def classify(name):
    if is_credential_name(name):
        return "credentials"
    ext = os.path.splitext(name)[1].lower()
    if ext in WEIGHT_EXTS:
        return "weights"
    low = name.lower()
    if ext in CODE_EXTS or low == "dockerfile" or low.startswith("dockerfile."):
        return "code"
    if ext in DATA_EXTS:
        return "data"
    return "other"


# ----------------------------------------------------------------- walking

def printable(path):
    """Make a path safe to print: escapes control chars and undecodable bytes."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape", "backslashreplace").decode()
                   for c in path)


def read_text(path):
    """Contents of a text file under the size cap, else None (binary)."""
    with open(path, "rb") as handle:
        blob = handle.read(MAX_SCAN_BYTES)
    if blob.startswith((b"\xff\xfe", b"\xfe\xff")):  # UTF-16 with BOM
        return blob.decode("utf-16", "replace")
    if b"\0" in blob[:8192]:
        return None
    return blob.decode("utf-8-sig", "replace")


def walk(root):
    """Inventory `root`. Symlinks are never followed."""
    files, repos = [], []
    scan = {"files": 0, "content_scanned": 0, "skipped_large": 0,
            "skipped_symlinks": 0, "skipped_dirs": 0, "unreadable": []}

    def on_error(error):
        scan["unreadable"].append(printable(os.path.relpath(error.filename, root)))

    for dirpath, dirnames, filenames in os.walk(root, onerror=on_error):
        if ".git" in dirnames or ".git" in filenames:
            repos.append(dirpath)
        keep = []
        for name in sorted(dirnames):
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                scan["skipped_symlinks"] += 1
            elif name in SKIP_DIRS or os.path.isfile(os.path.join(full, "pyvenv.cfg")):
                scan["skipped_dirs"] += 1
            else:
                keep.append(name)
        dirnames[:] = keep

        for name in sorted(filenames):
            if name == ".git":  # submodule / worktree pointer
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            try:
                info = os.lstat(full)
            except OSError:
                scan["unreadable"].append(printable(rel))
                continue
            if stat.S_ISLNK(info.st_mode):
                scan["skipped_symlinks"] += 1
                continue
            if not stat.S_ISREG(info.st_mode):  # FIFOs and sockets would block
                continue
            entry = {"full": full, "path": printable(rel), "name": name,
                     "size": info.st_size, "mode": info.st_mode,
                     "category": classify(name), "hits": []}
            files.append(entry)
            scan["files"] += 1
            if entry["category"] == "weights":
                continue
            if info.st_size >= MAX_SCAN_BYTES:
                scan["skipped_large"] += 1
                continue
            try:
                text = read_text(full)
            except OSError:
                scan["unreadable"].append(entry["path"])
                continue
            if text is not None:
                scan["content_scanned"] += 1
                entry["hits"] = scan_text(text, name)
    return files, repos, scan


# --------------------------------------------------------------------- git

def run_git(directory, *args, stdin=None):
    """Run git read-only. Returns CompletedProcess, or None if git can't run."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    # The audited tree is untrusted: core.fsmonitor in its config can run code.
    command = ["git", "-c", "core.fsmonitor=false", "-C", directory, *args]
    try:
        return subprocess.run(command, input=stdin, capture_output=True, env=env, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None


def has_git_marker(directory):
    current = os.path.abspath(directory)
    while True:
        if os.path.exists(os.path.join(current, ".git")):
            return True
        parent = os.path.dirname(current)
        if parent == current:
            return False
        current = parent


def git_status(root, nested_repos, sensitive):
    """For sensitive files return (tracked, unignored_env, errors).

    Covers the repo containing `root` and any repos nested below it.
    """
    tracked, unignored, errors = set(), set(), []
    roots = set(nested_repos)
    if has_git_marker(root):
        roots.add(root)
    # Deepest first, so each file's ignore rules come from its innermost repo.
    claimed = set()
    for repo in sorted(roots, key=len, reverse=True):
        prefix = os.path.join(repo, "")
        inside = [f for f in sensitive if f["full"].startswith(prefix)]
        listing = run_git(repo, "ls-files", "-z")
        if listing is None or listing.returncode != 0:
            errors.append(printable(os.path.relpath(repo, root)))
            continue
        names = {os.path.normpath(os.fsdecode(n)) for n in listing.stdout.split(b"\0") if n}
        tracked.update(f["full"] for f in inside if os.path.relpath(f["full"], repo) in names)

        envs = {os.path.relpath(f["full"], repo): f["full"] for f in inside
                if is_env_file(f["name"]) and f["full"] not in claimed}
        claimed.update(f["full"] for f in inside)
        if not envs:
            continue
        query = b"".join(os.fsencode(rel) + b"\0" for rel in envs)
        result = run_git(repo, "check-ignore", "--no-index", "--stdin", "-z", "-v",
                         "--non-matching", stdin=query)
        if result is None or result.returncode not in (0, 1):
            errors.append(printable(os.path.relpath(repo, root)))
            continue
        fields = result.stdout.split(b"\0")
        for i in range(0, len(fields) - 3, 4):
            source, _, pattern, rel = (os.fsdecode(x) for x in fields[i:i + 4])
            # Only a .gitignore inside the repo counts; personal excludes don't
            # protect the next person who clones it.
            covered = (os.path.basename(source) == ".gitignore" and not os.path.isabs(source)
                       and not pattern.startswith("!"))
            if not covered and rel in envs:
                unignored.add(envs[rel])
    return tracked, unignored, errors


# ---------------------------------------------------------------- findings

def finding(ident, severity, title, detail, remediation, files=()):
    return {"id": ident, "severity": severity, "title": title, "detail": detail,
            "remediation": remediation, "files": list(files)}


def listing(paths, limit=8):
    shown = ", ".join(paths[:limit])
    return shown + (f", and {len(paths) - limit} more" if len(paths) > limit else "")


def grade_for(findings):
    """F: weights share a tree with credentials. D: other critical.
    C: high. B: medium. A: nothing above info."""
    if any(f["id"].startswith("colocation") for f in findings):
        return "F"
    worst = max((RANK[f["severity"]] for f in findings), default=0)
    return "ABCD"[worst]


def audit(path, demo=False):
    root = os.path.realpath(path)  # so a symlinked PATH still finds its repo
    files, repos, scan = walk(root)

    by_category = {c: [f for f in files if f["category"] == c] for c in CATEGORIES}
    categories = {c: {"count": len(v), "bytes": sum(f["size"] for f in v)}
                  for c, v in by_category.items()}
    largest = max(by_category["weights"], key=lambda f: f["size"], default=None)

    # "Credential files" = credential by name, or containing a secret.
    creds = [f for f in files if f["category"] == "credentials" or f["hits"]]
    keys = [f for f in files if is_private_key_name(f["name"])
            or any(h["type"] == "private_key_header" for h in f["hits"])]
    tracked, unignored, git_errors = git_status(root, repos, creds)

    def paths(selection):
        return [f["path"] for f in selection]

    findings = []

    def add(ident, severity, title, lead, remediation, selection=()):
        names = paths(selection)
        detail = f"{lead}: {listing(names)}" if names else lead
        findings.append(finding(ident, severity, title, detail, remediation, names))

    if keys:
        add("private-key", "critical", "Private key material present",
            f"{len(keys)} file(s) look like they hold a private key",
            "Move keys to a secrets manager or agent, rotate any that were shared.", keys)
    if creds:
        add("credentials-present", "high", "Credentials present",
            f"{len(creds)} file(s) are credential files or contain secret-like values",
            "Move secrets to a secrets manager, inject at runtime, rotate exposed values.", creds)
    if creds and by_category["weights"]:
        add("colocation-weights-credentials", "critical", "Weights and credentials co-located",
            f"{len(by_category['weights'])} weights file(s) share this tree with "
            f"{len(creds)} credential file(s); one foothold can reach both",
            "Separate weights from secrets: different directories, service accounts and hosts.",
            creds)
    if creds and by_category["weights"] and by_category["data"]:
        add("colocation-weights-data-credentials", "critical",
            "Weights, data and credentials all co-located",
            f"{len(by_category['weights'])} weights, {len(by_category['data'])} data and "
            f"{len(creds)} credential file(s) are in one tree",
            "Split models, datasets and secrets into separately permissioned stores.")
    if os.name == "posix":
        exposed = [f for f in creds if f["mode"] & stat.S_IROTH]
        if exposed:
            add("world-readable", "high", "Credential file world-readable",
                "Mode lets any local user read", "chmod 600 the file and rotate the secret.",
                exposed)
    in_git = [f for f in creds if f["full"] in tracked]
    if in_git:
        add("git-tracked", "critical", "Credential file tracked by git",
            "Everyone with a clone has these",
            "git rm --cached the file, ignore it, rotate the secret and purge it from history.",
            in_git)
    loose_env = [f for f in creds if f["full"] in unignored]
    if loose_env:
        add("env-not-ignored", "medium", ".env not covered by .gitignore",
            "Could be committed by accident", "Add .env (and .env.*) to .gitignore.", loose_env)
    if git_errors:
        findings.append(finding(
            "git-unchecked", "medium", "Git checks could not run",
            f"git failed or is unavailable for: {listing(git_errors)}",
            "Install git and check ownership (git config safe.directory), then re-run."))
    if scan["unreadable"]:
        findings.append(finding(
            "scan-incomplete", "medium", "Scan incomplete",
            f"Could not read: {listing(scan['unreadable'])}",
            "Re-run as a user that can read the whole tree.", scan["unreadable"]))
    if not any(by_category[c] for c in ("weights", "code", "data")):
        findings.append(finding(
            "no-assets", "info", "No weights, code or data found",
            "Nothing recognised as a model asset in this tree",
            "Check that PATH points at the directory you meant to audit."))

    findings.sort(key=lambda f: -RANK[f["severity"]])
    return {
        "tool": "model-asset-audit",
        "version": VERSION,
        "demo": demo,
        "root": printable(root),
        "grade": grade_for(findings),
        "summary": {s: sum(f["severity"] == s for f in findings) for s in reversed(SEVERITIES)},
        "categories": categories,
        "largest_weights": ({"file": largest["path"], "bytes": largest["size"]}
                            if largest else None),
        "secret_hits": [{"file": f["path"], **hit} for f in files for hit in f["hits"]],
        "findings": findings,
        "scan": scan,
    }


# --------------------------------------------------------------- rendering

DEMO_BANNER = "DEMO DATA - generated sample tree with fake credentials, not a real system"


def human_size(size):
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def scan_line(scan):
    return (f"{scan['files']} files, {scan['content_scanned']} content-scanned, "
            f"{scan['skipped_large']} too large to scan, {scan['skipped_symlinks']} symlinks "
            f"and {scan['skipped_dirs']} directories skipped, {len(scan['unreadable'])} unreadable")


def render_text(report):
    out = []
    if report["demo"]:
        out += [f"*** {DEMO_BANNER} ***", ""]
    out += [f"model-asset-audit {report['version']}", f"Path:  {report['root']}",
            f"Grade: {report['grade']}", "", f"{'Category':<12} {'Files':>7} {'Size':>12}"]
    for name, stats in report["categories"].items():
        out.append(f"{name:<12} {stats['count']:>7} {human_size(stats['bytes']):>12}")
    largest = report["largest_weights"]
    if largest:
        out += ["", f"Largest weights file: {largest['file']} ({human_size(largest['bytes'])})"]
    out += ["", f"Findings ({len(report['findings'])}):"]
    if not report["findings"]:
        out.append("  none")
    for item in report["findings"]:
        out += [f"  [{item['severity'].upper()}] {item['title']}",
                f"      {item['detail']}", f"      Fix: {item['remediation']}"]
    if report["secret_hits"]:
        out += ["", "Secret pattern hits (values redacted):"]
        out += [f"  {h['file']}:{h['line']}  {h['type']}  [redacted, {h['length']} chars]"
                for h in report["secret_hits"]]
    out += ["", f"Scanned: {scan_line(report['scan'])}"]
    return "\n".join(out)


CSS = """
body{background:#0f1216;color:#d8dee6;font:15px/1.5 system-ui,sans-serif;margin:0 auto;
max-width:860px;padding:24px}
h1{font-size:1.4em}h2{font-size:1.1em;margin-top:28px}
.path,code{font-family:ui-monospace,monospace;overflow-wrap:anywhere}
.demo{border:2px dashed #e3b341;color:#e3b341;padding:10px;font-weight:700}
.grade{font-size:3.5em;font-weight:800;border:3px solid;border-radius:12px;display:inline-block;
width:1.6em;text-align:center}
.A,.B{color:#3fb950}.C{color:#e3b341}.D,.F{color:#f85149}
table{border-collapse:collapse;width:100%}
td,th{border-bottom:1px solid #2b313a;padding:6px 8px;text-align:left;vertical-align:top}
.card{background:#171b21;border-left:4px solid #6e7681;border-radius:6px;padding:10px 14px;
margin:10px 0;overflow-wrap:anywhere}
.critical{border-color:#f85149}.high{border-color:#f0883e}.medium{border-color:#e3b341}
.sev{font-size:.75em;font-weight:700;text-transform:uppercase;margin-right:8px}
.muted{color:#8b949e}
"""


def render_html(report):
    def e(value):
        return html.escape(str(value), quote=True)

    title = "model-asset-audit report" + (" (DEMO)" if report["demo"] else "")
    out = ["<!doctype html>", '<html lang="en"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           '<meta http-equiv="Content-Security-Policy" '
           "content=\"default-src 'none'; style-src 'unsafe-inline'\">",
           f"<title>{e(title)}</title><style>{CSS}</style></head><body>", f"<h1>{e(title)}</h1>"]
    if report["demo"]:
        out.append(f'<p class="demo">{e(DEMO_BANNER)}</p>')
    out += [f'<p class="path">{e(report["root"])}</p>',
            f'<div class="grade {e(report["grade"])}">{e(report["grade"])}</div>',
            "<h2>Categories</h2><table><tr><th>Category</th><th>Files</th><th>Size</th></tr>"]
    out += [f"<tr><td>{e(n)}</td><td>{s['count']}</td><td>{e(human_size(s['bytes']))}</td></tr>"
            for n, s in report["categories"].items()]
    out.append("</table>")
    largest = report["largest_weights"]
    if largest:
        out.append(f"<p>Largest weights file: <code>{e(largest['file'])}</code> "
                   f"({e(human_size(largest['bytes']))})</p>")
    out.append(f"<h2>Findings ({len(report['findings'])})</h2>")
    if not report["findings"]:
        out.append("<p>None.</p>")
    for item in report["findings"]:
        out.append(f'<div class="card {e(item["severity"])}"><span class="sev">{e(item["severity"])}'
                   f'</span><strong>{e(item["title"])}</strong><div>{e(item["detail"])}</div>'
                   f'<div class="muted">Fix: {e(item["remediation"])}</div></div>')
    if report["secret_hits"]:
        out.append("<h2>Secret pattern hits (values redacted)</h2>"
                   "<table><tr><th>File</th><th>Line</th><th>Type</th><th>Length</th></tr>")
        out += [f"<tr><td><code>{e(h['file'])}</code></td><td>{h['line']}</td>"
                f"<td>{e(h['type'])}</td><td>{h['length']}</td></tr>" for h in report["secret_hits"]]
        out.append("</table>")
    out.append(f'<p class="muted">Scanned: {e(scan_line(report["scan"]))}</p></body></html>')
    return "\n".join(out) + "\n"


# -------------------------------------------------------------------- demo

def build_demo_tree(root):
    """Write a small sample tree. Every "secret" is an obvious fake, assembled
    from pieces so that auditing this repository does not flag this file."""
    fake = "DEMO-FAKE-not-a-real-"
    files = {
        "DEMO_README.txt": b"DEMO DATA. Generated by audit.py --demo. Nothing here is real.\n",
        "models/demo-model.safetensors": b"\0" * 4096,
        "serving/serve.py": b"# DEMO serving stub\nprint('demo server')\n",
        "serving/config.yaml": ("# DEMO\n" + "api_key" + ": " + fake + "key\n").encode(),
        "data/demo-eval.jsonl": b'{"prompt": "demo question", "answer": "demo answer"}\n',
        ".env": ("# DEMO fake values\n"
                 + "AWS_ACCESS_KEY_ID" + "=" + "AKIA" + "DEMO000000000000\n"
                 + "DB_PASSWORD" + "=" + fake + "password\n").encode(),
        "keys/demo-deploy.pem": ("-----BEGIN " + "PRIVATE KEY-----\n" + fake
                                 + "key\n-----END " + "PRIVATE KEY-----\n").encode(),
    }
    for rel, content in files.items():
        full = os.path.join(root, *rel.split("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as handle:
            handle.write(content)
        os.chmod(full, 0o644)  # independent of umask, so the demo is repeatable


# --------------------------------------------------------------------- CLI

class Parser(argparse.ArgumentParser):
    def error(self, message):  # argparse exits 2, which here means "findings"
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def main(argv=None):
    parser = Parser(prog="audit.py", description=(
        "Audit a directory for blast radius: weights, code, data and credentials kept together."))
    parser.add_argument("path", nargs="?", help="directory to audit")
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    parser.add_argument("--html", metavar="OUT.html", help="also write a self-contained HTML report")
    parser.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "none"),
                        default="none", help="exit 2 if a finding is at or above this level "
                        "(low: anything above info)")
    parser.add_argument("--demo", action="store_true", help="audit a generated sample tree")
    args = parser.parse_args(argv)

    if args.demo == (args.path is not None):
        parser.error("give exactly one of PATH or --demo")
    if args.demo:
        with tempfile.TemporaryDirectory(prefix="model-asset-audit-DEMO-") as tmp:
            build_demo_tree(tmp)
            report = audit(tmp, demo=True)
    else:
        if not os.path.isdir(args.path):
            parser.error(f"not a directory: {printable(args.path)}")
        try:
            os.scandir(args.path).close()
        except OSError as error:
            parser.error(f"cannot read {printable(args.path)}: {error.strerror}")
        report = audit(args.path)

    print(json.dumps(report, indent=2) if args.json else render_text(report))
    if args.html:
        try:
            with open(args.html, "w", encoding="utf-8") as handle:
                handle.write(render_html(report))
        except OSError as error:
            print(f"audit.py: error: cannot write HTML: {error.strerror}", file=sys.stderr)
            return 1

    if args.fail_on != "none":
        # There are no "low" findings, so "low" behaves like "medium".
        threshold = RANK["medium" if args.fail_on == "low" else args.fail_on]
        if any(RANK[f["severity"]] >= threshold for f in report["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
