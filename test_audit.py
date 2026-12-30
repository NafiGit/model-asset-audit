"""Tests. Fake secrets are assembled from pieces so this repo audits clean."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest

import audit

SECRET = "Zq9-" + "unit-test-value-7731"
AWS_ID = "AKIA" + "ABCDEFGHIJKLMNOP"
HF = "hf_" + "a1B2" * 9
KEY_HEADER = "-----BEGIN " + "RSA PRIVATE KEY-----"


def assign(key, value, sep="="):
    return key + sep + value


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = os.path.join(tmp.name, "tree")
        self.out = tmp.name
        os.mkdir(self.root)

    def write(self, rel, content="x\n", mode=0o600):
        full = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(full, mode)
        return full

    def run_cli(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                code = audit.main(list(args))
            except SystemExit as exit_:
                code = exit_.code
        return code, stdout.getvalue(), stderr.getvalue()

    def ids(self):
        return {f["id"] for f in audit.audit(self.root)["findings"]}


class ClassificationTests(Base):
    def test_classify(self):
        cases = {"m.safetensors": "weights", "m.GGUF": "weights", "w.npz": "weights",
                 "a.py": "code", "Dockerfile": "code", "c.toml": "code",
                 "d.parquet": "data", "d.jsonl": "data", ".env": "credentials",
                 "prod.env": "credentials", "id_rsa": "credentials", "server.key": "credentials",
                 "credentials-prod.json": "credentials", "id_rsa.pub": "other",
                 ".env.example": "other", "notes.md": "other"}
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(audit.classify(name), expected)

    def test_inventory_and_skipped_directories(self):
        self.write("big.pt", "w" * 500)
        self.write("small.bin", "w")
        for skipped in (".git", "__pycache__", "node_modules", "venv"):
            self.write(f"{skipped}/x.py")
        self.write("myenv/pyvenv.cfg")
        self.write("myenv/x.py")
        report = audit.audit(self.root)
        self.assertEqual(report["categories"]["weights"], {"count": 2, "bytes": 501})
        self.assertEqual(report["categories"]["code"]["count"], 0)
        self.assertEqual(report["largest_weights"], {"file": "big.pt", "bytes": 500})

    def test_large_and_binary_files_not_content_scanned(self):
        line = assign("password", SECRET) + "\n"
        self.write("huge.txt", line + "a" * audit.MAX_SCAN_BYTES)
        self.write("blob.dat", "\0" + line)
        report = audit.audit(self.root)
        self.assertEqual(report["secret_hits"], [])
        self.assertEqual(report["scan"]["skipped_large"], 1)


class PatternTests(unittest.TestCase):
    def test_detects(self):
        cases = [
            ("a.env", assign("API_KEY", SECRET)),
            ("a.env", assign("AWS_SECRET_ACCESS_KEY", SECRET)),
            ("a.py", assign("client_secret", f'"{SECRET}"', " = ")),
            ("a.py", assign("password: str", f'"{SECRET}"', " = ")),
            ("a.json", assign('"auth_token"', f'"{SECRET}"', ": ")),
            ("a.yaml", assign("db_password", SECRET, ": ")),
            ("a.ipynb", assign('"api_key', f'\\"{SECRET}\\"",', " = ")),
            ("a.py", f'login("{HF}")'),
            ("a.sh", f"echo {AWS_ID}"),
            ("a.txt", KEY_HEADER),
        ]
        for name, line in cases:
            with self.subTest(line=line[:20]):
                self.assertEqual(len(audit.scan_text(line, name)), 1)

    def test_ignores_placeholders_and_lookalikes(self):
        cases = [
            ("a.env", assign("API_KEY", "changeme")),
            ("a.env", assign("API_KEY", "your-api-key-here")),
            ("a.env", assign("API_KEY", "${API_KEY}")),
            ("a.yaml", assign("token", "<your token>", ": ")),
            ("a.py", assign("token", 'os.environ["TOKEN"]', " = ")),
            ("a.py", assign("api_key", "load_key()", " = ")),
            ("a.yaml", assign("max_tokens", "4096000", ": ")),
            ("a.py", assign("tokenizer", '"meta-llama/demo"', " = ")),
            ("a.json", assign('"eos_token"', '"</s>_long"', ": ")),
            ("a.yaml", assign("password_file", "/srv/pw-file", ": ")),
        ]
        for name, line in cases:
            with self.subTest(line=line):
                self.assertEqual(audit.scan_text(line, name), [])


class RedactionTests(Base):
    def test_secret_never_appears_in_any_output(self):
        self.write(".env", "\n".join([assign("API_KEY", SECRET), assign("ID", AWS_ID)]))
        self.write("run.py", f'login("{HF}")\n{KEY_HEADER}\n')
        self.write("model.pt")
        page = os.path.join(self.out, "r.html")
        _, text, _ = self.run_cli(self.root, "--html", page)
        _, as_json, _ = self.run_cli(self.root, "--json")
        with open(page, encoding="utf-8") as handle:
            markup = handle.read()
        for output in (text, as_json, markup):
            for secret in (SECRET, AWS_ID, HF):
                self.assertNotIn(secret, output)
        self.assertIn(f"redacted, {len(SECRET)} chars", text)
        hit = json.loads(as_json)["secret_hits"][0]
        self.assertEqual(set(hit), {"file", "line", "type", "length"})


class FindingTests(Base):
    def test_colocation_and_grade(self):
        self.write("models/m.safetensors")
        self.write("serve.py")
        self.assertEqual(audit.audit(self.root)["grade"], "A")
        self.write(".env", assign("TOKEN", SECRET))
        self.assertIn("colocation-weights-credentials", self.ids())
        self.assertNotIn("colocation-weights-data-credentials", self.ids())
        self.write("d.csv", "a,b\n")
        self.assertIn("colocation-weights-data-credentials", self.ids())
        self.assertEqual(audit.audit(self.root)["grade"], "F")

    def test_credentials_without_weights_and_private_keys(self):
        self.write(".env", assign("TOKEN", SECRET))
        self.assertEqual(audit.audit(self.root)["grade"], "C")
        self.write("cert.pem", "-----BEGIN CERTIFICATE-----\n")
        self.assertNotIn("private-key", self.ids())
        self.write("server.key")
        self.assertIn("private-key", self.ids())
        self.assertEqual(audit.audit(self.root)["grade"], "D")

    def test_empty_tree_is_info_only(self):
        report = audit.audit(self.root)
        self.assertEqual([f["id"] for f in report["findings"]], ["no-assets"])
        self.assertEqual(report["grade"], "A")

    @unittest.skipUnless(os.name == "posix", "POSIX modes only")
    def test_world_readable(self):
        path = self.write(".env", mode=0o600)
        self.assertNotIn("world-readable", self.ids())
        os.chmod(path, 0o644)
        self.assertIn("world-readable", self.ids())

    @unittest.skipUnless(os.name == "posix" and os.geteuid() != 0, "needs non-root POSIX")
    def test_unreadable_directory_is_reported(self):
        locked = os.path.dirname(self.write("locked/a.py"))
        os.chmod(locked, 0)
        self.addCleanup(os.chmod, locked, 0o700)
        self.assertIn("scan-incomplete", self.ids())


@unittest.skipUnless(shutil.which("git"), "git not available")
class GitTests(Base):
    def git(self, *args, cwd=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        subprocess.run(["git", "-C", cwd or self.root, *args], check=True,
                       capture_output=True, env=env)

    def test_tracked_credential_and_unignored_env(self):
        self.git("init", "-q")
        self.write(".env", assign("TOKEN", SECRET))
        self.assertIn("env-not-ignored", self.ids())
        self.assertNotIn("git-tracked", self.ids())
        self.git("add", ".env")
        self.assertIn("git-tracked", self.ids())

    def test_ignored_env_is_clean(self):
        self.git("init", "-q")
        self.write(".gitignore", ".env\n")
        self.write(".env", assign("TOKEN", SECRET))
        self.assertFalse({"git-tracked", "env-not-ignored"} & self.ids())

    def test_subdirectory_of_repo_and_nested_repo(self):
        self.write("sub/credentials.json", "{}")
        self.write("vendor/app/.env", assign("TOKEN", SECRET))
        self.git("init", "-q")
        self.git("add", "sub")
        nested = os.path.join(self.root, "vendor", "app")
        self.git("init", "-q", cwd=nested)
        self.git("add", ".env", cwd=nested)
        tracked = next(f for f in audit.audit(self.root)["findings"] if f["id"] == "git-tracked")
        self.assertEqual(sorted(tracked["files"]),
                         [os.path.join("sub", "credentials.json"),
                          os.path.join("vendor", "app", ".env")])
        # auditing a subdirectory still sees the enclosing repo
        inner = audit.audit(os.path.join(self.root, "sub"))
        self.assertIn("git-tracked", {f["id"] for f in inner["findings"]})


class OutputTests(Base):
    def test_json_structure(self):
        self.write("m.onnx")
        code, out, _ = self.run_cli(self.root, "--json")
        report = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(set(report), {"tool", "version", "demo", "root", "grade", "summary",
                                       "categories", "largest_weights", "secret_hits",
                                       "findings", "scan"})
        self.assertEqual(set(report["categories"]), set(audit.CATEGORIES))
        self.assertFalse(report["demo"])

    @unittest.skipIf(os.name == "nt", "filename not legal on Windows")
    def test_html_escapes_paths(self):
        self.write('<img src=x onerror=alert(1)>&".key')
        self.write("<b>.pt")
        markup = audit.render_html(audit.audit(self.root))
        self.assertNotIn("<img", markup)
        self.assertNotIn("<b>", markup)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;&amp;&quot;.key", markup)

    @unittest.skipIf(os.name == "nt", "filename not legal on Windows")
    def test_control_characters_in_paths_are_neutralised(self):
        self.write("a\x1b[2J.pt")
        _, out, _ = self.run_cli(self.root)
        self.assertNotIn("\x1b", out)

    def test_exit_codes(self):
        self.write(".env", assign("TOKEN", SECRET))  # worst finding: high
        for level, expected in (("none", 0), ("critical", 0), ("high", 2),
                                ("medium", 2), ("low", 2)):
            with self.subTest(level=level):
                self.assertEqual(self.run_cli(self.root, "--fail-on", level)[0], expected)
        self.assertEqual(self.run_cli(os.path.join(self.root, "missing"))[0], 1)
        self.assertEqual(self.run_cli(self.root, "--fail-on", "bogus")[0], 1)
        self.assertEqual(self.run_cli()[0], 1)
        self.assertEqual(self.run_cli(self.root, "--demo")[0], 1)

    def test_demo_is_labelled(self):
        page = os.path.join(self.out, "demo.html")
        code, out, _ = self.run_cli("--demo", "--html", page)
        self.assertEqual(code, 0)
        self.assertIn("DEMO DATA", out)
        self.assertIn("Grade: F", out)
        with open(page, encoding="utf-8") as handle:
            self.assertIn("DEMO DATA", handle.read())


if __name__ == "__main__":
    unittest.main()
