# model-asset-audit

One employee credential is compromised. What else is in the room?

A model testing or serving folder tends to collect things: weights, the serving
script, an eval dataset, a `.env` with a cloud key, a deploy key someone copied
over "for a minute". Whoever gets into that folder gets all of it. This tool
inventories a directory, shows what sits together, and flags the dangerous
combinations. It reads local files only and never prints or stores a secret value.

## Install

Needs Python 3 (standard library only). `git` is optional and enables the git checks.

```sh
git clone https://github.com/NafiGit/model-asset-audit model-asset-audit
cd model-asset-audit
```

## What the report looks like

Demo tree with labelled demo data and fake credentials, grade F:

![Audit report for the demo tree showing grade F and critical co-location findings](docs/demo-report.png)

A clean code-only tree, grade A:

![Audit report for a clean code-only tree showing grade A and no findings](docs/clean-report.png)

## Usage

```sh
python3 audit.py --demo                        # try it on a generated sample tree
python3 audit.py /srv/models                   # text report
python3 audit.py /srv/models --json            # machine-readable
python3 audit.py /srv/models --html report.html  # self-contained dark HTML report
python3 audit.py /srv/models --fail-on critical  # for CI or cron
```

`--fail-on` accepts `critical`, `high`, `medium`, `low` or `none` (default).
No check currently emits `low`, so `low` behaves like `medium`.

| Exit code | Meaning |
|-----------|---------|
| 0 | audit ran |
| 1 | usage or path error, or the HTML report could not be written |
| 2 | a finding at or above `--fail-on` exists |

## What it checks

**Inventory.** Count and size per category, plus the largest weights file.

| Category | Matched by |
|----------|------------|
| weights | `.safetensors .gguf .bin .pt .pth .ckpt .onnx .npz` |
| code | `.py .js .ts .sh .yaml .yml .toml`, `Dockerfile` |
| data | `.parquet .jsonl .csv .arrow` |
| credentials | `.env`, `.env.*`, `*.env`, `*.pem`, `*.key`, `id_rsa*`, `credentials*.json`, `*.p12` |

`.pub` files and names ending `.example`, `.sample`, `.template` or `.dist` are
not treated as credential files by name (their contents are still scanned).

**Content scan.** Text files under 1 MB are searched for private key headers,
AWS access key ids, Hugging Face and GitHub tokens, and non-placeholder
assignments to `api_key` / `secret` / `token` / `password` names. A hit reports
file, line, pattern type and length only. In `.py .js .ts .md .ipynb` files the
value must be quoted, so `token = get_token()` is not flagged.

A "credential file" below means one matched by name **or** containing a hit.

| Finding | Severity |
|---------|----------|
| Private key material (key header, or `*.key`, `*.p12`, `id_rsa*`) | critical |
| Weights and credentials in the same tree | critical |
| Weights, data and credentials together | critical |
| Credential file tracked by git | critical |
| Credentials present | high |
| Credential file world-readable (POSIX) | high |
| `.env` not covered by a `.gitignore` in its repo | medium |
| Git checks could not run | medium |
| Some files or directories unreadable | medium |
| No weights, code or data found | info |

Git checks use the repository containing `PATH` and any repositories nested
under it.

## Risk grade

The first matching row wins.

| Grade | Meaning |
|-------|---------|
| F | weights share a tree with credentials |
| D | any other critical finding |
| C | worst finding is high |
| B | worst finding is medium |
| A | nothing above info |

A grade is a triage label for what was scanned, not a certification.

## Limits

- **A pattern scan is not proof.** Expect both misses and false positives. Secrets
  that are encoded, split, passed as command-line arguments, written as
  `ENV NAME value`, used as a fallback default, or in an unrecognised format are
  missed. Example strings and private key headers quoted in code are flagged.
- Credentials are **not verified live**; an expired key looks like a valid one.
- **Git history is not scanned.** A secret deleted from the working tree can still
  be in an old commit.
- Files of 1 MB or more, and binary files, are not content-scanned.
- Symlinks are not followed. `.git`, `__pycache__`, `node_modules` and virtual
  environments (`venv`, `.venv`, or any directory with `pyvenv.cfg`) are skipped.
  The report counts what was skipped.
- "World-readable" looks at the file's mode bits only, not parent directory
  permissions or ACLs.
- Co-location means "under the same `PATH`". It does not model IAM, mounts or
  network reach, so choose `PATH` to match what one account can actually read.
- Reports list file names and locations of secrets. Treat them as sensitive.

## Tests

```sh
python3 -m unittest -v
```

## License

MIT, see [LICENSE](LICENSE).
