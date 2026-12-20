#!/usr/bin/env python3
"""Fast repository hygiene lint for rtsk (no compilation, under a second).

Usage:
    scripts/lint.py                 lint every tracked file
    scripts/lint.py FILE...         lint the given files
    scripts/lint.py --message FILE  lint a commit message

Checks:
    * English only: no Cyrillic text, while the marker file
      scripts/.english-only exists; string literals in tests are allowed (tests feed non-ASCII
      input on purpose): files under tests/ and #[cfg(test)] modules;
    * no secrets in the tree: keys (*.key), invites (*.invite), signed
      manifests (*.signed), the admin directory (rtsk-admin/);
    * commit messages, subject by branch:
        main branch `main`: `block N: ...` (squashed block) or `release
        <tag>: ...` (changelog for a tag);
        `block/N`: `block N.M: ...` (one task) or `<kind>: ...`;
        any other branch (worker worktrees): `block N.M: ...` or `<kind>: ...`.
"""
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
CYRILLIC = re.compile("[\u0400-\u052f\u1c80-\u1c8f\u2de0-\u2dff\ua640-\ua69f]")
RUST_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"')
SKIP = {"LICENSE", "CHANGELOG.md", "Cargo.lock"}
SECRET = re.compile(r"(^|/)[^/]+\.(key|invite|signed)$|(^|/)rtsk-admin/")
MAIN = "main"
KINDS = "plan|docs|test|fix|build|ci|refactor|deps|agents"
MAIN_SUBJECT = re.compile(r"^block \d+: \S|^release \S+: \S|^Merge ")
TASK_SUBJECT = re.compile(r"^block (\d+)\.\d+[a-z]?: \S|^(" + KINDS + r"): \S|^Revert ")


def git(*args):
    r = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None


def english_only():
    return (ROOT / "scripts" / ".english-only").exists()


def is_test_file(rel):
    return "/tests/" in "/" + rel or rel.endswith("_test.py")


def check_text(rel, text):
    problems = []
    if not english_only() or rel in SKIP:
        return problems
    test_file = is_test_file(rel)
    in_test_mod = False
    for n, line in enumerate(text.splitlines(), 1):
        if rel.endswith(".rs") and "#[cfg(test)]" in line:
            in_test_mod = True
        probe = line
        if rel.endswith(".rs") and (test_file or in_test_mod):
            probe = RUST_STRING.sub('""', line)
        elif test_file:
            probe = re.sub(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"", "''", line)
        if CYRILLIC.search(probe):
            problems.append(f"{rel}:{n}: non-English text")
    return problems


def check_file(path):
    p = Path(path).resolve()
    try:
        rel = str(p.relative_to(ROOT))
    except ValueError:
        return []
    if rel.startswith((".local/", "target/", "stand/runs/")) or rel == "CLAUDE.local.md":
        return []
    if SECRET.search(rel):
        return [f"{rel}: secret files must not be tracked"]
    if not p.is_file():
        return []
    try:
        text = p.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return []
    return check_text(rel, text)


def check_message(path):
    lines = [l for l in Path(path).read_text(encoding="utf-8").splitlines() if not l.startswith("#")]
    subject = lines[0] if lines else ""
    problems = []
    branch = git("symbolic-ref", "--short", "-q", "HEAD") or ""
    if branch == MAIN:
        if not MAIN_SUBJECT.search(subject):
            problems.append(f"commit on {MAIN}: subject must be `block N: ...` or `release <tag>: ...`")
    elif not TASK_SUBJECT.search(subject):
        problems.append(f"commit on {branch or 'detached HEAD'}: subject must be `block N.M: ...` or `<{KINDS}>: ...`")
    else:
        m = TASK_SUBJECT.search(subject)
        b = re.fullmatch(r"block/(\d+)", branch)
        if m.group(1) and b and m.group(1) != b.group(1):
            problems.append(f"task of block {m.group(1)} committed on {branch}")
    if english_only() and CYRILLIC.search("\n".join(lines)):
        problems.append("commit message must be in English")
    return problems


def main(argv):
    if argv[:1] == ["--message"]:
        problems = check_message(argv[1])
    else:
        files = argv or (git("ls-files") or "").splitlines()
        problems = [p for f in files for p in check_file(ROOT / f if not Path(f).is_absolute() else f)]
    for p in problems:
        print(f"lint: {p}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
