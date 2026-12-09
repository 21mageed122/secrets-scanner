"""Offline secret-pattern audit of tracked files and Git history."""
import argparse
import html
import json
import re
import subprocess
from pathlib import Path

RULES = {
    "GitHub classic token format": re.compile(rb"\bghp_[A-Za-z0-9]{36}\b"),
    "Private key header": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    "AWS access key ID format": re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
}
MAX_BYTES = 2_000_000


def audit(root, history):
    def git(*args):
        return subprocess.check_output(["git", "-C", root, *args])

    cache = {}
    findings, skipped = [], []
    if history:
        commits = git("rev-list", "--all").decode().splitlines()
    else:
        commits = ["working-tree"]
    for rev in commits:
        paths = git("ls-files", "-z") if not history else git("ls-tree", "-rz", rev)
        for entry in paths.split(b"\0"):
            if not entry:
                continue
            if history:
                header, raw_path = entry.split(b"\t", 1)
                mode, kind, blob = header.decode().split()
                if kind != "blob" or mode == "120000":
                    continue
                path = raw_path.decode("utf-8", "replace")
                if blob not in cache:
                    size = int(git("cat-file", "-s", blob))
                    cache[blob] = matches(git("cat-file", "blob", blob)) if size <= MAX_BYTES else None
                result = cache[blob]
            else:
                path = entry.decode("utf-8", "replace")
                file = root / path
                if not file.is_file() or file.is_symlink() or not file.resolve().is_relative_to(root):
                    continue
                result = matches(file.read_bytes()) if file.stat().st_size <= MAX_BYTES else None
            if result is None:
                skipped.append(dict(path=path, revision=rev))
                continue
            for line, rule in result:
                findings.append(dict(path=path, revision=rev, line=line, rule=rule))
    return dict(revisions=len(commits), findings=findings, skipped=skipped)


def matches(data):
    if b"\0" in data:
        return None
    return [(i, name) for i, line in enumerate(data.splitlines(), 1)
            for name, pattern in RULES.items() if pattern.search(line)]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path, help="Repository root")
    parser.add_argument("--history", action="store_true")
    args = parser.parse_args()
    root = args.repo.resolve()
    top = subprocess.check_output(["git", "-C", root, "rev-parse", "--show-toplevel"], text=True).strip()
    if root != Path(top).resolve():
        parser.error("Supply the repository root directory")
    print(json.dumps(audit(root, args.history), indent=2))
