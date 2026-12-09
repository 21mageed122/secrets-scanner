# Secrets Scanner

Offline Python tool for source-code security reviews. Scan tracked files and Git history for exposed credential patterns, with redacted findings pinpointing the file, line and revision.

![Synthetic Git history audit](history-audit.svg)

## Why scan history during a penetration test?

A reviewer can inspect a clean checkout while an earlier commit still contains a credential. This tool compares the current tracked files with snapshots reachable through local Git references. Findings identify where to investigate without printing the matched credential or surrounding code.

**Project origin:** [Secrets Scanner, Intermediate catalog](https://github.com/CarterPerez-dev/Cybersecurity-Projects#intermediate-projects). This implementation focuses on deterministic patterns, historical evidence and redaction.

## Run

Requires Git on PATH and Python 3.11+. Run from this project's directory. Replace the final path with the root of the repository under review.

```powershell
python scan.py D:/repos/example
python scan.py D:/repos/example --history
python scan.py D:/repos/example --history > findings.json
python -m unittest -v
```

The default mode reads current contents of tracked regular files, including unstaged edits. History mode walks every commit reachable from local refs. It reuses results for identical Git blobs. No network connection or provider credentials are required.

## What the results mean

| Rule | Evidence | Review action |
|---|---|---|
| GitHub classic token format | A string matches the classic token prefix and length | Confirm ownership through the repository maintainer |
| Private key header | A supported PEM/OpenSSH header appears | Check whether the file contains real key material or documentation |
| AWS access key ID format | A long-term or temporary ID pattern appears | Identify the owning account and review handling of the associated credential |

Each finding contains a rule, path, line number and revision. The same line can appear in several historical snapshots. A match identifies a format; the scanner never authenticates with it. For a confirmed exposure, coordinate revocation or rotation with the owner.

## Reproduce the illustrated case

Run the unit test. It creates a temporary repository, commits a fabricated GitHub-shaped value in config.env, removes it in a second commit, then exercises both scanning modes. The test verifies zero current findings, one historical finding on line 1, two revisions scanned and no matched value in the result.

## Scope and limitations

Text blobs above 2 MB and binary blobs containing NUL bytes appear under skipped. Symlinks and submodules are outside the scan. Untracked files, dangling commits and remote branches absent locally are outside coverage. Three explicit patterns keep the results explainable. Custom tokens, encoded credentials and unsupported formats require additional rules. Review reports before sharing because file paths and commit IDs are included.
