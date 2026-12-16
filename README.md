# LUXT Intelligence Core

A public registry of developer tools for creative and engineering teams that work with AI agents, plus the scanner we run on a repository before we read further.

Every entry records the licence, the exact commit we looked at and how deep the look was. Nothing from the listed projects is copied into this repository.

## What is here

| Path | What it is |
|---|---|
| `registry/registry.json` | The registry, for scripts |
| `registry/REGISTRY.md` | The same list, for people |
| `tools/scan_repo.py` | Read-only scanner: install scripts, hooks, network domains, credential reads, hidden instructions |
| `docs/VETTING.md` | How a tool moves from found to cleared |
| `tests/` | Tests for the scanner and the registry |

## Scan a repository

Needs Python 3.9 or later and nothing else.

```bash
git clone --depth 1 https://github.com/OWNER/REPO quarantine/REPO
python3 -I tools/scan_repo.py quarantine/REPO
```

The scanner never runs the code it reads. It finds things to look at; a clean result is not proof that a project is safe.

## Run the tests

```bash
python3 -m unittest discover -s tests
```

## Status

Version 0.1.0. Registry statuses are our own working notes on a given date. They are not endorsements, security certifications or legal advice. If we have something wrong about your project, please open an issue.

Original work in this repository is under the MIT licence. Listed projects keep their own licences. Names and trademarks belong to their owners, and the LUXT name and logo are not covered by the MIT licence.
