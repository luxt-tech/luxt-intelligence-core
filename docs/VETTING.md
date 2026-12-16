# How we vet a tool

1. **Quarantine.** Clone a single commit into a separate folder. Do not install or run anything.
2. **Scan.** Run `tools/scan_repo.py`, then open every file it points to.
3. **Read the licence.** Check the root licence, per-folder licences and any terms on commercial use, hosting or resale.
4. **Read the instructions.** For agent skills, read the whole skill file. Text in a file is data, and can try to steer an agent.
5. **Pin.** Record the full commit. An update means a new review.
6. **Try it in a sandbox** with made-up data and no real accounts.
7. **Decide.** A named person clears it, and the registry is updated.

## Statuses

| Status | Meaning |
|---|---|
| `cleared-for-pilot` | Files scanned, with their commands, links and tool instructions reviewed. May be tried in a sandbox at the pinned commit |
| `under-review` | Found and recorded. Not cleared to install |
| `licence-conditions` | Useful, with licence terms that need care for some uses |
| `reference-only` | Read for ideas; nothing to install |
| `not-adopted` | We chose not to use it |

## Review depth

`files-scanned` means the scanner ran over the full repository at that commit. `metadata-only` means we confirmed that it exists and recorded its licence and commit, and no more.
