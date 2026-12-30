# Contributing

Thanks for helping improve RepoSafe.

## Ground rules

- Keep the scanner read-only. Do not add features that execute, import, build, or install target code.
- Keep runtime dependencies to the Python standard library.
- New rules need an id, severity, title, plain-English explanation, fix advice, and a unit test.
- Example fixtures must stay inert. Use `example.invalid`, comments, and clearly labeled demo files. Do not add working malware or real exfiltration URLs.

## Setup

```bash
python3 -m pip install .
python3 -m unittest discover -s tests -v
```

## Pull requests

1. Add or update tests for the change.
2. Run the unittest suite on your machine.
3. If you change example output, update the README snippets from a real scan.
4. Keep GitHub Actions pinned to full commit SHAs.

## Rule changes

If you add a rule, update the README rule table and the catalog in `src/reposafe/catalog.py`.
