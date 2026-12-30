# RepoSafe examples

These folders are **harmless demos**. They exist so you can see how RepoSafe reports a clean project, a fake take-home test, and a malicious-looking agent skill.

- `clean/` should scan as **SAFE**.
- `fake-take-home/` contains inert, clearly commented fake indicators. It should scan as **DO NOT RUN**.
- `malicious-skill/` is an agent skill folder with hostile-looking instructions. Scan it with `--skills`.

None of these examples contain working malware. Remote hosts use `example.invalid`, which is reserved and does not resolve. Do not treat the fake indicators as real attack tooling.
