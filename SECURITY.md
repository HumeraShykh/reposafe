# Security policy

## What RepoSafe is

RepoSafe is a read-only static checker. It is designed to inspect an unfamiliar tree without running that tree's code.

## Safety promise

RepoSafe must never execute, import, build, or install code from the scan target. If you find a path where it does, treat that as a security bug.

The only subprocess RepoSafe starts is an optional `git clone` when the target is a URL. That clone disables Git hooks with `core.hooksPath=/dev/null`.

## Reporting a vulnerability

Please open a private report through GitHub Security Advisories on this repository, or email the maintainer if that channel is unavailable.

Include:

- A description of the issue
- Steps to reproduce
- Whether the scanner ran target code, followed a symlink outside the target, or made an unexpected network call

Please do not attach live malware. A minimal inert reproducer is enough.

## Scope notes

RepoSafe can miss threats. A clean report is not a guarantee. Do not run untrusted code on a machine that holds production credentials, wallets, or browser sessions.
