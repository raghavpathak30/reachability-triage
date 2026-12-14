# reachability-triage

`reachability` is a command-line tool for Python apps. It reads the app's pinned dependencies, matches them against a local snapshot of OSV advisories, and checks whether the app's code can reach the function that the advisory's fix changed. It is a triage aid. It never says that code is "not reachable", and it proves nothing about code it cannot see.

## Install

```
pipx install reachability-triage
uv tool install reachability-triage
```

The PyPI package starts with v1.0.0. It needs Python 3.11 or later.

## Quickstart

```
reachability db update
reachability scan <app dir>
```

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.
