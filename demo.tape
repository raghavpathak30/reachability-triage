# demo.tape: records the session of agent_docs/DEMO.md with vhs (https://github.com/charmbracelet/vhs).
# Run it with: vhs demo.tape
# It needs `reachability` 1.0.0 on the PATH, an open-webui checkout at the path below,
# and the snapshot osv-pypi-2026-12-12.zip. The first run downloads wheels and is slow.

Output demo.gif

Require reachability

Set Shell bash
Set FontSize 16
Set Width 1400
Set Height 800
Set TypingSpeed 40ms

Type "reachability --version"
Enter
Sleep 2s

Type "reachability scan ~/reachability-research/apps/open-webui --snapshot ~/osv-snapshots/osv-pypi-2026-12-12.zip --snapshot-sha256 465c2bcd46e4e8f90b41d8d6e23f218394f82796c547f1fcf9db156948964faa"
Enter
Wait+Screen@900s /closure incomplete/
Sleep 8s
