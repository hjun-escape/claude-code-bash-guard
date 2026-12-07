---
description: Show the PROD facts prod-guard loaded and what it detects here
allowed-tools: Bash(python3:*)
---

!`python3 "${CLAUDE_PLUGIN_ROOT}/prod_guard.py" doctor`

Show the user the output above as it is, then point out anything marked MISSING, CONFIG ERROR or WARNING and how to fix it (the config file is `.claude/prod-guard.json` in the project or `~/.claude/prod-guard.json`).
