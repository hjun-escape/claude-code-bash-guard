---
description: Show the PROD facts bash-guard loaded and what it detects here
allowed-tools: Bash(python3:*)
---

!`python3 "${CLAUDE_PLUGIN_ROOT}/bash_guard.py" doctor`

Show the user the output above as it is, then point out anything marked MISSING, CONFIG ERROR or WARNING and how to fix it (the config file is `.claude/bash-guard.json` in the project or `~/.claude/bash-guard.json`).
