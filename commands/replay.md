---
description: What bash-guard would have done on your recent Claude Code sessions
argument-hint: [--days N] [--mode auto|default|bypassPermissions]
allowed-tools: Bash(python3:*)
---

!`python3 "${CLAUDE_PLUGIN_ROOT}/bash_guard.py" replay $ARGUMENTS`

Summarize the replay above for the user: how many commands it saw, how many would have prompted or been blocked, and the top reasons. Point out any reason that looks like a false alarm and the config change (`.claude/bash-guard.json`) or rewrite that would avoid it. The example commands are redacted; don't try to recover anything they hide.
