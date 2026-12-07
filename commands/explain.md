---
description: What prod-guard decides for one command, and why
argument-hint: <command>
allowed-tools: Bash(python3:*)
---

Run this with the Bash tool, passing the user's command as one quoted argument after `--`:

`python3 "${CLAUDE_PLUGIN_ROOT}/prod_guard.py" explain --mode auto -- '<the command>'`

The command to explain: $ARGUMENTS

Show the user the output as it is (exit status 0 means no decision, 1 a prompt, 2 a block). Don't run the command itself.
