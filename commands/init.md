---
description: Draft prod-guard.json from your AWS profiles, kube contexts, gcloud configs and this project
argument-hint: [--user]
allowed-tools: Bash(python3:*)
---

!`python3 "${CLAUDE_PLUGIN_ROOT}/prod_guard.py" init --dir "${CLAUDE_PROJECT_DIR:-.}" $ARGUMENTS`

Show the user the proposal above and walk through it briefly: what each entry will make prod-guard ask about, and anything that looks like a wrong guess (a name that says prod but isn't) or a likely gap (a prod account, cluster or database it couldn't name). Ask whether to write it. Only if they say yes, run the same command again with `--write` added, then suggest `/prod-guard:doctor`.
