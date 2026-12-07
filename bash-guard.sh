#!/usr/bin/env bash
# PreToolUse(Bash): prod / shared-history gate + Bash-write parity with the Edit/Write guards (bash_guard.py).
# Fast path: Python only runs when the raw input mentions a trigger word, so ordinary commands cost ~10 ms.
# The built-in words are on the `case` line below (bash_guard.py reads them from here for `explain` and `replay`);
# bash-guard.json adds every name it holds (profiles, contexts, hosts, workspaces) and the programs its sections cover.
in=$(cat)
acct="${BASH_GUARD_PROD_ACCOUNT:-111111111111}"
shopt -s nocasematch  # `--stage PROD` must reach the guard like `--stage prod`
hit=0
case "$in" in
  *"$acct"*|*prod*|*release*|*workflow*|*merge*|*push*|*rerun*|*commit*|*.env*|*stacks-map*|*key.properties*|*.pem*|*.p12*|*.keystore*|*.jks*|*certs/*|*lock*) hit=1 ;;
esac
if [ "$hit" = 0 ]; then
  for f in "$HOME/.claude/bash-guard.json" ${CLAUDE_PROJECT_DIR:+"$CLAUDE_PROJECT_DIR/.claude/bash-guard.json"} \
           ${BASH_GUARD_CONFIG:+"$BASH_GUARD_CONFIG"}; do
    [ -f "$f" ] || continue
    # a file jq can't read goes to Python, which reports it (and asks)
    words=$(jq -r '[.. | strings]
        + (if .kubernetes then ["kubectl", "helm", "oc "] else [] end)
        + (if .terraform then ["terraform", "tofu", "terragrunt"] else [] end)
        + (if .databases then ["psql", "mysql", "mariadb", "mongosh", "mongo"] else [] end)
        + ((.deploy_commands // []) | map(split(" ")[0])) | .[]' "$f" 2>/dev/null) || { hit=1; break; }
    while IFS= read -r w; do
      if [ -n "$w" ]; then
        case "$in" in *"$w"*) hit=1; break ;; esac
      fi
    done <<< "$words"
    [ "$hit" = 1 ] && break
  done
fi
[ "$hit" = 1 ] || exit 0
dir=$(cd "$(dirname "$0")" && pwd)
if out=$(printf '%s' "$in" | python3 "$dir/bash_guard.py" 2>&1); then
  printf '%s' "$out"
else
  # Fail closed for candidate commands only: a crashed guard asks instead of silently allowing.
  jq -n --arg r "bash-guard crashed — confirm this command yourself. $(printf '%s' "$out" | tail -1)" \
    '{hookSpecificOutput: {hookEventName: "PreToolUse", permissionDecision: "ask", permissionDecisionReason: $r}}'
fi
exit 0
