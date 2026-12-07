# bash-guard for Claude Code

[![tests](https://github.com/hjun-escape/claude-code-bash-guard/actions/workflows/test.yml/badge.svg)](https://github.com/hjun-escape/claude-code-bash-guard/actions/workflows/test.yml)

**Let your agent read production. Ask before it changes it.**

A `PreToolUse` hook for [Claude Code](https://code.claude.com/docs) that parses every Bash command an agent runs and asks you before it changes production or rewrites shared history: AWS writes, `kubectl delete`, `terraform apply`, `DELETE FROM`, deploys, releases, force pushes. Reads pass, so the agent can still investigate prod freely.

```
$ python3 bash_guard.py explain -- kubectl delete pod web-1 --context prod-eks
decision: ASK (you get a prompt)
  - `kubectl delete` against the PROD context prod-eks

$ python3 bash_guard.py explain -- kubectl logs web-1 --context prod-eks
decision: none. Nothing PROD or shared-history the guard knows of; Claude Code decides (its classifier).
```

I built it for the AWS backend I run as a solo engineer, where Claude Code agents do most of the hands-on work.

## Why not just…

| | Knows *your* prod | Reads prod freely | Sees through `bash -c`, `$(…)`, wrappers, functions | Works with permissions bypassed |
|---|---|---|---|---|
| Permission deny rules (`Bash(aws * --profile prod*)`) | by pattern | no: all or nothing | no | yes |
| Auto mode's classifier | no | yes | yes (it's a model) | no |
| Keyword hooks (`rm -rf`, `DROP TABLE`, `--force`) | no | no | no | yes |
| **bash-guard** | **yes (config)** | **yes** | **yes (parses the shell)** | **yes** |

It's meant to sit next to auto mode, not replace it: the guard decides the facts only you know (which account, cluster, workspace or database is prod, that a release ships), and leaves what it can't read to the classifier. See [With auto mode](#with-auto-mode).

## Quick start

1. Install the plugin (Claude Code 2.1.275 or later):

   ```
   /plugin install bash-guard --marketplace hjun-escape/claude-code-bash-guard
   ```

   On older versions: `/plugin marketplace add hjun-escape/claude-code-bash-guard`, then `/plugin install bash-guard@bash-guard`.

2. Tell it what prod is, in `.claude/bash-guard.json` (per project) or `~/.claude/bash-guard.json` (everywhere). Every section is optional; [bash-guard.example.json](bash-guard.example.json) has them all:

   ```json
   {
     "aws": { "prod_accounts": ["123456789012"], "prod_profiles": ["acme-prod"] },
     "kubernetes": { "prod_contexts": ["prod-eks"] },
     "terraform": { "prod_workspaces": ["prod"], "prod_dirs": ["infra/prod"] },
     "databases": { "prod_hosts": ["db.prod.acme.internal"], "prod_url_vars": ["PROD_DATABASE_URL"] },
     "deploy_commands": ["vercel --prod", "fly deploy"],
     "protected_repos": ["web_app"]
   }
   ```

3. Check it, and see what it would have done on your last two weeks of sessions before it ever stops anything:

   ```
   /bash-guard:doctor
   /bash-guard:replay --days 14
   ```

Want to watch it for a while first? Set `BASH_GUARD_LOG_ONLY=1`: it never asks or blocks, and logs what it would have done to `~/.claude/bash-guard.log`.

## What it decides

| Decision | When |
|---|---|
| **ask** | **AWS:** a non-read call (`delete-item`, `put-parameter`, `lambda invoke`, an `s3 cp` upload…) or code that writes, under a PROD account or profile. **Kubernetes:** anything but reads (`get`, `describe`, `logs`, `rollout status`…) against a PROD context, or under PROD AWS credentials (EKS). **Terraform/OpenTofu:** `apply`, `destroy`, `import`, `state rm`… in a PROD workspace or directory. **Databases:** `psql`/`mysql`/`mongosh` on a PROD host unless the statements are visible and only read. **Deploys:** your `deploy_commands`, prod `sls deploy`, prod deploy scripts. **Shared history:** `gh release create`, prod workflow runs, a `gh pr merge` whose checks aren't all green or whose base ships to users, pushes to a protected repo's `main`, force or delete pushes (a `--force-with-lease` to a feature branch passes), `--no-verify` |
| **block** | A Bash write to a secrets or credential file (`.env.local`, `.pem`, `.jks`, `key.properties`, `certs/`) or a lock file, so Edit/Write protection can't be routed around with `sed -i`, `>` or `tee` |
| **left to Claude Code** | A command it can't read (a program named by a variable or `$(…)`, a line it can't parse), when the permission mode has its own check |
| **allow** | Everything else, including every read of prod |

A value the guard can't read (`--profile $P`, `--context $CTX`, `TF_WORKSPACE=$W`) may be prod: reads still pass, writes ask.

## With auto mode

When it can't read a command, the guard stays silent if `permission_mode` is `auto`, `default`, `acceptEdits` or `plan`, and Claude Code's own check handles it; in auto mode that's a classifier model, which sees through variables and parse tricks a static parser can't. Blocking those commands instead used to cost an agent a retry each (about 50 a day across my agents) for no safety gain.

With permissions bypassed, in `dontAsk`, or with no mode, nothing else checks, so the guard blocks a command it can't read with a rewrite hint (when the agent wrote it) or asks (when it's in a script already on disk). In every mode, an unreadable program under PROD credentials asks, and so does a line it couldn't parse that names a PROD or shared-history action.

## Commands

| Slash command | Command line | What it does |
|---|---|---|
| `/bash-guard:explain <command>` | `python3 bash_guard.py explain [--mode M] -- <command>` | What the guard decides for one command, and why. Exit status 0 none, 1 ask, 2 block |
| `/bash-guard:replay [--days N]` | `python3 bash_guard.py replay [--days N] [--mode M] [--json] [--online]` | Runs every Bash command from your Claude Code transcripts (`~/.claude/projects`) through the guard and counts what it would have asked or blocked, by reason, with redacted examples. Local only. `--online` looks up each PR's merge state |
| `/bash-guard:doctor` | `python3 bash_guard.py doctor` | The config files it loaded, the PROD facts, the current kube context and terraform workspace, and missing tools |

## Configuration

`bash-guard.json` is read from `~/.claude/`, the project's `.claude/` and the path in `BASH_GUARD_CONFIG`; lists are combined, so a project file can add PROD facts but never remove them. An unknown key or a file that doesn't parse makes every command ask until it's fixed (a typo must not quietly switch a check off). [bash-guard.schema.json](bash-guard.schema.json) gives editors completion.

| Key | Meaning |
|---|---|
| `aws.prod_accounts` | 12-digit account ids; a profile whose name contains one is PROD |
| `aws.prod_profiles` | Profile names that are PROD (whole names: `acme-prod` doesn't match `acme-prod-readonly`) |
| `kubernetes.prod_contexts` | Context names. The context is `--context`, else the line's `kubectl config use-context`, else `$KUBECONFIG`'s or `~/.kube/config`'s current context |
| `terraform.prod_workspaces`, `terraform.prod_dirs` | Workspace names (`$TF_WORKSPACE`, else `.terraform/environment`) and directory fragments (`infra/prod`) |
| `databases.prod_hosts`, `databases.prod_url_vars` | Hostnames, and environment variables that hold a PROD URL (`psql "$PROD_DATABASE_URL"`) |
| `deploy_commands` | `"vercel --prod"`: the program, then words that must all appear |
| `protected_repos` | Repos whose `main` deploys to PROD: pushes and merges into it always ask |
| `prod_on_merge` | Other `repo:branch` pairs whose merges ship to users (a site published from `main`) |
| `trusted_scripts` | SHA-256s of scripts you've read whose variable-named commands may pass |

The older environment variables still work and add to the file: `BASH_GUARD_PROD_ACCOUNT`, `BASH_GUARD_PROTECTED_REPO`, `BASH_GUARD_PROD_ON_MERGE`, `BASH_GUARD_TRUSTED_SCRIPTS` (comma-separated). `BASH_GUARD_LOG=path` logs every ask and block; `BASH_GUARD_LOG_ONLY=1` logs without enforcing.

## Manual install

Copy `bash-guard.sh` and `bash_guard.py` into your project's `.claude/hooks/` and register the hook in `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "command": "bash \"$CLAUDE_PROJECT_DIR\"/.claude/hooks/bash-guard.sh", "timeout": 30 }
        ]
      }
    ]
  }
}
```

Requires Python 3.10+, `jq` and, for merge states, the GitHub CLI. `bash-guard.sh` is a fast path: Python only starts when the command mentions a trigger word or a name from your config, so an ordinary command costs about 4 ms (about 12 ms with a config file, which `jq` reads). If the guard itself crashes on a candidate command, it asks rather than silently allowing.

## Tested like production code

```bash
python3 test_bash_guard.py      # 450 cases
python3 mutate_bash_guard.py    # 160 mutants, all killed
```

The table cases are mostly replays of real commands the guard once got wrong in either direction. Each mutant removes or bends one rule ("kube contexts ignored", "invisible statements pass", "wrapper option values read as the command"…), and the tests must fail for every one: a mutant that survives is a rule with no test protecting it. CI runs both on Ubuntu and macOS (bash 3.2) with Python 3.10 and 3.14. [DESIGN.md](DESIGN.md) covers how it parses the shell and the nine review rounds that shaped it.

## Limits

It guards against an agent's mistakes; it isn't a security boundary against an attacker. It models bash, plus the zsh differences found so far in where a `$( … )` ends; zsh differs in more places, such as glob qualifiers that can run code.

Known gaps. In auto mode they're left to Claude Code's classifier; with permissions bypassed nothing catches them:

- Arguments held in variables are read as written: `F=--force; git push $F origin main` passes.
- Globbing isn't modelled, and neither are the words `xargs` appends from its input.
- Code run through an interpreter is checked for AWS writes only: a `git push` inside `python3 -c "os.system(…)"` passes.
- An env file sourced through a path the guard can't read (`. $DIR/env.sh`) selects no profile as far as the guard knows.
- Only Bash is guarded: MCP tools and Edit/Write calls need their own hooks.

## License

MIT
