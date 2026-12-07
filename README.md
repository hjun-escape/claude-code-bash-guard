# prod-guard for Claude Code

[![tests](https://github.com/hjun-escape/prod-guard/actions/workflows/test.yml/badge.svg)](https://github.com/hjun-escape/prod-guard/actions/workflows/test.yml)

**Let your agent read production. Ask before it changes it.**

A [Claude Code](https://code.claude.com/docs) plugin that parses every Bash command an agent runs, and checks its Edit/Write and MCP tool calls, and asks you before it changes production or rewrites shared history: AWS, GCP and database writes, `kubectl delete`, `terraform apply`, `pulumi up`, deploys, releases, package publishes, force pushes. Reads pass, so the agent can still investigate prod freely.

![prod-guard explain: a kubectl delete against the prod context asks, a kubectl logs read passes, npm publish asks, and a read-only psql query on the prod host passes](docs/demo.svg)

I built it for the AWS backend I run as a solo engineer, where Claude Code agents do most of the hands-on work.

## Why not just…

| | Knows *your* prod | Reads prod freely | Sees through `bash -c`, `$(…)`, wrappers, functions | Works with permissions bypassed |
|---|---|---|---|---|
| Permission deny rules (`Bash(aws * --profile prod*)`) | by pattern | no: all or nothing | no | yes |
| Auto mode's classifier | no | yes | yes (it's a model) | no |
| Keyword hooks (`rm -rf`, `DROP TABLE`, `--force`) | no | no | no | yes |
| **prod-guard** | **yes (config)** | **yes** | **yes (parses the shell)** | **yes** |

It's meant to sit next to auto mode, not replace it: the guard decides the facts only you know (which account, cluster, workspace or database is prod, that a release ships), and leaves what it can't read to the classifier. See [With auto mode](#with-auto-mode).

## Quick start

1. Install the plugin (Claude Code 2.1.275 or later):

   ```
   /plugin install prod-guard --marketplace hjun-escape/prod-guard
   ```

   On older versions: `/plugin marketplace add hjun-escape/prod-guard`, then `/plugin install prod-guard@prod-guard`.

2. Tell it what prod is. `/prod-guard:init` drafts `.claude/prod-guard.json` from your AWS profiles, kube contexts, gcloud configurations and project files (anything named prod, production, prd or live) and asks before writing it. Or write it yourself, per project or in `~/.claude/prod-guard.json`; every section is optional and [prod-guard.example.json](prod-guard.example.json) has them all:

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
   /prod-guard:doctor
   /prod-guard:replay --days 14
   ```

Want to watch it for a while first? Set `PROD_GUARD_LOG_ONLY=1`: it never asks or blocks, and logs what it would have done to `~/.claude/prod-guard.log`.

## What it decides

| Decision | When |
|---|---|
| **ask** | **AWS:** a non-read call (`delete-item`, `put-parameter`, `lambda invoke`, an `s3 cp` upload…) or code that writes, under a PROD account or profile. **Kubernetes:** anything but reads (`get`, `describe`, `logs`, `rollout status`…) against a PROD context, or under PROD AWS credentials (EKS). **Terraform/OpenTofu:** `apply`, `destroy`, `import`, `state rm`… in a PROD workspace or directory. **Databases:** `psql`/`mysql`/`mongosh` on a PROD host unless the statements are visible and only read. **Deploys:** your `deploy_commands`, prod `sls deploy`, prod deploy scripts. **Shared history:** `gh release create`, prod workflow runs, a `gh pr merge` whose checks aren't all green or whose base ships to users, pushes to a protected repo's `main`, force or delete pushes (a `--force-with-lease` to a feature branch passes), `--no-verify` |
| **ask** (more) | **Google Cloud:** `gcloud`/`gsutil`/`bq` writes in a PROD project. **Pulumi:** `up`, `destroy`, `refresh`, `state delete`… on a PROD stack (or with no `--stack`). **Docker:** pushing a PROD image. **Supabase:** `db push`, `functions deploy`, `secrets set`… on a PROD project. **Publishing:** `npm`/`pnpm`/`yarn`/`cargo`/`poetry`/`uv` publish, `twine upload`, `gem push` (a `--dry-run` passes). **Repo secrets:** `gh secret set`, `gh variable set`. **MCP:** a PROD server's tools that aren't reads, and read tools that carry writing SQL |
| **block** | A write to a secrets or credential file (`.env`, `.env.local`, `.pem`, `.jks`, `key.properties`, `certs/`; not `.env.example`) or a lock file, through Bash, Edit, Write, MultiEdit or NotebookEdit |
| **left to Claude Code** | A command it can't read (a program named by a variable or `$(…)`, a line it can't parse), when the permission mode has its own check |
| **allow** | Everything else, including every read of prod |

A value the guard can't read (`--profile $P`, `--context $CTX`, `TF_WORKSPACE=$W`) may be prod: reads still pass, writes ask.

## With auto mode

When it can't read a command, the guard stays silent if `permission_mode` is `auto`, `default`, `acceptEdits` or `plan`, and Claude Code's own check handles it; in auto mode that's a classifier model, which sees through variables and parse tricks a static parser can't. Blocking those commands instead used to cost an agent a retry each (about 50 a day across my agents) for no safety gain.

With permissions bypassed, in `dontAsk`, or with no mode, nothing else checks, so the guard blocks a command it can't read with a rewrite hint (when the agent wrote it) or asks (when it's in a script already on disk). In every mode, an unreadable program under PROD credentials asks, and so does a line it couldn't parse that names a PROD or shared-history action.

## Commands

| Slash command | Command line | What it does |
|---|---|---|
| `/prod-guard:explain <command>` | `python3 prod_guard.py explain [--mode M] -- <command>` | What the guard decides for one command, and why. Exit status 0 none, 1 ask, 2 block |
| `/prod-guard:replay [--days N]` | `python3 prod_guard.py replay [--days N] [--mode M] [--json] [--online]` | Runs every Bash command from your Claude Code transcripts (`~/.claude/projects`) through the guard and counts what it would have asked or blocked, by reason, with redacted examples. Local only. `--online` looks up each PR's merge state |
| `/prod-guard:init [--user]` | `python3 prod_guard.py init [--dir D] [--user] [--write]` | Drafts `prod-guard.json` from PROD-named AWS profiles (and their account ids), kube contexts, gcloud configurations, database URL variable names, Terraform folders and workspaces, Pulumi stacks and deploy files. Shows it first; `--write` merges it into the file that's there |
| `/prod-guard:doctor` | `python3 prod_guard.py doctor` | The config files it loaded, the PROD facts, the current kube context and terraform workspace, and missing tools |

## Configuration

`prod-guard.json` is read from `~/.claude/`, the project's `.claude/` and the path in `PROD_GUARD_CONFIG`; lists are combined, so a project file can add PROD facts but never remove them (`allow_writes`, which loosens the file rules, is the exception). An unknown key or a file that doesn't parse makes every command ask until it's fixed (a typo must not quietly switch a check off). [prod-guard.schema.json](prod-guard.schema.json) gives editors completion.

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
| `gcp.prod_projects` | Project ids (`--project`, else the line's `gcloud config set project`, else `$CLOUDSDK_CORE_PROJECT`, else the active gcloud configuration) |
| `pulumi.prod_stacks` | Stack names (`prod` also matches `org/project/prod`) |
| `docker.prod_images` | Image patterns (`ghcr.io/acme/*`, `*.dkr.ecr.*.amazonaws.com/*`) |
| `supabase.prod_project_refs` | Project refs (`--project-ref`, else the linked `supabase/.temp/project-ref`) |
| `mcp.prod_servers`, `mcp.read_tools` | MCP server names whose tools act on PROD, and extra tool names to treat as reads |
| `trusted_scripts` | SHA-256s of scripts you've read whose variable-named commands may pass |
| `allow_writes` | Glob patterns (`*` crosses folders) for secret or lock files the agent may write anyway, such as a `.env` copied into a new worktree: `"wt/*/.env"`. A relative pattern is matched against the path relative to the project folder; an absolute or `~/` pattern against the absolute path. Case-sensitive. **The one setting that loosens a rule:** it lifts the secret- and lock-file blocks for the paths it names and nothing else (the `stacks-map.js` `force: true` rule stays), and like every list it adds up across files, so a project file can loosen it too. Keep it narrow |
| `strict` | `true`: also ask on two known gaps, a push whose flag or branch is in a variable and an env file sourced from a path the guard can't read. For permissions-bypassed setups; a project can turn it on, not off |

Environment variables add to the file: `PROD_GUARD_PROD_ACCOUNT`, `PROD_GUARD_PROTECTED_REPO`, `PROD_GUARD_PROD_ON_MERGE`, `PROD_GUARD_TRUSTED_SCRIPTS` (comma-separated), `PROD_GUARD_STRICT=1`. `PROD_GUARD_LOG=path` logs every ask and block; `PROD_GUARD_LOG_ONLY=1` logs without enforcing. The pre-1.0 `BASH_GUARD_*` names still work.

## Manual install

Copy `prod-guard.sh` and `prod_guard.py` into your project's `.claude/hooks/` and register the hook in `.claude/settings.json`, once per matcher (Bash; the file tools; MCP tools):

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "bash \"$CLAUDE_PROJECT_DIR\"/.claude/hooks/prod-guard.sh", "timeout": 30 }] },
      { "matcher": "Edit|Write|MultiEdit|NotebookEdit", "hooks": [{ "type": "command", "command": "bash \"$CLAUDE_PROJECT_DIR\"/.claude/hooks/prod-guard.sh", "timeout": 30 }] },
      { "matcher": "mcp__.*", "hooks": [{ "type": "command", "command": "bash \"$CLAUDE_PROJECT_DIR\"/.claude/hooks/prod-guard.sh", "timeout": 30 }] }
    ]
  }
}
```

Requires Python 3.10+, `jq` and, for merge states, the GitHub CLI. `prod-guard.sh` is a fast path: Python only starts when the command mentions a trigger word or a name from your config, so an ordinary command costs about 4 ms (about 12 ms with a config file, which `jq` reads). If the guard itself crashes on a candidate command, it asks rather than silently allowing.

## What it reads, runs and sends

- **Reads:** the tool call Claude Code hands the hook (the command; the file path and new text of an edit; an MCP tool's name and arguments), your `prod-guard.json` files, and what a decision depends on: the current context in `$KUBECONFIG` or `~/.kube/config`, the active gcloud configuration, `.terraform/environment`, `supabase/.temp/project-ref`, and script files a command runs (to see whether their code writes to AWS). `replay` reads your Claude Code transcripts in `~/.claude/projects`. `init` reads profile names and account ids in `~/.aws/config`, kube context names, gcloud configurations, the names (never the values) of environment variables, and file names in the project.
- **Runs:** `jq` (the fast path), `python3` (the guard), `git` (a repo's name and current branch) and `gh` (a pull request's merge state, a workflow run's name). `gh` is the only network access, through your own GitHub CLI login, to GitHub.
- **Writes:** nothing, unless you set `PROD_GUARD_LOG` or `PROD_GUARD_LOG_ONLY` (a local log of asks and blocks) or run `init --write` (your `prod-guard.json`).
- **Sends:** nothing anywhere else. No telemetry, no other network calls.

## Tested like production code

```bash
python3 test_prod_guard.py      # 548 cases
python3 mutate_prod_guard.py    # 202 mutants, all killed
```

The table cases are mostly replays of real commands the guard once got wrong in either direction. Each mutant removes or bends one rule ("kube contexts ignored", "invisible statements pass", "wrapper option values read as the command"…), and the tests must fail for every one: a mutant that survives is a rule with no test protecting it. CI runs both on Ubuntu and macOS (bash 3.2) with Python 3.10 and 3.14. [DESIGN.md](DESIGN.md) covers how it parses the shell and the nine review rounds that shaped it.

## Limits

It guards against an agent's mistakes; it isn't a security boundary against an attacker. It models bash, plus the zsh differences found so far in where a `$( … )` ends; zsh differs in more places, such as glob qualifiers that can run code.

Known gaps. In auto mode they're left to Claude Code's classifier; with permissions bypassed nothing catches them unless you turn on `strict`, which covers the first and last:

- Arguments held in variables are read as written: `F=--force; git push $F origin main` passes.
- Globbing isn't modelled, and neither are the words `xargs` appends from its input.
- Code run through an interpreter is checked for AWS writes only: a `git push` inside `python3 -c "os.system(…)"` passes.
- An env file sourced through a path the guard can't read (`. $DIR/env.sh`) selects no profile as far as the guard knows.

MCP tools are judged by name (`list_tables` reads; `execute_sql`, `drop_table`, `get_or_create_user` don't) and by any SQL they carry, so a PROD server's tool that sounds like a read but writes will pass.

## License

MIT
