# Changelog

## 1.2.0

- **`allow_writes`**: glob patterns for secret or lock files the agent may write anyway, such as a `.env` copied into a
  new worktree (`"wt/*/.env"`). Relative patterns are project-relative, absolute and `~/` patterns absolute, and matching
  is case-sensitive. It lifts the secret- and lock-file blocks for those paths only, through Bash, Edit and Write; the
  `stacks-map.js` `force: true` rule stays. It's the one setting that loosens a rule, so `doctor` labels it.
- README: what the plugin reads, runs and sends (`gh` is its only network access).

## 1.1.0

- **`init`** (`/prod-guard:init`): drafts `prod-guard.json` from PROD-named AWS profiles and their account ids, kube
  contexts, gcloud configurations, database URL variable names, Terraform folders and workspaces, Pulumi stacks and
  deploy files; shows it, then `--write` merges it into the file that's there. It reads names, never secret values.
- **Edit/Write and MCP**: the plugin also checks Edit, Write, MultiEdit and NotebookEdit (the secret- and lock-file rules
  Bash writes have) and `mcp__*` tools: on a PROD MCP server (`mcp.prod_servers`), a tool that isn't a read asks, and so
  does a read tool carrying writing SQL.
- **New providers**: Google Cloud (`gcloud`, `gsutil`, `bq`) in PROD projects, Pulumi PROD stacks, `docker push` of
  PROD images, Supabase PROD projects; publishing a package (`npm`/`pnpm`/`yarn`/`cargo`/`poetry`/`uv`/`lerna`/
  `changeset` publish, `twine upload`, `gem push`) and `gh secret`/`gh variable` changes always ask.
- **`strict`** (`"strict": true` or `PROD_GUARD_STRICT=1`): also asks on a push whose flag or branch is in a variable,
  and makes an env file sourced from a path the guard can't read count as PROD.
- Plain `.env` (and `.env.*`, except templates like `.env.example`) is a secrets file; file rules ignore case, as macOS
  paths do. `. file` is read as `source file` (it was ignored before).
- 534 test cases and 202 mutants.

## 1.0.0

- **Renamed to prod-guard** (the repo, the plugin, its commands, `prod-guard.json`, `PROD_GUARD_*`). The pre-1.0
  `BASH_GUARD_*` variables still work, and GitHub redirects the old repo URL.

- **A Claude Code plugin**: one-line install, plus `/prod-guard:explain`, `/prod-guard:replay` and `/prod-guard:doctor`.
- **`prod-guard.json`** says what PROD is, per project or per user: AWS accounts and profile names, Kubernetes contexts,
  Terraform workspaces and directories, database hosts and URL variables, deploy commands, protected repos.
- **New providers**: `kubectl`/`helm`/`oc` writes against a PROD context (or under PROD AWS credentials, for EKS);
  `terraform`/`tofu`/`terragrunt` state changes in a PROD workspace or directory; `psql`/`mysql`/`mongosh` on a PROD
  host unless the statements are visible and only read; configured deploy commands.
- **`replay`**: what the guard would have done on your past sessions, by reason, with redacted examples. **`explain`**:
  one command's decision and why. **`doctor`**: the loaded config and what it detects here.
- **Log-only mode** (`PROD_GUARD_LOG_ONLY=1`) and a decision log (`PROD_GUARD_LOG`).
- A broken or misspelled config makes every command ask until it's fixed.
- CI on Ubuntu and macOS, Python 3.10 and 3.14; 451 test cases and 161 mutants. Python 3.10 or later is required
  (3.9 is end-of-life and no longer on the CI images).

## 0.9 (2026-12-07)

Sync with three weeks of fixes: fewer false prompts, wrapper and `$( … )` holes closed, auto-mode aware. See
[DESIGN.md](DESIGN.md#review-history).
