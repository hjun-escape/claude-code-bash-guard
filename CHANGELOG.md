# Changelog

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
