# claude-code-bash-guard

A `PreToolUse` hook for [Claude Code](https://docs.claude.com/en/docs/claude-code) that stops an AI agent from changing production or rewriting shared history through Bash, while still letting it **read** production freely.

I built it for the AWS backend I run as a solo engineer, where Claude Code agents do most of the hands-on work. It runs on every Bash command those agents issue.

## Why a hook

- **Allow rules let commands through, and a classifier doesn't know your project.** Once `Bash(gh *)` or `Bash(aws *)` is allowed, nothing stops `gh release create` or `aws dynamodb delete-item --profile prod`. Auto mode's classifier blocks force pushes and production deploys by default and reads what you asked for, but it can't know that account `123456789012` is prod, that a release ships, or that one repo's `main` deploys. The hook decides those facts deterministically, and its `ask` prompts a human even in auto mode.
- **Edit/Write guards can be routed around.** If you block Claude from editing `.env` files or lock files, it can still write them with `sed -i`, `>`, `tee` or a heredoc'd Python script. This guard gives Bash the same protection.
- **Blunt pattern matching is unusable.** Asking on every command that mentions `prod` or the account id interrupts constant harmless work: `mkdir`, CDK account maps, `grep`, linting a deploy script. The guard parses the command instead, and only asks when the command would actually act on prod.

## With auto mode

The guard decides what it knows about your project, and leaves the rest to Claude Code. When it can't read a command (a program named by a variable or `$(…)`, a line it can't parse), it stays silent if the hook input's `permission_mode` is `auto`, `default`, `acceptEdits` or `plan`: Claude Code's own check handles it, and in auto mode that is a classifier model that sees through variables and parse tricks a static parser can't. Blocking those commands instead cost an agent a retry each (about 50 a day across my agents) for no safety gain.

With permissions bypassed, in `dontAsk`, or when no mode is given, nothing else checks, so the guard still blocks a command it can't read with a rewrite hint (when the agent wrote it) or asks (when it's in a script already on disk). In every mode, an unreadable program under prod credentials asks, and so does a line it couldn't parse that names a prod or shared-history action.

## What it decides

| Decision | When |
|---|---|
| **deny** | A Bash write to a secrets or credential file (`.env.local`, `.pem`, `.jks`, `key.properties`, `certs/`), a lock file, or `force: true` into a serverless-appsync `stacks-map.js` |
| **ask** | Non-read AWS calls under prod credentials; prod `sls deploy/remove/rollback/invoke`; prod deploy scripts; `gh release create/delete/edit/upload`; prod workflow dispatch or rerun; a `gh pr merge` whose checks aren't all green (merge state not `CLEAN`) or whose base ships to users; pushes into the protected repo's `main`; force or delete pushes (a `--force-with-lease` to a feature branch passes); `--no-verify`; code it can't see under prod credentials |
| **left to Claude Code** (no output) | In auto/default/acceptEdits/plan mode: a command it can't read (see [With auto mode](#with-auto-mode)) |
| **allow** (no output) | Everything else, **including prod reads**: `describe`, `get`, `list`, `query`, `scan`, `logs tail`, `s3 cp` downloads, read-only scripts, and a green merge into a base that doesn't ship (prod ships by release, which asks) |

### How it knows a command is "prod"

A command counts as prod when **its own command line or environment selects prod credentials**: `AWS_PROFILE=…`, `--profile` / `--aws-profile`, `--stage prod`, an exported variable, a sourced env file that switches to prod, or `eval "$(aws configure export-credentials --profile <prod> --format env)"` (after which `AWS_PROFILE` can't switch away, since keys in the environment win; only `aws --profile` can). An explicit non-prod profile or stage wins, but one the guard can't read (`AWS_PROFILE=$P`, `--stage $S`) may be prod: reads still pass, writes ask.

With nothing selected, it looks at **the code the command will run** (`python -c`, `node -e`, a heredoc, a script written earlier in the same command, or the script file on disk). It asks only if that code both selects the prod profile and makes an AWS **write** call: boto3 verbs, SDK v3 `*Command` classes, DocumentClient writes, CLI write operations, HTTP writes. Prod-read code passes. Code it can't see, running under prod credentials, asks.

A bare mention of the account id (in an ARN, a CDK account map, or docs) is data, not credential use.

### Shell it understands

Heredocs, `$( … )`, backticks and `$(( … ))` (each substitution is checked as its own command, and a `$( … )` ends where bash and zsh end it: quoted, escaped, commented and backtick parens don't count, and where the two shells disagree it asks), `<( … )` process substitution, `[[ … ]]` conditions, line continuations, wrappers with their option values (`env -u NAME`, `sudo -u`, `timeout -s KILL 60`, `xargs -n 1`, `nice`, `stdbuf`, `time`, `flock`, `npx`, `uvx`…), `find -exec`, inline and exported variables, `cd` / `git -C`, and shell functions, whose bodies are checked where they're **called**, with the environment of that moment. A function also travels into `eval`, a nested shell, and a wrapper's `"$@"`.

A script or function that runs its own arguments (`with-lock.sh LABEL CMD…`, `retry() { "$@"; }`) is checked against the words its caller passed: every run of them that could be the command, after any number of `shift`s, quoted and word-split. `set --`, `eval "$@"` and any `IFS` change make that unknown, and `$0` never counts as an argument. A script you've read can be trusted by the SHA-256 of its exact bytes (`BASH_GUARD_TRUSTED_SCRIPTS`), so any change asks again.

Nested shells (`bash -c`, `bash -lc`, `sh -ec`, a heredoc'd or script-file shell) and `eval` get their command lines checked with the same rules and the environment they inherit, and the outer checks still apply to them. A command whose name is built from a variable or a substitution (`$CMD`, `eval "$CMD"`, `$(echo git) push`, `$X/grep`, even a `$G` set earlier on the same line) is one the guard can't read, at any depth; see [With auto mode](#with-auto-mode) for what happens to it. The guard doesn't try to work out what a variable holds (see below).

It reads a command line the way bash does: a comment starts only at a word boundary (`# git push` after a space is a comment, the `#` in `x=a#` is not), a backslash-newline is deleted rather than turned into a space, `$'...'` strings honor their backslash escapes and end at a NUL, and each `$( … )` body is read in its own context.

## Tested like production code

```bash
python3 test_bash_guard.py      # 370/370 passed
python3 mutate_bash_guard.py    # 119 mutants, all KILLED
```

- **333 table cases** (allow / ask / deny), 13 merge-state cases against a stubbed GitHub lookup, 23 permission-mode cases (including `main()` reading the hook input and the real `bash-guard.sh` end to end), and the fast path. Many are replays of real commands that the guard once got wrong in either direction.
- **119 mutants.** Each one removes or bends a single rule, for example "AWS non-read ops allowed", "explicit dev profile doesn't win", "wrapper option values read as the command", "only the first run checked", "unseen under PROD credentials left". The table tests must fail for every mutant, run against a green baseline. A mutant that survives means that rule has no test protecting it.

Eight rounds of security review found ways around earlier versions: commands nested in `bash -c`, `bash -lc` or `eval`; a mid-word `#`, a backslash-newline or a `$'...'` string that made the parser see a comment where bash sees code; a command hidden in a variable or a substitution's output; `AWS_DEFAULT_PROFILE`; an uppercase `--stage PROD`; and unparseable commands that were allowed. The second round also caught a regression from the first: a nested shell skipped the outer deploy-script check. Rounds four to eight all went after code that worked out what a variable in command position held (conditional and repeated assignments, `IFS`, `printf -v`, subshells, a re-bound `$HOME`), so that code was removed and such commands now ask. Each fix started as a failing test and has its own mutant.

In December 2026 I replayed every Bash command from two weeks of my agents' transcripts (about 184,000 distinct commands) through the guard and sorted its prompts by reason. That found false prompts (a quoted paren inside `"$(…)"`, `[[ … =~ (a|b) ]]`, `env -u NAME`) and holes it had let through quietly: twelve wrapper forms whose option value hid the real command (`timeout -s KILL 60 git push --force …`), four `$( … )` shapes that zsh or bash ran as code while the guard read text, and a profile or stage held in a variable that counted as non-prod. Each new rule then went through its own adversarial pass, which found and closed more: `$BASH` reassigned inside `bash -c`, the export-credentials idiom inside quotes or followed by more words (which `eval` runs), a function reached through `"$@"`, `eval` or `export -f`, a custom `IFS`, and `$0`.

The tests build a throwaway workspace (two git repos, `acme/api` and `acme/web_app`, plus fixture scripts) and run with `BASH_GUARD_OFFLINE=1`, so they never call GitHub.

## Install

1. Copy `bash-guard.sh` and `bash_guard.py` into your project's `.claude/hooks/`.
2. Register the hook in `.claude/settings.json`:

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

3. Configure it through the environment:

| Variable | Meaning |
|---|---|
| `BASH_GUARD_PROD_ACCOUNT` | Your 12-digit prod AWS account id, as it appears in your profile names (for example `123456789012_AdministratorAccess`) |
| `BASH_GUARD_PROTECTED_REPO` | A repo whose `main` deploys to prod; pushes and merges into it always ask |
| `BASH_GUARD_PROD_ON_MERGE` | Other `repo:branch` pairs whose merges ship to users by themselves (a site published from `main`), comma-separated; a bare repo name means its `main` |
| `BASH_GUARD_TRUSTED_SCRIPTS` | SHA-256s of scripts you've read whose variable-named commands may pass, comma-separated (two superpowers-plugin scripts are pinned by default) |

`bash-guard.sh` is a fast path: Python only starts when the command mentions a trigger word, so ordinary commands cost about 10 ms. If the guard itself crashes on a candidate command, it **asks** rather than silently allowing.

Requires Python 3.9+, `jq` and, for the merge and rerun prompts, the GitHub CLI.

## Limits

This is a guard against an agent's mistakes, not a security boundary against an attacker. It models bash, plus the zsh differences found so far in where a `$( … )` ends; Claude Code runs commands in your login shell, and zsh (the macOS default) differs in more places, such as glob qualifiers that can run code. Write detection is heuristic, and a determined process can always find a path the parser doesn't model. Its job is to make sure the risky commands an agent issues in normal work reach a human first.

Known gaps. In auto mode they're left to Claude Code's classifier; with permissions bypassed nothing catches them:

- Arguments held in variables are read as written: `F=--force; git push $F origin main` passes.
- Globbing isn't modelled, and neither are the words `xargs` appends from its input.
- Code run through an interpreter is checked for AWS writes only: a `git push` inside `python3 -c "os.system(…)"` passes.
- An env file sourced through a path the guard can't read (`. $DIR/env.sh`) selects no profile as far as the guard knows.

## License

MIT
