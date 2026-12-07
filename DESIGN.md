# How prod-guard works

The guard is one Python file with no dependencies, called by a bash fast path. It reads a command line the way the
shell does, splits it into the commands that will actually run (including those inside substitutions, nested shells,
functions and wrappers), and checks each one against what it knows about your PROD.

## When a command counts as PROD

A command counts as PROD when **its own command line or environment selects PROD**:

- **AWS:** `AWS_PROFILE=…`, `AWS_DEFAULT_PROFILE`, `--profile` / `--aws-profile`, `--stage prod`, an exported
  variable, a sourced env file that switches to a PROD profile, or
  `eval "$(aws configure export-credentials --profile <prod> --format env)"`. After that idiom `AWS_PROFILE` can't
  switch away (keys in the environment win); only `aws --profile` can. An explicit non-PROD profile or stage wins, but
  one the guard can't read (`AWS_PROFILE=$P`) may be PROD: reads still pass, writes ask.
- **Kubernetes:** `--context` / `--kube-context`, else the last `kubectl config use-context` on the line, else the
  current context of `--kubeconfig`, `$KUBECONFIG` or `~/.kube/config`. Under PROD AWS credentials, any cluster counts
  (EKS authenticates with them).
- **Terraform / OpenTofu / Terragrunt:** `$TF_WORKSPACE`, else `.terraform/environment` in the working directory
  (`-chdir=` respected), or a configured directory fragment; PROD AWS credentials count too.
- **Databases:** a configured host anywhere on the line or in `PGHOST` / `DATABASE_URL` / `MYSQL_HOST`, or a configured
  URL variable referenced by name.

- **Google Cloud:** `--project` / `--project_id`, else the line's `gcloud config set project`, else
  `$CLOUDSDK_CORE_PROJECT`, else the active configuration under `$CLOUDSDK_CONFIG` (or `~/.config/gcloud`). The verb is
  the first word that names one (`list`, `describe`, `delete`, `deploy`…); an unknown verb counts as a write.
- **Pulumi:** `--stack` / `-s`; with no stack named the guard can't tell, so a state change asks.
- **Supabase:** `--project-ref`, else `supabase/.temp/project-ref` in the working directory or up to three parents.

With nothing selected, it looks at **the code the command will run** (`python -c`, `node -e`, a heredoc, a script
written earlier in the same command, or the script file on disk). It asks only if that code both selects a PROD
profile and makes an AWS **write** call: boto3 verbs, SDK v3 `*Command` classes, DocumentClient writes, CLI write
operations, HTTP writes. Read-only code passes; code it can't see, running under PROD credentials, asks. For database
clients the same idea applies to SQL (`-c`, `-e`, `-f`, a heredoc): visible read-only statements pass, a write or
anything it can't see asks.

A bare mention of the account id (in an ARN, a CDK account map, or docs) is data, not credential use.

## Other tools

The plugin also registers the hook for Edit, Write, MultiEdit and NotebookEdit, which get the same secret- and
lock-file rules as Bash writes, and for `mcp__*` tools. For an MCP server named in `mcp.prod_servers`, a tool is a read
when its name starts with a read verb (`get`, `list`, `describe`, `query`…) and holds no write word (`create`,
`delete`, `execute`, `update`…), or when it's listed in `mcp.read_tools`; a read tool whose name mentions SQL, or whose
`sql` / `statement` argument holds a writing statement, still asks. Everything else on a PROD server asks.

## The shell it understands

Heredocs, `$( … )`, backticks and `$(( … ))` (each substitution is checked as its own command, and a `$( … )` ends
where bash and zsh end it: quoted, escaped, commented and backtick parens don't count, and where the two shells
disagree it asks), `<( … )` process substitution, `[[ … ]]` conditions, line continuations, wrappers with their option
values (`env -u NAME`, `sudo -u`, `timeout -s KILL 60`, `xargs -n 1`, `nice`, `stdbuf`, `time`, `flock`, `npx`,
`uvx`…), `find -exec`, inline and exported variables, `cd` / `git -C`, and shell functions, whose bodies are checked
where they're **called**, with the environment of that moment. A function also travels into `eval`, a nested shell and
a wrapper's `"$@"`.

A script or function that runs its own arguments (`with-lock.sh LABEL CMD…`, `retry() { "$@"; }`) is checked against
the words its caller passed: every run of them that could be the command, after any number of `shift`s, quoted and
word-split. `set --`, `eval "$@"` and any `IFS` change make that unknown, and `$0` never counts as an argument. A
script you've read can be trusted by the SHA-256 of its exact bytes (`trusted_scripts`), so any change asks again.

Nested shells (`bash -c`, `bash -lc`, `sh -ec`, a heredoc'd or script-file shell) and `eval` get their command lines
checked with the same rules and the environment they inherit, and the outer checks still apply to them. A command
whose name is built from a variable or a substitution (`$CMD`, `eval "$CMD"`, `$(echo git) push`, `$X/grep`, even a
`$G` set earlier on the same line) is one the guard can't read, at any depth. It doesn't try to work out what a
variable holds: every version that tried was bypassed (see below).

It reads a command line the way bash does: a comment starts only at a word boundary (`# git push` after a space is a
comment, the `#` in `x=a#` is not), a backslash-newline is deleted rather than turned into a space, `$'...'` strings
honor their backslash escapes and end at a NUL, and each `$( … )` body is read in its own context.

## Review history

Eight rounds of security review found ways around earlier versions: commands nested in `bash -c`, `bash -lc` or
`eval`; a mid-word `#`, a backslash-newline or a `$'...'` string that made the parser see a comment where bash sees
code; a command hidden in a variable or a substitution's output; `AWS_DEFAULT_PROFILE`; an uppercase `--stage PROD`;
and unparseable commands that were allowed. The second round also caught a regression from the first: a nested shell
skipped the outer deploy-script check. Rounds four to eight all went after code that worked out what a variable in
command position held (conditional and repeated assignments, `IFS`, `printf -v`, subshells, a re-bound `$HOME`), so
that code was removed and such commands are treated as unreadable. Each fix started as a failing test and has its own
mutant.

The ninth round, in December 2026, replayed every Bash command from two weeks of my agents' transcripts (about 184,000
distinct commands) through the guard and sorted its prompts by reason. That found false prompts (a quoted paren inside
`"$(…)"`, `[[ … =~ (a|b) ]]`, `env -u NAME`) and holes it had let through quietly: twelve wrapper forms whose option
value hid the real command (`timeout -s KILL 60 git push --force …`), four `$( … )` shapes that zsh or bash ran as code
while the guard read text, and a profile or stage held in a variable that counted as non-PROD. Each new rule then went
through its own adversarial pass, which found and closed more: `$BASH` reassigned inside `bash -c`, the
export-credentials idiom inside quotes or followed by more words (which `eval` runs), a function reached through
`"$@"`, `eval` or `export -f`, a custom `IFS`, and `$0`. The same replay is now `prod_guard.py replay`.

## Tests

`test_prod_guard.py` builds a throwaway workspace (two git repos, `acme/api` and `acme/web_app`, a fake kubeconfig,
Terraform folders and fixture scripts) under a temporary `HOME`, so a developer's real config, kube contexts and git
settings never leak in, and runs with `PROD_GUARD_OFFLINE=1`, so it never calls GitHub. Besides the table cases it
checks merge states against a stubbed lookup, each permission mode (including `main()` reading the hook input and the
real `prod-guard.sh` end to end), the config loader, and the command line (`explain`, `replay` over a fake transcripts
folder, `doctor`, log-only mode).

`mutate_prod_guard.py` applies one mutant at a time to a copy of the guard and runs the tests against it. Every mutant
must be killed on a green baseline; a survivor is a rule no test protects.
