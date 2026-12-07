#!/usr/bin/env python3
"""PreToolUse(Bash) guard for Claude Code. Called by prod-guard.sh; tests: test_prod_guard.py.

Prints a hook decision as JSON on stdout (no output = no opinion):
  deny  Bash writes to files that Edit/Write guards would protect (secrets, lock files, a serverless-appsync
        stacks-map `force: true`), so `sed -i`, redirects and heredoc scripts can't route around those guards.
  ask   Actions that change PROD or rewrite shared history: non-read AWS calls and scripts against the prod
        account, prod `sls deploy|remove|rollback|invoke`, prod deploy scripts, `gh release
        create|delete|edit|upload`, prod workflow dispatch/rerun, a `gh pr merge` whose checks aren't all green or
        whose base ships to users, pushes into the protected repo's main, force/delete pushes (a
        `--force-with-lease` to a feature branch passes), `--no-verify`.
It decides what it knows about the project. What it can't read (a program named by a variable or $(…), a line it
can't parse) it leaves to Claude Code's own permission check when the hook input's permission_mode is auto,
default, acceptEdits or plan (in auto mode a classifier model judges it); with permissions bypassed, in dontAsk or
with no mode it blocks with a rewrite hint or asks, since nothing else checks.

Configuration (environment): PROD_GUARD_PROD_ACCOUNT  the 12-digit prod AWS account id your profiles contain;
PROD_GUARD_PROTECTED_REPO  a repo whose `main` deploys to prod (pushes and merges into it always ask);
PROD_GUARD_PROD_ON_MERGE  other repo:branch pairs whose merges ship to users (comma-separated);
PROD_GUARD_TRUSTED_SCRIPTS  SHA-256s of scripts you've read whose variable-named commands may pass (comma-separated);
PROD_GUARD_OFFLINE=1  never call `gh` (used by the tests). Each also answers to its pre-1.0 name, BASH_GUARD_*.

Prod READS (describe/get/list/query/scan/logs...) are deliberately not gated.
A segment is "prod" when its own command line or environment selects prod credentials (AWS_PROFILE, --profile /
--aws-profile, --stage prod, a sourced env file switching to prod) — an explicit non-prod profile or stage wins —
or, with nothing selected, when the code it runs picks the prod profile itself. For an interpreter (python, node,
bash…) whose code is visible (-c/-e, heredoc, a script written earlier in the command, the script file on disk),
only code that touches AWS with a WRITE call is gated; prod-read code passes. Invisible code under prod
credentials still asks. A bare mention of the account id (an ARN, a CDK account map, docs) is data, not use.
Nested shells (`bash -c`, `bash -lc`, a heredoc'd or script-file shell) and `eval` are re-checked as command
lines with the same rules. Comments, backslash-newlines and `$'...'` strings are read
the way bash reads them.
Lessons that shaped it: matching on any mention of the account id prompted on `mkdir` and CDK edits; scanning
on-disk scripts that merely SUPPORT prod flagged `ruff`, `cmp` and `--stage dev` runs; continuation lines and
`<(…)` were mis-parsed; blocking every command it couldn't read cost agents a retry each, which auto mode's classifier
makes unnecessary. A hook "ask" prompts even in auto mode and even when an allow rule like Bash(gh *) matches.
"""
import argparse
import fnmatch
import glob
import hashlib
import itertools
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time

# --- What PROD means for your project --------------------------------------------------------------------------------
# Merged from ~/.claude/prod-guard.json, the project's .claude/prod-guard.json ($CLAUDE_PROJECT_DIR), the file named by
# PROD_GUARD_CONFIG, and the PROD_GUARD_* variables. Lists are unioned, so a project file can add PROD facts but never
# remove them. A file that doesn't parse, or an unknown key (a typo would silently disable a check), raises, and
# prod-guard.sh asks on a crash. `prod_guard.py doctor` shows what was loaded.
CONFIG_KEYS = {"aws": {"prod_accounts", "prod_profiles"}, "kubernetes": {"prod_contexts"}, "gcp": {"prod_projects"},
               "pulumi": {"prod_stacks"}, "docker": {"prod_images"}, "supabase": {"prod_project_refs"},
               "mcp": {"prod_servers", "read_tools"},
               "terraform": {"prod_workspaces", "prod_dirs"}, "databases": {"prod_hosts", "prod_url_vars"},
               None: {"protected_repos", "prod_on_merge", "trusted_scripts", "deploy_commands", "allow_writes"}}
ENV_LISTS = {("aws", "prod_accounts"): "PROD_ACCOUNT", (None, "protected_repos"): "PROTECTED_REPO",
             (None, "prod_on_merge"): "PROD_ON_MERGE", (None, "trusted_scripts"): "TRUSTED_SCRIPTS"}  # PROD_GUARD_<name>


def setting(name, default=None):
    """PROD_GUARD_<name>, or its pre-1.0 name BASH_GUARD_<name>."""
    return os.environ.get("PROD_GUARD_" + name) or os.environ.get("BASH_GUARD_" + name) or default


PROD_SENTINEL = "<prod>"  # a profile the guard knows is PROD without knowing its name (a sourced env file, PROD keys)
NEVER = re.compile(r"(?!)")


def config_paths():
    paths = [os.path.join(os.path.expanduser("~"), ".claude", "prod-guard.json")]
    if os.environ.get("CLAUDE_PROJECT_DIR"):
        paths.append(os.path.join(os.environ["CLAUDE_PROJECT_DIR"], ".claude", "prod-guard.json"))
    if setting("CONFIG"):
        paths.append(setting("CONFIG"))
    return paths


def merge_config(cfg, extra, where="config"):
    if not isinstance(extra, dict):
        raise ValueError(f"prod-guard {where}: expected a JSON object")
    for key, value in extra.items():
        if isinstance(value, dict) and key in CONFIG_KEYS:
            for sub, items in value.items():
                if sub not in CONFIG_KEYS[key] or not isinstance(items, list):
                    raise ValueError(f"prod-guard {where}: unknown key or non-list value {key}.{sub}")
                bucket = cfg.setdefault(key, {})
                bucket[sub] = list(dict.fromkeys(bucket.get(sub, []) + [str(x) for x in items]))
        elif key in CONFIG_KEYS[None] and isinstance(value, list):
            cfg[key] = list(dict.fromkeys(cfg.get(key, []) + [str(x) for x in value]))
        elif key == "strict" and isinstance(value, bool):
            cfg[key] = cfg.get(key, False) or value  # a project can turn strict on, never off
        elif key != "$schema":
            raise ValueError(f"prod-guard {where}: unknown key or wrong type: {key}")
    return cfg


def load_config():
    cfg, found = {}, []
    for path in config_paths():
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as fh:
                merge_config(cfg, json.load(fh), path)
            found.append(path)
    for (section, key), var in ENV_LISTS.items():
        values = [v.strip() for v in (setting(var) or "").split(",") if v.strip()]
        if values:
            merge_config(cfg, {section: {key: values}} if section else {key: values}, "PROD_GUARD_" + var)
    cfg["_files"] = found
    return cfg


def word_alternation(words):
    """A regex alternation matching each word whole (not inside a longer name: `prod` doesn't match `nonprod`)."""
    return [r"(?<![\w.@/-])" + re.escape(w) + r"(?![\w.@-])" for w in words if w]
HEREDOC_TOKEN = re.compile(r"__HEREDOC_(\d+)__")
INTERPRETER = re.compile(r"^(python[\d.]*|node|bash|sh|zsh|ruby|perl|deno|bun|tsx|ts-node)$")
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}  # their -c string / heredoc / script is re-checked as a command line
UNSEEN = "$unseen"  # command_of's name for a command word the guard can't resolve: `$CMD`, `"$@"`, `$(…)` output
# Code that CHANGES state (boto3 snake_case verbs, SDK v3 *Command classes, DocumentClient v2,
# CLI write ops, HTTP writes). add_/import_/set_ are left out on purpose: argparse add_argument, importlib
# import_module etc. are everywhere and never write to AWS.
WRITE_CODE = re.compile(
    r"\b(?:put|update|delete|create|batch_write|transact_write|send|start|stop|terminate|reboot|modify|restore"
    r"|attach|detach|tag|untag|upload|copy|execute_statement|batch_execute_statement|rotate|enable|disable"
    r"|register|deregister|associate|disassociate|cancel|reset|remove)_\w*\s*\(|\b(?:invoke|publish)\s*\("
    r"|\bset_(?:alarm_state|\w*_attributes)\s*\("
    r"|\b(?:Put|Update|Delete|Create|BatchWrite|TransactWrite|Invoke|Start|Stop|Send|Publish|Attach|Detach|Tag"
    r"|Untag|Remove|Modify|Restore|Reset|Terminate|Upload|Copy|Import|Rotate|Enable|Disable|Register|Deregister"
    r"|Execute|Set)\w*Command\b"
    r"|\.(?:putItem|updateItem|deleteItem|batchWrite\w*|transactWrite\w*)\s*\(|\.(?:put|update|delete)\(\s*\{\s*[\"']?TableName"
    r"|\baws\s+[a-z0-9-]+\s+(?!(?:describe|get|list|lookup|search|filter|batch-get|head|query|scan|tail|wait|ls|help)"
    r"[a-z-]*\b)[a-z]+-[a-z-]+|\baws\s+s3\s+(?:cp|mv|rm|sync|mb|rb)\b"
    r"|\brequests\.(?:post|put|patch|delete)\s*\(")
# protected_repos: repos whose `main` deploys to PROD (pushes and merges into it always ask). prod_on_merge: other
# repo:branch pairs whose merges ship to users by themselves (a site published from main); a bare name means its main.
# A green merge (merge state CLEAN) anywhere else passes, on the assumption that PROD ships by release (which asks).
# Branches others build on or deploy from: a --force-with-lease to one still asks (a lease protects only the pusher's
# view of the branch); to any other branch it is a routine rebase push and passes.
SHARED_BRANCHES = {"main", "master", "dev", "develop", "staging", "production", "prod", "release", "gh-pages"}
OFFLINE = setting("OFFLINE") == "1"  # tests: never call gh

AWS_READ_OP = re.compile(
    r"^(describe|get|list|lookup|search|filter|batch-get|head|query|scan|tail|wait|ls|validate|simulate"
    r"|presign|start-query|start-live-tail|stop-query|help)"
)
AWS_FLAG_ONLY = {"--debug", "--no-verify-ssl", "--no-paginate", "--no-cli-pager", "--no-sign-request",
                 "--no-cli-auto-prompt", "--cli-auto-prompt"}
SLS_MUTATING = {"deploy", "remove", "rollback", "invoke"}
PROD_STAGES = {"prod", "production"}
# A profile or stage the guard can't read (`AWS_PROFILE=$P`, `--profile $P`, `--stage $S`) may be PROD: reads still pass,
# writes and deploys ask. Before 2026-12-07 it counted as an explicit non-PROD choice, so
# `P=<prod profile>; AWS_PROFILE=$P aws dynamodb delete-item …` and `S=prod; sls deploy --stage $S` passed unasked.
UNREADABLE = re.compile(r"\$|__SUBST__|`")

# Local-only tools: they can't reach AWS, whatever their arguments say.
LOCAL_TOOLS = {"jq", "grep", "egrep", "fgrep", "rg", "head", "tail", "sort", "uniq", "wc", "awk", "cut", "tr",
               "column", "cat", "echo", "printf", "true", "false", "test", "[", "date", "sleep", "less", "diff",
               "comm", "paste", "nl", "base64", "shasum", "md5", "tee", "sed", "ls", "find", "stat", "basename",
               "dirname", "realpath", "which", "type", "open", "pbcopy", "mkdir", "touch", "cp", "mv", "rm",
               "rmdir", "ln", "chmod", "chown", "tar", "zip", "unzip", "gzip", "gunzip", "cmp", "ruff", "black",
               "isort", "mypy", "flake8", "pylint", "pyright", "eslint", "prettier", "tsc", "shellcheck", "curl", "wget", "http", "dig",
               "nslookup", "host", "openssl", "nc", "ping", "bc", "dc", "expr", "seq", "xxd", "od", "hexdump",
               "file", "du", "df", "ps", "pgrep", "lsof", "uname", "whoami", "id", "hostname", "rev", "fold", "fmt",
               "iconv", "sha256sum", "sha1sum", "md5sum", "cksum", "zcat", "gzcat", "sips"}
BUILTINS = {"cd", "pushd", "popd", "export", "set", "unset", "local", "read", "shift", "return", "exit",
            "break", "continue", "declare", "typeset", "trap", "umask", "readonly", "let", "wait"}
SKIP_WORDS = {"do", "then", "else", "elif", "!", "time", "{", "if", "while", "until"}
BENIGN_SEGMENT_START = {"for", "case", "select", "function", "done", "fi", "esac", "}", "in"}
WRAPPERS = {"env", "sudo", "doas", "nohup", "exec", "timeout", "caffeinate", "command", "builtin", "xargs", "nice",
            "ionice", "stdbuf", "arch", "time", "flock", "chronic", "unbuffer"}
# A wrapper's options that take a separate value (`timeout -s KILL 60 cmd`, `xargs -n 1 cmd`, `env -u NAME cmd`) are
# skipped WITH the value: read as the command, the value hid the real one (before 2026-12-07 every such form let
# `git push --force` through, and `env -u AWS_PROFILE node …` asked as a program named AWS_PROFILE). Only options that
# always take a separate value are listed: an unlisted one makes the guard read too much as the command, never too little.
WRAPPER_VALUE_OPTS = {
    "env": {"-u", "--unset", "-C", "--chdir", "-P", "-a", "--argv0", "-L", "-U"},
    "sudo": {"-u", "--user", "-g", "--group", "-C", "--close-from", "-D", "--chdir", "-h", "--host", "-p", "--prompt",
             "-r", "--role", "-t", "--type", "-T", "--command-timeout", "-U", "--other-user"},
    "doas": {"-u", "-C"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
    "exec": {"-a"},
    "caffeinate": {"-t", "-w"},
    "xargs": {"-I", "-J", "-L", "-n", "-P", "-s", "-E", "-d", "-a", "-R", "-S", "--max-args", "--max-procs",
              "--delimiter", "--arg-file", "--eof", "--replace", "--max-lines", "--max-chars", "--process-slot-var"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "--class", "-n", "--classdata", "-p", "--pid", "-P", "--pgid", "-u", "--uid"},
    "stdbuf": {"-i", "--input", "-o", "--output", "-e", "--error"},
    "arch": {"-arch", "-d", "-e"},
    "time": {"-o", "--output", "-f", "--format"},
    "flock": {"-w", "--wait", "--timeout", "-E", "--conflict-exit-code"},
}
WRAPPER_POSITIONALS = {"timeout": 1, "flock": 1}  # the duration; the lock file
# Options whose value is a whole command line (`env -S 'git push …'`, `flock f -c '…'`) and programs that run their
# arguments as one (`watch '…'`): the guard can't see a program name in them, so the command is unseen.
WRAPPER_STRING_OPTS = {"env": {"-S", "--split-string"}, "flock": {"-c", "--command"}}
STRING_RUNNERS = {"watch"}
RUNNERS = {"npx", "pnpx", "bunx", "uvx"}

SECRET_FILE = re.compile(r"((^|/)\.env$|(^|/)\.env\.(?!(example|sample|template|dist|defaults?)$)[\w.-]+$|key\.properties$"
                         r"|\.(pem|p12|keystore|jks)$|/certs/)", re.I)  # macOS paths ignore case
LOCK_FILE = re.compile(r"(^|/)(package-lock\.json|pubspec\.lock|poetry\.lock|yarn\.lock|pnpm-lock\.yaml"
                       r"|Podfile\.lock|uv\.lock|Gemfile\.lock)$", re.I)
FORCE_TRUE = re.compile(r"force\s*:\s*true")
HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
FUNC_NAME = re.compile(r"[A-Za-z_][\w.-]*")
GH_VALUE_OPTS = {"-R", "--repo", "-X", "--method", "-H", "--header", "-q", "--jq", "-t", "--template",
                 "--json", "-b", "--body", "-F", "--field", "-f", "--raw-field", "--input", "--subject",
                 "--match-head-commit", "-A", "--author", "--ref", "-r", "--title", "-n", "--notes",
                 "--notes-file", "--target", "--discussion-category"}


HEREDOC_SEQ = itertools.count()  # numbers every body once per process, so a function body still finds its own in
                                 # a nested check (functions travel into eval, forwarded commands and nested shells)


def strip_heredocs(cmd):
    """Split heredoc bodies out (their quotes/apostrophes would break tokenizing). Each body is replaced by a
    `__HEREDOC_<n>__` word on its opening line, so the segment that consumes it stays attributable.
    Returns (text, {n: body})."""
    out, pending, bodies = [], [], {}
    for line in cmd.split("\n"):
        if pending:
            if line.strip() == pending[0][0]:
                pending.pop(0)
            else:
                bodies[pending[0][1]].append(line)
            continue
        marks = []
        for m in HEREDOC.finditer(line):
            if m.start() > 0 and line[m.start() - 1] == "<":  # <<< here-string, not a heredoc
                continue
            n = next(HEREDOC_SEQ)
            pending.append((m.group(2), n))
            marks.append((m.end(), n))
            bodies[n] = []
        for end, n in reversed(marks):
            line = f"{line[:end]} __HEREDOC_{n}__{line[end:]}"
        out.append(line)
    return "\n".join(out), {n: "\n".join(b) for n, b in bodies.items()}


def substitution_end(s, j):
    """Index of the `)` that ends the `$(` whose body starts at s[j]. The shell reads that body as a command line of
    its own, so a quoted, escaped or commented paren doesn't count, nor one inside backticks or nested quotes. Where
    bash and zsh end a body at different parens (a `)` inside ${…}, a `case` pattern's `)`), the guard can't know
    which shell runs it and raises ValueError, so it asks; an unclosed `$(` raises too (the shell refuses it).
    Counting every paren (before 2026-12-07) closed `"$(echo a #)⏎git push --force …)"` at the comment and read the
    push as text inside the outer quotes, while bash ran it."""
    depth, n, body = 1, len(s), j
    while j < n:
        c = s[j]
        word_start = j == body or s[j - 1] in " \t\n;&|()<>"
        if c == "\\":
            j += 2
        elif c in "'\"`" or s.startswith("$'", j):
            j = quoted_end(s, j)
        elif s.startswith("${", j):
            j = brace_end(s, j)
        elif c == "#" and word_start:  # a comment, to the end of its line
            j = s.find("\n", j)
            if j == -1:
                raise ValueError("a $( … ) ends inside a comment")
        elif word_start and re.match(r"case\s", s[j:j + 5]):
            raise ValueError("`case` inside $( … ): bash and zsh end the body at different parens")
        else:
            depth += {"(": 1, ")": -1}.get(c, 0)
            if depth == 0:
                return j
            j += 1
    raise ValueError("unclosed $(")


def quoted_end(s, j):
    """Index just past the '…', $'…', "…" or `…` that starts at s[j]; ValueError when it never closes. Inside "…"
    a nested $( … ), ${…} or `…` keeps its own quoting, so a `"` in it doesn't end the string."""
    n = len(s)
    if s.startswith("$'", j):  # ANSI-C: a backslash escapes the next character, \' included
        k = j + 2
        while k < n and s[k] != "'":
            k += 2 if s[k] == "\\" else 1
    elif s[j] == "'":
        k = s.find("'", j + 1)
        k = n if k == -1 else k
    elif s[j] == "`":
        k = j + 1
        while k < n and s[k] != "`":
            k += 2 if s[k] == "\\" else 1
    else:
        k = j + 1
        while k < n and s[k] != '"':
            if s[k] == "\\":
                k += 2
            elif s.startswith("$(", k):
                k = substitution_end(s, k + 2) + 1
            elif s.startswith("${", k):
                k = brace_end(s, k, in_dq=True)
            elif s[k] == "`":
                k = quoted_end(s, k)
            else:
                k += 1
    if k >= n:
        raise ValueError("unclosed quote inside $( … )")
    return k + 1


def brace_end(s, j, in_dq=False):
    """Index just past the ${…} that starts at s[j]. bash and zsh agree that quotes, escapes, nested ${…} and $( … )
    and balanced parens inside one keep their own reading (`${sel:+-k "$sel"}`, `${t//./\\\\.}`, `${(f)files}`). They
    disagree on an unmatched `)` (bash 3.2 ends the $( … ) there, zsh doesn't) and on a `'` inside "${…}" (bash
    reads a quote, zsh a letter), so those raise ValueError and the guard asks, as does an unclosed one."""
    k, n, depth = j + 2, len(s), 0
    while k < n and s[k] != "}":
        c = s[k]
        if c == "\\":
            k += 2
        elif in_dq and (c == "'" or s.startswith("$'", k)):
            raise ValueError("a ' inside \"${…}\": bash reads a quote, zsh a letter")
        elif c in "'\"`" or s.startswith("$'", k):
            k = quoted_end(s, k)
        elif s.startswith("${", k):
            k = brace_end(s, k, in_dq)
        elif s.startswith("$(", k):
            k = substitution_end(s, k + 2) + 1
        else:
            depth += {"(": 1, ")": -1}.get(c, 0)
            if depth < 0:
                raise ValueError("a ) inside ${…}: bash 3.2 ends the $( … ) there, zsh doesn't")
            k += 1
    if k >= n or depth:
        raise ValueError("an unclosed ${…}, or an unclosed ( inside one")
    return k + 1


def extract_substitutions(s):
    """Pull `$( … )`, backticks and `$(( … ))` out of a command line the way the shell does: each substitution is
    its own command (returned in `subs`) and leaves a placeholder word in the outer command — so `aws … --start-time
    $(date …) --end-time …` stays ONE aws command instead of being cut at the parentheses."""
    out, subs, i, n, quote = [], [], 0, len(s), None
    while i < n:
        c = s[i]
        if quote == "'":
            out.append(c)
            quote = None if c == "'" else quote
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            out.append(s[i:i + 2])
            i += 2
            continue
        if c in "'\"" and quote is None:
            quote = c
        elif c == '"' and quote == '"':
            quote = None
        if s.startswith("$(", i) or c == "`":
            arith = s.startswith("$((", i)
            if c == "`":
                j = s.find("`", i + 1)
                j, start = (n if j == -1 else j), i + 1
            else:
                j, start = substitution_end(s, i + 2), i + 2
            inner, nested = extract_substitutions(s[start:j] if not arith else s[i + 3:max(i + 3, j - 1)])
            if not arith:
                subs.append(inner)
            subs.extend(nested)
            out.append("__SUBST__")  # part of the word it sits in: S=$(…) stays an assignment
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out), subs


def strip_comments(s):
    """Drop shell comments the way bash does: `#` starts one only at the start of a word (after whitespace, a
    newline or an operator) and outside quotes. shlex's own comment handling also cuts `a#b` mid-word, which
    would hide everything after it from the guard."""
    out, i, n, quote = [], 0, len(s), None
    while i < n:
        c = s[i]
        if quote:
            out.append(c)
            if c == "\\" and quote == '"' and i + 1 < n:
                out.append(s[i + 1])
                i += 2
                continue
            quote = None if c == quote else quote
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            out.append(s[i:i + 2])
            i += 2
            continue
        if c in "'\"":
            quote = c
        elif c == "#" and (i == 0 or s[i - 1] in " \t\n;&|()<>"):
            j = s.find("\n", i)
            i = n if j == -1 else j
            continue
        out.append(c)
        i += 1
    return "".join(out)


ANSI_C_ESCAPE = re.compile(r"\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3})|c(.)|(.))", re.S)
ANSI_C_SIMPLE = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v",
                 "\\": "\\", "'": "'", '"': '"', "?": "?"}


def _ansi_c_char(m):
    hx, u, big_u, octal, ctrl, other = m.groups()
    if hx or u or big_u:
        cp = int(hx or u or big_u, 16)
        return chr(cp) if cp <= 0x10FFFF else ""
    if octal:
        return chr(int(octal, 8) & 0xFF)
    if ctrl is not None:
        return chr(ord(ctrl) & 0x1F)
    return ANSI_C_SIMPLE.get(other, "\\" + other)


def expand_ansi_c(s):
    """Rewrite each $'...' string (bash's ANSI-C quoting) as a plain single-quoted one. Inside $'...' a backslash
    escapes the next character, so \\' does not end the string. shlex and strip_comments don't know the form, and
    would read `$'\\' #'; git push` as ending in a comment, though bash runs the push."""
    out, i, n, quote = [], 0, len(s), None
    while i < n:
        c = s[i]
        if quote:
            out.append(c)
            if c == "\\" and quote == '"' and i + 1 < n:
                out.append(s[i + 1])
                i += 2
                continue
            quote = None if c == quote else quote
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            out.append(s[i:i + 2])
            i += 2
            continue
        if c == "$" and s.startswith("'", i + 1):
            j = i + 2
            while j < n and s[j] != "'":
                j += 2 if s[j] == "\\" else 1
            if j >= n:  # unterminated: leave it for shlex to reject, so the guard fails closed
                out.append(s[i:])
                break
            text = ANSI_C_ESCAPE.sub(_ansi_c_char, s[i + 2:j]).split("\x00", 1)[0]  # bash ends the string at NUL
            out.append(shlex.quote(text))
            i = j + 1
            continue
        if c in "'\"":
            quote = c
        out.append(c)
        i += 1
    return "".join(out)


def normalize(cmd):
    """What bash does to a command line before it splits words: a backslash-newline is deleted (not turned into a
    space, so `a\\<newline>#b` is one word), $'...' strings are read, and comments are dropped."""
    return strip_comments(expand_ansi_c(cmd.replace("\\\n", "")))


def is_op(tok):
    return tok != "" and all(c in ";&|()<>\n" for c in tok)


def segments(cmd):
    lex = shlex.shlex(cmd, posix=True, punctuation_chars=";&|()<>\n")
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    lex.commenters = ""  # bash comments start only at a word boundary: strip_comments handles them
    segs, cur, in_cond = [], [], False
    for tok in lex:
        # `[[ … ]]` holds a condition, not commands (its substitutions were taken out already): `[[ $s =~ ^(A|B)$ ]]`
        # read A and B as programs. The guard ends it at the first `]]` word, quoted or not; bash ends it at the
        # first unquoted one, never earlier, so nothing the shell runs is skipped.
        if in_cond:
            in_cond = tok != "]]"
            if not in_cond:
                cur.append(tok)
            continue
        if tok == "[[" and all(t in SKIP_WORDS for t in cur):
            in_cond = True
            cur.append(tok)
            continue
        # `name() {` / `function name() {` defines a shell function: mark it, so its body is checked where it's CALLED
        if tok == "()" and (len(cur) == 1 or (len(cur) == 2 and cur[0] == "function")) and FUNC_NAME.fullmatch(cur[-1]):
            segs.append(["__FUNCDEF__", cur[-1]])
            cur = []
            continue
        # `<(…)` / `>(…)` process substitution opens a new command, it is not a redirection
        if tok in ("<(", ">(") or (is_op(tok) and "<" not in tok and ">" not in tok):
            if cur:
                segs.append(cur)
            cur = []
        else:
            cur.append(tok)
    if in_cond:
        raise ValueError("unclosed [[")
    if cur:
        segs.append(cur)
    out = []
    for seg in segs:  # `function name { …` (no parens) arrives as one segment: split the header from the body
        if len(seg) >= 3 and seg[0] == "function" and FUNC_NAME.fullmatch(seg[1]) and seg[2] == "{":
            out += [["__FUNCDEF__", seg[1]], seg[2:]]
        else:
            out.append(seg)
    return out


def take_function_body(queue, i):
    """queue[i] is a __FUNCDEF__ marker: return the index just past the `{ … }` body that follows it (i + 1 if none)."""
    j, depth = i + 1, 0
    while j < len(queue):
        depth += queue[j].count("{") - queue[j].count("}")
        j += 1
        if depth <= 0:
            break
    return j if depth <= 0 and j > i + 1 and queue[i + 1][:1] == ["{"] else i + 1


def split_redirects(seg):
    """Return (words without redirections, redirection targets)."""
    words, targets, i = [], [], 0
    while i < len(seg):
        t = seg[i]
        if is_op(t) and ">" in t:
            if i + 1 < len(seg) and not re.fullmatch(r"&?\d+|-", seg[i + 1]):
                targets.append(seg[i + 1])
            i += 2
            continue
        if is_op(t) and "<" in t:
            i += 2
            continue
        words.append(t)
        i += 1
    return words, targets


def command_of(words):
    """Return (command name, args, inline assignments); name is None for keyword-only segments and UNSEEN for a
    command word built from a variable or a substitution (`$CMD`, `"$@"`, `$(echo git)`, `$X/grep`). The guard
    doesn't work out what a variable holds: every bypass of the versions that tried was in that code."""
    assigns, i = {}, 0
    while i < len(words):
        t = words[i]
        if ASSIGN.match(t):
            k, v = t.split("=", 1)
            assigns[k] = v
            i += 1
            continue
        if t in SKIP_WORDS:
            i += 1
            continue
        if t in BENIGN_SEGMENT_START:
            return None, [], assigns
        base = t.rsplit("/", 1)[-1]
        if base in STRING_RUNNERS:
            return UNSEEN, words[i + 1:], assigns
        if base in WRAPPERS or base in RUNNERS:
            i += 1
            values, strings = WRAPPER_VALUE_OPTS.get(base, set()), WRAPPER_STRING_OPTS.get(base, set())
            for skip in (WRAPPER_POSITIONALS.get(base, 0), 0):  # options, the positionals, then options again (`flock f -c …`)
                while i < len(words) and words[i].startswith("-"):
                    w = words[i]
                    if w.split("=", 1)[0] in strings or any(len(o) == 2 and w.startswith(o) for o in strings):
                        return UNSEEN, words[i + 1:], assigns  # `-S'git push …'` glued counts too
                    i += 2 if w in values else 1
                i += skip
            continue
        if base == "pipx" and i + 1 < len(words) and words[i + 1] == "run":
            i += 2
            continue
        break
    if i >= len(words):
        return None, [], assigns
    word = words[i]
    if "$" in word or "__SUBST__" in word:  # anywhere in the word: `$X/grep` can word-split into any command
        return UNSEEN, words[i + 1:], assigns
    if word == ".":  # `. file` is `source file`
        return ".", words[i + 1:], assigns
    name = word.rsplit("/", 1)[-1]
    if not re.fullmatch(r"[A-Za-z0-9_.][\w.+-]*", name) or not re.search(r"[A-Za-z]", name):
        return None, [], assigns  # `$G`, `-`, `*`, `000`, `--end-time`: debris, not a command
    return name, words[i + 1:], assigns


def resolve(base, p):
    p = os.path.expanduser(p)
    return os.path.normpath(p if os.path.isabs(p) else os.path.join(base, p))


def run(args, cwd):
    try:
        r = subprocess.run(args, cwd=cwd if os.path.isdir(cwd) else None, capture_output=True, text=True,
                           timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def repo_name(d):
    url = run(["git", "-C", d, "remote", "get-url", "origin"], d)
    if not url:
        return None
    name = url.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    return name[:-4] if name.endswith(".git") else name


def current_branch(d):
    return run(["git", "-C", d, "rev-parse", "--abbrev-ref", "HEAD"], d)


def gh_lookup(args, repo, cwd):
    if OFFLINE:
        return None
    return run(["gh", *args, *(["-R", repo] if repo else [])], cwd)


def positionals(args, value_opts=None):
    value_opts = value_opts or set()
    pos, flags, values, i = [], [], {}, 0
    while i < len(args):
        t = args[i]
        if t.startswith("-") and t != "-":
            key = t.split("=", 1)[0]
            flags.append(key)
            if "=" in t:
                values[key] = t.split("=", 1)[1]
            elif key in value_opts and i + 1 < len(args):
                values[key] = args[i + 1]
                i += 1
            i += 1
            continue
        pos.append(t)
        i += 1
    return pos, flags, values


def check_aws(args, profile_env, ask):
    explicit, pos, i = None, [], 0
    while i < len(args):
        t = args[i]
        if t.startswith("--"):
            key = t.split("=", 1)[0]
            if key == "--profile":
                explicit = t.split("=", 1)[1] if "=" in t else (args[i + 1] if i + 1 < len(args) else "")
                i += 1 if "=" in t else 2
                continue
            if t in AWS_FLAG_ONLY or "=" in t or len(pos) >= 2:
                i += 1
                continue
            i += 2  # global option with a value, before the service/operation
            continue
        pos.append(t)
        i += 1
    is_prod = is_prod_profile(explicit if explicit is not None else (profile_env or ""))
    if not is_prod or not pos:
        return
    service, op = pos[0], (pos[1] if len(pos) > 1 else "")
    if service == "s3":
        if op in ("ls", "presign") or (op in ("cp", "sync") and not pos[-1].startswith("s3://")):
            return
    elif AWS_READ_OP.match(op) or service == "help":
        return
    ask.append(f"`aws {service} {op}` against the PROD account")


def check_sls(args, env, seg_prod, ask):
    pos, _, values = positionals(args, {"--stage", "-s", "--aws-profile", "--function", "-f", "--region",
                                             "-r", "--config", "-c", "--param", "--data", "-d", "--path", "-p"})
    verb = pos[0] if pos else ""
    if verb not in SLS_MUTATING or (verb == "invoke" and len(pos) > 1 and pos[1] == "local"):
        return
    stage = values.get("--stage") or values.get("-s") or env.get("STAGE") or ""
    prod = stage.lower() in PROD_STAGES or UNREADABLE.search(stage) or env.get("ENV", "").endswith("-prod") or seg_prod
    if prod:
        ask.append(f"`sls {verb}` targeting PROD (stage {stage or env.get('ENV') or 'prod account'})")


def check_gh(args, cur_dir, ask):
    pos, flags, values = positionals(args, GH_VALUE_OPTS)
    repo = values.get("-R") or values.get("--repo")
    if pos[:1] == ["release"] and len(pos) > 1 and pos[1] in ("create", "delete", "edit", "upload",
                                                                "delete-asset"):
        ask.append(f"`gh release {pos[1]}` — releases trigger a PROD deploy")
    elif pos[:1] in (["secret"], ["variable"]) and len(pos) > 1 and pos[1] in ("set", "delete", "remove"):
        ask.append(f"`gh {pos[0]} {pos[1]}` changes the secrets or variables deploys and CI read")
    elif pos[:2] == ["workflow", "run"]:
        wf = pos[2] if len(pos) > 2 else ""
        if not wf or wf.isdigit() or "prod" in wf.lower():
            ask.append(f"`gh workflow run {wf or '(picker)'}` — dispatches a PROD deploy workflow")
    elif pos[:2] == ["run", "rerun"]:
        rid = pos[2] if len(pos) > 2 else ""
        name = gh_lookup(["run", "view", rid, "--json", "workflowName", "-q", ".workflowName"], repo,
                         cur_dir) if rid else None
        if name is None or "prod" in name.lower():
            ask.append(f"`gh run rerun {rid}` — workflow {name or 'unknown'} may be a PROD deploy")
    elif pos[:2] == ["pr", "merge"]:
        if "--admin" in flags:
            ask.append("`gh pr merge --admin` bypasses branch protection")
            return
        # Branch protection and rulesets are unavailable on the free plan (API 403, measured 2026-10-17), so this
        # is the only check on a merge: it asks when the checks aren't all green or the base ships to users.
        target = (repo or repo_name(cur_dir) or "").rsplit("/", 1)[-1]
        info = gh_lookup(["pr", "view", *pos[2:3], "--json", "baseRefName,mergeStateStatus", "-q",
                          '.baseRefName + " " + .mergeStateStatus'], repo, cur_dir)
        base, state = info.split(" ", 1) if info and " " in info else (None, None)
        if target in PROTECTED_REPOS and base in (None, "main"):
            ask.append(f"`gh pr merge` into {target} {base or '(base unknown)'} — its main deploys "
                       "to PROD")
        elif state != "CLEAN" or not base or (target, base) in PROD_ON_MERGE:
            ask.append(f"`gh pr merge` into {target or 'this repo'} {base or '(base unknown)'}: GitHub enforces "
                       f"no review or required check here, so this prompt is the review. Merge state "
                       f"{state or 'unknown'} (CLEAN = all checks green; UNSTABLE = a check failed or is pending)")
    elif pos[:1] == ["api"]:
        path = pos[1] if len(pos) > 1 else ""
        method = (values.get("-X") or values.get("--method") or "").upper()
        writes = method in ("POST", "PUT", "PATCH", "DELETE") or any(
            f in flags for f in ("-f", "-F", "--field", "--raw-field", "--input"))
        if writes and re.search(r"/(releases|dispatches|merges?)\b|/git/refs", path):
            ask.append(f"`gh api {method or 'POST'} {path}` — release/dispatch/merge endpoint")


def dest_of(refspec, d):
    dst = refspec.lstrip("+")
    dst = dst.split(":", 1)[1] if ":" in dst else dst
    if dst in ("HEAD", "@", ""):
        dst = current_branch(d) or ""
    return dst[len("refs/heads/"):] if dst.startswith("refs/heads/") else dst


def check_git(args, cur_dir, ask):
    d, i = cur_dir, 0
    while i < len(args):
        t = args[i]
        if t == "-C" and i + 1 < len(args):
            d = resolve(d, args[i + 1])
            i += 2
            continue
        if t in ("-c", "--git-dir", "--work-tree", "--namespace") and i + 1 < len(args):
            i += 2
            continue
        if t.startswith("-"):
            i += 1
            continue
        break
    if i >= len(args):
        return
    sub, rest = args[i], args[i + 1:]
    shorts = [a for a in rest if re.fullmatch(r"-[A-Za-z]+", a)]
    if sub == "push":
        pos, flags, _ = positionals(rest, {"-o", "--push-option", "--repo", "--receive-pack", "--exec"})
        hard = (any(f in ("--force", "--mirror", "--delete", "--prune") for f in flags)
                or any("f" in s or "d" in s for s in shorts)
                or any(p.startswith(("+", ":")) for p in pos[1:]))
        lease = any(f.startswith("--force-with-lease") or f == "--force-if-includes" for f in flags)
        branches = [dest_of(r, d) for r in pos[1:]] or [current_branch(d) or ""]
        force = hard or (lease and any(not b or b in SHARED_BRANCHES for b in branches))
        if force:
            ask.append("`git push` with force/delete rewrites or deletes remote history")
        if STRICT and any(UNREADABLE.search(a) for a in rest):  # strict: a flag or refspec in a variable may force
            ask.append("`git push` with a flag or branch the guard can't read (strict mode)")
        if "--no-verify" in flags:
            ask.append("`git push --no-verify` skips hooks")
        if repo_name(d) in PROTECTED_REPOS:
            dests = [dest_of(r, d) for r in pos[1:]] or [current_branch(d) or ""]
            if "main" in dests:
                ask.append(f"push to {repo_name(d)} main = PROD deploy (push to a non-main branch instead)")
    elif sub == "commit":
        if "--no-verify" in rest or any("n" in s for s in shorts):
            ask.append("`git commit --no-verify` skips hooks")


def write_targets(name, args, redirects):
    targets = list(redirects)
    plain = [a for a in args if not a.startswith("-")]
    if name == "tee":
        targets += plain
    elif name in ("sed", "gsed") and any(a.startswith("-i") or a == "--in-place" for a in args):
        targets += plain
    elif name == "perl" and any(re.fullmatch(r"-[A-Za-z]*i\S*", a) for a in args):
        targets += plain
    elif name in ("cp", "mv", "install", "ln", "rsync") and plain:
        targets.append(plain[-1])
    elif name == "truncate":
        targets += plain
    elif name == "dd":
        targets += [a[3:] for a in args if a.startswith("of=")]
    return targets


def lock_restores(name, args, targets, cur_dir, copies):
    """`targets` less a lock file put back from this command's own byte copy of that same file. `cp <lock> <copy>`
    records the copy; a later `cp <copy> <lock>` into the same path restores bytes the package manager wrote,
    which is not a hand edit (a check script putting pubspec.lock back after a Flutter step rewrote it). Any other write to a recorded copy forgets it, so a copy edited in between still counts as
    writing the lock file. `copies` ({copy path: lock path}) lives for one command line, function bodies included."""
    for t in targets:
        copies.pop(resolve(cur_dir, t), None)
    plain = [a for a in args if not a.startswith("-")]
    if name != "cp" or len(plain) != 2:
        return targets
    src, dst = plain
    if LOCK_FILE.search(src) and not LOCK_FILE.search(dst):
        copies[resolve(cur_dir, dst)] = resolve(cur_dir, src)
    elif LOCK_FILE.search(dst) and copies.get(resolve(cur_dir, src)) == resolve(cur_dir, dst):
        return [t for t in targets if t != dst]
    return targets


def write_allowed(path, cur_dir):
    """allow_writes: glob patterns (`*` crosses folders) for secret or lock files the agent may write, such as a .env
    copied into a new worktree. A relative pattern is matched against the path relative to the project folder
    ($CLAUDE_PROJECT_DIR); an absolute or ~/ pattern against the absolute path. Case-sensitive, so it never allows
    more than it names. The one setting that loosens a rule: keep it narrow."""
    if not ALLOW_WRITES:
        return False
    full = os.path.normpath(resolve(cur_dir or os.getcwd(), os.path.expanduser(path)))
    project = os.path.normpath(os.environ.get("CLAUDE_PROJECT_DIR") or "")
    rel = os.path.relpath(full, project) if project not in ("", ".") and full.startswith(project + os.sep) else None
    for pattern in ALLOW_WRITES:
        pattern = os.path.expanduser(pattern)
        if os.path.isabs(pattern) and fnmatch.fnmatchcase(full, pattern):
            return True
        if not os.path.isabs(pattern) and rel is not None and fnmatch.fnmatchcase(rel, pattern):
            return True
    return False


def check_writes(targets, raw, deny, cur_dir=None):
    for t in targets:
        if (SECRET_FILE.search(t) or LOCK_FILE.search(t)) and write_allowed(t, cur_dir):
            continue  # allow_writes names it (the stacks-map rule below never applies to these names)
        if SECRET_FILE.search(t):
            deny.append(f"BLOCK: {t} looks like a secrets/credential file. Don't write it with Claude (through "
                        "Bash, Edit or Write) — ask the user to change it manually.")
        elif LOCK_FILE.search(t):
            deny.append(f"BLOCK: {t} is a lock file — run the package manager instead of writing it directly.")
        elif t.endswith("stacks-map.js") and FORCE_TRUE.search(raw):
            deny.append("BLOCK: never add force: true in stacks-map.js — it makes serverless-appsync-plugin "
                        "recreate AppSync resolvers instead of updating them.")


def is_dry_run_script(name, args, cur_dir):
    """Prod script runs pass only when the script implements an `--apply` switch (dry run by default) and it's absent."""
    if name not in ("node", "python", "python3") or "--apply" in args:
        return False
    script = next((a for a in args if not a.startswith("-")), None)
    if not script or "scripts/" not in script:
        return False
    try:
        with open(resolve(cur_dir, script), encoding="utf-8", errors="ignore") as fh:
            return "--apply" in fh.read()
    except OSError:
        return False


def read_small(path):
    try:
        if os.path.isfile(path) and os.path.getsize(path) <= 2_000_000:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                return fh.read()
    except OSError:
        pass
    return None


def prod_selection(scoped, args):
    """'prod' / 'nonprod' / None: the credentials this segment's own command line or environment selects —
    --profile / --aws-profile, then AWS_PROFILE, then --stage. An explicit choice beats code-level hints."""
    prof = scoped.get("AWS_PROFILE") or scoped.get("AWS_DEFAULT_PROFILE")
    for i, a in enumerate(args):
        if a in ("--profile", "--aws-profile") and i + 1 < len(args):
            prof = args[i + 1]
        elif a.startswith(("--profile=", "--aws-profile=")):
            prof = a.split("=", 1)[1]
    if prof:
        return "prod" if is_prod_profile(prof) else "nonprod"
    stage = next((args[i + 1] for i, a in enumerate(args[:-1]) if a == "--stage"), None) or next(
        (a.split("=", 1)[1] for a in args if a.startswith("--stage=")), None)
    if stage:
        return "prod" if stage.lower() in PROD_STAGES or UNREADABLE.search(stage) else "nonprod"
    return None


def code_index(args, shell):
    """Where a `-c`-style invocation keeps its code, or None. A shell takes it from the first operand after its
    options when any option cluster contains c (`bash -lc 'cmd'`, `sh -ec 'cmd'`, `bash -o pipefail -c 'cmd'`);
    other interpreters from the word after -c / -e / --eval or a cluster ending in c or e (`python3 -Bc`, `perl -ne`)."""
    if shell:
        has_c, i = False, 0
        while i < len(args):
            a = args[i]
            if a == "--":
                i += 1
                break
            if re.fullmatch(r"[-+][A-Za-z]+", a):
                has_c = has_c or (a[0] == "-" and "c" in a)
                i += 2 if a[-1] in "oO" else 1  # -o / -O take an option name
            elif a in ("--rcfile", "--init-file"):
                i += 2
            elif a.startswith("--"):
                i += 1
            else:
                break
        return i if has_c and i < len(args) else None
    return next((i + 1 for i, a in enumerate(args[:-1])
                 if a in ("-c", "-e", "--eval") or re.fullmatch(r"-[A-Za-z]*[ce]", a)), None)


def visible_code(args, bodies, cur_dir, written, shell=False):
    """The code an interpreter segment will run, when the command shows it: a -c/-e string, a heredoc body, a
    script written earlier in this command, or the script file on disk. None when it can't be seen."""
    idx = code_index(args, shell)
    if idx is not None:
        return args[idx]
    for a in args:
        h = HEREDOC_TOKEN.fullmatch(a)
        if h:
            return bodies.get(int(h.group(1)))
    script = next((a for a in args if not a.startswith("-")), None)
    if script:
        path = resolve(cur_dir, script)
        return written[path] if path in written else read_small(path)
    return None


# `eval "$(aws configure export-credentials --profile P [--format env])"` puts P's keys in the environment. Replaced
# by a marker before parsing: with the PROD profile every later command is treated as running on PROD (keys in the
# environment beat AWS_PROFILE; only aws's own --profile overrides them), so reads pass and writes still ask; with any
# other profile it is a no-op. Only where it is a whole command: `eval "$(…)" git push …` runs the push too. The marker can only make commands more PROD, so writing it by hand weakens nothing.
EXPORT_CREDENTIALS = re.compile(
    r'\beval\s+("?)\$\(\s*aws\s+configure\s+export-credentials((?:\s+--(?:profile|format)(?:\s+|=)[\w.@-]+)+)\s*\)\1'
    r'(?=[ \t]*(?:$|[;&|)\n]))')  # eval joins ALL its words into one command line: nothing may follow the $( … )
PROD_KEYS_MARKER = "__PROD_KEYS__"
# Scripts on disk whose unseen commands were read and run nothing but a sibling script, pinned by the SHA-256 of
# their exact bytes, so a new version asks again until someone reads it and pins it (`shasum -a 256 <file>`). The
# superpowers plugin runs `"${BASH:-bash}" "$here/sdd-…"`; add your own with PROD_GUARD_TRUSTED_SCRIPTS. A rule that read $BASH as bash
# was dropped in review: a script can assign BASH after bash starts (`BASH=/usr/bin/git; "$BASH" push`).
TRUSTED_SCRIPTS = {
    "aed7c6e09fc660417d28898ed975e84651cb9f18f4675141cd475edfb7037f3d":
        "superpowers 7.0.2 skills/subagent-driven-development/scripts/review-package (read 2026-12-07)",
    "0f244a12e146393c552ba62069d3eedcc85cb3f76de67b01f4e11219e5ebbcd8":
        "superpowers 7.0.2 skills/subagent-driven-development/scripts/task-brief (read 2026-12-07)",
}
DEFAULT_TRUSTED = dict(TRUSTED_SCRIPTS)


def _export_credentials(m, text):
    opts = dict(re.findall(r"--(profile|format)(?:\s+|=)([\w.@-]+)", m.group(2)))
    if ("profile" not in opts or opts.get("format", "env") not in ("env", "env-no-export")
            or not command_start(text, m.start())):
        return m.group(0)  # not the idiom (or inside quotes, where it would only print the keys): the usual checks
    return PROD_KEYS_MARKER if is_prod_profile(opts["profile"]) else ":"


def command_start(text, pos):
    """True when text[pos] starts a command outside any quotes. Errs toward False: a `"` inside a $( … ) in double
    quotes reads as closing them, so the idiom there is left for the usual checks (blocked as unseen)."""
    quote, i = None, 0
    while i < pos:
        c = text[i]
        if quote == "'":
            quote = None if c == "'" else quote
        elif c == "\\":
            i += 1
        elif quote == '"':
            quote = None if c == '"' else quote
        elif c in "'\"":
            quote = c
        i += 1
    before = text[:pos].rstrip(" \t")
    return quote is None and (before == "" or before[-1] in ";&|({\n"
                              or re.search(r"(?:^|[\s;&|(])(?:then|do|else)$", before) is not None)


# A command word that is one of the caller's arguments: "$@", $*, ${@:2}, "$1", ${3}. A script or function that forwards
# its arguments (`with-lock.sh LABEL CMD…`, `retry() { "$@"; }`) runs a command its caller's line shows, so the guard checks
# every run of those arguments that could be it (after any number of `shift`s) instead of asking (2026-12-07).
POSITIONAL = re.compile(r"\$(?:[@*]|[1-9]|\{(?:[@*](?::\d+)?|[1-9]\d*)\})")  # not $0: the script or NAME itself
ALL_ARGS = re.compile(r"\$(?:[@*]|\{[@*](?::\d+)?\})")  # the forms that expand to a run of the arguments


def sets_positionals(segs):
    """True when code assigns its positional parameters (`set -- a b`, `set a b`): its "$@" is then not the caller's."""
    for seg in segs:
        if isinstance(seg, tuple):
            continue
        name, args, _ = command_of(split_redirects(seg)[0])
        j = 0
        while name == "set" and j < len(args):
            if re.fullmatch(r"[-+][A-Za-z]*o", args[j]):  # -o / -euo / +o take an option name
                j += 2
                continue
            if args[j] == "--" or not args[j].startswith(("-", "+")):
                return True
            j += 1
    return False


def shell_positionals(args, shell):
    """The words a shell's script or -c code gets as "$@" (`bash x.sh a b`, `bash -c CODE NAME a b`); None from a heredoc."""
    idx = code_index(args, shell)
    if idx is not None:
        return args[idx + 2:]
    if any(HEREDOC_TOKEN.fullmatch(a) for a in args):
        return None
    j = next((k for k, a in enumerate(args) if not a.startswith("-")), None)
    return args[j + 1:] if j is not None else None


def call_positionals(args, top, disk):
    """(words, from_disk) a call passes as "$@": a "$@" among them is the caller's own (all of it: a superset of any
    shifted rest, which is sound because every run is checked); None when the caller's is unknown. Any other word with
    a variable stays as written: run as a command it is unseen, like any variable command word."""
    out = []
    for a in args:
        if ALL_ARGS.fullmatch(a):
            if top is None:
                return None
            out += top[0]
            disk = disk or top[1]
        else:
            out.append(a)
    return out, disk


CUSTOM_IFS = "IFS=custom"  # an env key no command can set or clear (keys never hold "="): IFS was assigned


def forwarded_lines(word, run_words, rest, custom_ifs=False):
    """Every command line a positional command word can run: each run of the arguments that could start it, quoted as
    passed and, for an unquoted expansion, word-split (the guard can't tell "$@" from $@ once parsed). Globbing is not
    modelled, here as everywhere in the guard."""
    starts = [run_words[k:] for k in range(len(run_words))] if ALL_ARGS.fullmatch(word) else [[w] for w in run_words]
    lines = []
    for run in starts:
        lines.append(shlex.join(run + rest))
        split = [w for a in run for w in a.split()]
        if split != run:
            lines.append(shlex.join(split + rest))
    if custom_ifs and starts:  # an unquoted expansion splits on IFS, which this line changed: any split is possible
        lines.append("$unknown")
    return lines


def code_from_disk(args, cur_dir, written, shell):
    """True when a shell runs a script file that was on disk before this command (not -c code, a heredoc, or a
    script this command wrote): its author may not be the agent, so an unseen command in it asks instead of blocking."""
    if code_index(args, shell) is not None or any(HEREDOC_TOKEN.fullmatch(a) for a in args):
        return False
    script = next((a for a in args if not a.startswith("-")), None)
    return bool(script) and resolve(cur_dir, script) not in written


UNSEEN_HINT = ("BLOCKED, not refused: the guard can't see which program `{}` runs (its name is a variable or a $(…) "
               "output), so nothing was decided about the command. Run it again with the program written as a literal "
               "path, e.g. `/abs/path/venv/bin/python \"$S/x.py\"`; variables are fine as arguments. For an "
               "`eval \"$(…)\"`, run the inner command on its own; for PROD keys use exactly "
               "`eval \"$(aws configure export-credentials --profile <profile> --format env)\"`.")


def writes_stacks_map(cmd):
    """A script that opens stacks-map.js for WRITING — directly or through a variable holding its path.
    Merely mentioning the file (docs, this guard's own source) is not a write."""
    direct = re.search(r"\b(?:open\s*\(\s*[\"'][^\"']*stacks-map\.js[\"']\s*,\s*[\"'][wa]"
                       r"|writeFile\w*\s*\(\s*[\"'][^\"']*stacks-map\.js)", cmd)
    var = re.search(r"\b(\w+)\s*=\s*[\"'][^\"']*stacks-map\.js[\"']", cmd)
    via_var = var and re.search(rf"\b(?:open\s*\(\s*{var.group(1)}\s*,\s*[\"'][wa]|writeFile\w*\s*\(\s*{var.group(1)}\b"
                                rf"|{var.group(1)}\.write_text\s*\()", cmd)
    return bool(direct or via_var)



def is_prod_profile(value):
    """An AWS profile or credential value that selects PROD: a configured account id inside it, a configured profile
    name exactly, the sentinel, or a value the guard can't read (`$P`, `$(…)`), which may be PROD."""
    v = value or ""
    return (v == PROD_SENTINEL or any(a in v for a in PROD_ACCOUNTS) or v in PROD_PROFILES
            or bool(UNREADABLE.search(v)))


def prod_name(value, names):
    """A configured PROD name (kube context, terraform workspace): exactly one of them, or one the guard can't read."""
    return bool(value) and (value in names or bool(UNREADABLE.search(value)))


# --- Kubernetes / Helm: writes against a PROD context ask; reads pass. The context is --context / --kube-context, else
# the last `kubectl config use-context` on the line, else the current-context of $KUBECONFIG or ~/.kube/config.
# Under PROD AWS credentials (EKS) the cluster counts as PROD whatever its context is called.
KUBE_USED = "KUBECTX=used"  # an env key no command can set (keys never hold "="): a context this line switched to
KUBE_VALUE_OPTS = {"-n", "--namespace", "--context", "--kube-context", "--kubeconfig", "--cluster", "--user", "-s",
                   "--server", "--token", "-l", "--selector", "-o", "--output", "-f", "--filename", "-c", "--container",
                   "--as", "--as-group", "--request-timeout", "-L", "--label-columns", "--field-selector", "-k",
                   "--kustomize", "--sort-by", "--template", "-p", "--patch", "--type", "--replicas", "--image",
                   "--timeout", "--since", "--tail", "--to-revision", "--values", "--set", "--set-string", "--version",
                   "--repo"}
KUBE_READS = {"get", "describe", "logs", "top", "explain", "api-resources", "api-versions", "version", "cluster-info",
              "diff", "events", "wait", "completion", "options", "help", "config", "kustomize", "plugin"}
HELM_READS = {"list", "ls", "status", "get", "history", "hist", "show", "inspect", "template", "search", "repo",
              "version", "env", "lint", "dependency", "dep", "plugin", "completion", "help", "verify", "pull", "fetch",
              "package", "diff"}


def current_kube_context(scoped, kubeconfig=None):
    path = kubeconfig or scoped.get("KUBECONFIG") or os.environ.get("KUBECONFIG") or os.path.join(
        os.path.expanduser("~"), ".kube", "config")
    path = path.split(os.pathsep)[0]
    if UNREADABLE.search(path):
        return path  # a kubeconfig the guard can't name: unknown, so possibly PROD
    m = re.search(r"^current-context:\s*[\"']?([^\"'\n]+?)[\"']?\s*$", read_small(path) or "", re.M)
    return m.group(1) if m else None


def check_kube(name, args, scoped, prod_creds, ask):
    if not (KUBE_PROD_CONTEXTS or prod_creds):
        return
    pos, _, values = positionals(args, KUBE_VALUE_OPTS)
    ctx = values.get("--context") or values.get("--kube-context")
    if ctx is None:
        ctx = scoped.get(KUBE_USED) or current_kube_context(scoped, values.get("--kubeconfig"))
    if not pos or not (prod_creds or prod_name(ctx, KUBE_PROD_CONTEXTS)):
        return
    verb, sub = pos[0], (pos[1] if len(pos) > 1 else "")
    if name == "helm":
        read = verb in HELM_READS
    else:
        read = (verb in KUBE_READS or (verb == "rollout" and sub in ("status", "history"))
                or (verb == "auth" and sub in ("can-i", "whoami")))
    if not read:
        ask.append(f"`{name} {verb}` against the PROD context {ctx or '(PROD credentials)'}")


def kube_use_context(name, args):
    pos = positionals(args, KUBE_VALUE_OPTS)[0]
    return pos[2] if name in ("kubectl", "oc") and pos[:2] == ["config", "use-context"] and len(pos) > 2 else None


# --- Terraform / OpenTofu / Terragrunt: state-changing commands in a PROD workspace or directory ask. The workspace is
# $TF_WORKSPACE, else .terraform/environment in the working directory (-chdir=…); PROD AWS credentials count too.
TF_WRITES = {"apply", "destroy", "import", "taint", "untaint", "force-unlock", "refresh"}
TF_STATE_WRITES = {"rm", "mv", "push", "replace-provider"}


def check_terraform(name, args, scoped, prod_creds, cur_dir, ask):
    if not (TF_PROD_WORKSPACES or TF_PROD_DIRS or prod_creds):
        return
    chdir = next((a.split("=", 1)[1] for a in args if a.startswith("-chdir=")), None)
    pos = [a for a in args if not a.startswith("-")]
    if pos[:1] in (["run-all"], ["run"]):  # terragrunt run-all apply
        pos = pos[1:]
    if not pos:
        return
    verb, sub = pos[0], (pos[1] if len(pos) > 1 else "")
    if not (verb in TF_WRITES or (verb == "state" and sub in TF_STATE_WRITES) or (verb == "workspace" and sub == "delete")):
        return
    d = resolve(cur_dir, chdir) if chdir else cur_dir
    ws = (scoped.get("TF_WORKSPACE") or os.environ.get("TF_WORKSPACE")
          or (read_small(os.path.join(d, ".terraform", "environment")) or "default").strip())
    where = "/" + d.strip("/") + "/"
    in_dir = any("/" + frag.strip("/") + "/" in where for frag in TF_PROD_DIRS)
    if prod_creds or prod_name(ws, TF_PROD_WORKSPACES) or in_dir or UNREADABLE.search(chdir or ""):
        what = f"{verb} {sub}" if verb in ("state", "workspace") else verb
        ask.append(f"`{name} {what}` in the PROD workspace/directory ({ws}, {d})")


# --- Databases: a client pointed at a PROD host asks unless the statements it runs are visible and only read.
DB_CLIENTS = {"psql", "mysql", "mariadb", "mongosh", "mongo"}
SQL_WRITE = re.compile(
    r"\b(?:insert|update|delete|merge|upsert|replace|drop|alter|truncate|create|grant|revoke|vacuum|reindex|cluster"
    r"|comment\s+on|lock|call|do|refresh\s+materialized|import|load\s+data|copy\s+\S+\s+from)\b|\\copy\s+\S+\s+from", re.I)
MONGO_WRITE = re.compile(r"\.(?:insert\w*|update\w*|delete\w*|remove|drop\w*|replace\w*|bulkWrite|findOneAnd\w+"
                         r"|create\w*|rename\w*)\s*\(|\brunCommand\s*\(")
DB_SQL_OPTS = {"psql": ("-c", "--command"), "mysql": ("-e", "--execute"), "mariadb": ("-e", "--execute"),
               "mongosh": ("--eval",), "mongo": ("--eval",)}
DB_FILE_OPTS = {"psql": ("-f", "--file"), "mysql": (), "mariadb": (), "mongosh": ("--file", "-f"), "mongo": ()}
DB_HOST_ENV = {"psql": ("PGHOST", "DATABASE_URL"), "mysql": ("MYSQL_HOST",), "mariadb": ("MYSQL_HOST",),
               "mongosh": (), "mongo": ()}


def db_is_prod(name, args, scoped):
    text = " ".join(args)
    if any(h in text for h in DB_PROD_HOSTS):
        return True
    for var in re.findall(r"\$\{?([A-Za-z_]\w*)", text) + list(DB_HOST_ENV.get(name, ())):
        value = scoped.get(var) or os.environ.get(var) or ""
        if var in DB_PROD_URL_VARS and (var in text or value) or any(h in value for h in DB_PROD_HOSTS):
            return True
    return False


def check_db(name, args, scoped, cur_dir, body, ask):
    if not (DB_PROD_HOSTS or DB_PROD_URL_VARS) or not db_is_prod(name, args, scoped):
        return
    code, i, seen_any = [], 0, False
    while i < len(args):
        a, nxt = args[i], (args[i + 1] if i + 1 < len(args) else None)
        key, glued = (a.split("=", 1) + [None])[:2] if a.startswith("--") else (a, None)
        if key in DB_SQL_OPTS.get(name, ()) or key in DB_FILE_OPTS.get(name, ()):
            value = glued if glued is not None else nxt
            seen_any = True
            if value is None:
                code.append(None)
            elif key in DB_FILE_OPTS.get(name, ()):
                code.append(read_small(resolve(cur_dir, value)))
            else:
                code.append(value)
            i += 1 if glued is not None else 2
            continue
        if name in ("mongosh", "mongo") and a.endswith(".js") and not a.startswith("-"):
            seen_any = True
            code.append(read_small(resolve(cur_dir, a)))
        i += 1
    if body is not None:
        seen_any = True
        code.append(body)
    writes = MONGO_WRITE if name in ("mongosh", "mongo") else SQL_WRITE
    if not seen_any or any(c is None for c in code):
        ask.append(f"`{name}` on a PROD database, and the statements it runs aren't visible")
    elif any(writes.search(c) for c in code):
        ask.append(f"`{name}` WRITES to a PROD database")


def check_deploys(name, args, ask):
    """deploy_commands: "vercel --prod", "fly deploy": the program, then words that must all appear (in any order)."""
    for spec in DEPLOY_COMMANDS:
        words = spec.split()
        if words and name == words[0] and all(w in args or any(a.startswith(w + "=") for a in args)
                                              for w in words[1:]):
            ask.append(f"`{spec}` is a configured PROD deploy")
            return



# --- Google Cloud: gcloud / gsutil / bq writes against a PROD project ask. The project is --project / --project_id, else
# the line's `gcloud config set project`, else $CLOUDSDK_CORE_PROJECT, else the active gcloud configuration's.
GCP_USED = "GCPPROJECT=used"  # an env key no command can set: a project this line switched to
GCP_READS = {"list", "describe", "get-iam-policy", "get-value", "read", "tail", "info", "version", "help", "config",
             "auth", "components", "search-all-resources", "search-all-iam-policies", "get", "show", "ls", "cat", "stat",
             "du", "hash", "logs", "print-access-token", "print-identity-token", "head", "explain", "wait", "validate"}
GCP_VALUE_OPTS = {"--project", "--project_id", "--configuration", "--account", "--format", "--filter", "--region",
                  "--zone", "--limit", "--sort-by", "--impersonate-service-account", "--location", "-p"}


def default_gcp_project(scoped=None):
    cfg_dir = (scoped or {}).get("CLOUDSDK_CONFIG") or os.environ.get("CLOUDSDK_CONFIG") or os.path.join(os.path.expanduser("~"), ".config", "gcloud")
    active = (read_small(os.path.join(cfg_dir, "active_config")) or "default").strip()
    m = re.search(r"^\s*project\s*=\s*(\S+)", read_small(os.path.join(cfg_dir, "configurations", f"config_{active}"))
                  or "", re.M)
    return m.group(1) if m else None


def check_gcp(name, args, scoped, ask):
    if not GCP_PROD_PROJECTS:
        return
    pos, _, values = positionals(args, GCP_VALUE_OPTS)
    project = (values.get("--project") or values.get("--project_id") or scoped.get(GCP_USED)
               or scoped.get("CLOUDSDK_CORE_PROJECT") or os.environ.get("CLOUDSDK_CORE_PROJECT") or default_gcp_project(scoped))
    if not pos or not prod_name(project, GCP_PROD_PROJECTS):
        return
    if name == "bq":
        verb = pos[0]
        sql = " ".join(pos[1:])
        write = verb not in ("ls", "show", "head", "help", "version", "query") or (verb == "query" and (
            not sql or SQL_WRITE.search(sql)))
    elif name == "gsutil":
        verb = pos[0]
        download = verb in ("cp", "rsync") and not pos[-1].startswith("gs://")
        write = not (verb in GCP_READS or download)
    else:
        verb = next((w for w in pos if w in GCP_READS or w in ("create", "delete", "update", "deploy", "set")), pos[-1])
        write = verb not in GCP_READS or (pos[:2] == ["storage", "cp"] and pos[-1].startswith("gs://"))
        if pos[:2] in (["storage", "rm"], ["storage", "mv"], ["storage", "rsync"]):
            write = True
    if write:
        ask.append(f"`{name} {' '.join(pos[:3])}` against the PROD project {project}")


def gcp_set_project(name, args):
    pos = positionals(args, GCP_VALUE_OPTS)[0]
    return pos[3] if name == "gcloud" and pos[:3] == ["config", "set", "project"] and len(pos) > 3 else None


# --- Pulumi: state-changing commands on a PROD stack ask; with no --stack the guard can't tell the stack, so they ask.
PULUMI_WRITES = {"up", "update", "destroy", "refresh", "import", "cancel", "watch"}
PULUMI_STATE_WRITES = {"delete", "unprotect", "rename", "move", "edit", "upgrade", "repair"}


def check_pulumi(args, ask):
    if not PULUMI_PROD_STACKS:
        return
    pos, _, values = positionals(args, {"--stack", "-s", "--cwd", "-C", "--message", "-m", "--target", "-t",
                                        "--parallel", "-p", "--config", "-c", "--config-file"})
    verb, sub = (pos + ["", ""])[:2]
    if not (verb in PULUMI_WRITES or (verb == "state" and sub in PULUMI_STATE_WRITES)
            or (verb == "stack" and sub in ("rm", "remove"))):
        return
    stack = values.get("--stack") or values.get("-s")
    if stack is None:
        ask.append(f"`pulumi {verb}` with no --stack: the guard can't tell whether it's a PROD stack")
    elif prod_name(stack, PULUMI_PROD_STACKS) or stack.rsplit("/", 1)[-1] in PULUMI_PROD_STACKS:
        ask.append(f"`pulumi {verb}` on the PROD stack {stack}")


# --- docker push of a PROD image (glob patterns), including `buildx build --push -t …`.
def check_docker(args, ask):
    if not DOCKER_PROD_IMAGES:
        return
    images, i, pos = [], 0, []
    while i < len(args):
        a = args[i]
        if a in ("-t", "--tag") and i + 1 < len(args):
            images.append(args[i + 1])
            i += 2
            continue
        if a.startswith("--tag="):
            images.append(a.split("=", 1)[1])
        elif not a.startswith("-"):
            pos.append(a)
        i += 1
    pushing = "--push" in args or any("push=true" in a for a in args)
    if pos[:1] == ["push"] or pos[:2] == ["image", "push"]:
        images = [w for w in pos[1:] if w != "push"][:1]
    elif not (pos[:1] == ["build"] or pos[:2] == ["buildx", "build"]) or not pushing:
        return
    for image in images:
        if UNREADABLE.search(image) or any(fnmatch.fnmatchcase(image, pat) for pat in DOCKER_PROD_IMAGES):
            ask.append(f"`docker push` of the PROD image {image}")
            return


# --- Publishing a package to a public registry can't be taken back: it always asks (a --dry-run passes).
PUBLISH = {"npm": ("publish", "unpublish", "deprecate"), "pnpm": ("publish",), "yarn": ("publish",),
           "cargo": ("publish", "yank"), "twine": ("upload",), "gem": ("push", "yank"), "poetry": ("publish",),
           "uv": ("publish",), "flit": ("publish",), "hatch": ("publish",), "lerna": ("publish",),
           "changeset": ("publish",)}


def check_publish(name, args, ask):
    pos = [a for a in args if not a.startswith("-")]
    if name == "yarn" and pos[:2] == ["npm", "publish"]:
        pos = pos[1:]
    if name in PUBLISH and pos[:1] and pos[0] in PUBLISH[name] and "--dry-run" not in args:
        ask.append(f"`{name} {pos[0]}` publishes to a public registry")


# --- Supabase: remote changes on a PROD project (--project-ref, else the linked supabase/.temp/project-ref).
SUPABASE_WRITES = {("db", "push"), ("db", "reset"), ("functions", "deploy"), ("functions", "delete"),
                   ("secrets", "set"), ("secrets", "unset"), ("migration", "repair"), ("storage", "rm"),
                   ("storage", "mv"), ("projects", "delete"), ("branches", "delete")}


def check_supabase(args, cur_dir, ask):
    if not SUPABASE_PROD_REFS:
        return
    pos, flags, values = positionals(args, {"--project-ref", "--workdir", "--db-url", "-p", "--password", "-o"})
    if tuple(pos[:2]) not in SUPABASE_WRITES or "--local" in flags or (pos[:2] == ["db", "reset"] and "--linked" not in flags):
        return
    ref, d = values.get("--project-ref"), resolve(cur_dir, values.get("--workdir") or ".")
    for _ in range(4):
        if ref is not None:
            break
        ref = (read_small(os.path.join(d, "supabase", ".temp", "project-ref")) or "").strip() or None
        d = os.path.dirname(d)
    if ref is not None and prod_name(ref, SUPABASE_PROD_REFS):
        ask.append(f"`supabase {' '.join(pos[:2])}` on the PROD project {ref}")


# --- Edit/Write tools and MCP servers: the same file rules as Bash writes, and PROD MCP servers' write tools.
EDIT_TOOLS = {"Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path"}
MCP_WRITE_WORDS = {"create", "delete", "update", "insert", "upsert", "drop", "remove", "put", "write", "set", "execute",
                   "exec", "run", "apply", "deploy", "truncate", "alter", "grant", "revoke", "purge", "kill",
                   "terminate", "restore", "reset", "patch", "modify", "send", "invoke", "publish", "rotate"}
MCP_READ_VERBS = {"get", "list", "describe", "read", "search", "fetch", "query", "select", "show", "view", "find",
                  "count", "explain", "inspect", "lookup", "tail", "logs", "head", "check", "status", "info", "whoami",
                  "version", "ping", "scan", "browse", "preview", "diff", "validate"}


def tool_strings(node):
    if isinstance(node, dict):
        return [x for v in node.values() for x in tool_strings(v)]
    if isinstance(node, list):
        return [x for v in node for x in tool_strings(v)]
    return [node] if isinstance(node, str) else []


def check_mcp(tool, tool_input, ask):
    """mcp__<server>__<tool>: on a PROD server, a tool whose name starts with a read verb passes unless it carries SQL
    that writes; any other tool asks."""
    parts = tool.split("__", 2)
    server, name = (parts[1], parts[2]) if len(parts) == 3 else ("", "")
    if not prod_name(server, MCP_PROD_SERVERS):
        return
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower().replace("-", "_").split("_")
    if name in MCP_READ_TOOLS or (words[0] in MCP_READ_VERBS and not MCP_WRITE_WORDS.intersection(words)):
        sqlish = re.search(r"sql|query|execute|statement", name, re.I)
        texts = tool_strings(tool_input) if sqlish else [str(v) for k, v in tool_input.items()
                                                          if k in ("sql", "statement", "statements")]
        if any(SQL_WRITE.search(t) for t in texts):
            ask.append(f"`{name}` on the PROD MCP server {server} runs a write")
        return
    ask.append(f"`{name}` on the PROD MCP server {server} isn't a read")


def decide_tool(tool, tool_input, cwd, mode=None):
    """(decision, [reasons]) for a non-Bash tool call: Edit/Write/MultiEdit/NotebookEdit and mcp__* tools."""
    if CONFIG_ERROR:
        return "ask", [f"prod-guard config error, so PROD can't be checked: {CONFIG_ERROR}"]
    deny, ask = [], []
    if tool in EDIT_TOOLS:
        path = str(tool_input.get(EDIT_TOOLS[tool]) or "")
        text = "\n".join(tool_strings({k: v for k, v in tool_input.items() if k != EDIT_TOOLS[tool]}))
        check_writes([path], text, deny, cwd)
    elif tool.startswith("mcp__"):
        check_mcp(tool, tool_input, ask)
    if deny:
        return "deny", list(dict.fromkeys(deny))
    return ("ask", list(dict.fromkeys(ask))) if ask else (None, [])


def configure(cfg):
    """Set the module's PROD facts from a merged config (load_config); the tests call it with their own."""
    global CONFIG, PROD_ACCOUNTS, PROD_PROFILES, PROTECTED_REPOS, PROD_ON_MERGE, TRUSTED_SCRIPTS, KUBE_PROD_CONTEXTS
    global TF_PROD_WORKSPACES, TF_PROD_DIRS, DB_PROD_HOSTS, DB_PROD_URL_VARS, DEPLOY_COMMANDS, PROD_CREDENTIAL, PROD_TEXT
    global GCP_PROD_PROJECTS, PULUMI_PROD_STACKS, DOCKER_PROD_IMAGES, SUPABASE_PROD_REFS, MCP_PROD_SERVERS
    global MCP_READ_TOOLS, STRICT, ALLOW_WRITES
    CONFIG = cfg
    aws, kube, tf, db = (cfg.get(k, {}) for k in ("aws", "kubernetes", "terraform", "databases"))
    PROD_ACCOUNTS, PROD_PROFILES = aws.get("prod_accounts", []), aws.get("prod_profiles", [])
    PROTECTED_REPOS = set(cfg.get("protected_repos", []))
    PROD_ON_MERGE = {tuple(x.split(":", 1)) if ":" in x else (x, "main") for x in cfg.get("prod_on_merge", [])}
    TRUSTED_SCRIPTS = {**DEFAULT_TRUSTED, **{h: "trusted_scripts" for h in cfg.get("trusted_scripts", [])}}
    KUBE_PROD_CONTEXTS = kube.get("prod_contexts", [])
    TF_PROD_WORKSPACES, TF_PROD_DIRS = tf.get("prod_workspaces", []), tf.get("prod_dirs", [])
    DB_PROD_HOSTS, DB_PROD_URL_VARS = db.get("prod_hosts", []), db.get("prod_url_vars", [])
    DEPLOY_COMMANDS = cfg.get("deploy_commands", [])
    GCP_PROD_PROJECTS = cfg.get("gcp", {}).get("prod_projects", [])
    PULUMI_PROD_STACKS = cfg.get("pulumi", {}).get("prod_stacks", [])
    DOCKER_PROD_IMAGES = cfg.get("docker", {}).get("prod_images", [])
    SUPABASE_PROD_REFS = cfg.get("supabase", {}).get("prod_project_refs", [])
    MCP_PROD_SERVERS = cfg.get("mcp", {}).get("prod_servers", [])
    MCP_READ_TOOLS = set(cfg.get("mcp", {}).get("read_tools", []))
    STRICT = bool(cfg.get("strict")) or setting("STRICT") == "1"
    ALLOW_WRITES = cfg.get("allow_writes", [])
    # Credential SELECTION of PROD in code (profile_name=…, AWS_PROFILE=…, --profile …, fromIni({profile: …})): the
    # value holds a PROD account id, or is a PROD profile name. A bare mention of the account id is data, not use.
    choose = r"(?:profile_name|profile|AWS_PROFILE|AWS_DEFAULT_PROFILE|--profile|--aws-profile)[\"'\]\s]*[:=,]?\s*[\"']?"
    alts = [r"[^\"'\s,)]*" + re.escape(a) for a in PROD_ACCOUNTS] + [re.escape(n) + r"(?![\w.@-])" for n in PROD_PROFILES]
    PROD_CREDENTIAL = re.compile(choose + "(?:" + "|".join(alts) + ")") if alts else NEVER
    names = [re.escape(a) for a in PROD_ACCOUNTS] + word_alternation(
        PROD_PROFILES + KUBE_PROD_CONTEXTS + DB_PROD_HOSTS + DB_PROD_URL_VARS + TF_PROD_WORKSPACES + GCP_PROD_PROJECTS
        + PULUMI_PROD_STACKS + SUPABASE_PROD_REFS)
    PROD_TEXT = re.compile("|".join(names + [PROD_TEXT_BASE]), re.I)


def analyze(cmd, cwd, depth=0, env0=None, from_disk=False, prod_keys=False, trusted=False, positionals=None,
            funcs0=None, bodies0=None):
    deny, ask = [], []
    if FORCE_TRUE.search(cmd) and writes_stacks_map(cmd):
        deny.append("BLOCK: a script that writes stacks-map.js with force: true — never add force: true "
                    "in stacks-map.js.")
    try:
        text, bodies = strip_heredocs(cmd)
        bodies = {**(bodies0 or {}), **bodies}  # the caller's too: its function bodies may name them
        text = normalize(text)
        text = EXPORT_CREDENTIALS.sub(lambda m: _export_credentials(m, text), text)
        text, subs = extract_substitutions(text)
        segs = segments(text) + [s for sub in subs for s in segments(normalize(sub))]  # each body in its own context
    except ValueError:
        ask.append("command could not be parsed, so the guard can't check it")
        return deny, ask
    cur_dir, env, written, lock_copies = cwd, dict(env0 or {}), {}, {}
    # functions the caller defined run here too: eval and a forwarded "$@" are the same shell, and a nested shell
    # may get them by `export -f`; carrying them only ever makes the guard check more (2026-12-07)
    queue, funcs, expansions, i = list(segs), dict(funcs0 or {}), 0, -1
    reassigned = sets_positionals(segs)
    if re.search(r"\bIFS\b", cmd):
        env[CUSTOM_IFS] = "1"
    pos_stack = [None if reassigned else positionals]  # (words, from_disk) "$@" holds here, or None when unknown
    while i + 1 < len(queue):
        i += 1
        seg = queue[i]
        if isinstance(seg, tuple):  # the guard's own marks around a function body; text can't produce a tuple
            if seg[0] == "args":
                pos_stack.append(seg[1])
            else:
                pos_stack.pop()
            continue
        if seg[:1] == ["__FUNCDEF__"]:  # store the body; it runs (and is checked) at each call, with the env of that moment
            end = take_function_body(queue, i)
            funcs[seg[1]] = [list(s) for s in queue[i + 1:end]]
            del queue[i + 1:end]
            continue
        words, redirects = split_redirects(seg)
        name, args, assigns = command_of(words)
        targets = write_targets(name, args, redirects)
        check_writes(lock_restores(name, args, targets, cur_dir, lock_copies), cmd, deny, cur_dir)
        body = next((bodies.get(int(h.group(1))) for h in map(HEREDOC_TOKEN.fullmatch, words) if h), None)
        if body is not None:  # remember what this segment writes to files, in case a later segment runs it
            written.update((resolve(cur_dir, t), body) for t in targets)
        if name == PROD_KEYS_MARKER:
            prod_keys = True
            continue
        if name == UNSEEN:
            if trusted:  # a pinned script: its unseen commands were read
                continue
            word = words[len(words) - len(args) - 1] if words else ""
            if POSITIONAL.fullmatch(word) and pos_stack[-1] is not None:  # it runs one of the caller's arguments
                if depth < 3:
                    for line in forwarded_lines(word, pos_stack[-1][0], args, CUSTOM_IFS in env):
                        inner_deny, inner_ask = analyze(line, cur_dir, depth + 1, {**env, **assigns}, pos_stack[-1][1],
                                                        prod_keys, funcs0=funcs, bodies0=bodies)
                        deny += inner_deny
                        ask += inner_ask
                else:
                    ask.append("forwards its arguments through too many levels to check")
                continue
            if prod_keys or prod_selection({**env, **assigns}, args) == "prod":  # a PROD fact: asks in every mode
                ask.append(f"`{word}` runs with PROD credentials and its code isn't visible")
            if from_disk:
                ask.append("runs a command the guard can't see: its name is a variable or a substitution's output")
            else:  # the agent wrote it, so the agent can write it plainly: block with the fix instead of asking
                word = next((w for w in words if "$" in w or "__SUBST__" in w), words[0] if words else "")
                deny.append(UNSEEN_HINT.format(word.replace("__SUBST__", "$(…)")))
            continue
        if name is None:
            env.update(assigns)  # bare `VAR=x;` — conservatively treat it as reaching the commands that follow
            continue
        scoped = {**env, **assigns}
        sel = "prod" if prod_keys else prod_selection(scoped, args)
        check_deploys(name, args, ask)
        check_publish(name, args, ask)
        if name == "find":  # -exec / -execdir / -ok / -okdir run the words after them, up to `;` or `+`, as a command
            runs, cur = [], None
            for a in args:
                if a in ("-exec", "-execdir", "-ok", "-okdir"):
                    cur = []
                    runs.append(cur)
                elif cur is not None and a in (";", "+"):
                    cur = None
                elif cur is not None:
                    cur.append(a)
            queue[i + 1:i + 1] = [r for r in runs if r]
        if name in ("cd", "pushd") and args:
            cur_dir = resolve(cur_dir, args[0])
        elif name == "export":
            env.update(a.split("=", 1) for a in args if "=" in a)
        elif name in ("source", "."):
            # a sourced env file that switches this shell to prod makes the commands after it prod
            path = resolve(cur_dir, args[0]) if args else ""
            content = written.get(path) or read_small(path) or ""
            if PROD_CREDENTIAL.search(content) and (
                    any(a.lower() in PROD_STAGES for a in args[1:]) or not re.search(r"\b(if|case)\b", content)):
                env["AWS_PROFILE"] = PROD_SENTINEL
            elif STRICT and UNREADABLE.search(args[0] if args else ""):  # strict: an env file it can't read may be PROD
                env["AWS_PROFILE"] = "$(unreadable env file)"
        elif name == "aws":
            check_aws(args, PROD_SENTINEL if prod_keys else scoped.get("AWS_PROFILE") or scoped.get("AWS_DEFAULT_PROFILE"), ask)
        elif name in ("sls", "serverless"):
            check_sls(args, scoped, sel == "prod", ask)
        elif name == "gh":
            check_gh(args, cur_dir, ask)
        elif name in ("kubectl", "oc", "helm"):
            check_kube(name, args, scoped, sel == "prod", ask)
            used = kube_use_context(name, args)
            if used:
                env[KUBE_USED] = used
        elif name in ("gcloud", "gsutil", "bq"):
            check_gcp(name, args, scoped, ask)
            used = gcp_set_project(name, args)
            if used:
                env[GCP_USED] = used
        elif name == "pulumi":
            check_pulumi(args, ask)
        elif name in ("docker", "podman"):
            check_docker(args, ask)
        elif name == "supabase":
            check_supabase(args, cur_dir, ask)
        elif name in ("terraform", "tofu", "terragrunt"):
            check_terraform(name, args, scoped, sel == "prod", cur_dir, ask)
        elif name in DB_CLIENTS:
            check_db(name, args, scoped, cur_dir, body, ask)
        elif name == "git":
            check_git(args, cur_dir, ask)
        elif name in LOCAL_TOOLS or name in BUILTINS:
            continue
        elif name in funcs:
            if expansions < 25:  # the body runs here; a self-calling function must not loop the guard
                expansions += 1
                call = None if reassigned else call_positionals(args, pos_stack[-1], from_disk)
                queue[i + 1:i + 1] = [("args", call)] + [list(s) for s in funcs[name]] + [("end",)]
            continue
        else:
            nested = " ".join(args) if name == "eval" else (
                visible_code(args, bodies, cur_dir, written, shell=True) if name in SHELLS else None)
            if nested is not None:
                # a nested shell runs its own command line: check it like this one, with this segment's env. The
                # outer checks below still apply to it (a deploy script's name and stage, prod-credential writes).
                # A command word inside it built from a variable or a substitution asks (command_of's UNSEEN).
                if depth < 3:
                    disk = from_disk or (name in SHELLS and code_from_disk(args, cur_dir, written, True))
                    pinned = disk and hashlib.sha256(nested.encode()).hexdigest() in TRUSTED_SCRIPTS
                    fwd = shell_positionals(args, True) if name in SHELLS else None
                    fwd = None if fwd is None else call_positionals(fwd, pos_stack[-1], from_disk)
                    inner_deny, inner_ask = analyze(nested, cur_dir, depth + 1, scoped, disk, prod_keys, pinned, fwd,
                                                    funcs, bodies)
                    deny += inner_deny
                    ask += inner_ask
                else:
                    ask.append(f"`{name}` nests shells too deeply to check")
            code_arg = next((args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-c", "-e", "--eval")), None)
            script = name if "deploy" in name else next(  # inline code and prose aren't script names
                (a.rsplit("/", 1)[-1] for a in args if "deploy" in a and not a.startswith("-")
                 and a is not code_arg and not re.search(r"\s", a)), "")
            if script and ("prod" in script.lower() or any(a.lower() in PROD_STAGES for a in args)):
                ask.append(f"`{script}` looks like a PROD deploy")
                continue
            if sel == "nonprod" or is_dry_run_script(name, args, cur_dir):
                continue
            code = nested if nested is not None else (
                visible_code(args, bodies, cur_dir, written, name in SHELLS) if INTERPRETER.match(name) else None)
            if sel != "prod" and not (code and PROD_CREDENTIAL.search(code)):
                continue
            if code is None:
                ask.append(f"`{name}` runs with PROD credentials and its code isn't visible")
            elif WRITE_CODE.search(code):
                ask.append(f"`{name}` runs code that WRITES to AWS with PROD credentials")
    return deny, ask


# What the guard can't read is not a PROD fact: a program named by a variable or $(…), a line it can't parse, nesting
# past its depth. Where Claude Code checks permissions itself, the guard leaves those to it (since 2026-12-07): in
# auto mode a classifier model judges each action with the conversation in view, and sees through the variables and
# parse tricks the guard can't (a block there costs no prompt and no retry the guard caused); in default, acceptEdits
# and plan the normal permission rules apply. With permissions bypassed, in dontAsk, or with no mode given, nothing
# else checks, so the guard keeps its own block or ask. Decided here in every mode: PROD credentials, releases,
# merges, pushes, lock and secret files, stacks-map. A line it couldn't check at all still asks when its text names
# a PROD or shared-history action, and an unreadable program under PROD credentials asks (analyze adds that).
DEFER_MODES = {"auto", "default", "acceptEdits", "plan"}
UNSEEN_REASONS = ("BLOCKED, not refused", "runs a command the guard can't see")
UNCHECKED_REASONS = ("command could not be parsed", "nests shells too deeply",
                     "forwards its arguments through too many levels")
PROD_TEXT_BASE = (r"\bgh\s+(?:release|pr\s+merge|workflow\s+run|run\s+rerun|api)\b|--stage[ =]prod"
                  r"|\b(?:sls|serverless)\s+(?:deploy|remove|rollback|invoke)\b|\bgit\s+push\b|--no-verify|stacks-map"
                  r"|\.lock\b|\.env\b|\b(?:terraform|tofu|terragrunt)\s+(?:apply|destroy)\b")


try:
    configure(load_config())
    CONFIG_ERROR = None
except (OSError, ValueError) as e:  # json.JSONDecodeError is a ValueError
    configure({})
    CONFIG_ERROR = str(e)


def leave_to_claude_code(reasons, cmd):
    """The reasons a permission mode with its own check drops: everything unseen, and what couldn't be checked unless
    the line names a PROD or shared-history action."""
    keep_unchecked = bool(PROD_TEXT.search(cmd))
    return [r for r in reasons if not (any(u in r for u in UNSEEN_REASONS)
                                       or (not keep_unchecked and any(u in r for u in UNCHECKED_REASONS)))]


def decide_reasons(cmd, cwd, mode=None):
    """(decision, [reasons]) for one command in one permission mode; (None, []) leaves it to Claude Code."""
    if CONFIG_ERROR:  # a broken config must not quietly drop its PROD facts
        return "ask", [f"prod-guard config error, so PROD can't be checked: {CONFIG_ERROR}"]
    deny, ask = analyze(cmd, cwd)
    if mode in DEFER_MODES:
        deny, ask = leave_to_claude_code(deny, cmd), leave_to_claude_code(ask, cmd)
    if deny:
        return "deny", list(dict.fromkeys(deny))
    if ask:
        return "ask", list(dict.fromkeys(ask))
    return None, []


def decide(cmd, cwd, mode=None):
    """(decision, reason) as the hook prints it; (None, None) leaves the command to Claude Code."""
    decision, reasons = decide_reasons(cmd, cwd, mode)
    if decision == "deny":
        return "deny", " | ".join(reasons)
    if decision == "ask":
        return "ask", "PROD / shared-history gate: " + "; ".join(reasons)
    return None, None


DEFAULT_LOG = os.path.join(os.path.expanduser("~"), ".claude", "prod-guard.log")


def log_decision(path, cmd, cwd, mode, decision, reason):
    """One JSON line per ask or block, for PROD_GUARD_LOG / log-only mode. Local only."""
    entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "decision": decision, "reason": reason, "mode": mode,
             "cwd": cwd, "command": cmd[:2000]}
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv:
        sys.exit(cli(argv))
    data = json.load(sys.stdin)
    tool, tool_input = data.get("tool_name") or "Bash", data.get("tool_input") or {}
    cwd, mode = data.get("cwd") or os.getcwd(), data.get("permission_mode")
    if tool == "Bash":
        cmd = tool_input.get("command") or ""
        decision, reason = decide(cmd, cwd, mode)
    else:  # Edit/Write/MultiEdit/NotebookEdit and mcp__* tools (the plugin's other matchers)
        cmd = f"{tool} {json.dumps(tool_input)[:1000]}"
        decision, reasons = decide_tool(tool, tool_input, cwd, mode)
        reason = (" | " if decision == "deny" else "; ").join(reasons) if decision else None
        if decision == "ask":
            reason = "PROD / shared-history gate: " + reason
    # PROD_GUARD_LOG_ONLY=1: try the guard without it ever blocking or asking; what it would have done is logged
    log_only = setting("LOG_ONLY") == "1"
    log = setting("LOG") or (DEFAULT_LOG if log_only else None)
    if decision and log:
        try:
            log_decision(log, cmd, cwd, mode, decision, reason)
        except OSError:
            pass
    if decision and not log_only:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                                 "permissionDecisionReason": reason}}))


# --- Command line: explain one command, replay past sessions, check the setup ------------------------------------------
HERE = os.path.dirname(os.path.abspath(__file__))
PROVIDER_PROGRAMS = {"kubernetes": ["kubectl", "helm", "oc "], "terraform": ["terraform", "tofu", "terragrunt"],
                     "databases": ["psql", "mysql", "mariadb", "mongosh", "mongo"], "gcp": ["gcloud", "gsutil", "bq "],
                     "pulumi": ["pulumi"], "docker": ["docker", "podman"], "supabase": ["supabase"]}


def fast_path_words():
    """The words prod-guard.sh lets through to Python: the ones on its `case` line (read from the script, so the two
    can't drift apart) and the config's, the way the script derives them."""
    m = re.search(r'case "\$in" in\n\s*(.+?)\) hit=1 ;;', read_small(os.path.join(HERE, "prod-guard.sh")) or "")
    words = []
    for pattern in (m.group(1).split("|") if m else []):
        w = pattern.strip().strip("*").strip('"')
        words.append(setting("PROD_ACCOUNT", "111111111111") if w == "$acct" else w)

    def strings(node):
        if isinstance(node, dict):
            return [x for k, v in node.items() if k != "_files" for x in strings(v)]
        return [x for v in node for x in strings(v)] if isinstance(node, list) else [node]
    words += strings(CONFIG)
    words += [w for section, programs in PROVIDER_PROGRAMS.items() if CONFIG.get(section) for w in programs]
    words += [d.split()[0] for d in CONFIG.get("deploy_commands", []) if d.split()]
    return [w.lower() for w in words if w]


def reaches_python(cmd, cwd):
    """Whether the hook's fast path would hand this command to Python (it also sees the session's ids and paths)."""
    raw = (cmd + " " + cwd).lower()
    return any(w in raw for w in fast_path_words())


def redact(cmd, width=160):
    cmd = re.sub(r"(?i)\b(\w*(?:secret|token|passw(?:or)?d|credential|api_?key|auth)\w*)=\S+", r"\1=<redacted>", cmd)
    cmd = re.sub(r"[A-Za-z0-9+=_-]{40,}", "<redacted>", cmd)  # long tokens; not across "/", so paths stay readable
    cmd = cmd.replace("\n", " ⏎ ")
    return cmd if len(cmd) <= width else cmd[:width - 1] + "…"


def explain_lines(cmd, cwd, mode):
    if not reaches_python(cmd, cwd):
        return 0, ["decision: none. No trigger word, so the hook never starts the guard; Claude Code decides."]
    decision, reasons = decide_reasons(cmd, cwd, mode)
    if not decision:
        who = "its classifier" if mode == "auto" else "its permission rules"
        return 0, [f"decision: none. Nothing PROD or shared-history here; Claude Code decides ({who})."]
    head = {"ask": "decision: ASK (you get a prompt)", "deny": "decision: BLOCK (the agent is told why and can retry)"}
    return (1 if decision == "ask" else 2), [head[decision]] + [f"  - {r}" for r in reasons]


def cli(argv):
    parser = argparse.ArgumentParser(prog="prod_guard.py", description="prod-guard: what it decides, and why.")
    sub = parser.add_subparsers(dest="command", required=True)
    ex = sub.add_parser("explain", help="what the guard decides for one command (exit 0 none, 1 ask, 2 block)")
    ex.add_argument("--cwd", default=os.getcwd())
    ex.add_argument("--mode", default="auto", help="permission mode (auto, default, acceptEdits, plan, dontAsk, "
                                                   "bypassPermissions); default auto")
    ex.add_argument("words", nargs=argparse.REMAINDER, help="the command (quote it, or put it after --)")
    rp = sub.add_parser("replay", help="what the guard would have done on your past Claude Code sessions")
    rp.add_argument("--days", type=float, default=14)
    rp.add_argument("--projects", default=os.path.join(os.path.expanduser("~"), ".claude", "projects"))
    rp.add_argument("--mode", default="auto")
    rp.add_argument("--samples", type=int, default=2, help="example commands shown per reason (redacted)")
    rp.add_argument("--online", action="store_true", help="look up each PR's merge state with gh (slow)")
    rp.add_argument("--json", action="store_true")
    sub.add_parser("doctor", help="the config it loaded, and what it detects here")
    it = sub.add_parser("init", help="draft prod-guard.json from your AWS profiles, kube contexts, gcloud and the project")
    it.add_argument("--dir", default=os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd(), help="the project folder")
    it.add_argument("--user", action="store_true", help="write ~/.claude/prod-guard.json instead of the project's")
    it.add_argument("--write", action="store_true", help="write the file (it's merged with one that's already there)")
    it.add_argument("--json", action="store_true")
    a = parser.parse_args(argv)
    if a.command == "explain":
        words = a.words[1:] if a.words[:1] == ["--"] else a.words
        cmd = " ".join(words) if len(words) > 1 else (words[0] if words else sys.stdin.read())
        code, lines = explain_lines(cmd, a.cwd, a.mode)
        print("\n".join([f"command: {redact(cmd, 200)}", f"cwd: {a.cwd}   mode: {a.mode}"] + lines))
        return code
    if a.command == "replay":
        return replay(a)
    if a.command == "init":
        return init(a)
    return doctor()


# --- init: draft prod-guard.json from what this machine and project already name as PROD ------------------------------
PRODISH = re.compile(r"(?i)(?:^|[^a-z])(prod|production|prd|live)(?:[^a-z]|$)")
SKIP_DIRS = {".git", "node_modules", ".terraform", ".venv", "venv", "__pycache__", "dist", "build", ".next"}


def project_files(root, depth=4):
    for base, dirs, files in os.walk(root):
        rel = os.path.relpath(base, root)
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and (rel == "." or rel.count(os.sep) < depth - 1)]
        yield base, rel, files


def kube_contexts(path):
    text = read_small(path) or ""
    block = re.search(r"^contexts:\s*\n((?:[ \t-].*\n?)*)", text, re.M)
    return re.findall(r"^\s*(?:-\s*)?name:\s*[\"']?([^\"'\n]+?)[\"']?\s*$", block.group(1), re.M) if block else []


def init_proposal(root):
    """(config, notes): PROD guesses from names (prod, production, prd, live) and from deploy files, with where each
    came from. Only names are read, never secret values."""
    cfg, notes = {}, []

    def add(section, key, value, source):
        target = cfg.setdefault(section, {}) if section else cfg
        if value not in target.setdefault(key, []):
            target[key].append(value)
            notes.append(f"{(section + '.' if section else '') + key}: {value}  ({source})")
    aws_path = os.environ.get("AWS_CONFIG_FILE") or os.path.join(os.path.expanduser("~"), ".aws", "config")
    for m in re.finditer(r"^\[(?:profile\s+)?([^\]]+)\]\s*$((?:\n(?!\[).*)*)", read_small(aws_path) or "", re.M):
        name, body = m.group(1).strip(), m.group(2)
        if PRODISH.search(name):
            add("aws", "prod_profiles", name, aws_path)
            acct = re.search(r"^\s*sso_account_id\s*=\s*(\d{12})", body, re.M) or re.search(r"arn:aws:iam::(\d{12}):", body)
            if acct:
                add("aws", "prod_accounts", acct.group(1), f"{aws_path} [{name}]")
    kube_path = (os.environ.get("KUBECONFIG") or os.path.join(os.path.expanduser("~"), ".kube", "config")).split(os.pathsep)[0]
    for ctx in kube_contexts(kube_path):
        if PRODISH.search(ctx):
            add("kubernetes", "prod_contexts", ctx, kube_path)
    gcloud = os.environ.get("CLOUDSDK_CONFIG") or os.path.join(os.path.expanduser("~"), ".config", "gcloud")
    for path in sorted(glob.glob(os.path.join(gcloud, "configurations", "config_*"))):
        m = re.search(r"^\s*project\s*=\s*(\S+)", read_small(path) or "", re.M)
        if m and PRODISH.search(m.group(1)):
            add("gcp", "prod_projects", m.group(1), path)
    for var in sorted(os.environ):
        if PRODISH.search(var) and re.search(r"DATABASE_URL|DB_URL|_DSN$|POSTGRES_URL|MYSQL_URL|MONGO(DB)?_URI", var):
            add("databases", "prod_url_vars", var, "environment variable name")
    deploys = {"vercel.json": "vercel --prod", "fly.toml": "fly deploy", "firebase.json": "firebase deploy",
               "netlify.toml": "netlify deploy --prod"}
    for base, rel, files in project_files(root):
        where = "." if rel == "." else rel
        if any(f.endswith(".tf") for f in files) and PRODISH.search(rel.replace(os.sep, "/")):
            add("terraform", "prod_dirs", rel.replace(os.sep, "/"), f"{where}: Terraform files in a PROD-named folder")
        ws = (read_small(os.path.join(base, ".terraform", "environment")) or "").strip()
        if ws and PRODISH.search(ws):
            add("terraform", "prod_workspaces", ws, f"{where}/.terraform/environment")
        for f in files:
            m = re.fullmatch(r"Pulumi\.(.+)\.ya?ml", f)
            if m and PRODISH.search(m.group(1)):
                add("pulumi", "prod_stacks", m.group(1), f"{where}/{f}")
            if f in deploys:
                add(None, "deploy_commands", deploys[f], f"{where}/{f}")
        ref = (read_small(os.path.join(base, "supabase", ".temp", "project-ref")) or "").strip()
        if ref:
            notes.append(f"supabase: linked project {ref} ({where}); add it to supabase.prod_project_refs if it's PROD")
    for path in glob.glob(os.path.join(root, ".github", "workflows", "*.y*ml")):
        text = read_small(path) or ""
        if re.search(r"branches:\s*\[?\s*[\"']?main", text) and re.search(r"(?i)deploy|production|--prod", text):
            repo = repo_name(root)
            if repo:
                add(None, "protected_repos", repo, f"{os.path.relpath(path, root)} deploys on a push to main")
    return cfg, notes


def init(a):
    root = os.path.abspath(a.dir)
    proposal, notes = init_proposal(root)
    target = (os.path.join(os.path.expanduser("~"), ".claude", "prod-guard.json") if a.user
              else os.path.join(root, ".claude", "prod-guard.json"))
    existing = {}
    if os.path.isfile(target):
        with open(target, encoding="utf-8") as fh:
            existing = json.load(fh)
    merged = merge_config(json.loads(json.dumps(existing)), proposal, target)
    if a.json:
        print(json.dumps({"target": target, "proposal": proposal, "notes": notes, "merged": merged}, indent=2))
    else:
        print(f"prod-guard init: guesses from names that say prod, production, prd or live, and from deploy files.")
        print("Review them: a wrong guess only adds prompts, a missing one lets a PROD change through without one.\n")
        print("\n".join(f"  {n}" for n in notes) if notes else "  (nothing found: write the file by hand, see the README)")
        print(f"\n{'Would write' if not a.write else 'Writing'} {target}:\n{json.dumps(merged, indent=2)}")
    if a.write:
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(merged, indent=2) + "\n")
    return 0


def transcript_commands(projects, days):
    """(command, cwd) of every Bash call in Claude Code transcripts changed in the last `days` days, once each."""
    cutoff, seen, files = time.time() - days * 86400, set(), 0
    for path in glob.glob(os.path.join(projects, "**", "*.jsonl"), recursive=True):
        try:
            if os.path.getmtime(path) < cutoff:
                continue
            fh = open(path, encoding="utf-8", errors="replace")
        except OSError:
            continue
        files += 1
        with fh:
            for line in fh:
                if '"Bash"' not in line:
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                content = (entry.get("message") or {}).get("content")
                for item in content if isinstance(content, list) else []:
                    if isinstance(item, dict) and item.get("type") == "tool_use" and item.get("name") == "Bash":
                        key = ((item.get("input") or {}).get("command") or "", entry.get("cwd") or "")
                        if key[0] and key not in seen:
                            seen.add(key)
                            yield key
    replay.files = files


def replay(a):
    global OFFLINE
    OFFLINE = not a.online
    total, reached, counts, groups = 0, 0, {"ask": 0, "deny": 0}, {}
    for cmd, cwd in transcript_commands(a.projects, a.days):
        total += 1
        if not reaches_python(cmd, cwd or "/"):
            continue
        reached += 1
        decision, reasons = decide_reasons(cmd, cwd or "/", a.mode)
        if not decision:
            continue
        counts[decision] += 1
        for r in reasons:
            key = (decision, re.sub(r"`([^`]*)`", lambda m: "`" + " ".join(m.group(1).split()[:3]) + "`", r)[:400])
            g = groups.setdefault(key, {"count": 0, "samples": []})
            g["count"] += 1
            if len(g["samples"]) < a.samples:
                g["samples"].append(redact(cmd))
    rows = sorted(groups.items(), key=lambda kv: -kv[1]["count"])
    files = getattr(replay, "files", 0)
    if a.json:
        print(json.dumps({"transcripts": files, "commands": total, "reached_guard": reached, "asked": counts["ask"],
                          "blocked": counts["deny"], "mode": a.mode, "days": a.days, "online": a.online,
                          "reasons": [{"decision": d, "reason": r, **g} for (d, r), g in rows]}, indent=2))
        return 0
    print(f"Replayed {total:,} distinct Bash commands from {files:,} transcripts (last {a.days:g} days, mode {a.mode}).")
    print(f"  reached the guard: {reached:,}   would ask: {counts['ask']:,}   would block: {counts['deny']:,}")
    if not a.online:
        print("  (offline: merge states weren't looked up, so every `gh pr merge` shows as asking; use --online)")
    for (decision, reason), g in rows:
        print(f"{g['count']:6,}  {'ASK  ' if decision == 'ask' else 'BLOCK'}  {reason}")
        for sample in g["samples"]:
            print(f"               e.g. {sample}")
    return 0


def doctor():
    ok = True
    print("prod-guard doctor")
    for path in config_paths():
        print(f"  config {'loaded ' if path in CONFIG.get('_files', []) else 'absent '} {path}")
    if CONFIG_ERROR:
        ok = False
        print(f"  CONFIG ERROR (every command asks until it's fixed): {CONFIG_ERROR}")
    facts = [("aws.prod_accounts", PROD_ACCOUNTS), ("aws.prod_profiles", PROD_PROFILES),
             ("kubernetes.prod_contexts", KUBE_PROD_CONTEXTS), ("terraform.prod_workspaces", TF_PROD_WORKSPACES),
             ("terraform.prod_dirs", TF_PROD_DIRS), ("databases.prod_hosts", DB_PROD_HOSTS),
             ("databases.prod_url_vars", DB_PROD_URL_VARS), ("protected_repos", sorted(PROTECTED_REPOS)),
             ("prod_on_merge", sorted(":".join(x) for x in PROD_ON_MERGE)), ("deploy_commands", DEPLOY_COMMANDS),
             ("allow_writes (loosens)", ALLOW_WRITES),
             ("trusted_scripts", [f"{len(TRUSTED_SCRIPTS)} pinned"])]
    for name, values in facts:
        print(f"  {name:28} {', '.join(values) if values else '-'}")
    if not (PROD_ACCOUNTS or PROD_PROFILES or KUBE_PROD_CONTEXTS or TF_PROD_WORKSPACES or TF_PROD_DIRS
            or DB_PROD_HOSTS or DEPLOY_COMMANDS):
        print("  WARNING: no PROD facts configured; only shared-history rules (pushes, merges, releases) apply")
    if KUBE_PROD_CONTEXTS:
        ctx = current_kube_context({})
        print(f"  kube current context here   {ctx or '-'} ({'PROD' if prod_name(ctx, KUBE_PROD_CONTEXTS) else 'not PROD'})")
    if TF_PROD_WORKSPACES or TF_PROD_DIRS:
        ws = (read_small(os.path.join(os.getcwd(), ".terraform", "environment")) or "default").strip()
        print(f"  terraform workspace here    {os.environ.get('TF_WORKSPACE') or ws}")
    for tool, why in (("jq", "the fast path and the crash fallback"), ("gh", "merge states (merges ask without it)")):
        found = shutil.which(tool)
        ok = ok and (bool(found) or tool != "jq")
        print(f"  {tool:28} {found or 'MISSING'} ({why})")
    print(f"  {'hook script':28} {'ok' if os.path.isfile(os.path.join(HERE, 'prod-guard.sh')) else 'MISSING'}")
    return 0 if ok else 1


if __name__ == "__main__":
    main()
