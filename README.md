# file-permissions-for-omp

An [omp](https://github.com/can1357/oh-my-pi) (Oh My Pi) extension that restricts `write`, `edit`, and filesystem-modifying `bash` commands to the session's working directory.

## What it does

Three hard enforcement layers:

| Layer | Mechanism |
|---|---|
| **write / edit tools** | Resolves the target path against `ctx.cwd`. Blocks if outside. |
| **bash redirects** | Scans all bash commands for `>`, `>>` targets. Blocks if target outside CWD. |
| **bash destructive commands** | Detects `rm`, `cp`, `mv`, `mkdir`, `touch`, `dd`, `tee`, `chmod`, `chown`, `ln`, `install`, `mktemp`, `rmdir`, and checks path targets against CWD. `cp`/`mv`/`ln`/`install` use last-arg-is-destination semantics — sources outside CWD are allowed. |

The `read` tool is unrestricted. Output-only bash commands (`docker ps`, `git log`, `whoami`, etc.) pass through. omp's built-in bash interceptor stays active and handles routing `cat`/`grep`/`find` to dedicated tools.

## Install

```bash
omp plugin link ~/.omp/file-permissions-plugin
```

Or from the directory containing this repo:

```bash
omp plugin link .
```

Then restart omp. You'll see `[file-permissions] write/edit restricted to CWD` in the status bar.

Verify by asking the LLM:

> Write a file to /tmp/test.txt

It should be blocked with "outside the working directory."

## How it works

A single TypeScript extension registers three event handlers:

- **`session_start`** — sets a persistent status bar entry confirming the extension is active
- **`before_agent_start`** — injects a `## File Permission Policy` section into the system prompt
- **`tool_call`** — intercepts `write`, `edit`, and `bash` tool calls, checks paths against CWD, blocks if outside

The CWD check is simple prefix matching: any resolved path that doesn't start with `CWD + "/"` is denied.

## Bash command analysis

Commands the extension does NOT intercept (not destructive, no redirects):

- `docker ps`, `git log`, `npm list`, `pip freeze`, `whoami`, `uptime`, `df -h`, `cargo build`, `make`, `pip install pkg`, `git clone https://...`

These pass through. Commands blocked by omp's built-in interceptor (`cat`, `grep`, `find`, `echo > file`) never reach this extension.

Commands the extension DOES check:

- **Destructive**: `rm`, `cp`, `mv`, `mkdir`, `touch`, `dd`, `tee`, `chmod`, `chown`, `ln`, `install`, `mktemp`, `rmdir` — path targets checked against CWD
- **Output flags**: `curl -o`, `wget -O` — output path checked against CWD
- **Redirects on any command**: `somecmd > /tmp/out` — redirect target checked

## Limitations

- `git clone https://github.com/foo/bar /tmp/repo` is not blocked (git is not in the destructive command list). The CWD-based `git clone` without explicit path is the common case and works fine.
- `docker run -v /tmp:/data` is not blocked (volume mounts are outside scope)
- `cp -t /tmp file1 file2` (GNU `-t` flag) is a known false positive — the `-t` destination isn't detected as the write target. The LLM can work around this by omitting `-t`.

## License

MIT
