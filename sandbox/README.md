# Sandboxed coding agent

Draft for the Agentic Programming sandboxing lab. Not yet built or tested. The build must run on a machine with a Docker daemon.

## Layout

| File | Role |
|---|---|
| `Dockerfile` | Agent image: Python 3.13 slim, git, Claude Code, unprivileged user |
| `docker-compose.yml` | Two services on an internal network: `agent` and `proxy` |
| `squid.conf` | Egress allowlist. Add sites here |
| `entrypoint.sh` | Clones the one repo, loads secrets, starts the agent |

## Setup (on your laptop)

```bash
mkdir -p sandbox/secrets
claude setup-token > sandbox/secrets/claude_token   # copy the printed token, then keep it out of git
# Create a fine-grained GitHub token limited to ONE repository, Contents: read/write
cp /path/to/token sandbox/secrets/github_token
export AGENT_REPO_URL=https://github.com/shayb1187-a11y/agentic-threat-hunter.git
docker compose -f sandbox/docker-compose.yml build
docker compose -f sandbox/docker-compose.yml run --rm agent
```

Add `sandbox/secrets/` to `.gitignore` before running anything.

## Checks to run

1. **No host files.** Inside the agent, `ls /Users /home` shows nothing from your laptop. Only `/home/agent/work` exists.
2. **One repo.** `git push` to any other repo fails. The token is scoped to one repo.
3. **Allowlist.** `curl -sI https://api.anthropic.com` works. `curl -sI https://example.com` returns 403 from the proxy. With `internal: true`, a direct connection that skips the proxy fails.
4. **Non-root.** `id -u` prints `1000`.

## Known gaps

- `ubuntu/squid:latest` is not pinned. Pin it before relying on it.
- Claude Code is pinned by the `CLAUDE_CODE_VERSION` build arg. Set it to the tested version.
- The allowlist names only `github.com` and `api.anthropic.com`. npm and PyPI are not listed, so package installs will fail until you add them.
