#!/bin/sh
# Runs inside the agent container at start.
# Clones the one allowed repository, wires the credentials, then starts Claude Code.
set -eu

# Secrets arrive as files, never as image layers or environment dumps.
export CLAUDE_CODE_OAUTH_TOKEN="$(cat /run/secrets/claude_token)"

# Git credential helper that reads the token from the secret file, not from the URL.
git config --global credential.helper \
  '!f() { echo "username=x-access-token"; echo "password=$(cat /run/secrets/github_token)"; }; f'
git config --global user.name "agent"
git config --global user.email "agent@sandbox.invalid"

# Clone the single repository. Any other host or repo fails at the proxy.
cd /home/agent/work
if [ ! -d repo/.git ]; then
  git clone --branch "${AGENT_BRANCH:-main}" "${AGENT_REPO_URL}" repo
fi
cd repo

exec claude
