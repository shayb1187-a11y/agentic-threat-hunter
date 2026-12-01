# Agent container: a coding agent (Claude Code) working inside an isolated box.
# The image holds no host files, no credentials and no repository. Those arrive at runtime.
FROM python:3.13-slim

# Node is needed only to install the Claude Code CLI.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git nodejs npm ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Pin the CLI version. Replace 'X.Y.Z' with the version you tested.
ARG CLAUDE_CODE_VERSION=X.Y.Z
RUN npm install -g @anthropic-ai/claude-code@${CLAUDE_CODE_VERSION} \
 && npm cache clean --force

# Unprivileged user. The agent never runs as root.
RUN useradd --create-home --uid 1000 agent
USER agent
WORKDIR /home/agent/work

# Route git over HTTPS through the proxy container; the proxy enforces the allowlist.
ENV HTTPS_PROXY=http://proxy:3128 \
    HTTP_PROXY=http://proxy:3128 \
    NO_PROXY=localhost,127.0.0.1

ENTRYPOINT ["/home/agent/work/sandbox/entrypoint.sh"]
