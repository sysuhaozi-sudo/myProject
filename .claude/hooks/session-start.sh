#!/bin/bash
set -euo pipefail

# Only run in Claude Code on the web (remote environment)
if [ "${CLAUDE_CODE_REMOTE:-}" != "true" ]; then
  exit 0
fi

echo "Session started for static HTML project (no dependencies to install)."

# Persist useful environment variables for the session
if [ -n "${CLAUDE_ENV_FILE:-}" ]; then
  echo 'export PROJECT_TYPE="static-html"' >> "$CLAUDE_ENV_FILE"
fi
