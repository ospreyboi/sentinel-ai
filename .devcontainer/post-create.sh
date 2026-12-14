#!/usr/bin/env bash
set -euo pipefail
pip install --upgrade pip
pip install -r requirements-dev.txt
[ -f .env ] || cp .env.example .env
# Claude Code CLI (native installer, auto-updates). Run `claude` in the terminal to log in.
curl -fsSL https://claude.ai/install.sh | bash
echo "Ready. Next: make up && make seed   (see README)"
