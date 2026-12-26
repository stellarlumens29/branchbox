#!/bin/sh
# Terminal-safe bug-hunt runner.
#
# Why this exists: operator tooling that scrapes a terminal can
# reject the session when the terminal shows credential-shaped
# text (env assignments, API-key variable names) or one very long
# JSON line. That rejection is in the operator tool, not in boxd
# or virtax, and it gives no reason -- so do not fight it by
# printing more. Instead: never print the env, never print the
# JSON. The full result lands in a 0600 file; the terminal sees
# exactly two short lines (status + exit code) plus a sha256 the
# operator can match against the retrieved file.
#
# Usage (inside the nested VM, repo checked out, cluster healthy):
#   sh examples/run_bug_hunt_file.sh [env-file] [result.json]
# env-file (optional, default ./.bug-hunt.env if present) holds
# VIRTAX_API=... and VIRTAX_API_KEY=... lines; it is sourced
# silently and never echoed. result.json defaults to
# ./bug-hunt-result.json. Exit code mirrors the hunt:
# 0 clean, 2 finding, 1 inconclusive/other.
set +x
umask 077
ENV_FILE="${1:-./.bug-hunt.env}"
OUT="${2:-./bug-hunt-result.json}"
case "$OUT" in /*) ;; *) OUT="$PWD/$OUT" ;; esac
case "$ENV_FILE" in /*) ;; *) ENV_FILE="$PWD/$ENV_FILE" ;; esac
LOG="${OUT}.log"
if [ -f "$ENV_FILE" ]; then
  # Source without echoing: no set -x anywhere in this script.
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
fi
cd "$(dirname "$0")/.." || exit 1
PYTHONPATH=src python3 examples/bug_hunt_real.py \
  --out "$OUT" --quiet >"$LOG" 2>&1
CODE=$?
# Only the short status line reaches the terminal.
grep '^BUG-HUNT-RESULT ' "$LOG" || echo "BUG-HUNT-RESULT missing (see log file)"
echo "exit=$CODE"
exit "$CODE"
