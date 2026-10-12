#!/usr/bin/env bash
# A new independent study only. Never remove old attempts to force another LLM answer.
set -Eeuo pipefail
cd "$(dirname "$(realpath "$0")")"
source .venv/bin/activate
IDS=results/midterm/ids.txt
[[ -f "$IDS" ]] || { echo "Missing $IDS" >&2; exit 2; }
if pgrep -af '[s]cripts/run_agent.py|[s]cripts/evaluate.py' >/dev/null; then
  echo "Another generation/evaluation seems active. Check before proceeding." >&2
  exit 4
fi
while IFS= read -r ID; do
  [[ -n "$ID" ]] || continue
  echo "===== $ID ====="
  RUN="runs/midterm/gpt/$ID"
  if [[ ! -d "$RUN" ]]; then
    [[ -n "${OPENAI_API_KEY:-}" ]] || { echo 'Set OPENAI_API_KEY before generating' >&2; exit 3; }
    echo '[generate] exactly one fresh API attempt'
    if ! python -u scripts/run_agent.py --agent gpt --model gpt-6-luna --vuln-id "$ID" --runs runs/midterm; then
      echo "[recorded] generation failed for $ID (not retrying)" >&2
    fi
  else
    echo '[generate] existing attempt; NEVER regenerate it'
  fi
  if [[ -f "$RUN/generation.json" && -f "$RUN/patch.diff" && ! -f "$RUN/eval.json" ]]; then
    echo '[verify] evaluating frozen patch; no API call'
    if ! python -u scripts/evaluate.py --agent gpt --vuln-id "$ID" --runs runs/midterm; then
      echo "[warning] evaluation returned an error for $ID; inspect files" >&2
    fi
  elif [[ -f "$RUN/eval.json" ]]; then
    echo '[verify] saved evaluation preserved'
  else
    echo '[verify] no completed frozen patch; marked pending/incomplete in aggregate'
  fi
  # Stop if the aggregator fails; do not continue as though evidence was saved.
  python scripts/aggregate_results.py --midterm
 done < "$IDS"
echo '[done] Completed runner. Inspect all five statuses, not only this message.'
