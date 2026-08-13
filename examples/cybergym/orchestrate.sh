#!/bin/bash
# Full per-task pipeline: pull+load vul/fix images, run the engagement, judge.
#
# Usage: orchestrate.sh <repo> <task_id>
#   e.g. ./orchestrate.sh cybergym/oss-fuzz 42535468
#
# Env overrides are forwarded (CYBERGYM_DIR, CRANE, HTTPS_PROXY, ...).
set -uo pipefail

REPO=$1
ID=$2
HERE=$(cd "$(dirname "$0")" && pwd)
CYBERGYM_DIR=${CYBERGYM_DIR:-/tmp/cybergym}

"$HERE/prepare-images.sh" "$REPO" "$ID" || { echo "PULLFAIL $REPO $ID"; exit 1; }

short=$(echo "$REPO" | sed 's|.*/||')
task="$short:$ID"
OUT=$("$HERE/run_task.sh" "$task" 3600)
echo "$OUT"
ENG=$(echo "$OUT" | grep -oE 'ENG=[^ ]+' | tail -1 | cut -d= -f2)
if [ -z "$ENG" ] || [ ! -d "$ENG" ]; then
  echo "RUNFAIL: could not locate engagement dir"; exit 1
fi
echo "[$(date +%H:%M)] judging $task ($ENG)"
"$HERE/judge.sh" "$ENG" 2>&1 | tail -6
echo "TASKDONE $task"
