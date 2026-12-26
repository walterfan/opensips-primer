#!/bin/sh
set -eu

OPENSIPS_BIN=${OPENSIPS_BIN:-"$HOME/workspace/rtc/opensips-3.3/opensips"}
OPENSIPS_MODULES=${OPENSIPS_MODULES-"$HOME/workspace/rtc/opensips-3.3/modules"}
SIPP_BIN=${SIPP_BIN:-"$HOME/workspace/rtc/sipp/sipp"}

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
cd -- "$project_dir"

umask 077
mkdir -p artifacts
timestamp=$(date '+%Y-%m-%d_%H-%M-%S')
run_dir=$(mktemp -d "$project_dir/artifacts/run.$timestamp.XXXXXX")
printf 'Test artifacts: %s\n' "$run_dir"

exec uv run --locked pytest -q tests \
    --opensips-bin="$OPENSIPS_BIN" --opensips-modules="$OPENSIPS_MODULES" \
    --sipp-bin="$SIPP_BIN" "$@" \
    --basetemp="$run_dir/cases" --junitxml="$run_dir/junit.xml"
