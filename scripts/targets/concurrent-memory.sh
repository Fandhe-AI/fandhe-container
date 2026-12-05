#!/usr/bin/env bash
# 50 コンテナ同時起動の集約 PSS 計測（make concurrent-memory。TASK-50.1・CORE-9・SUP-1。Linux 限定・実機前提・timeout 付き）。
#
# 実測は人間が #219（TASK-50.h1）で行う（CLI・supervisor の bin は提供済み。ただし supervisor の dumpable=0 と rootless 起動の両立が未解決で、own を非 root で実行すると PSS を読めず fail-closed になる。scripts/bench/concurrent_50_memory.sh 冒頭を参照）。`make ci` には含めない（実機前提）。
# timeout・終了コードの変換は concurrent-memory-docker.sh と同じ（0〜4 はそのまま、timeout 超過と想定外は 1、起動不能は 2）。
# 入力は環境変数: BIN_DIR（fandhe-container と fandhe-container-supervisor を置いたディレクトリの絶対パス）・BUNDLE・TARGET・RUN_AS（対象の利用者のログイン名。既定値なし）（必須）、SETPRIV・SYSTEMD_RUN・COUNT・TRIALS・IDLE_WINDOW・OUTPUT・FAILURE_LOG（任意）、CONCURRENT_MEMORY_TIMEOUT（既定 1800）。
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib.sh
source "${DIR}/../lib.sh"

if [ -n "${LAUNCHER:-}" ]; then
  echo "error: invalid-argument: LAUNCHER was replaced by BIN_DIR (the directory holding fandhe-container and fandhe-container-supervisor)" >&2
  exit 2
fi
if [ -z "${BIN_DIR:-}" ] || [ -z "${BUNDLE:-}" ] || [ -z "${TARGET:-}" ] || [ -z "${RUN_AS:-}" ]; then
  echo "usage: sudo make concurrent-memory BIN_DIR=<abs-path> BUNDLE=<dir> TARGET=<name, e.g. own> RUN_AS=<login name of the unprivileged user that runs the containers> [SYSTEMD_RUN=<abs-path, default /usr/bin/systemd-run>] [SETPRIV=<abs-path, default /usr/bin/setpriv>] [COUNT=<n, default 50>] [TRIALS=<n, default 3>] [IDLE_WINDOW=<secs, default 0>] [OUTPUT=<new file>] [FAILURE_LOG=<new file for the logs of a failed run>] [CONCURRENT_MEMORY_TIMEOUT=<secs, default 1800>]" >&2
  exit 2
fi
t="${CONCURRENT_MEMORY_TIMEOUT:-1800}"
script="${CONCURRENT_MEMORY_SCRIPT:-scripts/bench/concurrent_50_memory.sh}"
validate_timeout CONCURRENT_MEMORY_TIMEOUT "${t}"
require_timeout_cmd
args=(--bin-dir "${BIN_DIR}" --bundle "${BUNDLE}" --target "${TARGET}" --run-as "${RUN_AS}")
if [ -n "${SYSTEMD_RUN:-}" ]; then args+=(--systemd-run "${SYSTEMD_RUN}"); fi
if [ -n "${SETPRIV:-}" ]; then args+=(--setpriv "${SETPRIV}"); fi
if [ -n "${COUNT:-}" ]; then args+=(--count "${COUNT}"); fi
if [ -n "${TRIALS:-}" ]; then args+=(--trials "${TRIALS}"); fi
if [ -n "${IDLE_WINDOW:-}" ]; then args+=(--idle-window "${IDLE_WINDOW}"); fi
if [ -n "${OUTPUT:-}" ]; then args+=(--output "${OUTPUT}"); fi
if [ -n "${FAILURE_LOG:-}" ]; then args+=(--failure-log "${FAILURE_LOG}"); fi
rc=0
timeout --kill-after=60 "${t}" bash "${script}" "${args[@]}" || rc=$?
case "${rc}" in
  0 | 1 | 2 | 3 | 4) exit "${rc}" ;;
  124 | 137) echo "error: measurement-failed: timed out after ${t}s (measurement or cleanup stalled)" >&2; exit 1 ;;
  125 | 126 | 127) echo "error: invalid-input: cannot run the measurement under timeout (exit ${rc})" >&2; exit 2 ;;
  *) echo "error: measurement-failed: unexpected exit status ${rc}" >&2; exit 1 ;;
esac
