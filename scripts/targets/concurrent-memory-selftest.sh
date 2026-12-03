#!/usr/bin/env bash
# 50 コンテナ同時起動の集約メモリ計測と Docker 比の自己テストを順に回す（make concurrent-memory-selftest。CORE-9・REPAIR-12）。
# 入力は無い。終了コード: 0 成功 / 2 使い方の誤り / それ以外は失敗した自己テストの値
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib.sh
source "${DIR}/../lib.sh"
[ "$#" -eq 0 ] || { echo "usage: make concurrent-memory-selftest (no arguments)" >&2; exit 2; }
scripts/bench/concurrent_50_memory_selftest.sh
scripts/bench/concurrent_memory_vs_docker_selftest.sh
