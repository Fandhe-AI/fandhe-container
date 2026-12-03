#!/usr/bin/env bash
# AppArmor による非特権 user namespace の制限を外し、0 になったことを確かめる（CORE-1・SEC-5）。
# - 使い捨ての CI runner 用。root で実行する（bench-fio-docker.yml が sudo で呼ぶ）
# - 設定項目が無いカーネルでは何もしない
# - 終了コード: 0 成功 / 1 外せない / 2 使い方の誤り
# 自己テスト: scripts/bench/concurrent_memory_vs_docker_selftest.sh（KEY_FILE は自己テスト用の差し替え口）
set -euo pipefail
# shellcheck source=lib.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
[ "$#" -eq 0 ] || { echo "usage: relax-apparmor-userns.sh (no arguments)" >&2; exit 2; }
key_file="${KEY_FILE:-/proc/sys/kernel/apparmor_restrict_unprivileged_userns}"
if [ -e "${key_file}" ]; then
  sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
  [ "$(cat "${key_file}")" = 0 ] || { echo "::error::apparmor_restrict_unprivileged_userns != 0"; exit 1; }
fi
