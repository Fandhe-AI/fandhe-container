#!/usr/bin/env bash
# workflow_dispatch の繰り返しの OS（repeat-os）が、入力 legs で選んだ leg に含まれるかを確かめる（CI 専用。
# ci.yml の platform-ci の「繰り返し入力の整合確認」ステップが呼ぶ。.claude/rules/ci.md の繰り返しの節）。
# - 入力: REPEAT_OS（all・ubuntu-latest・ubuntu-24.04-arm・macos-latest・windows-latest）・LEGS（ubuntu・ubuntu+arm・
#   ubuntu+macos・ubuntu+windows・all。choice の外の値は matrix の式が all へ倒すため受ける）・LINUX_ONLY・USER_SCOPE（空でなければ
#   Linux 限定の繰り返し。repeat-os=all は Linux の leg だけで回り、x86_64 の ubuntu はどの legs にもあるため受ける）
# - repeat-os=all（3 OS と arm64 の Linux）は legs=all のときだけ受ける（ほかの legs で黙って ubuntu だけに狭めない）
# - 終了コード: 0 整合 / 1 選んでいない OS を指す（何も走らず緑になる組） / 2 引数・必須入力の不足
# 自己テストは scripts/check-platform-ci-parts-selftest.sh。
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

if [ "$#" -ne 0 ]; then
  echo "usage: check-repeat-legs.sh (no arguments; inputs are environment variables)" >&2
  exit 2
fi
if [ -z "${REPEAT_OS+set}" ] || [ -z "${LEGS+set}" ]; then
  echo "REPEAT_OS and LEGS are required" >&2
  exit 2
fi

repeat_os_check="${REPEAT_OS}"
if [ "${REPEAT_OS}" = all ] && { [ -n "${LINUX_ONLY:-}" ] || [ -n "${USER_SCOPE:-}" ]; }; then
  repeat_os_check=ubuntu-latest
fi
case "${repeat_os_check}:${LEGS}" in
  ubuntu-latest:* | *:all | ubuntu-24.04-arm:ubuntu+arm | macos-latest:ubuntu+macos | windows-latest:ubuntu+windows) ;;
  *:ubuntu | *:ubuntu+arm | *:ubuntu+macos | *:ubuntu+windows)
    echo "::error::repeat-os=${REPEAT_OS} is not covered by legs=${LEGS} (nothing would run there)" >&2
    exit 1
    ;;
esac
