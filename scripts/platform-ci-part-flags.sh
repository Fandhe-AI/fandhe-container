#!/usr/bin/env bash
# platform-ci の部分のフラグ（PART_*）と変更のパスによる省略（PLATFORM_CI_PATHS_SKIP）を書き出す（CI 専用。
# ci.yml の platform-ci の「部分のフラグの決定」ステップが呼ぶ。.claude/rules/github-actions.md「発火条件」）。
# - 入力: PLATFORM_CI_PART（必須。matrix の部分名）・PATHS_RUN（changed-paths の run。false のときだけ省略）・
#   PATHS_REASON（通知に出すだけ）・GITHUB_ENV（書き出し先。未設定なら標準出力）
# - 出力: PART_CHECKS・PART_CARGO_TEST・PART_INTEGRATION・PART_REAL_MACHINE・PLATFORM_CI_PATHS_SKIP の 5 行。
#   部分 all はすべて true、ほかは部分名（`+` で複数を束ねられる）に含まれるものだけ true、省略ではすべて false
# - 部分名とフラグの整合（未知の部分名を含む）は直後のステップの scripts/check-platform-ci-parts.sh が確かめる
# - 終了コード: 0 書き出した / 2 引数・必須入力の不足
# 自己テストは scripts/check-platform-ci-parts-selftest.sh（出力を検証スクリプトへ渡して照合する）。
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

if [ "$#" -ne 0 ]; then
  echo "usage: platform-ci-part-flags.sh (no arguments; inputs are environment variables)" >&2
  exit 2
fi
if [ -z "${PLATFORM_CI_PART+set}" ]; then
  echo "PLATFORM_CI_PART is required" >&2
  exit 2
fi
out="${GITHUB_ENV:-/dev/stdout}"

skip=false
if [ "${PATHS_RUN:-}" = false ]; then
  skip=true
  echo "::notice::platform-ci: changed paths match skip-globs only (reason=${PATHS_REASON:-})"
fi

{
  for pair in checks:PART_CHECKS cargo-test:PART_CARGO_TEST integration:PART_INTEGRATION real-machine:PART_REAL_MACHINE; do
    value=false
    if [ "${skip}" = false ]; then
      case "+${PLATFORM_CI_PART}+" in
        +all+ | *"+${pair%%:*}+"*) value=true ;;
      esac
    fi
    echo "${pair#*:}=${value}"
  done
  echo "PLATFORM_CI_PATHS_SKIP=${skip}"
} >>"${out}"
