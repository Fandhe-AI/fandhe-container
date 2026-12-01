#!/usr/bin/env bash
# platform-ci の部分（matrix の part）の指定とフラグの検証（make check-platform-ci-parts。REPAIR-7）。
# `.github/workflows/ci.yml` の platform-ci が、全 leg の先頭のステップで実行する（.claude/rules/ci.md
# 「x86_64 の ubuntu の leg の分割」）。部分の指定の誤りで、ステップが黙ってどの leg からも抜けることを防ぐ。
#
# 入力（環境変数。ci.yml の platform-ci のジョブ env が渡す）:
#   PLATFORM_CI_PART      必須。all・checks・cargo-test・integration・real-machine のどれか
#   PART_CHECKS・PART_CARGO_TEST・PART_INTEGRATION・PART_REAL_MACHINE
#                         必須。true か false
#   PLATFORM_CI_WORKFLOW  任意。照合するワークフロー（既定 .github/workflows/ci.yml。リポジトリルート基準）
#
# 判定（1 つでも外れれば失敗）:
#   1. PLATFORM_CI_PART が既知の部分名である
#   2. フラグが true / false のどちらかで、all はすべて true、ほかは部分名に対応する 1 つだけが true
#      （部分どうしが重ならず、全部で網羅する）
#   3. ワークフローのコメント以外の行が参照する `env.PART_*` がすべて既知のフラグで、既知のフラグはどれも
#      1 回以上参照される（フラグ名の誤記で、どの部分でも真にならないステップを作らない）
#   4. ワークフローの matrix に書いた部分名（`"part": "<名>"`）がすべて既知の部分名で、all 以外の既知の
#      部分名がすべて 1 回以上現れる（部分の leg が matrix から抜けて、その部分のステップが黙って
#      どの leg でも実行されなくなることを防ぐ）
#
# 終了コード: 0 合格 / 1 不合格（ワークフローが読めないときも 1） / 2 引数・必須入力の不足
# macOS 標準の bash 3.2 でも動く書き方に限る（.claude/rules/makefile.md）。自己テストは
# scripts/check-platform-ci-parts-selftest.sh。
set -euo pipefail
_caller_pwd="${PWD}"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

if [ "$#" -ne 0 ]; then
  echo "usage: check-platform-ci-parts.sh (no arguments; inputs are environment variables)" >&2
  exit 2
fi

# 部分名とフラグの対応（順番どおり。all は全フラグ）
parts="checks cargo-test integration real-machine"
flags="PART_CHECKS PART_CARGO_TEST PART_INTEGRATION PART_REAL_MACHINE"

flag_of() {
  case "$1" in
    checks) echo PART_CHECKS ;;
    cargo-test) echo PART_CARGO_TEST ;;
    integration) echo PART_INTEGRATION ;;
    real-machine) echo PART_REAL_MACHINE ;;
    *) return 1 ;;
  esac
}

if [ -z "${PLATFORM_CI_PART+set}" ]; then
  echo "PLATFORM_CI_PART is required" >&2
  exit 2
fi
for f in ${flags}; do
  if [ -z "${!f+set}" ]; then
    echo "${f} is required" >&2
    exit 2
  fi
done

workflow="${PLATFORM_CI_WORKFLOW:-.github/workflows/ci.yml}"
# 相対パスは呼び出し元の作業ディレクトリ基準（lib.sh はルートへ移るため戻して解決する）
case "${workflow}" in
  /*) ;;
  *) workflow="${_caller_pwd}/${workflow}" ;;
esac

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

part="${PLATFORM_CI_PART}"
want=""
if [ "${part}" != all ]; then
  if ! want="$(flag_of "${part}")"; then
    fail "unknown platform-ci part: '${part}' (known: all ${parts})"
  fi
fi

for f in ${flags}; do
  v="${!f}"
  case "${v}" in
    true | false) ;;
    *)
      fail "${f} must be true or false, got '${v}'"
      continue
      ;;
  esac
  if [ "${part}" = all ]; then
    expected=true
  elif [ -n "${want}" ] && [ "${f}" = "${want}" ]; then
    expected=true
  else
    expected=false
  fi
  if [ "${v}" != "${expected}" ]; then
    fail "${f}=${v} for part '${part}', want ${expected}"
  fi
done

if [ ! -f "${workflow}" ]; then
  fail "workflow not found: ${workflow}"
else
  # コメント行（先頭が空白と # の行）は数えない。コメントにだけ書かれたフラグを参照済みと誤認しないため
  refs="$(grep -vE '^[[:space:]]*#' "${workflow}" | grep -oE 'env\.PART_[A-Za-z0-9_]+' | sed 's/^env\.//' | sort -u || true)"
  for r in ${refs}; do
    case " ${flags} " in
      *" ${r} "*) ;;
      *) fail "workflow references unknown flag env.${r}" ;;
    esac
  done
  for f in ${flags}; do
    if ! printf '%s\n' "${refs}" | grep -qx "${f}"; then
      fail "no step in the workflow references env.${f}"
    fi
  done
  names="$(grep -vE '^[[:space:]]*#' "${workflow}" | grep -oE '"part" *: *"[^"]*"' | sed -E 's/.*"([^"]*)"$/\1/' | sort -u || true)"
  if [ -z "${names}" ]; then
    fail "no matrix part (\"part\": \"<name>\") found in the workflow"
  fi
  for n in ${names}; do
    if [ "${n}" != all ] && ! flag_of "${n}" >/dev/null; then
      fail "workflow matrix has unknown part '${n}'"
    fi
  done
  for p in ${parts}; do
    if ! printf '%s\n' "${names}" | grep -qx -- "${p}"; then
      fail "workflow matrix lacks part '${p}'"
    fi
  done
fi

if [ "${failures}" -ne 0 ]; then
  echo "platform-ci parts check: ${failures} failure(s)" >&2
  exit 1
fi
echo "platform-ci parts check: ok (part=${part})"
