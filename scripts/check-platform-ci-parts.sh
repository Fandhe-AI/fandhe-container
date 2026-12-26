#!/usr/bin/env bash
# platform-ci の部分（matrix の part）の指定とフラグの検証（make check-platform-ci-parts。REPAIR-7）。
# `.github/workflows/ci.yml` の platform-ci が、全 leg の先頭のステップで実行する（.claude/rules/ci.md
# 「x86_64 の ubuntu の leg の分割」）。部分の指定の誤りで、ステップが黙ってどの leg からも抜けることを防ぐ。
#
# 入力（環境変数。ci.yml の platform-ci のジョブ env が渡す）:
#   PLATFORM_CI_PART      必須。all か、checks・cargo-test・integration・real-machine を `+` で 1 つ以上束ねた名前
#   PART_CHECKS・PART_CARGO_TEST・PART_INTEGRATION・PART_REAL_MACHINE
#                         必須。true か false
#   PLATFORM_CI_PATHS_SKIP 任意（既定 false）。true か false。true は変更のパスによる省略（ci.yml の「部分の
#                         フラグの決定」ステップが書く。2026-12-09 のオーナー判断）で、GITHUB_EVENT_NAME が
#                         pull_request・部分名が all 以外・フラグがすべて false であることを要求する
#   GITHUB_EVENT_NAME     PLATFORM_CI_PATHS_SKIP=true のときだけ使う
#   PLATFORM_CI_WORKFLOW  任意。照合するワークフロー（既定 .github/workflows/ci.yml。リポジトリルート基準）
#
# 判定（1 つでも外れれば失敗）:
#   1. PLATFORM_CI_PART が all か、既知の部分名を `+` で重複なく束ねたものである
#   2. フラグが true / false のどちらかで、all はすべて true、ほかは部分名に含まれるものだけが true。変更のパスによる省略（PLATFORM_CI_PATHS_SKIP=true）では
#      pull_request の all 以外の部分に限り、すべて false
#   3. ワークフローのコメント以外の行が参照する `env.PART_*` がすべて既知のフラグで、既知のフラグはどれも
#      1 回以上参照される（フラグ名の誤記で、どの部分でも真にならないステップを作らない）
#   4. ワークフローの matrix に書いた部分名（`"part": "<名>"`。`+` で分けて数える）がすべて既知の部分名で、all 以外の
#      既知の部分名がすべて 1 回以上現れる（部分の leg が matrix から抜けて、その部分のステップが黙って
#      どの leg でも実行されなくなることを防ぐ）
#   5. platform-ci の matrix の include の式に書いたイベントごとの JSON（単一引用符の文字列。workflow_dispatch の分岐
#      〔入力 legs の選択肢ごと〕の数 + pull_request の 1 つ + push の 1 つちょうど）を 1 つずつ読み、
#      それぞれに ubuntu-latest があり、OS ごとの部分の集合（`+` で分けたもの）が「all だけ」か
#      「all 以外の 4 部分がちょうど 1 回ずつ」であること。
#      ただし pull_request の JSON（dispatch の分岐の直後）の ubuntu-latest は「cargo-test を除く 3 部分ちょうど」とする（部分 cargo-test は
#      main への push と workflow_dispatch だけで回す。2026-12-09 のオーナー判断）。部分名の出現を
#      ファイル全体で数えるだけでは、あるイベント（例: pull_request）の JSON から部分が抜けても、別のイベントの
#      JSON に同じ名前があるため見逃す。JSON が読めないときも失敗にする（jq が必要）
#   6. ワークフロー全体の env の CI_SKIP_GLOBS・CI_ALWAYS_RUN_GLOBS と、rust-ci の with: の skip-globs・
#      always-run-globs（reusable の with: では env を使えないため直書き）が、空でなく行ごとに一致すること。
#      skip-globs は main 向けの PR だけ渡す形（`>-` の 1 つの式
#      `${{ github.base_ref == 'main' && join(fromJSON('[...]'), fromJSON('"\n"')) || '' }}`）に限り、
#      配列の要素を env と比べる（形が違えば失敗）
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

require_cmd jq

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

# 部分名が all か、既知の部分名を `+` で重複なく束ねたものなら 0
valid_part() {
  local rest="$1+" seg seen=" "
  [ "$1" = all ] && return 0
  while [ -n "${rest}" ]; do
    seg="${rest%%+*}"
    rest="${rest#*+}"
    flag_of "${seg}" >/dev/null || return 1
    case "${seen}" in *" ${seg} "*) return 1 ;; esac
    seen="${seen}${seg} "
  done
}

part="${PLATFORM_CI_PART}"
want=" "
if ! valid_part "${part}"; then
  fail "unknown platform-ci part: '${part}' (known: all ${parts}, joined by '+')"
elif [ "${part}" != all ]; then
  rest="${part}+"
  while [ -n "${rest}" ]; do
    want="${want}$(flag_of "${rest%%+*}") "
    rest="${rest#*+}"
  done
fi
paths_skip="${PLATFORM_CI_PATHS_SKIP:-false}"
case "${paths_skip}" in
  false) ;;
  true)
    if [ "${GITHUB_EVENT_NAME:-}" != pull_request ]; then
      fail "PLATFORM_CI_PATHS_SKIP=true outside pull_request (event '${GITHUB_EVENT_NAME:-}')"
    fi
    if [ "${part}" = all ]; then
      fail "PLATFORM_CI_PATHS_SKIP=true for part 'all'"
    fi
    ;;
  *) fail "PLATFORM_CI_PATHS_SKIP must be true or false, got '${paths_skip}'" ;;
esac

for f in ${flags}; do
  v="${!f}"
  case "${v}" in
    true | false) ;;
    *)
      fail "${f} must be true or false, got '${v}'"
      continue
      ;;
  esac
  if [ "${paths_skip}" = true ]; then
    expected=false
  elif [ "${part}" = all ]; then
    expected=true
  else
    case "${want}" in
      *" ${f} "*) expected=true ;;
      *) expected=false ;;
    esac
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
    if ! grep -qx "${f}" <<<"${refs}"; then
      fail "no step in the workflow references env.${f}"
    fi
  done
  names="$(grep -vE '^[[:space:]]*#' "${workflow}" | grep -oE '"part" *: *"[^"]*"' | sed -E 's/.*"([^"]*)"$/\1/' | sort -u || true)"
  if [ -z "${names}" ]; then
    fail "no matrix part (\"part\": \"<name>\") found in the workflow"
  fi
  for n in ${names}; do
    if ! valid_part "${n}"; then
      fail "workflow matrix has unknown part '${n}'"
    fi
  done
  segments="$(tr '+' '\n' <<<"${names}")"
  for p in ${parts}; do
    if ! grep -qx -- "${p}" <<<"${segments}"; then
      fail "workflow matrix lacks part '${p}'"
    fi
  done
  # 5. イベントごとの JSON の照合。platform-ci の `include: >-` から式の終わり（`}}`）までを取り出し、
  #    単一引用符の中身のうち `[` で始まるもの（JSON の文字列リテラル。`'pull_request'` などのイベント名の
  #    リテラルは除く）を 1 行に 1 つずつ並べる
  block="$(awk '/^  platform-ci:/ { job = 1; next }
    job && /^  [A-Za-z0-9_-]+:/ { exit }
    job && /^        include: >-/ { inc = 1; next }
    inc { print; if (/\) *}}[[:space:]]*$/) exit }' "${workflow}")"
  literals="$(printf '%s' "${block}" | tr '\n' ' ' | awk -F"'" '{ for (i = 2; i <= NF; i += 2) if ($i ~ /^[[:space:]]*\[/) print $i }')"
  if [ -z "${literals}" ]; then
    fail "no JSON literal found in the platform-ci matrix include expression"
  fi
  want_split=""
  for p in $(for q in ${parts}; do echo "${q}"; done | sort); do
    want_split="${want_split:+${want_split},}${p}"
  done
  # Windows の Git Bash のネイティブ jq.exe は出力が CRLF になり、コマンド置換が末尾の CR を残して
  # 部分名の比較（"all\r" != "all"）が壊れる。jq の出力から CR を除去して LF に正規化する
  # （scripts/check-crash-summary.sh と同じ形）。jq の失敗は pipefail でパイプ全体の失敗として伝わる
  jq_lf() { jq "$@" | tr -d '\r'; }
  # pull_request の JSON は dispatch の分岐（`github.event_name == 'workflow_dispatch'` の数）の直後に並ぶ
  n_dispatch="$(printf '%s' "${block}" | { grep -o "github.event_name == 'workflow_dispatch'" || true; } | wc -l | tr -d ' ')"
  pr_index=$((n_dispatch + 1))
  want_pr=""
  for p in $(for q in ${parts}; do echo "${q}"; done | sort); do
    [ "${p}" = cargo-test ] && continue
    want_pr="${want_pr:+${want_pr},}${p}"
  done
  n=0
  while IFS= read -r lit; do
    [ -n "${lit}" ] || continue
    n=$((n + 1))
    # OS ごとに「<os> <部分の集合>」を 1 行で出す
    if ! got="$(printf '%s' "${lit}" | jq_lf -er 'group_by(.os)[] | .[0].os + " " + ([.[].part | split("+")[]] | sort | join(","))' 2>/dev/null)" ||
      ! grep -q '^ubuntu-latest ' <<<"${got}"; then
      fail "matrix include literal #${n} is not valid JSON with ubuntu-latest entries"
      continue
    fi
    while read -r os set; do
      if [ "${n}" -eq "${pr_index}" ] && [ "${os}" = ubuntu-latest ]; then
        if [ "${set}" != "${want_pr}" ]; then
          fail "matrix include literal #${n} (pull_request): ubuntu-latest parts are '${set}', want '${want_pr}'"
        fi
      elif [ "${set}" != all ] && [ "${set}" != "${want_split}" ]; then
        fail "matrix include literal #${n}: ${os} parts are '${set}', want 'all' or '${want_split}'"
      fi
    done <<<"${got}"
  done <<EOT
${literals}
EOT
  # イベントは workflow_dispatch・pull_request・それ以外（push）。workflow_dispatch は入力 legs の選択肢ごとに分岐を
  # 持つ（2026-12-09）ため、式の中の `github.event_name == 'workflow_dispatch'` の数だけリテラルがあるとする。
  # リテラルの欠落や抽出の途中切れを検出する
  if [ "${n_dispatch}" -lt 1 ]; then
    fail "platform-ci matrix include has no workflow_dispatch branch"
  fi
  want_n=$((n_dispatch + 2))
  if [ "${n}" -ne "${want_n}" ]; then
    fail "platform-ci matrix include has ${n} JSON literal(s), want ${want_n} (workflow_dispatch x${n_dispatch}, pull_request, push)"
  fi
  # 6. changed-paths の glob の一致。`<key>: |` の次の行から、字下げがそれより深い行を集める
  #    （空行とコメントの行は除く。行頭の空白は落とす）
  globs_of() {
    awk -v key="$1" -v ind="$2" '
      found && (length($0) - length(substr($0, match($0, /[^ ]/))) <= ind || $0 !~ /[^ ]/) { exit }
      found { sub(/^ +/, ""); if ($0 !~ /^#/) print; next }
      $0 == sprintf("%" ind "s%s: |", "", key) { found = 1 }
    ' "${workflow}"
  }
  # rust-ci ジョブの with: の <key>: <style> の次の行から、字下げがそれより深い行を集める。style が `>-` なら
  # 行頭の空白を落として空白 1 つでつなぐ（YAML の folded と同じ）。パイプでつながず 1 つの awk で読む
  # （後段が先に終わると前段が SIGPIPE で落ち、pipefail で検証全体が 141 で止まるため）
  with_value() {
    awk -v key="$1" -v style="$2" '
      /^  rust-ci:/ { job = 1; next }
      job && /^  [A-Za-z0-9_-]+:/ { exit }
      !job { next }
      found && (length($0) - length(substr($0, match($0, /[^ ]/))) <= 6 || $0 !~ /[^ ]/) { exit }
      found {
        sub(/^ +/, "")
        if ($0 ~ /^#/) next
        if (style == ">-") { out = out (out == "" ? "" : " ") $0 } else print
        next
      }
      $0 == "      " key ": " style { found = 1 }
      END { if (style == ">-" && out != "") print out }
    ' "${workflow}"
  }
  skip_expr_re="^[$][{][{] github[.]base_ref == 'main' && join[(]fromJSON[(]'([[][^']*[]])'[)], fromJSON[(]'\"[\\]n\"'[)][)] [|][|] '' [}][}]$"
  for pair in CI_SKIP_GLOBS:skip-globs CI_ALWAYS_RUN_GLOBS:always-run-globs; do
    env_globs="$(globs_of "${pair%%:*}" 2)"
    if [ "${pair#*:}" = skip-globs ]; then
      with_globs=""
      expr="$(with_value skip-globs '>-')"
      if [[ "${expr}" =~ ${skip_expr_re} ]]; then
        with_globs="$(printf '%s' "${BASH_REMATCH[1]}" | jq_lf -r '.[]' 2>/dev/null)" || with_globs=""
      else
        fail "rust-ci skip-globs is not the main-only fromJSON form"
        continue
      fi
    else
      with_globs="$(with_value "${pair#*:}" '|')"
    fi
    if [ -z "${env_globs}" ]; then
      fail "workflow env ${pair%%:*} is missing or empty"
    elif [ "${env_globs}" != "${with_globs}" ]; then
      fail "rust-ci ${pair#*:} differs from workflow env ${pair%%:*}"
    fi
  done
fi

if [ "${failures}" -ne 0 ]; then
  echo "platform-ci parts check: ${failures} failure(s)" >&2
  exit 1
fi
echo "platform-ci parts check: ok (part=${part})"
