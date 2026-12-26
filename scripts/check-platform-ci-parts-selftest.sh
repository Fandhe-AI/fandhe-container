#!/usr/bin/env bash
# scripts/check-platform-ci-parts.sh の自己テスト（make check-platform-ci-parts-selftest。REPAIR-7・REPAIR-12）。
#
# 一時ディレクトリの fixture のワークフローと環境変数の組で判定本体を実行し、終了コードと stderr を照合する。
# 本物の .github/workflows/ci.yml に対して全部の部分名が合格することも確かめる（ワークフローとスクリプトの
# 部分名・フラグ名のずれを、ワークフローを変えた PR の CI で検出する）。ネットワーク・root・cargo は使わない。
# 1 件でも期待と違えば非 0 で終わる。macOS 標準の bash 3.2 でも動く書き方に限る。
set -euo pipefail
export LC_ALL=C

if [ "$#" -ne 0 ]; then
  echo "usage: check-platform-ci-parts-selftest.sh (no arguments)" >&2
  exit 2
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# 共通の初期化（リポジトリルートへの移動・require_cmd）。以降のパスはすべて絶対パスで扱う
# shellcheck source=./lib.sh
source "${here}/lib.sh"
require_cmd jq
checker="${here}/check-platform-ci-parts.sh"
real_workflow="$(cd "${here}/.." && pwd)/.github/workflows/ci.yml"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

# 合格する最小のワークフロー（4 つのフラグをすべて参照し、部分名は既知のものだけ。changed-paths の glob は
# ワークフロー全体の env と rust-ci の with: で一致）
cat >"${work}/ok.yml" <<'EOT'
env:
  CI_SKIP_GLOBS: |
    docs/design/**
    AGENTS.md
  CI_ALWAYS_RUN_GLOBS: |
    .claude/hooks/**
jobs:
  rust-ci:
    with:
      skip-globs: >-
        ${{ github.base_ref == 'main' && join(fromJSON('[
        "docs/design/**", "AGENTS.md"
        ]'), fromJSON('"\n"')) || '' }}
      always-run-globs: |
        .claude/hooks/**
  platform-ci:
    strategy:
      matrix:
        include: >-
          ${{ fromJSON(github.event_name == 'workflow_dispatch'
          && '[{"os":"ubuntu-latest","part":"all"},{"os":"macos-latest","part":"all"}]'
          || github.event_name == 'pull_request'
          && '[{"os":"ubuntu-latest","part":"checks"},
          {"os":"ubuntu-latest","part":"integration"},{"os":"ubuntu-latest","part": "real-machine"}]'
          || '[{"os":"ubuntu-latest","part":"checks"},{"os":"ubuntu-latest","part":"cargo-test"},
          {"os":"ubuntu-latest","part":"integration"},{"os":"ubuntu-latest","part":"real-machine"},
          {"os":"macos-latest","part":"all"}]') }}
    steps:
      - if: env.PART_CHECKS == 'true'
      - if: env.PART_CARGO_TEST == 'true'
      - if: env.PART_INTEGRATION == 'true'
      - if: runner.os == 'Linux' && env.PART_REAL_MACHINE == 'true'
  other-job:
    steps:
      - run: "true"
EOT
sed 's/env.PART_INTEGRATION/env.PART_INTEGRATON/' "${work}/ok.yml" >"${work}/typo.yml"
grep -v 'PART_CARGO_TEST' "${work}/ok.yml" >"${work}/unused.yml"
sed 's/"part":"integration"/"part":"integ"/' "${work}/ok.yml" >"${work}/badpart.yml"
grep -v '"part"' "${work}/ok.yml" | grep -v '{"os"' >"${work}/nopart.yml"
# 全部のイベントの JSON から real-machine を外す（名前がファイルのどこにも無い）
sed 's/{"os":"ubuntu-latest","part": *"real-machine"}[],]//' "${work}/ok.yml" >"${work}/noleg.yml"
# pull_request の JSON だけから real-machine を外す（push の JSON には名前が残る）
sed 's/,{"os":"ubuntu-latest","part": "real-machine"}//' "${work}/ok.yml" >"${work}/noleg-pr.yml"
# pull_request の JSON に cargo-test を戻す（2026-12-09 から PR では回さない）
sed 's/{"os":"ubuntu-latest","part":"checks"},$/{"os":"ubuntu-latest","part":"checks"},{"os":"ubuntu-latest","part":"cargo-test"},/' \
  "${work}/ok.yml" >"${work}/pr-cargo-test.yml"
# dispatch の JSON の ubuntu を all と checks の混在にする
sed 's/\[{"os":"ubuntu-latest","part":"all"},/[{"os":"ubuntu-latest","part":"all"},{"os":"ubuntu-latest","part":"checks"},/' \
  "${work}/ok.yml" >"${work}/mixed.yml"
# pull_request の JSON を丸ごと消す（残りは all か 4 部分を満たす）
awk '/github.event_name == .pull_request./ { skip = 3 } skip > 0 { skip--; next } { print }' "${work}/ok.yml" >"${work}/nopr.yml"
# JSON として読めない文字列リテラル
sed 's/{"os":"macos-latest","part":"all"}\]'"'"')/{"os":"macos-latest","part":"all"}'"'"')/' "${work}/ok.yml" >"${work}/badjson.yml"
# workflow_dispatch を入力 legs の選択肢ごとに分岐させた形（2026-12-09）。分岐ごとのリテラルを数える
cat >"${work}/legs-head.txt" <<'EOT'
          ${{ fromJSON(github.event_name == 'workflow_dispatch' && inputs.legs == 'ubuntu'
          && '[{"os":"ubuntu-latest","part":"all"}]'
          || github.event_name == 'workflow_dispatch'
EOT
awk -v f="${work}/legs-head.txt" '/fromJSON\(github.event_name == .workflow_dispatch./ {
    while ((getline l < f) > 0) print l
    next
  } { print }' "${work}/ok.yml" >"${work}/legs.yml"
# workflow_dispatch の分岐が無い（イベント名の比較を別のイベントにする）
sed "s/github.event_name == 'workflow_dispatch'/github.event_name == 'workflow_call'/" "${work}/ok.yml" >"${work}/nodispatch.yml"
# 上の legs の分岐のリテラルだけを消す（分岐の数よりリテラルが 1 つ少ない）
grep -vxF '          && '"'"'[{"os":"ubuntu-latest","part":"all"}]'"'"'' "${work}/legs.yml" >"${work}/legs-nolit.yml"
# rust-ci の skip-globs が env と食い違う・env の always-run が無い
sed 's/"AGENTS.md"/"CLAUDE.md"/' "${work}/ok.yml" >"${work}/globs-diff.yml"
# rust-ci の skip-globs が main 向けの PR に限らない（base_ref の条件が無い）
sed "s/github.base_ref == 'main' && join/join/" "${work}/ok.yml" >"${work}/globs-anybase.yml"
grep -v '^  CI_ALWAYS_RUN_GLOBS' "${work}/ok.yml" | grep -vx '    .claude/hooks/\*\*' >"${work}/globs-noenv.yml"
# ubuntu 以外の OS も部分を `+` で束ねて分けられる。欠けと重複は OS ごとに落とす
two='{"os":"macos-latest","part":"checks+integration"},{"os":"macos-latest","part":"cargo-test+real-machine"}'
sed "s/{\"os\":\"macos-latest\",\"part\":\"all\"}]') }}/${two}]') }}/" "${work}/ok.yml" >"${work}/os-split.yml"
sed 's/"cargo-test+real-machine"/"cargo-test"/' "${work}/os-split.yml" >"${work}/os-split-missing.yml"
sed 's/"cargo-test+real-machine"/"cargo-test+real-machine+checks"/' "${work}/os-split.yml" >"${work}/os-split-dup.yml"
# コメントにだけ書かれたフラグは参照に数えない
{ grep -v 'PART_CARGO_TEST' "${work}/ok.yml"; echo '      # env.PART_CARGO_TEST == true'; } >"${work}/commentonly.yml"

failures=0
# expect <期待する終了コード> <説明> <ワークフロー> <部分名|-（未設定）> <checks> <cargo-test> <integration> <real-machine> [stderr の部分文字列]
# 変更のパスによる省略は SKIP_ENV（例: "PLATFORM_CI_PATHS_SKIP=true GITHUB_EVENT_NAME=pull_request"）で渡す
expect() {
  local want="$1" label="$2" wf="$3" part="$4" got=0 err
  local needle="${9:-}"
  local -a envs=("PLATFORM_CI_WORKFLOW=${wf}")
  local kv
  for kv in ${SKIP_ENV:-}; do envs+=("${kv}"); done
  [ "${part}" = - ] || envs+=("PLATFORM_CI_PART=${part}")
  [ "$5" = - ] || envs+=("PART_CHECKS=$5")
  [ "$6" = - ] || envs+=("PART_CARGO_TEST=$6")
  [ "$7" = - ] || envs+=("PART_INTEGRATION=$7")
  [ "$8" = - ] || envs+=("PART_REAL_MACHINE=$8")
  err="$(env -u PLATFORM_CI_PART -u PART_CHECKS -u PART_CARGO_TEST -u PART_INTEGRATION -u PART_REAL_MACHINE \
    -u PLATFORM_CI_PATHS_SKIP -u GITHUB_EVENT_NAME \
    "${envs[@]}" "${checker}" 2>&1 >/dev/null)" || got=$?
  if [ "${got}" -ne "${want}" ]; then
    echo "FAIL: ${label}: exit ${got}, want ${want}: ${err}" >&2
    failures=$((failures + 1))
    return
  fi
  if [ -n "${needle}" ] && ! grep -qF -- "${needle}" <<<"${err}"; then
    echo "FAIL: ${label}: stderr lacks '${needle}': ${err}" >&2
    failures=$((failures + 1))
    return
  fi
  echo "ok: ${label}"
}

ok="${work}/ok.yml"
expect 0 "all runs every part" "${ok}" all true true true true
expect 0 "checks only" "${ok}" checks true false false false
expect 0 "cargo-test only" "${ok}" cargo-test false true false false
expect 0 "integration only" "${ok}" integration false false true false
expect 0 "real-machine only" "${ok}" real-machine false false false true
expect 1 "unknown part name" "${ok}" bogus false false false false "unknown platform-ci part: 'bogus'"
expect 1 "empty part name" "${ok}" "" false false false false "unknown platform-ci part: ''"
expect 1 "all with one flag false" "${ok}" all true true false true "PART_INTEGRATION=false for part 'all', want true"
expect 1 "part with its flag false" "${ok}" checks false false false false "PART_CHECKS=false for part 'checks', want true"
expect 1 "part with another flag true" "${ok}" checks true false false true "PART_REAL_MACHINE=true for part 'checks', want false"
expect 1 "flag not a boolean" "${ok}" checks yes false false false "PART_CHECKS must be true or false, got 'yes'"
expect 2 "missing part" "${ok}" - true true true true "PLATFORM_CI_PART is required"
expect 2 "missing flag" "${ok}" all true true true - "PART_REAL_MACHINE is required"
expect 1 "workflow references a misspelled flag" "${work}/typo.yml" all true true true true "unknown flag env.PART_INTEGRATON"
expect 1 "workflow never references a flag" "${work}/unused.yml" all true true true true "no step in the workflow references env.PART_CARGO_TEST"
expect 1 "workflow matrix has an unknown part" "${work}/badpart.yml" all true true true true "workflow matrix has unknown part 'integ'"
expect 1 "workflow without matrix parts" "${work}/nopart.yml" all true true true true "no matrix part"
expect 1 "workflow matrix lacks a part's leg" "${work}/noleg.yml" all true true true true "workflow matrix lacks part 'real-machine'"
expect 1 "one event's matrix lacks a part" "${work}/noleg-pr.yml" all true true true true \
  "matrix include literal #2 (pull_request): ubuntu-latest parts are 'checks,integration'"
expect 1 "pull_request matrix runs cargo-test" "${work}/pr-cargo-test.yml" all true true true true \
  "matrix include literal #2 (pull_request): ubuntu-latest parts are 'cargo-test,checks,integration,real-machine'"
expect 1 "matrix mixes all and a split part" "${work}/mixed.yml" all true true true true \
  "matrix include literal #1: ubuntu-latest parts are 'all,checks'"
expect 1 "matrix lacks one event's literal" "${work}/nopr.yml" all true true true true "has 2 JSON literal(s), want 3"
expect 1 "matrix lacks a workflow_dispatch branch" "${work}/nodispatch.yml" all true true true true \
  "platform-ci matrix include has no workflow_dispatch branch"
expect 0 "dispatch branches per legs choice" "${work}/legs.yml" all true true true true
expect 1 "dispatch branch lacks its literal" "${work}/legs-nolit.yml" all true true true true "has 3 JSON literal(s), want 4"
expect 1 "matrix literal is not valid JSON" "${work}/badjson.yml" all true true true true "matrix include literal #3 is not valid JSON"
expect 1 "rust-ci skip-globs differ from env" "${work}/globs-diff.yml" all true true true true \
  "rust-ci skip-globs differs from workflow env CI_SKIP_GLOBS"
expect 1 "rust-ci skip-globs not limited to main" "${work}/globs-anybase.yml" all true true true true \
  "rust-ci skip-globs is not the main-only fromJSON form"
expect 1 "env always-run globs missing" "${work}/globs-noenv.yml" all true true true true \
  "workflow env CI_ALWAYS_RUN_GLOBS is missing or empty"
SKIP_ENV="PLATFORM_CI_PATHS_SKIP=true GITHUB_EVENT_NAME=pull_request" \
  expect 0 "paths skip: every flag false" "${ok}" checks false false false false
SKIP_ENV="PLATFORM_CI_PATHS_SKIP=true GITHUB_EVENT_NAME=pull_request" \
  expect 1 "paths skip with a flag true" "${ok}" checks true false false false "PART_CHECKS=true for part 'checks', want false"
SKIP_ENV="PLATFORM_CI_PATHS_SKIP=true GITHUB_EVENT_NAME=push" \
  expect 1 "paths skip outside pull_request" "${ok}" checks false false false false "PLATFORM_CI_PATHS_SKIP=true outside pull_request"
SKIP_ENV="PLATFORM_CI_PATHS_SKIP=true GITHUB_EVENT_NAME=pull_request" \
  expect 1 "paths skip for part all" "${ok}" all false false false false "PLATFORM_CI_PATHS_SKIP=true for part 'all'"
SKIP_ENV="PLATFORM_CI_PATHS_SKIP=yes" \
  expect 1 "paths skip not a boolean" "${ok}" checks true false false false "PLATFORM_CI_PATHS_SKIP must be true or false"
expect 1 "flag referenced only in a comment" "${work}/commentonly.yml" all true true true true "no step in the workflow references env.PART_CARGO_TEST"
expect 1 "workflow not found" "${work}/missing.yml" all true true true true "workflow not found"

# Windows の Git Bash のネイティブ jq.exe と同じく CRLF を出す jq を PATH の先頭に置いても、正しい matrix は合格する
mkdir "${work}/crlf-bin"
real_jq="$(command -v jq)"
cat >"${work}/crlf-bin/jq" <<EOT
#!/usr/bin/env bash
set -o pipefail
"${real_jq}" "\$@" | awk '{ printf "%s\\r\\n", \$0 }'
EOT
chmod +x "${work}/crlf-bin/jq"
got=0
err="$(PATH="${work}/crlf-bin:${PATH}" PLATFORM_CI_WORKFLOW="${ok}" PLATFORM_CI_PART=all PART_CHECKS=true \
  PART_CARGO_TEST=true PART_INTEGRATION=true PART_REAL_MACHINE=true "${checker}" 2>&1 >/dev/null)" || got=$?
if [ "${got}" -ne 0 ]; then
  echo "FAIL: CRLF jq output is normalized: exit ${got}, want 0: ${err}" >&2
  failures=$((failures + 1))
else
  echo "ok: CRLF jq output is normalized"
fi

# 引数は受け付けない（usage と終了コード 2）
got=0
PLATFORM_CI_PART=all PART_CHECKS=true PART_CARGO_TEST=true PART_INTEGRATION=true PART_REAL_MACHINE=true \
  "${checker}" extra >/dev/null 2>&1 || got=$?
if [ "${got}" -ne 2 ]; then
  echo "FAIL: argument rejected: exit ${got}, want 2" >&2
  failures=$((failures + 1))
else
  echo "ok: argument rejected"
fi

# 繰り返しの OS と入力 legs の整合（check-repeat-legs.sh。<期待> <REPEAT_OS> <LEGS> <LINUX_ONLY> <USER_SCOPE>）
repeat_legs="${here}/check-repeat-legs.sh"
while read -r want ros legs lo us; do
  [ "${lo}" = - ] && lo=''
  [ "${us}" = - ] && us=''
  got=0
  REPEAT_OS="${ros}" LEGS="${legs}" LINUX_ONLY="${lo}" USER_SCOPE="${us}" "${repeat_legs}" >/dev/null 2>&1 || got=$?
  label="repeat-legs: repeat-os=${ros} legs=${legs} linux-only=${lo:-no} user-scope=${us:-no}"
  if [ "${got}" -ne "${want}" ]; then
    echo "FAIL: ${label}: exit ${got}, want ${want}" >&2
    failures=$((failures + 1))
  else
    echo "ok: ${label}"
  fi
done <<'EOT'
0 ubuntu-latest ubuntu - -
0 all all - -
1 all ubuntu - -
1 all ubuntu+macos - -
0 all ubuntu 1 -
0 all ubuntu+arm - 1
1 macos-latest ubuntu - -
0 macos-latest ubuntu+macos - -
1 macos-latest ubuntu+windows - -
0 windows-latest ubuntu+windows - -
1 windows-latest ubuntu+arm - -
0 macos-latest bogus - -
0 ubuntu-24.04-arm ubuntu+arm - -
0 ubuntu-24.04-arm all - 1
0 ubuntu-24.04-arm ubuntu+arm - 1
0 ubuntu-24.04-arm ubuntu+arm 1 -
1 ubuntu-24.04-arm ubuntu - 1
1 ubuntu-24.04-arm ubuntu - -
1 ubuntu-24.04-arm ubuntu+macos 1 -
1 ubuntu-24.04-arm ubuntu+windows - 1
1 macos-latest ubuntu+arm - -
EOT
got=0
env -u LEGS REPEAT_OS=all "${repeat_legs}" >/dev/null 2>&1 || got=$?
if [ "${got}" -ne 2 ]; then
  echo "FAIL: repeat-legs: missing LEGS: exit ${got}, want 2" >&2
  failures=$((failures + 1))
else
  echo "ok: repeat-legs: missing LEGS"
fi

# 部分のフラグの決定（platform-ci-part-flags.sh）の出力を検証スクリプトへ渡すと、部分名 × 変更のパスの判定の
# どの組でも合格する（ci.yml の 2 ステップの組み合わせ。省略は pull_request に限る）
flagger="${here}/platform-ci-part-flags.sh"
for part in all checks cargo-test integration real-machine checks+integration cargo-test+real-machine; do
  for run in true false ''; do
    if [ "${run}" = false ] && [ "${part}" = all ]; then
      continue
    fi
    label="flags script: part=${part} run=${run:-(empty)}"
    envfile="${work}/flags-${part}-${run:-empty}.env"
    : >"${envfile}"
    got=0
    err="$(env -u PATHS_RUN PLATFORM_CI_PART="${part}" PATHS_RUN="${run}" PATHS_REASON=test GITHUB_ENV="${envfile}" \
      "${flagger}" 2>&1 >/dev/null)" || got=$?
    if [ "${got}" -ne 0 ] || [ "$(wc -l <"${envfile}" | tr -d ' ')" -ne 5 ]; then
      echo "FAIL: ${label}: exit ${got} or not 5 lines: ${err}" >&2
      failures=$((failures + 1))
      continue
    fi
    got=0
    # shellcheck disable=SC2046 # 書き出した KEY=VALUE の 5 行（空白を含まない）を env へ渡す
    err="$(env -u PART_CHECKS -u PART_CARGO_TEST -u PART_INTEGRATION -u PART_REAL_MACHINE -u PLATFORM_CI_PATHS_SKIP \
      $(cat "${envfile}") GITHUB_EVENT_NAME=pull_request PLATFORM_CI_WORKFLOW="${real_workflow}" \
      PLATFORM_CI_PART="${part}" "${checker}" 2>&1 >/dev/null)" || got=$?
    if [ "${got}" -ne 0 ]; then
      echo "FAIL: ${label}: checker exit ${got}, want 0: ${err}" >&2
      failures=$((failures + 1))
    else
      echo "ok: ${label}"
    fi
  done
done
# 省略のときはすべて false で PLATFORM_CI_PATHS_SKIP=true、PART_* を書かなければ検証が 2 で止まる
want_skip="$(printf '%s\n' PART_CHECKS=false PART_CARGO_TEST=false PART_INTEGRATION=false PART_REAL_MACHINE=false \
  PLATFORM_CI_PATHS_SKIP=true)"
if [ "$(cat "${work}/flags-checks-false.env")" != "${want_skip}" ]; then
  echo "FAIL: flags script: skip output: $(cat "${work}/flags-checks-false.env")" >&2
  failures=$((failures + 1))
else
  echo "ok: flags script: skip output"
fi
got=0
env -u PLATFORM_CI_PART GITHUB_ENV="${work}/flags-noinput.env" "${flagger}" >/dev/null 2>&1 || got=$?
if [ "${got}" -ne 2 ]; then
  echo "FAIL: flags script: missing PLATFORM_CI_PART: exit ${got}, want 2" >&2
  failures=$((failures + 1))
else
  echo "ok: flags script: missing PLATFORM_CI_PART"
fi
got=0
env -u PART_CHECKS -u PART_CARGO_TEST -u PART_INTEGRATION -u PART_REAL_MACHINE PLATFORM_CI_PART=checks \
  PLATFORM_CI_WORKFLOW="${real_workflow}" "${checker}" >/dev/null 2>&1 || got=$?
if [ "${got}" -ne 2 ]; then
  echo "FAIL: checker without flags: exit ${got}, want 2" >&2
  failures=$((failures + 1))
else
  echo "ok: checker without flags"
fi

# 本物のワークフローで全部の部分名が合格する
expect 0 "joined parts" "${work}/os-split.yml" checks+integration true false true false
expect 0 "joined parts (rest)" "${work}/os-split.yml" cargo-test+real-machine false true false true
expect 1 "joined part with a missing flag" "${work}/os-split.yml" checks+integration true false false false "want true"
expect 1 "joined part with an unknown name" "${work}/os-split.yml" checks+integ true false false false "unknown platform-ci part"
expect 1 "joined part with a duplicate" "${work}/os-split.yml" checks+checks true false false false "unknown platform-ci part"
expect 1 "joined part with an empty segment" "${work}/os-split.yml" checks+ true false false false "unknown platform-ci part"
expect 1 "missing part on a non-ubuntu OS" "${work}/os-split-missing.yml" all true true true true "macos-latest parts are"
expect 1 "duplicate part on a non-ubuntu OS" "${work}/os-split-dup.yml" all true true true true "macos-latest parts are"
expect 0 "real ci.yml: all" "${real_workflow}" all true true true true
expect 0 "real ci.yml: checks+integration" "${real_workflow}" checks+integration true false true false
expect 0 "real ci.yml: cargo-test+real-machine" "${real_workflow}" cargo-test+real-machine false true false true
expect 0 "real ci.yml: checks" "${real_workflow}" checks true false false false
expect 0 "real ci.yml: cargo-test" "${real_workflow}" cargo-test false true false false
expect 0 "real ci.yml: integration" "${real_workflow}" integration false false true false
expect 0 "real ci.yml: real-machine" "${real_workflow}" real-machine false false false true

if [ "${failures}" -ne 0 ]; then
  echo "check-platform-ci-parts-selftest: ${failures} failure(s)" >&2
  exit 1
fi
echo "check-platform-ci-parts-selftest: ok"
