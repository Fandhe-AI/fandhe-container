#!/usr/bin/env bash
# concurrent_memory_vs_docker.sh と scripts/relax-apparmor-userns.sh の自己テスト（#5057・REPAIR-12）。
# cc・docker・sysctl・集計はスタブで、prepare の生成物、measure の引数、report の値、緩和の成否、使い方の誤り（2）と失敗（1）を照合する。
# 前提: Linux（timeout）・jq。呼び出し元は Makefile の `concurrent-memory-selftest`。fail-closed。
# 終了コード: 0 全件一致 / 1 不一致・前提の欠如 / 2 使い方の誤り
set -euo pipefail
# shellcheck source=../lib.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib.sh"
target="${ROOT_DIR}/scripts/bench/concurrent_memory_vs_docker.sh"
[ "$#" -eq 0 ] || { echo "usage: concurrent_memory_vs_docker_selftest.sh (no arguments)" >&2; exit 2; }
require_cmd jq
require_cmd timeout

failures=0
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
# check <名前> <期待値> <実際の値>
check() {
  if [ "$2" = "$3" ]; then echo "PASS: $1"; else echo "FAIL: $1: want [$2] got [$3]" >&2; failures=$((failures + 1)); fi
}
# rc <コマンド...>: 終了コードを標準出力へ出す（出力は ${tmp}/out・${tmp}/err）
rc() { local r=0; "$@" >"${tmp}/out" 2>"${tmp}/err" || r=$?; echo "${r}"; }

mkdir "${tmp}/stub" "${tmp}/cli"
cat >"${tmp}/stub/cc" <<'S'
#!/usr/bin/env bash
while [ "$#" -gt 0 ]; do [ "$1" = -o ] && out="$2"; shift; done
cat >"${out}"
S
cat >"${tmp}/stub/docker" <<'S'
#!/usr/bin/env bash
cat >"${STUB_DIR}/image.tar"
echo "$*" >"${STUB_DIR}/docker.args"
exit "${STUB_DOCKER_RC:-0}"
S
for f in fandhe-container fandhe-container-supervisor fandhe-container-launcher; do echo x >"${tmp}/cli/${f}"; done
chmod +x "${tmp}"/stub/* "${tmp}"/cli/*
export PATH="${tmp}/stub:${PATH}" STUB_DIR="${tmp}"

check "prepare exit" 0 "$(rc "${target}" prepare "${tmp}/cli" "${tmp}/w" img:local)"
check "bin has no launcher" "fandhe-container fandhe-container-supervisor" "$(cd "${tmp}/w/bin" && echo *)"
check "config args" '["/usr/bin/sleep","infinity"]' "$(jq -c .process.args "${tmp}/w/bundle/config.json")"
check "import args" "import - img:local" "$(cat "${tmp}/docker.args")"
check "image has sleep" ./usr/bin/sleep "$(tar -tf "${tmp}/image.tar" | grep sleep)"
check "existing work-dir" 2 "$(rc "${target}" prepare "${tmp}/cli" "${tmp}/w" img:local)"
check "relative work-dir" 2 "$(rc "${target}" prepare "${tmp}/cli" w2 img:local)"
check "bad image" 2 "$(rc "${target}" prepare "${tmp}/cli" "${tmp}/w2" -x)"
check "missing cli" 2 "$(rc "${target}" prepare "${tmp}/none" "${tmp}/w2" img:local)"
check "import failure" 1 "$(STUB_DOCKER_RC=1 rc "${target}" prepare "${tmp}/cli" "${tmp}/w3" img:local)"

cat >"${tmp}/fixture.json" <<'J'
{"comparison": {"count": 50, "own_pss_median_kb": 60, "docker_pss_median_kb": 300, "pss_ratio_own_to_docker": 0.2},
 "results": {"own": {"trials": 3, "trial_results": [
   {"idle_cpu": {"window_usec": 60000000, "usage_usec": 300000, "daemon_usec": 0, "counted": "cgroups"}}]},
  "docker": {"trial_results": [
   {"daemon_pss_kb": 110, "containers_pss_kb": 190,
    "idle_cpu": {"window_usec": 60000000, "usage_usec": 6000000, "daemon_usec": 5400000, "counted": "cgroups"}},
   {"daemon_pss_kb": 90, "containers_pss_kb": 210,
    "idle_cpu": {"window_usec": 60000000, "usage_usec": 1200000, "daemon_usec": 600000, "counted": "cgroups"}},
   {"daemon_pss_kb": 100, "containers_pss_kb": 200,
    "idle_cpu": {"window_usec": 60000000, "usage_usec": 1800000, "daemon_usec": 900000, "counted": "cgroups"}}]}}}
J
# 計測・集計のスタブ: 計測は引数を出す（STUB_RC で失敗）。集計は最後の引数（--output の値）へ fixture を写す
cat >"${tmp}/aggregate.sh" <<'S'
[ "$2" = report ] || { echo "$*"; exit "${STUB_RC:-0}"; }
cp "${STUB_DIR}/fixture.json" "${!#}"
S
export CONCURRENT_MEMORY_SCRIPT="${tmp}/aggregate.sh"
check "report without results" 2 "$(rc "${target}" report "${tmp}/w")"
check "measure without prepare" 2 "$(rc "${target}" measure "${tmp}/none" img user)"
check "measure failure keeps the exit code" 4 "$(STUB_RC=4 rc "${target}" measure "${tmp}/w" img user)"
check "docker is not measured after a failure" absent "$([ -e "${tmp}/w/out/docker.json" ] && echo present || echo absent)"
check "measure" 0 "$(rc "${target}" measure "${tmp}/w" img user)"
check "own args" "--bin-dir ${tmp}/w/bin --bundle ${tmp}/w/bundle --target own --run-as user --idle-window 60 --failure-log ${tmp}/w/out/own-failure.log" "$(cat "${tmp}/w/out/own.json")"
check "docker args" "--mode docker --docker ${tmp}/stub/docker --target docker --image img --idle-window 60" "$(cat "${tmp}/w/out/docker.json")"
check "report exit" 0 "$(rc "${target}" report "${tmp}/w")"
check "report row" "| 60 | 300 | 100 | 0.2 | 0.3 |" "$(grep '^| [0-9]' "${tmp}/out")"
check "report CPU %" "| CPU % (100% = one CPU) | 0.5 | 3 | 1.5 | 0.167 | 0.5 |" "$(grep '^| CPU %' "${tmp}/out")"
check "report CPU seconds" "| CPU seconds | 0.3 | 1.8 | 0.9 | 0.167 | 0.5 |" "$(grep '^| CPU s' "${tmp}/out")"
check "report starts with the heading" "##" "$(head -c 2 "${tmp}/out")"
check "summary.md equals stdout" "$(cat "${tmp}/out")" "$(cat "${tmp}/w/out/summary.md")"
jq '{idle_cpu: {window_usec: 60000000, usage_usec: 600000, daemon_usec: 600000}} as $i |
  .results.docker.trial_results = [$i + {daemon_pss_kb: 100, containers_pss_kb: 400},
  $i + {daemon_pss_kb: 300, containers_pss_kb: 200}]' "${tmp}/fixture.json" >"${tmp}/even.json"
mv "${tmp}/even.json" "${tmp}/fixture.json"
check "report exit (even trials)" 0 "$(rc "${target}" report "${tmp}/w")"
check "report row (even trials)" "| 60 | 300 | 200 | 0.2 | 0.2 |" "$(grep '^| [0-9]' "${tmp}/out")"
check "report without container CPU" "| CPU seconds | 0.3 | 0.6 | 0.6 | 0.5 | n/a |" "$(grep '^| CPU s' "${tmp}/out")"
echo '{}' >"${tmp}/fixture.json"
check "invalid report" 1 "$(rc "${target}" report "${tmp}/w")"
check "no arguments" 2 "$(rc "${target}")"

relax="${target%/bench/*}/relax-apparmor-userns.sh"
export KEY_FILE="${tmp}/key"
cat >"${tmp}/stub/sysctl" <<'S'
#!/usr/bin/env bash
echo "$*" >"${STUB_DIR}/sysctl.args"
echo "${STUB_SYSCTL_VALUE:-0}" >"${KEY_FILE}"
S
chmod +x "${tmp}/stub/sysctl"
check "relax without the key" 0 "$(rc "${relax}")"
check "relax without the key does not call sysctl" absent "$([ -e "${tmp}/sysctl.args" ] && echo called || echo absent)"
echo 1 >"${KEY_FILE}"
check "relax" 0 "$(rc "${relax}")"
check "relax args" "-w kernel.apparmor_restrict_unprivileged_userns=0" "$(cat "${tmp}/sysctl.args")"
check "relax not applied" 1 "$(STUB_SYSCTL_VALUE=1 rc "${relax}")"
check "relax with an argument" 2 "$(rc "${relax}" x)"

[ "${failures}" -eq 0 ] || { echo "${failures} check(s) failed" >&2; exit 1; }
echo "all passed"
