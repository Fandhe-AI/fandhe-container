#!/usr/bin/env bash
# scripts/bench/concurrent_memory_vs_docker.sh の自己テスト（#5057・REPAIR-12）。
# cc・docker はスタブで、prepare の生成物・import した中身、summary の値、使い方の誤り（2）と失敗（1）を照合する。
# 前提: Linux（timeout）・jq。呼び出し元は Makefile の `concurrent-memory-selftest`。fail-closed。
set -euo pipefail
target="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/concurrent_memory_vs_docker.sh"
[ "$#" -eq 0 ] || { echo "usage: concurrent_memory_vs_docker_selftest.sh (no arguments)" >&2; exit 2; }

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

cat >"${tmp}/report.json" <<'J'
{"comparison": {"count": 50, "own_pss_median_kb": 60, "docker_pss_median_kb": 300, "pss_ratio_own_to_docker": 0.2},
 "results": {"own": {"trials": 3}, "docker": {"trial_results": [
   {"daemon_pss_kb": 110, "containers_pss_kb": 190}, {"daemon_pss_kb": 90, "containers_pss_kb": 210},
   {"daemon_pss_kb": 100, "containers_pss_kb": 200}]}}}
J
check "summary exit" 0 "$(rc "${target}" summary "${tmp}/report.json")"
check "summary row" "| 60 | 300 | 100 | 0.2 | 0.3 |" "$(grep '^| [0-9]' "${tmp}/out")"
echo '{}' >"${tmp}/bad.json"
check "invalid report" 1 "$(rc "${target}" summary "${tmp}/bad.json")"
check "missing report" 2 "$(rc "${target}" summary "${tmp}/none.json")"
check "no arguments" 2 "$(rc "${target}")"

[ "${failures}" -eq 0 ] || { echo "${failures} check(s) failed" >&2; exit 1; }
echo "all passed"
