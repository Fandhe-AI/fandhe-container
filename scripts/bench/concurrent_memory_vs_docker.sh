#!/usr/bin/env bash
# 50 コンテナ同時起動の集約メモリを fandhe と Docker で比べるための、計測の前後の処理（#5057・CORE-9・SUP-1）。
# 計測と集計は concurrent_50_memory.sh が行う。.github/workflows/bench-fio-docker.yml（dispatch のみ）が呼ぶ。
# 使い方:
#   concurrent_memory_vs_docker.sh prepare <cli-dir> <work-dir> <image>
#     <work-dir>（存在しない絶対パス）に bin・bundle・out を作り、同じ rootfs を <image> として docker import する。
#     作ったものは消さない（使い捨ての runner が前提）
#   concurrent_memory_vs_docker.sh measure <work-dir> <image> <login>
#     fandhe、Docker の順に測り、out/own.json と out/docker.json に書く。PSS を読むため root で実行する。
#     fandhe のコンテナは <login> の権限で起動する。各 20 分で打ち切る
#   concurrent_memory_vs_docker.sh report <work-dir>
#     out/own.json と out/docker.json を out/report.json にまとめ、表を out/summary.md と標準出力へ出す。合否は出さない
# 相対パスはリポジトリルートから読む。
# 終了コード: 0 成功 / 1 失敗 / 2 使い方の誤り / 3 前提の欠如 / 4 計測の後始末の失敗
# 自己テスト: scripts/bench/concurrent_memory_vs_docker_selftest.sh
set -euo pipefail
# shellcheck source=../lib.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib.sh"

die() { err_code "$1" "$2"; exit "$3"; }
need() {
  local c
  for c in "$@"; do command -v "${c}" >/dev/null 2>&1 || die precondition "${c} is required" 3; done
}

prepare() {
  local cli_dir="$1" work="$2" image="$3" f
  case "${work}" in /*) ;; *) die usage "<work-dir> must be an absolute path" 2 ;; esac
  [ ! -e "${work}" ] || die usage "<work-dir> already exists" 2
  [[ "${image}" =~ ^[a-z0-9][A-Za-z0-9._/:@-]{0,255}$ ]] || die usage "invalid <image>" 2
  for f in fandhe-container fandhe-container-supervisor; do
    [ -x "${cli_dir}/${f}" ] || die usage "${cli_dir}/${f} is not executable" 2
  done
  need cc docker jq tar timeout

  local rootfs="${work}/bundle/rootfs"
  mkdir -p "${work}/bin" "${work}/out" "${rootfs}"/{proc,dev,tmp,usr/bin}
  # 特権ランチャーは置かない（隣にあると rootful の経路に入る）
  cp "${cli_dir}/fandhe-container" "${cli_dir}/fandhe-container-supervisor" "${work}/bin/"
  # 両側とも静的リンクの sleep 1 個だけの rootfs にする（ubuntu の sleep は uutils の multicall で、単体では動かない）。
  # 引数が秒数ならその秒数、infinity なら止められるまで眠る（Docker 側は `sleep <秒>` で起動する）
  cc -static -O2 -x c -o "${rootfs}/usr/bin/sleep" - <<'C'
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(int c, char **v) {
  if (c > 1 && strcmp(v[1], "infinity") != 0) return sleep((unsigned)atoi(v[1])) != 0;
  for (;;) pause();
}
C
  jq -n '{
    ociVersion: "1.2.0", root: {path: "rootfs", readonly: false},
    process: {user: {uid: 0, gid: 0}, args: ["/usr/bin/sleep", "infinity"], env: ["PATH=/usr/bin"], cwd: "/"},
    linux: {namespaces: [{type: "pid"}, {type: "mount"}, {type: "uts"}, {type: "ipc"}, {type: "user"}]}
  }' >"${work}/bundle/config.json"
  tar -C "${rootfs}" -c . | timeout --foreground --kill-after=5 120 docker import - "${image}" >/dev/null ||
    die import_failed "docker import failed" 1
}

measure() {
  local work="$1" image="$2" login="$3"
  [ -d "${work}/out" ] || die usage "run prepare first: ${work}/out not found" 2
  need docker timeout
  export CONCURRENT_MEMORY_TIMEOUT=1200
  BIN_DIR="${work}/bin" BUNDLE="${work}/bundle" TARGET=own RUN_AS="${login}" \
    "${ROOT_DIR}/scripts/targets/concurrent-memory.sh" >"${work}/out/own.json"
  DOCKER="$(command -v docker)" IMAGE="${image}" \
    "${ROOT_DIR}/scripts/targets/concurrent-memory-docker.sh" >"${work}/out/docker.json"
}

report() {
  local out="$1/out"
  [ -f "${out}/own.json" ] && [ -f "${out}/docker.json" ] || die usage "own.json and docker.json are required in ${out}" 2
  need jq
  # 標準出力には実行したコマンド行が出るため、表に混ぜない
  OWN_RESULT="${out}/own.json" DOCKER_RESULT="${out}/docker.json" OUTPUT="${out}/report.json" \
    "${ROOT_DIR}/scripts/targets/concurrent-memory-report.sh" >&2
  jq -er 'def median: sort | (.[(length - 1) / 2 | floor] + .[length / 2 | floor]) / 2;
    def r3: . * 1000 | round / 1000;
    .comparison as $c | .results.docker.trial_results as $t | ([$t[].daemon_pss_kb] | median) as $d |
    "## \($c.count) containers started at once: aggregate PSS, fandhe vs Docker",
    "",
    "Reference values on a CI virtual machine (GitHub-hosted ubuntu runner); no pass/fail.",
    "Median of \(.results.own.trials) trials, \($c.count)/\($c.count) started in every trial.",
    "",
    "| fandhe PSS (kB) | Docker PSS (kB) | of which Docker daemons (kB) | fandhe / Docker | without Docker daemons |",
    "| ---- | ---- | ---- | ---- | ---- |",
    "| \($c.own_pss_median_kb) | \($c.docker_pss_median_kb) | \($d) | \($c.pss_ratio_own_to_docker | r3) | " +
      "\($c.own_pss_median_kb / ([$t[].containers_pss_kb] | median) | r3) |",
    "",
    "Both sides sum PSS (shared pages are split among the processes sharing them; kernel memory is not counted).",
    "The process sets differ: fandhe is each supervisor and its container (it has no daemon); " +
      "Docker is dockerd, containerd, each shim and its container.",
    "",
    "Target (SUP-1): fandhe at or below 80% of Docker. Shown for reference only; the decision is #219."
  ' "${out}/report.json" >"${out}/summary.md" || die invalid_report "cannot render the report" 1
  cat "${out}/summary.md"
}

case "${1:-}:$#" in
  prepare:4) prepare "$2" "$3" "$4" ;;
  measure:4) measure "$2" "$3" "$4" ;;
  report:2) report "$2" ;;
  *) die usage "prepare <cli-dir> <work-dir> <image> | measure <work-dir> <image> <login> | report <work-dir>" 2 ;;
esac
