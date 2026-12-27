#!/usr/bin/env bash
# コンテナ 1 個の起動から終了・片付けまでの時間を、同じ仮想機で Docker・Kiri・fandhe（複製 / overlay）で比べる（#5985）。
# .github/workflows/bench-fio-docker.yml（dispatch のみ）が呼ぶ。CI の仮想機での参考値で、合否は出さない。
# - 中身: 静的リンクの /exit42（すぐ 42 で終わる）だけの同じ rootfs。42 が返ることで実行まで届いたと確かめる
# - Docker・Kiri: 同じ docker CLI の `run --rm`。fandhe: bundle の用意（複製は rootfs の cp を含む）→ create → start →
#   inspect が stopped になるまで照会 → delete → bundle の削除。network はどれも none
# - 1 個ずつ、回ごとに 4 側を 1 巡し、先頭を 1 つずつずらす。WARMUP 巡を捨て RUNS 巡の中央値・最小・最大を出す
# - 1 回でも失敗したら表を出さずに 1（出力は <out-dir>/run.log）
# 前提: docker_latest.sh・kiri_fixed.sh の install、AppArmor の緩和、非 root、cc。作ったものは消さない（使い捨ての runner。
#   <work-dir> とイメージは続けて memory_vs_docker_kiri.sh が使う）
# 使い方: startup_vs_docker_kiri.sh <cli-dir> <work-dir>（存在しない絶対パス） <out-dir>（絶対パス。result.json・summary.md）
# 内部用: startup_vs_docker_kiri.sh --measure <work-dir>（委譲スコープの中で全部を測る）
# 終了コード: 0 成功 / 1 計測の失敗 / 2 使い方の誤り / 3 前提の欠如
# 自己テスト: scripts/bench/startup_vs_docker_kiri_selftest.sh
set -euo pipefail
export LC_ALL=C

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
SCRIPTS="$(dirname "$(dirname "${SELF}")")"
# shellcheck source=../lib.sh
source "${SCRIPTS}/lib.sh"

IMAGE=fandhe-startup-bench:local
WARMUP="${STARTUP_VS_WARMUP:-3}"
RUNS="${STARTUP_VS_RUNS:-30}"
if ! int_in_range "${WARMUP}" 0 100 || ! int_in_range "${RUNS}" 1 1000; then
  err_code usage "STARTUP_VS_WARMUP must be 0..100 and STARTUP_VS_RUNS 1..1000"
  exit 2
fi
# 先頭ゼロ（08・010）を 10 進にそろえる。算術展開は 8 進と読み、JSON の数値にもならない
WARMUP=$((10#${WARMUP})) RUNS=$((10#${RUNS}))

die() { err_code "$1" "$2"; exit "$3"; }
host_of() { if [ "$1" = kiri ]; then echo unix:///run/kiri/docker.sock; else echo unix:///var/run/docker.sock; fi; }

# one_engine <docker|kiri> <名前>・one_fandhe <copy|overlay> <ID>: 1 個を動かし、かかった時間（マイクロ秒）を us に入れる。
# 区間の中に timeout を挟まない（fandhe は CLI の回数だけ不利になる）。期限は委譲スコープの全体期限が担う
one_engine() {
  local host t0 t1 rc=0 left
  host="$(host_of "$1")"
  t0="${EPOCHREALTIME/./}"
  docker -H "${host}" run --rm --name "$2" --pull never --network none "${IMAGE}" /exit42 || rc=$?
  t1="${EPOCHREALTIME/./}"
  [ "${rc}" = 42 ] || die run_failed "$1 run $2 exited with ${rc}, want 42" 1
  left="$(docker -H "${host}" ps -a -q)" || die run_failed "$1 ps failed" 1
  [ -z "${left}" ] || die run_failed "$1 left containers after $2" 1
  us=$((t1 - t0))
}
one_fandhe() {
  local b="${work}/bundle-$2" cli=("${work}/bin/fandhe-container" --root "${work}/state") image=() t0 t1 s
  [ "$1" = copy ] || image=(--image-root "${work}/images" --image "${digest}" --rootfs-overlay)
  t0="${EPOCHREALTIME/./}"
  mkdir "${b}"
  cp "${work}/config.json" "${b}/"
  [ "$1" = overlay ] || cp -a "${work}/rootfs" "${b}/"
  "${cli[@]}" create "${image[@]}" --network none --bundle "${b}" "$2" || die run_failed "fandhe create $2 failed" 1
  "${cli[@]}" start "$2" || die run_failed "fandhe start $2 failed" 1
  while :; do
    s="$("${cli[@]}" inspect "$2")" || die run_failed "fandhe inspect $2 failed" 1
    case "${s}" in *'"status":"stopped"'*) break ;; esac
  done
  fandhe_delete "$2" "${cli[@]}" || die run_failed "fandhe delete $2 failed" 1
  rm -r "${b}"
  t1="${EPOCHREALTIME/./}"
  [ "$(jq -r .exitCode <<<"${s}")" = 42 ] || die run_failed "fandhe $2 did not exit with 42: ${s}" 1
  us=$((t1 - t0))
}

measure() {
  local r side us digest sides=(docker kiri copy overlay)
  digest="$(cat "${work}/image.digest")"
  : >"${work}/samples"
  for r in $(seq 1 $((WARMUP + RUNS))); do
    for side in "${sides[@]}"; do
      case "${side}" in
        docker | kiri) one_engine "${side}" "startup-${side}-${r}" ;;
        *) one_fandhe "${side}" "startup-${side}-${r}" ;;
      esac
      [ "${r}" -le "${WARMUP}" ] || echo "${side} ${us}" >>"${work}/samples"
    done
    sides=("${sides[@]:1}" "${sides[0]}")
  done
}

if [ "${1:-}" = --measure ] && [ "$#" -eq 2 ]; then
  work="$2"
  measure
  exit 0
fi

[ "$#" -eq 3 ] || die usage "startup_vs_docker_kiri.sh <cli-dir> <work-dir> <out-dir>" 2
cli_dir="$1" work="$2" out="$3"
case "${work}:${out}" in /*:/*) ;; *) die usage "work-dir and out-dir must be absolute" 2 ;; esac
[ ! -e "${work}" ] || die usage "work-dir must not exist" 2
[ "$(id -u)" != 0 ] || die precondition "must run as non-root" 3
for c in cc docker jq tar; do command -v "${c}" >/dev/null 2>&1 || die precondition "${c} is required" 3; done
seed="${cli_dir}/examples/seed_rootfs_image"
for f in "${cli_dir}/fandhe-container" "${cli_dir}/fandhe-container-supervisor" "${seed}"; do
  [ -x "${f}" ] || die precondition "${f} is missing" 3
done
docker_versions="$("${SCRIPTS}/bench/docker_latest.sh" versions)" || die precondition "docker versions" 3
kiri_versions="$("${SCRIPTS}/bench/kiri_fixed.sh" versions)" || die precondition "kiri versions" 3

mkdir -p "${out}"
mkdir -m 0700 "${work}" "${work}/state" "${work}/images"
mkdir -p "${work}/bin" "${work}/rootfs"/{proc,dev,sys,etc,tmp}
# 特権ランチャーは置かない（隣にあると rootful の経路に入る）
cp "${cli_dir}/fandhe-container" "${cli_dir}/fandhe-container-supervisor" "${work}/bin/"
# 引数を付けると終わらずに待つ（memory_vs_docker_kiri.sh が同じ rootfs を使う）
printf '#include <unistd.h>\nint main(int c, char **v) { (void)v; while (c > 1) pause(); return 42; }\n' |
  cc -static -O2 -x c -o "${work}/rootfs/exit42" -
jq -n '{ociVersion: "1.2.0", root: {path: "rootfs", readonly: false},
  process: {user: {uid: 0, gid: 0}, args: ["/exit42"], env: ["PATH=/"], cwd: "/"},
  linux: {namespaces: [{type: "pid"}, {type: "mount"}, {type: "uts"}, {type: "ipc"}, {type: "user"}]}
}' >"${work}/config.json"
tar --numeric-owner --owner=0 --group=0 -C "${work}/rootfs" -cf "${work}/rootfs.tar" .
for e in docker kiri; do
  timeout --foreground --kill-after=5 120 docker -H "$(host_of "${e}")" import "${work}/rootfs.tar" "${IMAGE}" >/dev/null ||
    die import_failed "${e} import failed" 1
done
digest="$("${seed}" "${work}/images" "${work}/rootfs.tar")" || die import_failed "seeding the image store failed" 1
[[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || die import_failed "unexpected digest from the seed tool" 1
echo "${digest}" >"${work}/image.digest"

"${SCRIPTS}/run-in-user-scope.sh" --name startup_vs_docker_kiri --deadline 900 --log "${out}/run.log" -- \
  "${SELF}" --measure "${work}" || die run_failed "measurement failed (see run.log)" 1

jq -R -s -e --argjson runs "${RUNS}" --argjson warmup "${WARMUP}" --argjson docker "${docker_versions}" \
  --argjson kiri "${kiri_versions}" --argjson bytes "$(wc -c <"${work}/rootfs/exit42")" '
  [split("\n")[] | select(. != "") | split(" ") | {s: .[0], ms: (.[1] | tonumber / 1000)}] as $all
  | def stat($n): [$all[] | select(.s == $n) | .ms] | if length != $runs then error("incomplete: " + $n) else . end
      | . as $raw | sort | {median_ms: ((.[(length - 1) / 2 | floor] + .[length / 2 | floor]) / 2), min_ms: .[0],
          max_ms: .[-1], samples_ms: $raw};
  {runs: $runs, warmup: $warmup, rootfs_file_bytes: $bytes, docker_versions: $docker, kiri_versions: $kiri,
   docker: stat("docker"), kiri: stat("kiri"), fandhe_copy: stat("copy"), fandhe_overlay: stat("overlay")}' \
  "${work}/samples" >"${out}/result.json" || die run_failed "results are incomplete" 1

jq -r 'def r($p): . * $p | round / $p;
  . as $o | ["docker", "kiri", "fandhe_copy", "fandhe_overlay"] as $k
  | def row($l; f): "| \($l) | " + ([$k[] | $o[.] | f | tostring] | join(" | ")) + " |";
  "## One container, start to exit and removal: Docker, Kiri and fandhe", "",
  "Reference values on one CI virtual machine (GitHub-hosted ubuntu runner); no pass/fail. \(.runs) runs per column,",
  "one container at a time, the four columns taking turns, after \(.warmup) discarded rounds.",
  "Docker Engine \(.docker_versions.engine) (containerd \(.docker_versions.containerd), runc \(.docker_versions.runc), " +
    "\(.docker_versions.storage_driver)); Kiri \(.kiri_versions.kiri) (\(.kiri_versions.storage_driver)).", "",
  "| | Docker | Kiri | fandhe (copy) | fandhe (overlay) |", "| ---- | ---- | ---- | ---- | ---- |",
  row("Median (ms)"; .median_ms | r(10)), row("Min (ms)"; .min_ms | r(10)), row("Max (ms)"; .max_ms | r(10)),
  row("Median / Docker"; .median_ms / $o.docker.median_ms | r(1000)),
  row("Median / Kiri"; .median_ms / $o.kiri.median_ms | r(1000)), "",
  "- Same root filesystem (one static binary, \(.rootfs_file_bytes) bytes, exits at once), no network except `lo`.",
  "  The files are tiny, so the cost of copying them (copy) hardly shows; a real image would copy more.",
  "- Docker and Kiri: one `docker run --rm` with the same docker CLI. fandhe: bundle setup, then `create`, `start`,",
  "  `inspect` until stopped, `delete` (one CLI process each) and bundle removal, all inside the measured time.",
  "  A failed `delete` is retried up to 3 times inside the measured time and logged in run.log.",
  "- Not the same setup: Docker and Kiri run as root daemons that stay up (both were up for every column) and use no",
  "  user namespace by default (Kiri: from its own docs, not verified here). fandhe has no daemon and runs rootless with",
  "  a user namespace and one supervisor process per container. Default isolation settings of each were kept."
  ' "${out}/result.json" >"${out}/summary.md"
cat "${out}/summary.md"
