#!/usr/bin/env bash
# 待機中のコンテナ COUNT 個とランタイム側のプロセスを合わせた PSS を、Docker・Kiri・fandhe（複製 / overlay）で比べる（#5985）。
# .github/workflows/bench-fio-docker.yml（dispatch のみ）が呼ぶ。CI の仮想機での参考値で、合否は出さない。
# - startup_vs_docker_kiri.sh の <work-dir>（bin・rootfs・イメージ）をそのまま使う。中身は同じ静的バイナリの待機（/exit42 wait）
# - 1 側ずつ COUNT 個を同時に起動し、SETTLE 秒待って PSS を 1 回読み、全部消す。TRIALS 巡し、先頭を 1 つずつずらす
# - 数えるもの: Docker は dockerd・containerd・shim、Kiri は kiri.service の cgroup、fandhe は supervisor と、それぞれの子孫
# - 待機中のプロセスがちょうど COUNT 個で、全部がその集合に入ることを読む前と後に確かめる。違えば表を出さずに 1
# 前提: startup_vs_docker_kiri.sh の成功の後、非 root、sudo（他の利用者のプロセスの PSS を読む）。使い捨ての runner
# 使い方: memory_vs_docker_kiri.sh <work-dir> <out-dir>（絶対パス。memory.json・memory.md・memory.log）
# 内部用: memory_vs_docker_kiri.sh --measure <work-dir>（委譲スコープの中で全部を測る）
# 終了コード: 0 成功 / 1 計測の失敗 / 2 使い方の誤り / 3 前提の欠如
# 自己テスト: scripts/bench/startup_vs_docker_kiri_selftest.sh
set -euo pipefail
export LC_ALL=C

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
SCRIPTS="$(dirname "$(dirname "${SELF}")")"
# shellcheck source=../lib.sh
source "${SCRIPTS}/lib.sh"

die() { err_code "$1" "$2"; exit "$3"; }

IMAGE=fandhe-startup-bench:local # startup_vs_docker_kiri.sh が両エンジンへ入れた名前
LABEL=fandhe-memory-bench
COUNT="${MEMORY_VS_COUNT:-50}"
TRIALS="${MEMORY_VS_TRIALS:-3}"
SETTLE="${MEMORY_VS_SETTLE:-5}"
LIMIT="${MEMORY_VS_LIMIT:-60}" # COUNT 個がそろうまでの上限（秒）
PROC="${MEMORY_VS_PROC_DIR:-/proc}"
for v in "${COUNT}" "${TRIALS}" "${LIMIT}"; do
  int_in_range "${v}" 1 200 || die usage "MEMORY_VS_COUNT, MEMORY_VS_TRIALS and MEMORY_VS_LIMIT must be 1..200" 2
done
int_in_range "${SETTLE}" 0 60 || die usage "MEMORY_VS_SETTLE must be 0..60" 2
COUNT=$((10#${COUNT})) TRIALS=$((10#${TRIALS})) SETTLE=$((10#${SETTLE})) LIMIT=$((10#${LIMIT}))

# SAMPLER <proc> <docker|kiri|copy|overlay> <COUNT> <SETTLE> <LIMIT>: PSS（KiB）の内訳を JSON で 1 行出す。root で動かす
SAMPLER='import json, os, sys, time
proc, kind = sys.argv[1:3]
want, settle, limit = map(int, sys.argv[3:6])
def read(p, name):
    with open(f"{proc}/{p}/{name}", "rb") as f:
        return f.read().decode(errors="replace")
def is_root(comm, cmd, cgroup):
    if kind == "docker":
        return comm in ("dockerd", "containerd") or comm.startswith("containerd-shim")
    if kind == "kiri":
        return "kiri.service" in cgroup.strip().split("/")
    return os.path.basename(cmd.split("\0")[0]) == "fandhe-container-supervisor"
def scan():
    kids, todo, waiting, seen = {}, [], set(), set()
    for p in filter(str.isdigit, os.listdir(proc)):
        try:
            st, cmd, cgroup = read(p, "stat"), read(p, "cmdline"), read(p, "cgroup")
        except (FileNotFoundError, ProcessLookupError):
            continue
        kids.setdefault(st[st.rindex(")") + 2:].split()[1], []).append(p)
        if cmd == "/exit42\0wait\0":
            waiting.add(p)
        if is_root(st[st.index("(") + 1:st.rindex(")")], cmd, cgroup):
            todo.append(p)
    while todo:
        p = todo.pop()
        if p not in seen:
            seen.add(p)
            todo += kids.get(p, [])
    return waiting, seen
# 消えた・ゾンビのプロセスは 0。生きているのに読めなければ失敗にする（過小な値を出さない）
def pss(p):
    try:
        v = [int(l.split()[1]) for l in read(p, "smaps_rollup").splitlines() if l.startswith("Pss:")]
        if v or read(p, "stat").rsplit(")", 1)[1].split()[0] in ("Z", "X"):
            return sum(v)
    except (FileNotFoundError, ProcessLookupError):
        return 0
    sys.exit(f"error: code=sampler_read message=no Pss for live pid {p}")
end = time.monotonic() + limit
while True:
    waiting, seen = scan()
    if len(waiting) == want and waiting <= seen:
        break
    if time.monotonic() > end:
        sys.exit(f"error: code=incomplete message={kind}: {len(waiting)} waiting, {len(waiting & seen)} counted, want {want}")
    time.sleep(0.2)
time.sleep(settle)
_, seen = scan()
v = {p: pss(p) for p in seen}
if scan()[0] != waiting or not waiting <= seen:
    sys.exit(f"error: code=incomplete message={kind}: containers changed while sampling")
c = sum(v[p] for p in waiting)
print(json.dumps({"side": kind, "total_kib": sum(v.values()), "containers_kib": c, "runtime_kib": sum(v.values()) - c, "processes": len(v)}))'

# wait_all <失敗時の説明> <pid...>
wait_all() {
  local what="$1" p
  shift
  for p in "$@"; do wait "${p}" || die run_failed "${what} failed" 1; done
}
# engine <docker|kiri> <回>・fandhe <copy|overlay> <回>: COUNT 個を起動して採り、全部消す
engine() {
  local sock=/var/run/docker.sock docker i ids=() pids=()
  [ "$1" = docker ] || sock=/run/kiri/docker.sock
  docker=(timeout --foreground --kill-after=5 120 docker -H "unix://${sock}")
  for i in $(seq 1 "${COUNT}"); do
    ids+=("memory-$1-$2-${i}")
    "${docker[@]}" run -d --name "memory-$1-$2-${i}" --label "${LABEL}=${work}" --pull never --network none "${IMAGE}" /exit42 wait &
    pids+=("$!")
  done
  wait_all "$1 run" "${pids[@]}"
  sample "$1"
  "${docker[@]}" rm -f "${ids[@]}" || die run_failed "$1 rm failed" 1
}
# 失敗・中断で残ったものを片付ける。エンジンは印（この <work-dir>）の付いたコンテナだけを消す。fandhe は start が別の scope へ
# 出すため、bundle が残る ID に KILL を送る（起動前・終了済みなら失敗してよい。状態は <work-dir> に残る）
cleanup() {
  local sock ids b
  for b in "${work}"/bundle-memory-*; do
    [ ! -d "${b}" ] || timeout --kill-after=5 10 "${work}/bin/fandhe-container" --root "${work}/state" \
      kill "${b##*/bundle-}" KILL >/dev/null 2>&1 || true
  done
  for sock in /var/run/docker.sock /run/kiri/docker.sock; do
    # shellcheck disable=SC2086 # ID の並びを引数に分ける
    { ids="$(timeout --kill-after=5 60 docker -H "unix://${sock}" ps -a -q --filter "label=${LABEL}=${work}")" &&
      { [ -z "${ids}" ] || timeout --kill-after=5 120 docker -H "unix://${sock}" rm -f ${ids} >/dev/null; }; } ||
      err_code cleanup_failed "containers labelled ${LABEL}=${work} may remain in ${sock}"
  done
}
fandhe() {
  local cli=("${work}/bin/fandhe-container" --root "${work}/state") image=() i id b s pids=()
  [ "$1" = copy ] || image=(--image-root "${work}/images" --image "$(cat "${work}/image.digest")" --rootfs-overlay)
  for i in $(seq 1 "${COUNT}"); do
    id="memory-$1-$2-${i}" b="${work}/bundle-memory-$1-$2-${i}"
    mkdir "${b}"
    jq '.process.args += ["wait"]' "${work}/config.json" >"${b}/config.json"
    [ "$1" = overlay ] || cp -a "${work}/rootfs" "${b}/"
    "${cli[@]}" create "${image[@]}" --network none --bundle "${b}" "${id}" || die run_failed "fandhe create ${id} failed" 1
  done
  for i in $(seq 1 "${COUNT}"); do
    "${cli[@]}" start "memory-$1-$2-${i}" &
    pids+=("$!")
  done
  wait_all "fandhe ($1) start" "${pids[@]}"
  sample "$1"
  for i in $(seq 1 "${COUNT}"); do
    id="memory-$1-$2-${i}"
    "${cli[@]}" kill "${id}" KILL || die run_failed "fandhe kill ${id} failed" 1
    while :; do # 上限は委譲スコープの全体期限
      s="$("${cli[@]}" inspect "${id}")" || die run_failed "fandhe inspect ${id} failed" 1
      case "${s}" in *'"status":"stopped"'*) break ;; esac
      sleep 0.05
    done
    fandhe_delete "${id}" "${cli[@]}" || die run_failed "fandhe delete ${id} failed" 1
    rm -r "${work}/bundle-${id}"
  done
}
sample() {
  # shellcheck disable=SC2024 # 出力は呼び出し元の権限で書く
  sudo -n timeout --kill-after=5 $((LIMIT + SETTLE + 60)) python3 -c "${SAMPLER}" "${PROC}" "$1" "${COUNT}" "${SETTLE}" \
    "${LIMIT}" >>"${work}/memory.samples" || die sampler_failed "cannot sample $1" 1
}

if [ "${1:-}" = --measure ] && [ "$#" -eq 2 ]; then
  work="$2" sides=(docker kiri copy overlay)
  : >"${work}/memory.samples"
  for r in $(seq 1 "${TRIALS}"); do
    for side in "${sides[@]}"; do
      case "${side}" in docker | kiri) engine "${side}" "${r}" ;; *) fandhe "${side}" "${r}" ;; esac
    done
    sides=("${sides[@]:1}" "${sides[0]}")
  done
  exit 0
fi

[ "$#" -eq 2 ] || die usage "memory_vs_docker_kiri.sh <work-dir> <out-dir>" 2
work="$1" out="$2"
case "${work}:${out}" in /*:/*) ;; *) die usage "work-dir and out-dir must be absolute" 2 ;; esac
[ "$(id -u)" != 0 ] || die precondition "must run as non-root" 3
[ -s "${work}/image.digest" ] || die precondition "run startup_vs_docker_kiri.sh first: ${work}/image.digest is missing" 3
for c in docker jq python3 sudo; do command -v "${c}" >/dev/null 2>&1 || die precondition "${c} is required" 3; done
docker_versions="$("${SCRIPTS}/bench/docker_latest.sh" versions)" || die precondition "docker versions" 3
kiri_versions="$("${SCRIPTS}/bench/kiri_fixed.sh" versions)" || die precondition "kiri versions" 3
mkdir -p "${out}"

trap cleanup EXIT
"${SCRIPTS}/run-in-user-scope.sh" --name memory_vs_docker_kiri --deadline 1080 --log "${out}/memory.log" -- \
  "${SELF}" --measure "${work}" || die run_failed "measurement failed (see memory.log)" 1

jq -s -e --argjson count "${COUNT}" --argjson trials "${TRIALS}" --argjson settle "${SETTLE}" \
  --argjson docker "${docker_versions}" --argjson kiri "${kiri_versions}" '
  def med: sort | (.[(length - 1) / 2 | floor] + .[length / 2 | floor]) / 2;
  . as $all
  | def stat($n): [$all[] | select(.side == $n) | del(.side)] | if length != $trials then error("incomplete: " + $n) else . end
      | {median_kib: (map(.total_kib) | med), min_kib: (map(.total_kib) | min), max_kib: (map(.total_kib) | max),
         runtime_median_kib: (map(.runtime_kib) | med), containers_median_kib: (map(.containers_kib) | med),
         processes_median: (map(.processes) | med), trials: .};
  {count: $count, trials: $trials, settle_seconds: $settle, docker_versions: $docker, kiri_versions: $kiri,
   docker: stat("docker"), kiri: stat("kiri"), fandhe_copy: stat("copy"), fandhe_overlay: stat("overlay")}' \
  "${work}/memory.samples" >"${work}/memory.json" || die run_failed "results are incomplete" 1
mv "${work}/memory.json" "${out}/memory.json"

jq -r 'def r($p): . * $p | round / $p;
  . as $o | ["docker", "kiri", "fandhe_copy", "fandhe_overlay"] as $k
  | def row($l; f): "| \($l) | " + ([$k[] | $o[.] | f | tostring] | join(" | ")) + " |";
  "## \(.count) idle containers: memory (PSS) of Docker, Kiri and fandhe", "",
  "Reference values on one CI virtual machine (GitHub-hosted ubuntu runner); no pass/fail. Median of \(.trials) trials,",
  "\(.count) containers started at once, one column at a time, the four columns taking turns.",
  "Docker Engine \(.docker_versions.engine) (containerd \(.docker_versions.containerd), runc \(.docker_versions.runc), " +
    "\(.docker_versions.storage_driver)); Kiri \(.kiri_versions.kiri) (\(.kiri_versions.storage_driver)).", "",
  "| | Docker | Kiri | fandhe (copy) | fandhe (overlay) |", "| ---- | ---- | ---- | ---- | ---- |",
  row("Total, median (MiB)"; .median_kib / 1024 | r(10)), row("Total, min (MiB)"; .min_kib / 1024 | r(10)),
  row("Total, max (MiB)"; .max_kib / 1024 | r(10)), row("of which runtime processes (MiB)"; .runtime_median_kib / 1024 | r(10)),
  row("of which the containers (MiB)"; .containers_median_kib / 1024 | r(10)),
  row("Processes counted"; .processes_median),
  row("Median / Docker"; .median_kib / $o.docker.median_kib | r(1000)),
  row("Median / Kiri"; .median_kib / $o.kiri.median_kib | r(1000)), "",
  "- Each container is one small static binary that only waits, so nearly all of the total is the runtime itself.",
  "- Runtime processes: dockerd, containerd and one shim per container (Docker); the kiri.service cgroup (Kiri, no shim);",
  "  one supervisor per container (fandhe, no daemon).",
  "- PSS splits shared pages among the processes sharing them. Kernel memory and page cache outside PSS are not counted.",
  "- Read once per trial, \(.settle_seconds) s after all containers were up. Both daemons stayed up for every column and had",
  "  already run the start-up comparison in the same job; nothing was restarted in between.",
  "- Docker and Kiri run as root daemons; fandhe runs rootless with a user namespace. Default isolation settings were kept."
  ' "${out}/memory.json" >"${out}/memory.md"
cat "${out}/memory.md"
