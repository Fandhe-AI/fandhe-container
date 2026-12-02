#!/usr/bin/env bash
# fandhe（rootless の bind mount）と Docker（bind mount）で fio 4K ランダム write を同じ条件で測り、
# Docker 比を出す（#5056・IO-8）。.github/workflows/bench-fio-docker.yml（dispatch のみ）が呼ぶ。
# - 条件: scripts/fio-randwrite-4k.sh の契約（direct=1 と direct=0。他は既定値）。比は scripts/fio-baseline-ratio.sh
# - 前提: Linux・非 root・fio・jq・docker・rootless の範囲写像・systemd の user manager・Landlock ABI 6。
#   欠ければ終了コード 3。AppArmor の非特権 userns の緩和（sudo）は呼び出し側が先に行う
# - fandhe 側の /data はカーネルの bind mount で、I/O 共有プロトコル（IO-1）は通らない
# - 合否は出さない。結果は CI の仮想機での参考値。ホスト名・資格情報は出力しない
# 使い方: fio_bind_compare.sh <cli-dir> <work-dir> <out-dir>
#   <cli-dir> に fandhe-container と fandhe-container-supervisor。<work-dir> は存在しない絶対パス
#   <out-dir> へ results・ratio の JSON と summary.md を書く
# 内部用: fio_bind_compare.sh --fandhe-one <direct> <work-dir>（委譲スコープの中で 1 回測る）
# 終了コード: 0 成功 / 1 計測の失敗 / 2 使い方の誤り / 3 前提の欠如
# 後始末: 作ったコンテナ（fandhe は id、Docker は cidfile の ID）・image・<work-dir> だけを消す。
# 自己テスト: scripts/bench/fio_bind_compare_selftest.sh（前提のパスを FIO_BIND_COMPARE_{SBIN,ETC}_DIR で差し替える）
set -euo pipefail

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
SCRIPTS="$(dirname "$(dirname "${SELF}")")"
# shellcheck source=../lib.sh
source "${SCRIPTS}/lib.sh"

# fio の 1 回の上限。runtime 30 秒 + end_fsync の余裕（io-fio-bench.md の runtime+60 と同じ）
FIO_DEADLINE=90
CLI_TIMEOUT=60
NAME=fandhe-fio-randwrite-4k

die() { err_code "$1" "$2"; exit "$3"; }

# fio のコマンド（rootfs の /fio）。job options は fio-randwrite-4k.sh の許可リスト 13 項目だけ
fio_cmd() {
  printf '%s\n' /fio "--name=${NAME}" --directory=/data "--filename=${NAME}.dat" --rw=randwrite \
    --bs=4k --ioengine=psync "--direct=$1" --size=256m --runtime=30 --iodepth=1 --numjobs=1 \
    --end_fsync=1 --group_reporting=1 --output-format=json --output=/data/fio.json
}

# 委譲スコープの中で 1 回測る: create → start → stopped まで待つ → 終了コード 0 を確かめる → delete
# 途中で失敗・中断しても、create 済みなら EXIT の trap で stop と delete --force を試す
fandhe_one() {
  local direct="$1" work="$2"
  cli="${work}/bin/fandhe-container" root="${work}/state" id="fio-d${direct}"
  local bundle="${work}/bundle-d${direct}" data="${work}/fandhe-d${direct}"
  mkdir "${bundle}" "${data}"
  # コンテナの uid 0 がどの uid に写っても書けるようにする（使い捨ての runner の一時ディレクトリ）
  chmod 0777 "${data}"
  cp -a "${work}/rootfs" "${bundle}/rootfs"
  local args
  args="$(fio_cmd "${direct}" | jq -R . | jq -s -c .)"
  jq -n -c --argjson args "${args}" --arg src "${data}" '{
    ociVersion: "1.2.0", root: {path: "rootfs", readonly: false},
    process: {user: {uid: 0, gid: 0}, args: $args, env: ["PATH=/"], cwd: "/"},
    mounts: [{destination: "/data", type: "bind", source: $src, options: ["rbind", "rw"]}],
    linux: {namespaces: [{type: "pid"}, {type: "mount"}, {type: "uts"}, {type: "ipc"}, {type: "user"}]}
  }' > "${bundle}/config.json"

  created=1
  timeout "${CLI_TIMEOUT}" "${cli}" --root "${root}" create --bundle "${bundle}" "${id}"
  timeout "${CLI_TIMEOUT}" "${cli}" --root "${root}" start "${id}"
  local deadline=$((SECONDS + FIO_DEADLINE)) state status=""
  while :; do
    state="$(timeout "${CLI_TIMEOUT}" "${cli}" --root "${root}" state "${id}")"
    status="$(jq -r .status <<<"${state}")"
    [ "${status}" = stopped ] && break
    if [ "${SECONDS}" -ge "${deadline}" ]; then
      die deadline_exceeded "fandhe container did not stop within ${FIO_DEADLINE}s" 1
    fi
    sleep 1
  done
  # 終了コードは state（OCI の形）に無く、inspect にある
  local code
  code="$(timeout "${CLI_TIMEOUT}" "${cli}" --root "${root}" inspect "${id}" | jq -r .exitCode)"
  if [ "${code}" != 0 ]; then
    timeout "${CLI_TIMEOUT}" "${cli}" --root "${root}" logs "${id}" >&2 || true
    die fio_failed "fio in fandhe container exited with ${code}" 1
  fi
  created=0
  timeout "${CLI_TIMEOUT}" "${cli}" --root "${root}" delete "${id}" ||
    echo "warning: delete ${id} failed (measurement is kept)" >&2
}

fandhe_cleanup() {
  [ "${created}" = 1 ] || return 0
  timeout "${CLI_TIMEOUT}" "${cli}" --root "${root}" stop "${id}" >/dev/null 2>&1 || true
  timeout "${CLI_TIMEOUT}" "${cli}" --root "${root}" delete --force "${id}" >/dev/null 2>&1 ||
    echo "warning: cleanup of ${id} failed" >&2
}

if [ "${1:-}" = --fandhe-one ]; then
  [ "$#" -eq 3 ] || die usage "--fandhe-one <direct> <work-dir>" 2
  created=0
  trap fandhe_cleanup EXIT
  trap 'exit 143' INT TERM
  fandhe_one "$2" "$3"
  exit 0
fi

[ "$#" -eq 3 ] || die usage "fio_bind_compare.sh <cli-dir> <work-dir> <out-dir>" 2
cli_dir="$1" work="$2" out="$3"
case "${work}" in /*) ;; *) die usage "work-dir must be absolute" 2 ;; esac
[ ! -e "${work}" ] || die usage "work-dir must not exist" 2

SBIN="${FIO_BIND_COMPARE_SBIN_DIR:-/usr/bin}"
ETC="${FIO_BIND_COMPARE_ETC_DIR:-/etc}"
[ "$(uname -s)" = Linux ] || die precondition "Linux is required" 3
[ "$(id -u)" != 0 ] || die precondition "must run as non-root" 3
for c in fio jq docker ldd timeout systemd-run systemctl python3; do
  command -v "${c}" >/dev/null 2>&1 || die precondition "${c} is required" 3
done
# rootless の範囲写像・委譲スコープ・Landlock の前提（ci.yml の前提確認と同じ判定）
user="$(id -un)"
for f in "${SBIN}/newuidmap" "${SBIN}/newgidmap"; do
  [ -u "${f}" ] || die precondition "setuid ${f}" 3
done
for f in "${ETC}/subuid" "${ETC}/subgid"; do
  grep -q "^${user}:" "${f}" || die precondition "${f} entry" 3
done
[ -S "${XDG_RUNTIME_DIR:-/nonexistent}/systemd/private" ] || die precondition "systemd user manager private socket" 3
manager="$(timeout "${CLI_TIMEOUT}" systemctl --user is-system-running || true)"
[ "${manager}" = running ] || die precondition "systemd user manager" 3
abi="$(python3 -c 'import ctypes; l=ctypes.CDLL(None, use_errno=True); print(l.syscall(444, None, 0, 1))' || echo -1)"
[ "${abi}" -ge 6 ] 2>/dev/null || die precondition "Landlock ABI >= 6 (got ${abi})" 3
for b in fandhe-container fandhe-container-supervisor; do
  [ -x "${cli_dir}/${b}" ] || die precondition "${cli_dir}/${b} is missing" 3
done
timeout "${CLI_TIMEOUT}" docker info >/dev/null 2>&1 || die precondition "docker daemon is not reachable" 3

# image の tag・コンテナ名は実行ごとに一意にし、同じ daemon の他の資源に触れない
run_id="$(date +%s)-$$"
image="fandhe-fio-bench:${run_id}"
imported=0
main_cleanup() {
  local cid
  for cid in "${work}"/docker-d*.cid; do
    [ -s "${cid}" ] || continue
    timeout "${CLI_TIMEOUT}" docker rm -f "$(cat "${cid}")" >/dev/null 2>&1 || true
  done
  if [ "${imported}" = 1 ]; then
    timeout "${CLI_TIMEOUT}" docker rmi "${image}" >/dev/null 2>&1 || true
  fi
  rm -rf "${work}" || true
}

mkdir -p "${out}"
mkdir -m 0700 "${work}"
trap main_cleanup EXIT
trap 'exit 143' INT TERM
mkdir "${work}/bin"
# 特権ランチャーは置かない（隣にあると rootful の経路に入る）
cp "${cli_dir}/fandhe-container" "${cli_dir}/fandhe-container-supervisor" "${work}/bin/"
mkdir -m 0700 "${work}/state"

# rootfs: ホストの fio と共有ライブラリ・ローダだけ。Docker 側も同じ中身を image にして同じ fio で測る
rootfs="${work}/rootfs"
mkdir -p "${rootfs}"/{proc,dev,tmp,data}
fio_bin="$(command -v fio)"
cp -L "${fio_bin}" "${rootfs}/fio"
for lib in $(ldd "${fio_bin}" | grep -o '/[^ ]*'); do
  mkdir -p "${rootfs}$(dirname "${lib}")"
  cp -L "${lib}" "${rootfs}${lib}"
done
imported=1
tar -C "${rootfs}" -c . | timeout "${CLI_TIMEOUT}" docker import - "${image}" >/dev/null

for d in 1 0; do
  # Docker（io-fio-bench.md の docker_bind_mount の手順）
  data="${work}/docker-d${d}"
  mkdir "${data}"
  cmd=()
  while IFS= read -r a; do cmd+=("${a}"); done < <(fio_cmd "${d}")
  # 失敗時の回収は main_cleanup が cidfile の ID だけで行う
  timeout -k 10 "${FIO_DEADLINE}" docker run --rm --name "fandhe-fio-bench-${run_id}-d${d}" \
    --cidfile "${work}/docker-d${d}.cid" --network none --user "$(id -u):$(id -g)" \
    -v "${data}:/data" "${image}" "${cmd[@]}" || die fio_failed "docker fio run failed (direct=${d})" 1
  rm -f "${work}/docker-d${d}.cid"
  bash "${SCRIPTS}/fio-randwrite-4k.sh" --from-json "${data}/fio.json" --label docker_bind_mount \
    --direct "${d}" --output "${out}/docker-d${d}.json" >/dev/null

  # fandhe（委譲スコープの中で CLI を動かす）
  "${SCRIPTS}/run-in-user-scope.sh" --name "fio_bind_d${d}" --deadline $((FIO_DEADLINE + 120)) \
    --log "${work}/fandhe-d${d}.log" -- "${SELF}" --fandhe-one "${d}" "${work}" ||
    { cat "${work}/fandhe-d${d}.log" >&2; die fio_failed "fandhe fio run failed (direct=${d})" 1; }
  bash "${SCRIPTS}/fio-randwrite-4k.sh" --from-json "${work}/fandhe-d${d}/fio.json" --label fandhe_bind_mount \
    --direct "${d}" --output "${out}/fandhe-d${d}.json" >/dev/null

  "${SCRIPTS}/fio-baseline-ratio.sh" --baseline "${out}/docker-d${d}.json" \
    --candidate "${out}/fandhe-d${d}.json" > "${out}/ratio-d${d}.json"
done

{
  echo "## fio 4K random write: fandhe vs Docker (bind mount)"
  echo
  echo "Reference values on a CI virtual machine (CI の仮想機での参考値). One run each; no pass/fail."
  echo "fandhe's /data is a kernel bind mount (the I/O sharing protocol, IO-1, is not used)."
  echo "fio $(jq -r .fio_version "${out}/docker-d1.json"), GitHub-hosted ubuntu runner."
  echo
  echo "| direct | Docker IOPS | fandhe IOPS | fandhe / Docker (IOPS) | fandhe / Docker (lat mean) |"
  echo "| ---- | ---- | ---- | ---- | ---- |"
  for d in 1 0; do
    jq -r --arg d "${d}" '"| \($d) | \(.baseline.iops | floor) | \(.candidate.iops | floor) | " +
      "\(.ratios.iops.value * 1000 | round / 1000) | \(.ratios.lat_mean_us.value * 1000 | round / 1000) |"' \
      "${out}/ratio-d${d}.json"
  done
} > "${out}/summary.md"
cat "${out}/summary.md"
