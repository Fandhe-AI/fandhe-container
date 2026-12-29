#!/usr/bin/env bash
# fandhe（rootless の bind mount）と Docker（bind mount）で fio 4K ランダム write を同じ条件で測り、
# Docker 比を出す（#5056・IO-8）。.github/workflows/bench-fio-docker.yml（dispatch のみ）が呼ぶ。
# - 条件: scripts/fio-randwrite-4k.sh の契約（direct=1 と direct=0。size だけ下の理由で変え、他は既定値）。
#   比は scripts/fio-baseline-ratio.sh
# - direct=0 の size は 2 GiB（#6032）。256 MiB では AWS の runner で書き込みと end_fsync が 0.1〜0.9 秒で終わり、
#   IOPS がディスクの短い山（続けて 2 回目に書く側は fsync が 2.5〜7.8 倍かかる）で決まる。ホスト直の fio を続けても
#   同じ形になるため、コンテナの差ではない
# - direct=1 は 256 MiB のまま、測る直前にファイル全体へ 1 度書く（#6036）。runner のディスクは初めて書くブロックが
#   1.5〜2.2 倍遅く、使い回しのブロックと混ざると比が 0.66〜1.25 と動く。ホスト直の fio でも同じ
# - 順番の影響を打ち消すため、1 回ごとに sync して待ち、2 巡目は fandhe を先に測る。測ったデータは最後まで
#   消さない（空いたブロックの使い回しが次の計測の速さを変えうるため。計約 9 GiB）。それぞれの直しより前の値とは比べられない
# - 前提: Linux・非 root・fio・jq・docker・numfmt・GNU の df（--output）・rootless の範囲写像・systemd の user manager・Landlock ABI 6・
#   空き容量 約 9.5 GiB。欠ければ終了コード 3。AppArmor の非特権 userns の緩和（sudo）は呼び出し側が先に行う
# - fandhe 側の /data はカーネルの bind mount で、I/O 共有プロトコル（IO-1）は通らない
# - 合否は出さない。結果は CI の仮想機での参考値。ホスト名・資格情報は出力しない
# 使い方: fio_bind_compare.sh <cli-dir> <work-dir> <out-dir>
#   <cli-dir> に fandhe-container と fandhe-container-supervisor。<work-dir> は存在しない絶対パス
#   <out-dir> へ results・ratio の JSON と summary.md を書く
# 内部用: fio_bind_compare.sh --fandhe-one <direct> <work-dir>（委譲スコープの中で 1 回測る）
# 終了コード: 0 成功 / 1 計測の失敗 / 2 使い方の誤り / 3 前提の欠如 / 4 後始末の失敗（143 は中断）
# 後始末: 作ったコンテナ（fandhe は専用の状態ルートの id、Docker は cidfile の ID）・image・<work-dir> だけを消す。
#   消えたことを確かめられなければ 4 で終わり、<work-dir>（状態ルート・cidfile・印）を残す。
# 自己テスト: scripts/bench/fio_bind_compare_selftest.sh（前提のパスを FIO_BIND_COMPARE_{SBIN,ETC}_DIR で差し替える）
set -euo pipefail

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
SCRIPTS="$(dirname "$(dirname "${SELF}")")"
# shellcheck source=../lib.sh
source "${SCRIPTS}/lib.sh"

# fio の 1 回の上限。runtime 30 秒 + end_fsync の余裕（io-fio-bench.md の runtime+60 と同じ）
FIO_DEADLINE=90
# 応答待ち 1 回の上限。自己テストが FIO_BIND_COMPARE_CLI_TIMEOUT で縮める
CLI_TIMEOUT="${FIO_BIND_COMPARE_CLI_TIMEOUT:-60}"
int_in_range "${CLI_TIMEOUT}" 1 600 || { err_code usage "FIO_BIND_COMPARE_CLI_TIMEOUT must be 1..600"; exit 2; }
# 測る直前に sync してから待つ秒数。自己テストが FIO_BIND_COMPARE_SETTLE で縮める
SETTLE="${FIO_BIND_COMPARE_SETTLE:-5}"
int_in_range "${SETTLE}" 0 60 || { err_code usage "FIO_BIND_COMPARE_SETTLE must be 0..60"; exit 2; }
NAME=fandhe-fio-randwrite-4k

die() { err_code "$1" "$2"; exit "$3"; }
# lim <秒> <コマンド...>: 期限で TERM、TERM を無視されても 5 秒後に KILL（REPAIR-5。net_throughput_rtt.sh と同じ形）
lim() { local s="$1"; shift; timeout --foreground --kill-after=5 "${s}" "$@"; }

# 前の計測と準備（rootfs の複製など）の書き込みを、測る区間へ持ち込まない
settle() { lim "${CLI_TIMEOUT}" sync; sleep "${SETTLE}"; }
# fio_size <direct>: 理由は冒頭の「条件」
fio_size() { if [ "$1" = 0 ]; then echo 2g; else echo 256m; fi; }

# lay <direct> <data>: direct=1 だけ、測るファイルの全ブロックをホストの fio で 1 度書く（理由は冒頭）。
# 測る fio は同じ大きさのファイルがあれば作り直さず上書きする
lay() {
  [ "$1" = 1 ] || return 0
  lim "${CLI_TIMEOUT}" fio --name=lay "--directory=$2" "--filename=${NAME}.dat" --rw=write --bs=1m \
    --ioengine=psync --direct=1 "--size=$(fio_size "$1")" --end_fsync=1 --output=/dev/null ||
    die fio_failed "laying out the data file failed" 1
  # fandhe の uid 0 がどの uid に写っても書けるようにする
  chmod 0666 "$2/${NAME}.dat"
}

# fio のコマンド（rootfs の /fio）。job options は fio-randwrite-4k.sh の許可リスト 13 項目だけ
fio_cmd() {
  printf '%s\n' /fio "--name=${NAME}" --directory=/data "--filename=${NAME}.dat" --rw=randwrite \
    --bs=4k --ioengine=psync "--direct=$1" "--size=$(fio_size "$1")" --runtime=30 --iodepth=1 --numjobs=1 \
    --end_fsync=1 --group_reporting=1 --output-format=json --output=/data/fio.json
}

# 委譲スコープの中で 1 回測る: create → start → stopped まで待つ → 終了コード 0 を確かめる → 回収
# 印（<work>/fandhe-d<direct>.owned）は create の前に置き、消えたことを確かめてから下ろす。
# 途中で失敗・中断しても EXIT の trap と、呼び出し元の main_cleanup が fandhe_reclaim で回収する
fandhe_one() {
  local direct="$1"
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

  lay "${direct}" "${data}"
  settle
  : >"${work}/fandhe-d${direct}.owned"
  lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" create --bundle "${bundle}" "${id}"
  lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" start "${id}"
  local deadline=$((SECONDS + FIO_DEADLINE)) state status=""
  while :; do
    state="$(lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" state "${id}")"
    status="$(jq -r .status <<<"${state}")"
    [ "${status}" = stopped ] && break
    if [ "${SECONDS}" -ge "${deadline}" ]; then
      die deadline_exceeded "fandhe container did not stop within ${FIO_DEADLINE}s" 1
    fi
    sleep 1
  done
  # 終了コードは state（OCI の形）に無く、inspect にある
  local code
  code="$(lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" inspect "${id}" | jq -r .exitCode)"
  if [ "${code}" != 0 ]; then
    lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" logs "${id}" >&2 || true
    die fio_failed "fio in fandhe container exited with ${code}" 1
  fi
  fandhe_reclaim "${direct}" || exit 4
}

# fandhe_gone <id>: state が NOT_FOUND（終了コード 3）なら 0。それ以外は state の出力を ${work}/reclaim.out に残す
fandhe_gone() {
  local rc=0
  lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" state "$1" >"${work}/reclaim.out" 2>"${work}/reclaim.err" || rc=$?
  [ "${rc}" = 3 ] && [ "$(jq -R -r 'fromjson? | .code? // empty' "${work}/reclaim.err" | head -n 1)" = NOT_FOUND ]
}

# fandhe_reclaim <direct>: 印があれば、無いことを確かめる → running なら KILL して止まるのを待つ → delete →
# もう一度無いことを確かめる（mac_small_files.sh の own_cleanup と同じ順）。確かめられたら印を下ろして 0、だめなら 1
fandhe_reclaim() {
  local d="$1" k=0
  local id="fio-d${d}" mark="${work}/fandhe-d${d}.owned"
  [ -e "${mark}" ] || return 0
  if ! fandhe_gone "${id}"; then
    if [ "$(jq -r '.status? // empty' "${work}/reclaim.out" 2>/dev/null)" = running ]; then
      lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" kill "${id}" KILL >/dev/null 2>&1 || true
      while [ "${k}" -lt 20 ]; do
        k=$((k + 1))
        lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" state "${id}" >"${work}/reclaim.out" 2>/dev/null || true
        [ "$(jq -r '.status? // empty' "${work}/reclaim.out" 2>/dev/null)" != running ] && break
        sleep 0.5
      done
    fi
    lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" delete "${id}" >/dev/null 2>&1 || true
    if ! fandhe_gone "${id}"; then
      err_code cleanup_failed "fandhe container ${id} may remain (state root ${root})"
      return 1
    fi
  fi
  rm -f "${mark}"
}

if [ "${1:-}" = --fandhe-one ]; then
  [ "$#" -eq 3 ] || die usage "--fandhe-one <direct> <work-dir>" 2
  one_d="$2" work="$3" cli="$3/bin/fandhe-container" root="$3/state" id="fio-d$2"
  # 後始末の間は INT・TERM を無視し、回収と確認を打ち切らせない
  trap 'trap "" INT TERM; fandhe_reclaim "${one_d}" || exit 4' EXIT
  trap 'exit 143' INT TERM
  fandhe_one "${one_d}"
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
for c in fio jq docker ldd timeout systemd-run systemctl python3 numfmt; do
  command -v "${c}" >/dev/null 2>&1 || die precondition "${c} is required" 3
done
df -B1 --output=avail / >/dev/null 2>&1 || die precondition "GNU df (--output) is required" 3
# rootless の範囲写像・委譲スコープ・Landlock の前提（ci.yml の前提確認と同じ判定）
user="$(id -un)"
for f in "${SBIN}/newuidmap" "${SBIN}/newgidmap"; do
  [ -u "${f}" ] || die precondition "setuid ${f}" 3
done
for f in "${ETC}/subuid" "${ETC}/subgid"; do
  grep -q "^${user}:" "${f}" || die precondition "${f} entry" 3
done
[ -S "${XDG_RUNTIME_DIR:-/nonexistent}/systemd/private" ] || die precondition "systemd user manager private socket" 3
manager="$(lim "${CLI_TIMEOUT}" systemctl --user is-system-running || true)"
[ "${manager}" = running ] || die precondition "systemd user manager" 3
abi="$(python3 -c 'import ctypes; l=ctypes.CDLL(None, use_errno=True); print(l.syscall(444, None, 0, 1))' || echo -1)"
[ "${abi}" -ge 6 ] 2>/dev/null || die precondition "Landlock ABI >= 6 (got ${abi})" 3
for b in fandhe-container fandhe-container-supervisor; do
  [ -x "${cli_dir}/${b}" ] || die precondition "${cli_dir}/${b} is missing" 3
done
lim "${CLI_TIMEOUT}" docker info >/dev/null 2>&1 || die precondition "docker daemon is not reachable" 3
# 測ったデータは最後まで残すので、2 側 x 2 巡の全部が入ること。512 MiB は rootfs の複製と余裕
need=$((512 * 1024 * 1024))
for d in 1 0; do size="$(fio_size "${d}")"; need=$((need + 4 * $(numfmt --from=iec "${size^^}"))); done
avail="$(df -B1 --output=avail "$(dirname "${work}")" | tail -n 1 | tr -d ' ')" || avail=""
case "${avail}" in ''|*[!0-9]*) die precondition "cannot read free space of $(dirname "${work}")" 3 ;; esac
[ "${avail}" -ge "${need}" ] || die precondition "need ${need} bytes free in $(dirname "${work}") (got ${avail})" 3

# image の tag・コンテナ名は実行ごとに一意にし、同じ daemon の他の資源に触れない
run_id="$(date +%s)-$$"
image="fandhe-fio-bench:${run_id}"
imported=0
cli="${work}/bin/fandhe-container" root="${work}/state"

# docker_gone <id>: その ID のコンテナが一覧に無いことを確かめられたら 0
docker_gone() {
  local listed
  listed="$(lim "${CLI_TIMEOUT}" docker ps -a -q --no-trunc --filter "id=$1")" && [ -z "${listed}" ]
}

# docker_reclaim <direct>: cidfile（印）の ID だけを、無いことを確かめる → rm -f（kill を含む）→ もう一度確かめる。
# 確かめられたら cidfile を消して 0、だめなら cidfile を残して 1
docker_reclaim() {
  local f="${work}/docker-d$1.cid" cid=""
  [ -e "${f}" ] || return 0
  IFS= read -r -n 128 cid <"${f}" || true
  case "${cid}" in
    '') rm -f "${f}"; return 0 ;; # docker run が create の前に終わった
    *[!0-9a-f]*) err_code cleanup_failed "unexpected content in ${f}"; return 1 ;;
  esac
  if ! docker_gone "${cid}"; then
    lim "${CLI_TIMEOUT}" docker rm -f "${cid}" >/dev/null 2>&1 || true
    docker_gone "${cid}" || { err_code cleanup_failed "docker container ${cid} may remain"; return 1; }
  fi
  rm -f "${f}"
}

main_cleanup() {
  local rc=$? failed=0 d
  trap - EXIT
  trap '' INT TERM
  for d in 1 0; do
    docker_reclaim "${d}" || failed=1
    fandhe_reclaim "${d}" || failed=1
  done
  if [ "${imported}" = 1 ] && ! lim "${CLI_TIMEOUT}" docker rmi "${image}" >/dev/null 2>&1; then
    err_code cleanup_failed "docker image ${image} may remain"
    failed=1
  fi
  if [ "${failed}" = 1 ]; then
    err_code cleanup_failed "kept ${work} (state root, cidfiles, markers) for manual cleanup"
    exit 4
  fi
  if ! rm -rf "${work}"; then
    err_code cleanup_failed "${work} may remain"
    exit 4
  fi
  exit "${rc}"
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
tar -C "${rootfs}" -c . | lim "${CLI_TIMEOUT}" docker import - "${image}" >/dev/null ||
  die fio_failed "docker import failed" 1
imported=1

# convert <docker|fandhe> <direct> <round>: 生の fio の JSON を残して results.json の形へ変換し、測ったデータを次の巡の邪魔にならない名前へ移す
convert() {
  local raw="${out}/raw-$1-d$2-r$3.json"
  cp "${work}/$1-d$2/fio.json" "${raw}"
  bash "${SCRIPTS}/fio-randwrite-4k.sh" --from-json "${raw}" --label "$1_bind_mount" \
    --direct "$2" --size "$(fio_size "$2")" --output "${out}/$1-d$2-r$3.json" >/dev/null
  mv "${work}/$1-d$2" "${work}/done-$1-d$2-r$3"
  if [ "$1" = fandhe ]; then mv "${work}/bundle-d$2" "${work}/done-bundle-d$2-r$3"; fi
}

# Docker（io-fio-bench.md の docker_bind_mount の手順）
measure_docker() {
  local d="$1" data="${work}/docker-d$1" a cmd=()
  mkdir "${data}"
  while IFS= read -r a; do cmd+=("${a}"); done < <(fio_cmd "${d}")
  lay "${d}" "${data}"
  settle
  # 失敗時の回収は main_cleanup が cidfile の ID だけで行う
  lim "${FIO_DEADLINE}" docker run --rm --name "fandhe-fio-bench-${run_id}-d${d}" \
    --cidfile "${work}/docker-d${d}.cid" --network none --user "$(id -u):$(id -g)" \
    -v "${data}:/data" "${image}" "${cmd[@]}" || die fio_failed "docker fio run failed (direct=${d})" 1
  docker_reclaim "${d}" || exit 4
  convert docker "${d}" "$2"
}

# fandhe（委譲スコープの中で CLI を動かす）
measure_fandhe() {
  local d="$1"
  "${SCRIPTS}/run-in-user-scope.sh" --name "fio_bind_d${d}" --deadline $((FIO_DEADLINE + 120)) \
    --log "${work}/fandhe-d${d}.log" -- "${SELF}" --fandhe-one "${d}" "${work}" ||
    { cat "${work}/fandhe-d${d}.log" >&2; die fio_failed "fandhe fio run failed (direct=${d})" 1; }
  convert fandhe "${d}" "$2"
}

for r in 1 2; do
  for d in 1 0; do
    if [ "${r}" = 1 ]; then order=(docker fandhe); else order=(fandhe docker); fi
    for who in "${order[@]}"; do "measure_${who}" "${d}" "${r}"; done
    "${SCRIPTS}/fio-baseline-ratio.sh" --baseline "${out}/docker-d${d}-r${r}.json" \
      --candidate "${out}/fandhe-d${d}-r${r}.json" > "${out}/ratio-d${d}-r${r}.json"
  done
done

{
  echo "## fio 4K random write: fandhe vs Docker (bind mount)"
  echo
  echo "Reference values on a CI virtual machine. Two rounds, order swapped; no pass/fail."
  echo "fandhe's /data is a kernel bind mount (the I/O sharing protocol, IO-1, is not used)."
  echo "fio $(jq -r .fio_version "${out}/docker-d1-r1.json"), GitHub-hosted ubuntu runner."
  echo
  echo "size is 256m for direct=1 and 2g for direct=0 (direct=0 was 256m before #6032; not comparable)."
  echo "For direct=1 every block is written once before measuring (since #6036; earlier values are not comparable)."
  echo "The mean row is the mean IOPS and latency of both rounds, then the ratio."
  echo
  echo "| direct | round (first) | Docker IOPS | fandhe IOPS | fandhe / Docker (IOPS) | fandhe / Docker (lat mean) |"
  echo "| ---- | ---- | ---- | ---- | ---- | ---- |"
  for d in 1 0; do
    # 巡ごとの比は ratio の JSON から読み、ここで計算するのは平均の行だけにする
    jq -r -s --arg d "${d}" 'def r3: . * 1000 | round / 1000;
      def row($n; $b; $c; $iops; $lat): "| \($d) | \($n) | \($b | floor) | \($c | floor) | \($iops | r3) | \($lat | r3) |";
      def round_row($n): row($n; .baseline.iops; .candidate.iops; .ratios.iops.value; .ratios.lat_mean_us.value);
      def mean($i; $m): (.[$i].metrics[$m].value + .[$i + 1].metrics[$m].value) / 2;
      "fio_randwrite_4k_iops" as $io | "fio_randwrite_4k_lat_mean_us" as $la
      | (.[0] | round_row("1 (docker)")), (.[1] | round_row("2 (fandhe)")),
        row("mean"; mean(2; $io); mean(4; $io); mean(4; $io) / mean(2; $io); mean(4; $la) / mean(2; $la))' \
      "${out}"/{ratio,docker,fandhe}-d"${d}"-r{1,2}.json
  done
} > "${out}/summary.md"
cat "${out}/summary.md"
