#!/usr/bin/env bash
# npm ci を 10 コンテナで同時に走らせ、全部が終わるまでの時間を fandhe（rootless）と Docker で比べる（#5332）。
# .github/workflows/bench-fio-docker.yml（dispatch のみ）が呼ぶ。CI の仮想機での参考値で、合否は出さない。
# - 入れるもの: scripts/bench/npm-ci/ の lockfile（版を固定）。`npm ci --ignore-scripts` でスクリプトを動かさない
# - 両側とも同じ rootfs（ホストの node・npm・共有ライブラリ・resolv.conf・/app）。各コンテナは自分の /app に書き、
#   キャッシュも /app/.npm（共有しない）。network は両側ともホストのもの（--network host。fandhe の create は省略すると
#   none〔lo だけ〕になり registry の名前解決ができない。docs/api/network.md）
# - fandhe の rootfs の道は NPM_CI_COMPARE_ROOTFS（copy〔既定〕/ overlay / both）。copy はコンテナごとに rootfs を
#   複製し、overlay は同じ木を 1 層のイメージとしてストアへ入れ（examples の seed_rootfs_image）、
#   `create --image ... --rootfs-overlay` で 10 件が同じ下位層を共有する。10 件の state の rootfsOverlay.lower が
#   1 つでなければ失敗。overlay は単一 ID のときだけ（範囲写像の CLI の overlay は未対応・#5494）
# - 10 件を create してから（時間に含めない）10 件の start を同時に投げる。Docker は start -a の戻り、fandhe は
#   state の pid が /proc から消えたとき（POLL 秒ごと）。全体は最初の start から最後の終了まで。Docker、fandhe の
#   道（copy、overlay の順）を RUNS 回測り（止まったものが出たらその回で打ち切る）、中央値を出す。Docker の 10 件は
#   fandhe の前に消す。期限の後に見えた完了・残り時間で切った照会は止まった件数に数える
# - start から終了までの間、SAMPLER が 0.1 秒ごとに PSS の合計と utime+stime を採る（root。sudo -n）。集合は
#   concurrent_memory_vs_docker.sh と同じ（Docker は dockerd・containerd・shim の子孫、fandhe は supervisor の子孫）。
#   CPU は採取の初回からの増分で、最後の採取の後に終わったプロセスの分は数えない
# - 期限（DEADLINE 秒）を超えたものは止まった件数に数え、表と JSON を出して 1。非 0 の終了・start と state の失敗・
#   10 件そろわないときは表を出さずに 1（0 件で緑にしない）
# - 前提は fio_bind_compare.sh と同じ（加えて node・npm・ps）。欠ければ 3。AppArmor の緩和は呼び出し側
# - Docker の版（docker_latest.sh versions。Engine・containerd・runc・storage driver）を表と JSON に出す。取れなければ 3
# 使い方: npm_ci_compare.sh <cli-dir> <work-dir>（存在しない絶対パス） <out-dir>（result.json・summary.md）
# 内部用: npm_ci_compare.sh --fandhe-all <work-dir> <回> <copy|overlay>（委譲スコープの中で 10 件を測る）
# 終了コード: 0 成功 / 1 計測の失敗・止まったものあり / 2 使い方の誤り / 3 前提の欠如 / 4 後始末の失敗（143 は中断）
# 後始末は fio_bind_compare.sh と同じ形（印のものだけ消し、確かめられなければ 4 で <work-dir> を残す）。
#   採取役や docker start -a が終わらないときは、終了コードを元のままにして <work-dir> を残す
# 自己テスト: scripts/bench/npm_ci_compare_selftest.sh
set -euo pipefail

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
SCRIPTS="$(dirname "$(dirname "${SELF}")")"
# shellcheck source=../lib.sh
source "${SCRIPTS}/lib.sh"

COUNT=10
RUNS=3
PROC="${NPM_CI_COMPARE_PROC_DIR:-/proc}"
# 1 コンテナの期限。73 パッケージの npm ci は単独で十数秒の見込みで、10 並列でもその数倍に収まる想定。
# 期限はその 10 倍ほどに取り、遅いだけのものを止まったと数えない。自己テストが縮める
DEADLINE="${NPM_CI_COMPARE_DEADLINE:-300}"
CLI_TIMEOUT="${NPM_CI_COMPARE_CLI_TIMEOUT:-60}"
POLL=0.02
int_in_range "${DEADLINE}" 1 1800 || { err_code usage "NPM_CI_COMPARE_DEADLINE must be 1..1800"; exit 2; }
int_in_range "${CLI_TIMEOUT}" 1 600 || { err_code usage "NPM_CI_COMPARE_CLI_TIMEOUT must be 1..600"; exit 2; }
case "${NPM_CI_COMPARE_ROOTFS:=copy}" in
  copy) PATHS=copy ;;
  overlay) PATHS=overlay ;;
  both) PATHS="copy overlay" ;;
  *) err_code usage "NPM_CI_COMPARE_ROOTFS must be copy, overlay or both"; exit 2 ;;
esac
NPM_ARGS='["/node","/npm/bin/npm-cli.js","ci","--ignore-scripts","--no-audit","--no-fund",
  "--no-update-notifier","--cache=/app/.npm","--loglevel=warn"]'

die() { err_code "$1" "$2"; exit "$3"; }
# lim <秒> <コマンド...>: 期限で TERM、無視されても 5 秒後に KILL（REPAIR-5）
lim() { local s="$1"; shift; timeout --foreground --kill-after=5 "${s}" "$@"; }
now_ns() { date +%s%N; }

# SAMPLER <proc> <docker|fandhe> <停止の印> <上限秒>: 初回の採取の後に <印>.ready を作り、印ができる（親ディレクトリが
# 消える）まで採って JSON を 1 行出す。supervisor は dumpable=0 で非 root から smaps_rollup を読めないため root で動かす。
# 集合が空なら非 0
SAMPLER='import json, os, sys, time
proc, kind, stop, limit = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
def procs():
    out = {}
    for p in filter(str.isdigit, os.listdir(proc)):
        try:
            st = open(f"{proc}/{p}/stat").read()
            argv0 = open(f"{proc}/{p}/cmdline", "rb").read().split(b"\0")[0].decode(errors="replace")
        except OSError:
            continue
        f = st[st.rindex(")") + 2:].split()
        out[int(p)] = (st[st.index("(") + 1:st.rindex(")")], argv0, int(f[1]), int(f[11]) + int(f[12]), f[19])
    return out
def is_root(comm, argv0):
    if kind == "docker":
        return comm in ("dockerd", "containerd") or comm.startswith("containerd-shim")
    return os.path.basename(argv0) == "fandhe-container-supervisor"
# 消えた・ゾンビのプロセスは 0。生きているのに読めなければ失敗にする（過小な値を出さない）
def pss(p):
    try:
        v = next((int(l.split()[1]) for l in open(f"{proc}/{p}/smaps_rollup") if l.startswith("Pss:")), None)
        if v is None and open(f"{proc}/{p}/stat").read().rsplit(")", 1)[1].split()[0] in ("Z", "X"):
            v = 0
    except (FileNotFoundError, ProcessLookupError):
        return 0
    except OSError as e:
        sys.exit(f"error: code=sampler_read message=pid {p}: {e.strerror}")
    if v is None:
        sys.exit(f"error: code=sampler_read message=no Pss for live pid {p}")
    return v
base, last, mem, t0 = None, {}, [], time.monotonic()
while True:
    ps, kids = procs(), {}
    for p, v in ps.items():
        kids.setdefault(v[2], []).append(p)
    todo, seen = [p for p, v in ps.items() if is_root(v[0], v[1])], set()
    while todo:
        p = todo.pop()
        if p not in seen:
            seen.add(p)
            todo += kids.get(p, [])
    last.update({(p, ps[p][4]): ps[p][3] for p in seen})
    base = dict(last) if base is None else base
    mem.append(sum(pss(p) for p in seen))
    if len(mem) == 1:
        open(stop + ".ready", "w").close()
    if os.path.exists(stop) or not os.path.isdir(os.path.dirname(stop)) or time.monotonic() - t0 > limit:
        break
    time.sleep(0.1)
if not max(mem):
    sys.exit("error: code=sampler_empty message=no processes to sample")
print(json.dumps({"seconds": time.monotonic() - t0, "samples": len(mem), "pss_peak_kib": max(mem),
    "pss_avg_kib": sum(mem) / len(mem), "cpu_seconds": sum(v - base.get(k, 0) for k, v in last.items()) / os.sysconf("SC_CLK_TCK")}))'
# sampler_start <kind> <出力>: 裏で採取を始め、初回の採取（CPU の起点）を待つ。sampler_stop で止めて終了コードを確かめる。
# 待ちは root 側の timeout が上限 + 15 秒で KILL して打ち切る（採取役が止まっても戻る）
sampler_pid=""
dpids=()
sampler_start() {
  local k
  rm -f "${work}/sampler.stop" "${work}/sampler.stop.ready"
  # shellcheck disable=SC2024 # 出力は呼び出し元の権限で書く
  sudo -n timeout --kill-after=5 $((DEADLINE + 70)) python3 -c "${SAMPLER}" "${PROC}" "$1" "${work}/sampler.stop" \
    $((DEADLINE + 60)) >"$2" &
  sampler_pid=$!
  for k in $(seq 1 500); do
    [ ! -e "${work}/sampler.stop.ready" ] || return 0
    sleep 0.02
  done
  die sampler_failed "resource sampler did not start (${k} checks)" 1
}
sampler_stop() {
  local rc=0
  : >"${work}/sampler.stop"
  wait "${sampler_pid}" || rc=$?
  sampler_pid=""
  [ "${rc}" = 0 ] || die sampler_failed "resource sampler failed" 1
}
# sampler_reap: 異常終了の後始末で、停止の印を置いた後に採取役の終了を CLI_TIMEOUT 秒まで待つ（常に 0）。
# 終わらなければ印 sampler.kept を置き、main_cleanup が <work-dir> を残す。採取役は root で動き、
# 呼び出し元の権限では signal を送れないため止めに行かず、root 側の timeout に任せる。
# 生死は ps -p の状態で見る（root の子は kill -0 が EPERM で生きて見え、trap で中断した wait の子は消えた後も
# ジョブの一覧に Running と残りうる）。ゾンビ（Z）は終わった扱いで、刈り取るまで pid は再利用されない。
# 刈り取り後に pid が再利用されれば生きている側に倒れ、期限まで待って残す
sampler_reap() {
  local end=$((SECONDS + CLI_TIMEOUT))
  [ -n "${sampler_pid}" ] || return 0
  while case "$(ps -o stat= -p "${sampler_pid}" 2>/dev/null)" in "" | Z*) false ;; esac; do
    [ "${SECONDS}" -le "${end}" ] || { : >"${work}/sampler.kept"; return 0; }
    sleep 0.05
  done
  wait "${sampler_pid}" || true
  sampler_pid=""
}
# dpids_reap: 異常終了の後始末で、docker start -a を待つサブシェル（dpids）の終了を CLI_TIMEOUT 秒まで待つ。
# サブシェルは start -a が戻った後に docker-<i>.rc を書くため、コンテナを消した後・work-dir を消す前に呼ぶ。
# 期限を過ぎて残るものがあれば印 dpids.kept を置き、残りの dpids も期限まで待つ。main_cleanup は印を見て
# <work-dir> を残す（常に 0）。サブシェルだけを止めても子の lim "${DEADLINE}" docker start -a は残って
# <work-dir> に書きうるため、止めに行かず lim の期限に任せる。
# 生死は kill -0 で見る（同じ uid の子）。trap で中断した wait の子は、消えた後もジョブの一覧に Running と残りうる。
# pid が再利用されれば生きている側に倒れ、期限まで待って残す
dpids_reap() {
  local end=$((SECONDS + CLI_TIMEOUT)) p
  for p in "${dpids[@]}"; do
    while kill -0 "${p}" 2>/dev/null; do
      [ "${SECONDS}" -le "${end}" ] || { : >"${work}/dpids.kept"; break; }
      sleep 0.05
    done
  done
  dpids=()
}

# fandhe_gone <id>: state が NOT_FOUND（終了コード 3）なら 0。それ以外は state の出力を ${work}/reclaim.out に残す
fandhe_gone() {
  local rc=0
  lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" state "$1" >"${work}/reclaim.out" 2>"${work}/reclaim.err" || rc=$?
  [ "${rc}" = 3 ] && [ "$(jq -R -r 'fromjson? | .code? // empty' "${work}/reclaim.err" | head -n 1)" = NOT_FOUND ]
}

# side_of <copy|overlay>: 結果・印のファイル名の接頭辞（side）とコンテナ ID の接頭辞（idp）を決める
side_of() {
  if [ "$1" = overlay ]; then side=overlay idp=npmov; else side=fandhe idp=npm; fi
}

# fandhe_reclaim <id> <印>: 印があれば、running なら KILL して止まるのを待つ → delete → 無いことを確かめて印を下ろす。
# だめなら 1。overlay の upper・work は delete が rootfsOverlay.owner と一致するときだけ消す
fandhe_reclaim() {
  local id="$1" mark="$2" k=0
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
    fandhe_gone "${id}" || { err_code cleanup_failed "fandhe container ${id} may remain (state root ${root})"; return 1; }
  fi
  # delete は成功しても upper・work を残しうる（所有の印が合わないとき）
  case "${id}" in npmov-*)
    [ ! -e "${work}/bundle-overlay-${id#npmov-}/.fandhe-overlay" ] ||
      { err_code cleanup_failed "overlay layers of ${id} remain"; return 1; } ;;
  esac
  rm -f "${mark}"
}

# fandhe_all <回>: 委譲スコープの中で 10 件を測る（side_of 済み）。結果は ${work}/<side>-<回>.res に「outcome t0 t1」を
# 1 行ずつ（stalled の t1 は -）、採取は ${work}/<side>-<回>.mem
fandhe_all() {
  local i b pids=() pid=() gone=() t0=() t1=() pending code failed=0 left wait_s rc state status t lowers pre h
  local dl_ns=$((DEADLINE * 1000000000))
  for i in $(seq 1 "${COUNT}"); do
    b="${work}/bundle-${side}-${i}"
    rm -rf "${b}"
    mkdir "${b}"
    cp "${work}/config.json" "${b}/config.json"
    : >"${work}/${side}-${i}.owned"
    if [ "${side}" = overlay ]; then
      lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" create --image-root "${work}/images" \
        --image "$(cat "${work}/image.digest")" --rootfs-overlay --network host --bundle "${b}" "${idp}-${i}"
    else
      cp -a "${work}/rootfs" "${b}/rootfs"
      lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" create --network host --bundle "${b}" "${idp}-${i}"
    fi
  done
  if [ "${side}" = overlay ]; then
    # 10 件が同じ下位層（ストアの展開済みの木）を指すことを state の記録で確かめる
    lowers="$(for i in $(seq 1 "${COUNT}"); do jq -r '.rootfsOverlay.lower // ""' "${root}/${idp}-${i}/state.json" ||
      echo "unreadable:${i}"; done | sort -u)"
    t=bad
    if [ -n "${lowers}" ] && [ "$(wc -l <<<"${lowers}")" = 1 ]; then
      # <images>/rootfs/sha256/<名前>/rootfs だけを通す（名前に / を含めない）
      t="$(readlink -f -- "${lowers}" 2>/dev/null || true)" pre="$(readlink -f "${work}/images")/rootfs/sha256/"
      h="${t#"${pre}"}" && h="${h%/rootfs}"
      case "${h}" in "" | */*) t=bad ;; *) [ "${t}" = "${pre}${h}/rootfs" ] && t=ok || t=bad ;; esac
    fi
    [ "${t}" = ok ] || die overlay_lower "overlay containers do not share one lower: $(tr '\n' ' ' <<<"${lowers}")" 1
    printf '%s\n' "${lowers}" >"${work}/overlay.lower"
  fi
  sync # 準備の書き戻しを採取に持ち越さない
  sampler_start fandhe "${work}/${side}-$1.mem"
  for i in $(seq 1 "${COUNT}"); do
    t0[i]="$(now_ns)"
    lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" start "${idp}-${i}" &
    pids[i]=$!
  done
  # 起動中のものを残して回収に入らないよう、全部を待ってから失敗を判定する
  for i in $(seq 1 "${COUNT}"); do
    wait "${pids[i]}" || { [ "${failed}" != 0 ] || failed="${i}"; }
  done
  [ "${failed}" = 0 ] || die start_failed "fandhe start ${idp}-${failed} failed" 1
  pending="$(seq 1 "${COUNT}")"
  while [ -n "${pending}" ]; do
    local next=""
    for i in ${pending}; do
      left=$((t0[i] + dl_ns - $(now_ns)))
      if [ "${left}" -le 0 ]; then t1[i]=-; continue; fi
      # pid が分かれば /proc だけを見る。最初に消えて見えた時刻を終わりとし、state で stopped を確かめる
      t=""
      if [ -n "${pid[i]:-}" ]; then
        if [ -e "${PROC}/${pid[i]}" ]; then next="${next} ${i}"; continue; fi
        : "${gone[i]:=$(now_ns)}"
        t="${gone[i]}"
      fi
      # 照会の待ちを残り時間（切り上げ）で切り、期限の後に見えた完了は stalled にする
      wait_s=$(((left + 999999999) / 1000000000))
      [ "${wait_s}" -le "${CLI_TIMEOUT}" ] || wait_s="${CLI_TIMEOUT}"
      rc=0
      state="$(lim "${wait_s}" "${cli}" --root "${root}" state "${idp}-${i}")" || rc=$?
      if [ "${rc}" = 124 ] || [ "${rc}" = 137 ]; then
        [ $(($(now_ns) - t0[i])) -ge "${dl_ns}" ] || die state_failed "fandhe state ${idp}-${i} timed out" 1
        t1[i]=-
        continue
      fi
      [ "${rc}" = 0 ] || die state_failed "fandhe state ${idp}-${i} exited with ${rc}" 1
      status="$(jq -r .status <<<"${state}")"
      if [ "${status}" = stopped ]; then
        [ -n "${t}" ] || t="$(now_ns)"
        if [ $((t - t0[i])) -lt "${dl_ns}" ]; then t1[i]="${t}"; else t1[i]=-; fi
      else
        pid[i]="$(jq -r '.pid // empty' <<<"${state}")"
        next="${next} ${i}"
      fi
    done
    pending="${next# }"
    [ -z "${pending}" ] || sleep "${POLL}"
  done
  sampler_stop
  for i in $(seq 1 "${COUNT}"); do
    [ "${t1[i]}" != - ] || continue
    # 終了コードは state（OCI の形）に無く、inspect にある
    code="$(lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" inspect "${idp}-${i}" | jq -r .exitCode)"
    if [ "${code}" != 0 ]; then
      lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" logs "${idp}-${i}" >&2 || true
      die npm_ci_failed "npm ci in fandhe container ${idp}-${i} exited with ${code}" 1
    fi
  done
  for i in $(seq 1 "${COUNT}"); do
    if [ "${t1[i]}" = - ]; then echo "stalled ${t0[i]} -"; else echo "ok ${t0[i]} ${t1[i]}"; fi
  done >"${work}/${side}-$1.res"
}

if [ "${1:-}" = --fandhe-all ]; then
  case "$#:${4:-}" in 4:copy | 4:overlay) ;; *) die usage "--fandhe-all <work-dir> <run> <copy|overlay>" 2 ;; esac
  work="$2" cli="$2/bin/fandhe-container" root="$2/state"
  side_of "$4"
  # 後始末の間は INT・TERM を無視し、回収と確認を打ち切らせない
  trap 'trap "" INT TERM; : >"${work}/sampler.stop"; f=0; for i in $(seq 1 "${COUNT}"); do fandhe_reclaim "${idp}-${i}" "${work}/${side}-${i}.owned" || f=1; done; sampler_reap; [ "${f}" = 0 ] || exit 4' EXIT
  trap 'exit 143' INT TERM
  fandhe_all "$3"
  exit 0
fi

[ "$#" -eq 3 ] || die usage "npm_ci_compare.sh <cli-dir> <work-dir> <out-dir>" 2
cli_dir="$1" work="$2" out="$3"
case "${work}" in /*) ;; *) die usage "work-dir must be absolute" 2 ;; esac
[ ! -e "${work}" ] || die usage "work-dir must not exist" 2

SBIN="${NPM_CI_COMPARE_SBIN_DIR:-/usr/bin}"
ETC="${NPM_CI_COMPARE_ETC_DIR:-/etc}"
[ "$(uname -s)" = Linux ] || die precondition "Linux is required" 3
[ "$(id -u)" != 0 ] || die precondition "must run as non-root" 3
for c in node npm jq docker ldd timeout systemd-run systemctl python3 ps; do
  command -v "${c}" >/dev/null 2>&1 || die precondition "${c} is required" 3
done
# rootless の ID の写し方（supervisor の id_model と同じ表）・委譲スコープ・Landlock の前提。subuid・subgid の両方に
# 自分の行があれば範囲写像（setuid の newuidmap・newgidmap が要る）、両方に無ければ単一 ID、片方だけは拒否
user="$(id -un)"
n=0
for f in "${ETC}/subuid" "${ETC}/subgid"; do
  ! grep -Eq "^(${user}|$(id -u)):" "${f}" 2>/dev/null || n=$((n + 1))
done
case "${n}" in
  2) id_model=subordinate ;;
  0) id_model=single ;;
  *) die precondition "${ETC}/subuid and ${ETC}/subgid must both have or both lack an entry for ${user}" 3 ;;
esac
if [ "${id_model}" = subordinate ]; then
  for f in "${SBIN}/newuidmap" "${SBIN}/newgidmap"; do
    [ -u "${f}" ] || die precondition "setuid ${f}" 3
  done
fi
case "${PATHS}" in
  *overlay*)
    [ "${id_model}" = single ] ||
      die precondition "the overlay path needs the single-ID model (no subuid/subgid entry; #5494)" 3
    seed="${NPM_CI_COMPARE_SEED_BIN:-${cli_dir}/examples/seed_rootfs_image}"
    [ -x "${seed}" ] || die precondition "${seed} is missing" 3
    ;;
esac
[ -r "${ETC}/resolv.conf" ] || die precondition "${ETC}/resolv.conf" 3
[ -S "${XDG_RUNTIME_DIR:-/nonexistent}/systemd/private" ] || die precondition "systemd user manager private socket" 3
manager="$(lim "${CLI_TIMEOUT}" systemctl --user is-system-running || true)"
[ "${manager}" = running ] || die precondition "systemd user manager" 3
abi="$(python3 -c 'import ctypes; l=ctypes.CDLL(None, use_errno=True); print(l.syscall(444, None, 0, 1))' || echo -1)"
[ "${abi}" -ge 6 ] 2>/dev/null || die precondition "Landlock ABI >= 6 (got ${abi})" 3
for b in fandhe-container fandhe-container-supervisor; do
  [ -x "${cli_dir}/${b}" ] || die precondition "${cli_dir}/${b} is missing" 3
done
npm_cli="$(readlink -f "$(command -v npm)")"
[ "$(basename "${npm_cli}")" = npm-cli.js ] || die precondition "npm must resolve to npm/bin/npm-cli.js" 3
lim "${CLI_TIMEOUT}" docker info >/dev/null 2>&1 || die precondition "docker daemon is not reachable" 3
docker_versions="$("${SCRIPTS}/bench/docker_latest.sh" versions)" || die precondition "docker versions" 3
sudo -n true 2>/dev/null || die precondition "passwordless sudo (for the resource sampler)" 3

# image の tag・コンテナ名は実行ごとに一意にし、同じ daemon の他の資源に触れない
run_id="$(date +%s)-$$"
image="fandhe-npm-bench:${run_id}"
imported=0
cli="${work}/bin/fandhe-container" root="${work}/state"

docker_gone() {
  local listed
  listed="$(lim "${CLI_TIMEOUT}" docker ps -a -q --no-trunc --filter "id=$1")" && [ -z "${listed}" ]
}

# docker_reclaim <i>: cidfile（印）の ID だけを rm -f し、無いことを確かめて cidfile を消す。だめなら 1
docker_reclaim() {
  local f="${work}/docker-$1.cid" cid=""
  [ -e "${f}" ] || return 0
  IFS= read -r -n 128 cid <"${f}" || true
  case "${cid}" in
    '') rm -f "${f}"; return 0 ;;
    *[!0-9a-f]*) err_code cleanup_failed "unexpected content in ${f}"; return 1 ;;
  esac
  if ! docker_gone "${cid}"; then
    lim "${CLI_TIMEOUT}" docker rm -f "${cid}" >/dev/null 2>&1 || true
    docker_gone "${cid}" || { err_code cleanup_failed "docker container ${cid} may remain"; return 1; }
  fi
  rm -f "${f}"
}

main_cleanup() {
  local rc=$? failed=0 kept=0 i
  trap - EXIT
  trap '' INT TERM
  [ ! -d "${work}" ] || : >"${work}/sampler.stop"
  for i in $(seq 1 "${COUNT}"); do
    docker_reclaim "${i}" || failed=1
    fandhe_reclaim "npm-${i}" "${work}/fandhe-${i}.owned" || failed=1
    fandhe_reclaim "npmov-${i}" "${work}/overlay-${i}.owned" || failed=1
  done
  dpids_reap
  sampler_reap
  if [ "${imported}" = 1 ] && ! lim "${CLI_TIMEOUT}" docker rmi "${image}" >/dev/null 2>&1; then
    err_code cleanup_failed "docker image ${image} may remain"
    failed=1
  fi
  if [ "${failed}" = 1 ]; then
    err_code cleanup_failed "kept ${work} (state root, cidfiles, markers) for manual cleanup"
    exit 4
  fi
  if [ -e "${work}/dpids.kept" ]; then
    err_code cleanup_failed "kept ${work}: docker start -a is still running (its own timeout ends it)"
    kept=1
  fi
  if [ -e "${work}/sampler.kept" ]; then
    err_code cleanup_failed "kept ${work}: the resource sampler is still running (its own timeout ends it)"
    kept=1
  fi
  [ "${kept}" = 0 ] || exit "${rc}"
  rm -rf "${work}" || { err_code cleanup_failed "${work} may remain"; exit 4; }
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

rootfs="${work}/rootfs"
mkdir -p "${rootfs}"/{proc,dev,etc,app,tmp}
node_bin="$(readlink -f "$(command -v node)")"
cp "${node_bin}" "${rootfs}/node"
for lib in $(ldd "${node_bin}" | grep -o '/[^ ]*'); do
  mkdir -p "${rootfs}$(dirname "${lib}")"
  cp -L "${lib}" "${rootfs}${lib}"
done
cp -a "$(dirname "$(dirname "${npm_cli}")")" "${rootfs}/npm"
cp -L "${ETC}/resolv.conf" "${rootfs}/etc/resolv.conf"
cp "${SCRIPTS}/bench/npm-ci/package.json" "${SCRIPTS}/bench/npm-ci/package-lock.json" "${rootfs}/app/"
# コンテナの uid 0 がどの uid に写っても書けるようにする（使い捨ての runner の一時ディレクトリ）
chmod 0777 "${rootfs}/app"
chmod 1777 "${rootfs}/tmp"
jq -n -c --argjson args "${NPM_ARGS}" '{
  ociVersion: "1.2.0", root: {path: "rootfs", readonly: false},
  process: {user: {uid: 0, gid: 0}, args: $args, env: ["PATH=/", "HOME=/app"], cwd: "/app"},
  linux: {namespaces: [{type: "pid"}, {type: "mount"}, {type: "uts"}, {type: "ipc"}, {type: "user"}]}
}' >"${work}/config.json"
tar -C "${rootfs}" -c . | lim "${CLI_TIMEOUT}" docker import - "${image}" >/dev/null ||
  die npm_ci_failed "docker import failed" 1
imported=1
if [ -n "${seed:-}" ]; then
  # 所有者を 0 にして入れる。展開は写像される所有者（コンテナの 0）の特殊ビットだけを残すため、/tmp の 1777 が複製の道と揃う
  tar --numeric-owner --owner=0 --group=0 -C "${rootfs}" -cf "${work}/rootfs.tar" .
  mkdir -m 0700 "${work}/images"
  digest="$(lim "${CLI_TIMEOUT}" "${seed}" "${work}/images" "${work}/rootfs.tar")" ||
    die npm_ci_failed "seeding the image store failed" 1
  [[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || die npm_ci_failed "unexpected digest from the seed tool" 1
  echo "${digest}" >"${work}/image.digest"
fi

cmd=()
while IFS= read -r a; do cmd+=("${a}"); done < <(jq -r '.[]' <<<"${NPM_ARGS}")
# 1 回: Docker の 10 件を create してから start -a を同時に投げ、消してから fandhe を測る。結果は ${work}/<側>-<回>.res
for r in $(seq 1 "${RUNS}"); do
  for i in $(seq 1 "${COUNT}"); do
    lim "${CLI_TIMEOUT}" docker create --cidfile "${work}/docker-${i}.cid" --name "fandhe-npm-bench-${run_id}-${r}-${i}" \
      --network host --user "$(id -u):$(id -g)" -e HOME=/app -w /app "${image}" "${cmd[@]}" >/dev/null ||
      die npm_ci_failed "docker create failed (${i})" 1
  done
  sync
  sampler_start docker "${work}/docker-${r}.mem"
  dpids=()
  for i in $(seq 1 "${COUNT}"); do
    (
      ts="$(now_ns)" rc=0
      lim "${DEADLINE}" docker start -a "$(cat "${work}/docker-${i}.cid")" >"${work}/docker-${i}.log" 2>&1 || rc=$?
      echo "${rc} ${ts} $(now_ns)" >"${work}/docker-${i}.rc"
    ) &
    dpids[i]=$!
  done
  # 素の wait は採取役も待つため pid を指定する
  for i in $(seq 1 "${COUNT}"); do wait "${dpids[i]}"; done
  dpids=()
  sampler_stop
  for i in $(seq 1 "${COUNT}"); do
    read -r rc t0 t1 <"${work}/docker-${i}.rc" || die npm_ci_failed "no result for docker container ${i}" 1
    case "${rc}" in
      0) echo "ok ${t0} ${t1}" ;;
      124) echo "stalled ${t0} -" ;;
      # start -a はコンテナの終了コードも返す。期限前の 137（OOM などの SIGKILL）は止まったのではなく失敗
      137) if [ $((t1 - t0)) -ge $((DEADLINE * 1000000000)) ]; then echo "stalled ${t0} -"; else
        cat "${work}/docker-${i}.log" >&2; die npm_ci_failed "npm ci in docker container ${i} exited with 137" 1; fi ;;
      *) cat "${work}/docker-${i}.log" >&2; die npm_ci_failed "npm ci in docker container ${i} exited with ${rc}" 1 ;;
    esac
  done >"${work}/docker-${r}.res"
  # 期限で切れたのは docker start -a の待ちだけで、コンテナは動き続ける。fandhe を測る前に止めて消す
  for i in $(seq 1 "${COUNT}"); do
    docker_reclaim "${i}" || exit 4
  done
  res=("${work}/docker-${r}.res")
  for p in ${PATHS}; do
    side_of "${p}"
    "${SCRIPTS}/run-in-user-scope.sh" --name "npm_ci_compare_${p}" --deadline $((DEADLINE + 20 * CLI_TIMEOUT)) \
      --log "${work}/${side}.log" -- "${SELF}" --fandhe-all "${work}" "${r}" "${p}" ||
      { cat "${work}/${side}.log" >&2; die npm_ci_failed "fandhe (${p}) npm ci run failed" 1; }
    res+=("${work}/${side}-${r}.res")
  done
  runs="${r}"
  if grep -q '^stalled' "${res[@]}"; then break; fi
done

# side <name> <回>: 1 回の res と mem の集計。10 件で outcome が ok / stalled でなければ失敗
side() {
  jq -R -s -e --argjson count "${COUNT}" --slurpfile mem "${work}/$1-$2.mem" '
    def med: if length == 0 then null else (.[(length - 1) / 2 | floor] + .[length / 2 | floor]) / 2 end;
    [split("\n")[] | select(length > 0) | split(" ")
      | {outcome: .[0], t0: (.[1] | tonumber), t1: (if .[2] == "-" then null else .[2] | tonumber end)}] as $c
    | if ($c | length) != $count or any($c[]; .outcome != "ok" and .outcome != "stalled") then error("incomplete")
      else . end
    | [$c[] | select(.outcome == "ok") | (.t1 - .t0) / 1e9] | sort as $s
    | ([$c[] | select(.outcome == "stalled")] | length) as $stalled
    | $mem[0] + {stalled: $stalled,
       total_seconds: (if $stalled == 0 then ([$c[].t1] | max) - ([$c[].t0] | min) | . / 1e9 else null end),
       per_container_seconds: {min: $s[0], median: ($s | med), max: $s[-1]}, outcomes: [$c[].outcome]}' "${work}/$1-$2.res" ||
    die npm_ci_failed "$1: results are incomplete" 1
}
# agg <name>: 回ごとの集計を並べ、各値の中央値を出す（止まった件数は合計）
agg() {
  for r in $(seq 1 "${runs}"); do side "$1" "${r}"; done | jq -s --arg name "$1" '
    def med: map(values) | sort | if length == 0 then null else (.[(length - 1) / 2 | floor] + .[length / 2 | floor]) / 2 end;
    {runtime: $name, runs: ., stalled: (map(.stalled) | add), total_seconds: (map(.total_seconds) | med),
     memory_peak_mib: (map(.pss_peak_kib / 1024) | med), memory_avg_mib: (map(.pss_avg_kib / 1024) | med),
     cpu_seconds: (map(.cpu_seconds) | med), cpu_percent: (map(.cpu_seconds / .seconds * 100) | med)}'
}
docker_json="$(agg docker)" fandhe_json=null overlay_json=null lower=""
case "${PATHS}" in copy*) fandhe_json="$(agg fandhe)" ;; esac
case "${PATHS}" in *overlay) overlay_json="$(agg overlay)" lower="$(cat "${work}/overlay.lower")" ;; esac
jq -n --argjson docker "${docker_json}" --argjson fandhe "${fandhe_json}" --argjson overlay "${overlay_json}" \
  --argjson count "${COUNT}" --argjson deadline "${DEADLINE}" --arg node "$(node --version)" --arg npm "$(npm --version)" \
  --argjson docker_versions "${docker_versions}" \
  --arg paths "${PATHS}" --arg id_model "${id_model}" --arg lower "${lower}" '{
    node: $node, npm: $npm, docker_versions: $docker_versions, count: $count, deadline_seconds: $deadline,
    rootfs_paths: ($paths | split(" ")),
    id_model: $id_model, docker: $docker, fandhe: $fandhe, fandhe_overlay: $overlay,
    overlay_lower: (if $lower == "" then null else $lower end)} | with_entries(select(.value != null))' \
  >"${out}/result.json"

jq -r 'def r: if . == null then "-" else . * 100 | round / 100 end;
  . as $o | [["fandhe", "copy"], ["fandhe_overlay", "overlay"]] | map(select($o[.[0]])) as $sides | $o
  | def row($k; $label): "| \($label) | \(.docker[$k] | r) | " + ($sides | map(. as [$s] | "\($o[$s][$k] | r) | " +
      (if $o.docker[$k] and $o[$s][$k] and $o.docker[$k] != 0 then $o[$s][$k] / $o.docker[$k] * 1000 | round / 1000
       else "-" end | tostring) + " |") | join(" "));
  "## npm ci in \(.count) containers at once: fandhe vs Docker", "",
  "Reference values on a CI virtual machine (GitHub-hosted ubuntu runner); no pass/fail. Median of \(.docker.runs | length) runs",
  "(Docker first, then each fandhe root filesystem path, each run). node \(.node), npm \(.npm); express 4.22.3",
  "(73 packages, lockfile), `npm ci --ignore-scripts` with a per-container cache. Rootless ID model: \(.id_model).",
  "Docker Engine \(.docker_versions.engine) (containerd \(.docker_versions.containerd), runc \(.docker_versions.runc),",
  "storage driver \(.docker_versions.storage_driver)).", "",
  "| | Docker | " + ($sides | map("fandhe (\(.[1])) | fandhe (\(.[1])) / Docker |") | join(" ")),
  "| ---- | ---- |" + ($sides | map(" ---- | ---- |") | join("")),
  row("total_seconds"; "All containers done (s)"), row("memory_peak_mib"; "Memory peak (MiB)"),
  row("memory_avg_mib"; "Memory average (MiB)"), row("cpu_seconds"; "CPU time (s)"),
  row("cpu_percent"; "CPU average (% of one core)"),
  "| Stalled (over \(.deadline_seconds) s, all runs) | \(.docker.stalled) | " +
    ($sides | map(. as [$s] | "\($o[$s].stalled) | |") | join(" ")), "",
  "Root filesystem: copy = a copy of the rootfs directory per container; overlay = `create --image ... --rootfs-overlay`",
  "over one image-store tree shared as the lower layer" +
    (if .overlay_lower then " (all \(.count) containers recorded `\(.overlay_lower)`)." else "." end),
  "Time: first start to last exit (Docker: `start -a` returns; fandhe: the init pid leaves /proc, checked every 20 ms).",
  "Memory and CPU: sampled every 0.1 s from start to the last exit; PSS sum and utime+stime growth of dockerd, " +
    "containerd and shim descendants (Docker) or supervisor descendants (fandhe).", "",
  "### Earlier runs (reference only; different conditions)", "",
  "Range-mapped (subordinate) IDs and the copy path, before the overlay option (#5383, #5395).", "",
  "| Run | Docker peak (MiB) | fandhe (copy) peak (MiB) |", "| ---- | ---- | ---- |",
  "| 48483813665 | 1018 | 1123 |", "| 48484352920 | 1008 | 1340 |"
  ' "${out}/result.json" >"${out}/summary.md"
cat "${out}/summary.md"
if [ "$(jq '[.docker, .fandhe, .fandhe_overlay | values | .stalled] | add' "${out}/result.json")" != 0 ]; then
  die stalled "some containers did not finish within ${DEADLINE}s" 1
fi
