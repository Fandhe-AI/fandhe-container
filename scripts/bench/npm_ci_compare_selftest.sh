#!/usr/bin/env bash
# scripts/bench/npm_ci_compare.sh の自己テスト（#5332・REPAIR-12）。
# 実の node・npm・Docker・fandhe CLI・systemd を使わず、PATH のスタブと cli-dir のスタブ CLI で次を具体値で照合する。
# - 正常時の表と JSON（3 回・10 件・止まった件数 0・メモリのピークと CPU 時間の具体値）・Docker と fandhe の後始末
# - 期限超えを止まった件数に数え、その回で打ち切って表を出して 1 で終わり、そのコンテナを回収すること（両側）。
#   期限の後に見えた完了も止まった件数。Docker の分は fandhe を測る前に回収する。pid が分かれば state を照会しない
# - state の失敗は表を出さずに 1・start の失敗は全部の start を待ってから回収する
# - 非 0 の終了・Docker の失敗は表を出さずに 1・回収できないときの 4・前提の欠如（3）・使い方の誤り（2）
# - Docker Engine・containerd・runc の版と storage driver を表と JSON に出し、欠ければ測らずに 3（#5529）
# - 異常終了の後始末が採取役と docker start -a の終わりを待つこと・終わらなければ work-dir を残すこと（#5388・#5667）
# - overlay の道（NPM_CI_COMPARE_ROOTFS=overlay / both）: 範囲写像と単一 ID の両方で受け、シードの digest で 10 件を
#   --rootfs-overlay で create し、10 件の下位層が 1 つでなければ 1。表と JSON に測った道を出す
# 実測は .github/workflows/bench-fio-docker.yml（dispatch）で行う。
# 前提: Linux（timeout・setsid・date +%N）・jq・python3。呼び出し元は Makefile の `npm-ci-compare-selftest` と
# ci.yml の `bench-regression`。fail-closed。
set -euo pipefail
umask 022

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib.sh
source "${script_dir}/../lib.sh"
target="${script_dir}/npm_ci_compare.sh"

[ "$#" -eq 0 ] || { echo "usage: npm_ci_compare_selftest.sh (no arguments)" >&2; exit 2; }
[ "$(uname -s)" = Linux ] || { err_code precondition "Linux is required"; exit 3; }
for c in jq python3 timeout setsid; do
  command -v "${c}" >/dev/null 2>&1 || { err_code precondition "${c} is required"; exit 3; }
done
real_python="$(command -v python3)"

failures=0
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
fail() { echo "FAIL: $1" >&2; failures=$((failures + 1)); }
pass() { if [ "${failures}" = "${f0}" ]; then echo "PASS: $1"; fi; }

stub="${tmp}/stub" cli="${tmp}/cli" sbin="${tmp}/sbin" etc="${tmp}/etc" xdg="${tmp}/xdg"
mkdir -p "${stub}" "${cli}" "${sbin}" "${etc}" "${xdg}/systemd" "${tmp}/npmpkg/bin"
chmod 0700 "${xdg}"
"${real_python}" -c 'import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "${xdg}/systemd/private"
for f in newuidmap newgidmap; do : >"${sbin}/${f}"; chmod 4755 "${sbin}/${f}"; done
for f in subuid subgid; do echo "$(id -un):100000:65536" >"${etc}/${f}"; done
echo "nameserver 127.0.0.53" >"${etc}/resolv.conf"
# 単一 ID（subuid・subgid に行が無い）と、片方だけ行がある構成
mkdir "${tmp}/etc1" "${tmp}/etc-mixed"
for d in etc1 etc-mixed; do cp "${etc}/resolv.conf" "${tmp}/${d}/"; : >"${tmp}/${d}/subgid"; done
: >"${tmp}/etc1/subuid"
cp "${etc}/subuid" "${tmp}/etc-mixed/subuid"
: >"${tmp}/libstub.so"

printf '#!/usr/bin/env bash\necho v22.0.0\n' >"${stub}/node"
printf '#!/usr/bin/env bash\necho 10.0.0\n' >"${tmp}/npmpkg/bin/npm-cli.js"
ln -s "${tmp}/npmpkg/bin/npm-cli.js" "${stub}/npm"
printf '#!/usr/bin/env bash\nprintf "\\tlibstub.so => %%s (0x0)\\n" %q\n' "${tmp}/libstub.so" >"${stub}/ldd"
cat >"${stub}/python3" <<EOF
#!/usr/bin/env bash
case "\$*" in *syscall\(444*) echo 6; exit ;; esac
# 採取役（\$4 が docker / fandhe）: STUB_SAMPLER_SLOW は後始末の docker rmi が見えるまで（最長 2 秒）終わりを遅らせ、
# STUB_SAMPLER_HANG は場面が sampler-release を置くまで終わらない。STUB_SAMPLER_TERM は停止の印で終わった後、
# 自分が終わる前に計測スクリプト（setsid の先頭）へ TERM を送る（sampler_stop の wait の中断）
case "\${4:-}" in
  "\${STUB_SAMPLER_TERM:-none}")
    "${real_python}" "\$@"; rc=\$?
    kill -TERM "\$(cut -d' ' -f6 "/proc/\$\$/stat")"
    exit "\${rc}"
    ;;
  "\${STUB_SAMPLER_SLOW:-none}")
    "${real_python}" "\$@"; rc=\$?
    for _ in \$(seq 40); do ! grep -q '^docker rmi ' "\${STUB_LOG}" || break; sleep 0.05; done
    echo "sampler-end" >>"\${STUB_LOG}"
    exit "\${rc}"
    ;;
  "\${STUB_SAMPLER_HANG:-none}")
    "${real_python}" "\$@"
    while [ -d "\${STUB_STATE}" ] && [ ! -e "\${STUB_STATE}/sampler-release" ]; do sleep 0.05; done
    ;;
  *) exec "${real_python}" "\$@" ;;
esac
EOF
printf '#!/usr/bin/env bash\ncase "$*" in *is-system-running*) echo running ;; *) exit 1 ;; esac\n' >"${stub}/systemctl"
cat >"${stub}/sudo" <<'EOF'
#!/usr/bin/env bash
[ "$1" != -n ] || shift
exec "$@"
EOF
# mkproc <pid> <comm> <argv0> <ppid> <utime> <pss_kib>: 偽の /proc（NPM_CI_COMPARE_PROC_DIR）にプロセスを置く。<pss_kib> が - なら Pss 行なし。
# 採取役が書きかけを読まないよう、別の場所で作り切ってから rename で置く
cat >"${stub}/mkproc" <<'EOF'
#!/usr/bin/env bash
d="${STUB_PROC}.new/$1"
mkdir -p "${d}" "${STUB_PROC}"
echo "$1 ($2) S $4 0 0 0 0 0 0 0 0 0 $5 0 0 0 0 0 0 0 $1" >"${d}/stat"
printf '%s\0' "$3" >"${d}/cmdline"
if [ "$6" = - ]; then : >"${d}/smaps_rollup"; else echo "Pss: $6 kB" >"${d}/smaps_rollup"; fi
mv -T "${d}" "${STUB_PROC}/$1"
EOF
cat >"${stub}/systemd-run" <<'EOF'
#!/usr/bin/env bash
while [ "$#" -gt 0 ] && [ "$1" != -- ]; do shift; done
shift
exec "$@"
EOF
# docker: create で ${STUB_STATE}/docker-<cid> を作り、rm -f で消す。番号 STUB_DOCKER_STALL の start は止まる。
# STUB_DOCKER_STUBBORN は TERM を記録するだけで終わらない。STUB_DOCKER_TERM は計測スクリプト（setsid の先頭）へ TERM を送る。
# STUB_DOCKER_LATE の start はコンテナが消されてから 1 秒後に 137 で戻り、start-exit を記録する。STUB_DOCKER_NOPSS は Pss 行なし。
# STUB_DOCKER_HANG の start はコンテナが消されても、場面が start-release を置くまで戻らない
cat >"${stub}/docker" <<'EOF'
#!/usr/bin/env bash
echo "docker $*" >>"${STUB_LOG}"
case "$1" in
  info) [ "$2" != --format ] || echo overlay2; exit "${STUB_DOCKER_INFO_RC:-0}" ;;
  version)
    r=',{"Name":"runc","Version":"1.5.3"}'; [ -z "${STUB_DOCKER_NORUNC:-}" ] || r=
    echo '{"Components":[{"Name":"Engine","Version":"29.10.2"},{"Name":"containerd","Version":"v2.4.3"}'"${r}]}" ;;
  import) cat >/dev/null ;;
  create)
    i="${5##*-}" cid="$(printf '%062d%02d' 0 "${5##*-}")"
    echo "${cid}" >"$3"; : >"${STUB_STATE}/docker-${cid}"
    ;;
  start)
    i="$((10#${3: -2}))"
    [ "${STUB_DOCKER_FAIL:-0}" != "${i}" ] || exit 1
    [ "${STUB_DOCKER_STALL:-0}" != "${i}" ] || exec sleep 30
    if [ "${STUB_DOCKER_STUBBORN:-0}" = "${i}" ]; then
      trap 'echo "docker term-ignored ${i}" >>"${STUB_LOG}"' TERM
      while :; do sleep 0.2; done
    fi
    if [ "${STUB_DOCKER_LATE:-0}" = "${i}" ]; then
      while [ -e "${STUB_STATE}/docker-$3" ]; do sleep 0.05; done
      sleep 1; echo "docker start-exit ${i}" >>"${STUB_LOG}"; exit 137
    fi
    if [ "${STUB_DOCKER_HANG:-0}" = "${i}" ]; then
      while [ -d "${STUB_STATE}" ] && [ ! -e "${STUB_STATE}/start-release" ]; do sleep 0.05; done
      exit 137
    fi
    [ "${STUB_DOCKER_TERM:-0}" != "${i}" ] || kill -TERM "$(cut -d' ' -f6 "/proc/$$/stat")"
    [ "${STUB_DOCKER_OOM:-0}" != "${i}" ] || exit 137
    p=2048; [ "${STUB_DOCKER_NOPSS:-0}" != "${i}" ] || p=-
    mkproc $((300 + i)) node /node 101 50 "${p}"
    ;;
  ps) [ ! -e "${STUB_STATE}/docker-${6#id=}" ] || echo "${6#id=}" ;;
  rm) rm -f "${STUB_STATE}/docker-$3"; rm -rf "${STUB_PROC}/$((300 + 10#${3: -2}))" ;;
esac
EOF
# fandhe CLI: 状態は <root>/<id>.status。番号 STUB_FANDHE_STALL は running のまま、STUB_FANDHE_EXIT は終了コード 1。
# STUB_FANDHE_START_FAIL は start が失敗、STUB_FANDHE_START_SLOW は start が 1 秒かかる（終わりに start-done を記録）。
# STUB_FANDHE_STATE_FAIL は state が失敗、STUB_FANDHE_STATE_SLOW は最初の state だけ 3 秒かかる。
# STUB_RUNNING_PID があれば running の state に pid として出す。--rootfs-overlay の create は <root>/<id>/state.json に
# rootfsOverlay.lower を書く（番号 STUB_OVERLAY_SPLIT だけ別の木）
cat >"${cli}/fandhe-container" <<'EOF'
#!/usr/bin/env bash
echo "fandhe $*" >>"${STUB_LOG}"
root="$2"; shift 2
case "$1" in
  create)
    shift
    ov=""
    while [ "${1#--}" != "$1" ]; do
      case "$1" in
        --bundle) bundle="$2"; shift 2 ;;
        --image-root) images="$2"; shift 2 ;;
        --rootfs-overlay) ov=1; shift ;;
        *) shift 2 ;;
      esac
    done
    jq -c .process.args "${bundle}/config.json" >>"${STUB_STATE}/fandhe-args"; echo created >"${root}/$1.status"
    if [ -n "${ov}" ]; then
      h=aa; [ "${1##*-}" != "${STUB_OVERLAY_SPLIT:-0}" ] || h=bb
      mkdir -p "${root}/$1" "${images}/rootfs/sha256/${h}"
      jq -n -c --arg l "${images}/rootfs/sha256/${h}/rootfs" '{rootfsOverlay: {lower: $l, upper: "u", work: "w"}}' \
        >"${root}/$1/state.json"
    fi
    ;;
  start)
    [ "$2" != "npm-${STUB_FANDHE_START_FAIL:-0}" ] || exit 1
    [ "$2" != "npm-${STUB_FANDHE_START_SLOW:-0}" ] || sleep 1
    if [ "$2" = "npm-${STUB_FANDHE_STALL:-0}" ]; then s=running; else s=stopped; fi; echo "${s}" >"${root}/$2.status"
    mkproc $((400 + ${2##*-})) node /node 200 30 1024
    echo "fandhe start-done $2" >>"${STUB_LOG}"
    ;;
  state)
    [ -e "${root}/$2.status" ] || {
      echo '{"level":"error","event":"cli_error","code":"NOT_FOUND","message":"container not found"}' >&2
      exit 3
    }
    [ "$2" != "npm-${STUB_FANDHE_STATE_FAIL:-0}" ] || exit 1
    if [ "$2" = "npm-${STUB_FANDHE_STATE_SLOW:-0}" ] && [ ! -e "${root}/$2.slow" ]; then
      : >"${root}/$2.slow"
      sleep 3
    fi
    s="$(cat "${root}/$2.status")"
    if [ "${s}" = running ] && [ -n "${STUB_RUNNING_PID:-}" ]; then
      echo "{\"status\":\"${s}\",\"pid\":${STUB_RUNNING_PID}}"
    else
      echo "{\"status\":\"${s}\"}"
    fi
    ;;
  kill) echo stopped >"${root}/$2.status" ;;
  delete)
    [ "${STUB_FANDHE_DELETE_FAIL:-0}" = 0 ] || exit 1
    rm -rf "${root}/$2".* "${root}/$2" "${STUB_PROC}/$((400 + ${2##*-}))"
    ;;
  inspect) if [ "$2" = "npm-${STUB_FANDHE_EXIT:-0}" ]; then echo '{"exitCode":1}'; else echo '{"exitCode":0}'; fi ;;
  logs) echo "stub npm log" ;;
esac
EOF
: >"${cli}/fandhe-container-supervisor"
# シード: 引数を記録し、固定の digest を出す
cat >"${tmp}/seed" <<'EOF'
#!/usr/bin/env bash
echo "seed $*" >>"${STUB_LOG}"
[ -d "$1" ] && [ -s "$2" ] || exit 1
echo "sha256:$(printf '%064d' 7)"
EOF
chmod +x "${tmp}/seed"
chmod +x "${stub}"/* "${cli}"/* "${tmp}/npmpkg/bin/npm-cli.js"

n=0
run() {
  f0="${failures}"
  n=$((n + 1))
  case_dir="${tmp}/case${n}"
  mkdir "${case_dir}"
  work="${case_dir}/work" out="${case_dir}/out" log="${case_dir}/stub.log"
  : >"${log}"
  STUB_PROC="${case_dir}/proc"
  STUB_PROC="${STUB_PROC}" "${stub}/mkproc" 100 dockerd /usr/bin/dockerd 1 7 1000
  STUB_PROC="${STUB_PROC}" "${stub}/mkproc" 101 containerd-shim /usr/bin/containerd-shim-runc-v2 1 7 100
  STUB_PROC="${STUB_PROC}" "${stub}/mkproc" 200 fandhe-containe /w/bin/fandhe-container-supervisor 1 7 500
  rc=0
  env PATH="${stub}:${PATH}" XDG_RUNTIME_DIR="${xdg}" STUB_LOG="${log}" STUB_STATE="${case_dir}" \
    STUB_PROC="${STUB_PROC}" NPM_CI_COMPARE_PROC_DIR="${STUB_PROC}" NPM_CI_COMPARE_SEED_BIN="${tmp}/seed" \
    USER="$(id -un)" NPM_CI_COMPARE_SBIN_DIR="${sbin}" NPM_CI_COMPARE_ETC_DIR="${etc}" "$@" \
    setsid bash "${target}" "${cli}" "${work}" "${out}" >"${case_dir}/stdout" 2>"${case_dir}/stderr" || rc=$?
}
expect_rc() {
  [ "${rc}" = "$1" ] || { fail "$2: rc=${rc} want $1"; sed 's/^/  /' "${case_dir}/stderr" >&2; return 1; }
}
has() { grep -qF -- "$2" "$1" || fail "$3: '$2' not in $(basename "$1")"; }
lacks() { ! grep -qF -- "$2" "$1" 2>/dev/null || fail "$3: unexpected '$2' in $(basename "$1")"; }
# all_reclaimed <名前> [件数]: Docker と fandhe の各件数（既定 10）を rm -f・delete し、image と work-dir が消えたこと
all_reclaimed() {
  [ "$(grep -c '^docker rm -f ' "${log}")" = "${2:-10}" ] || fail "$1: docker rm -f x${2:-10}"
  [ "$(grep -c '^fandhe .* delete npm-' "${log}")" = "${2:-10}" ] || fail "$1: fandhe delete x${2:-10}"
  has "${log}" "docker rmi fandhe-npm-bench:" "$1"
  [ "$(find "${case_dir}" -maxdepth 1 -name 'docker-*' | wc -l)" = 0 ] || fail "$1: docker containers remain"
  [ ! -e "${work}" ] || fail "$1: work-dir removed"
}
# sampler_waited <名前>: 採取役が終わってから後始末の続き（docker rmi・work-dir の削除）へ進んだこと
sampler_waited() {
  [ "$(grep -n -m 1 '^sampler-end' "${log}" | cut -d: -f1)" -lt "$(grep -n -m 1 '^docker rmi ' "${log}" | cut -d: -f1)" ] ||
    fail "$1: cleanup waits for the sampler"
}

# 0. mkproc は途中の形を見せない: どのコマンドの前でも、見えているプロセスには Pss 行がある（#5628）
f0="${failures}"
cat >"${tmp}/mkproc-trace" <<'EOF'
trap '[ ! -e "${STUB_PROC}/9" ] || grep -qs "^Pss:" "${STUB_PROC}/9/smaps_rollup" || echo "${BASH_COMMAND}" >>"${STUB_PROC}.partial"' DEBUG
EOF
STUB_PROC="${tmp}/proc0" BASH_ENV="${tmp}/mkproc-trace" "${stub}/mkproc" 9 node /node 1 1 1
grep -q '^Pss: 1 kB' "${tmp}/proc0/9/smaps_rollup" || fail "mkproc: process placed"
[ ! -e "${tmp}/proc0.partial" ] || fail "mkproc: partial process visible"
pass mkproc

# 1. 正常: 3 回の中央値の表・JSON（10 件・止まった件数 0）・npm の引数・後始末。
# 1 回あたり PSS のピークは Docker 1000+100+10*2048・fandhe 500+10*1024 KiB、CPU は 10*50・10*30 tick（基の 7 は増えない）
run
if expect_rc 0 ok; then
  has "${out}/summary.md" "| Stalled (over 300 s, all runs) | 0 | 0 | |" "ok"
  has "${out}/summary.md" "| All containers done (s) |" "ok"
  has "${out}/summary.md" "| Memory peak (MiB) | 21.07 | 10.49 | 0.498 |" "ok"
  has "${out}/summary.md" "| CPU time (s) | 5 | 3 | 0.6 |" "ok"
  has "${out}/summary.md" "| Memory average (MiB) |" "ok"
  has "${out}/summary.md" "| CPU average (% of one core) |" "ok"
  has "${out}/summary.md" "Docker Engine 29.10.2 (containerd v2.4.3, runc 1.5.3," "ok"
  has "${out}/summary.md" "storage driver overlay2)." "ok"
  [ "$(jq -r '[.count, (.docker.runs | length), (.fandhe.runs[2].outcomes | length)] | @csv' "${out}/result.json")" = 10,3,10 ] ||
    fail "ok: count 10 x3 runs"
  jq -e '[.docker.runs[].pss_peak_kib, .fandhe.runs[].pss_peak_kib] == [21580, 21580, 21580, 10740, 10740, 10740]
    and .fandhe.total_seconds > 0 and .node == "v22.0.0" and .npm == "10.0.0" and .docker_versions == {engine: "29.10.2",
    containerd: "v2.4.3", runc: "1.5.3", storage_driver: "overlay2"}' "${out}/result.json" >/dev/null ||
    fail "ok: peaks, total and versions"
  [ "$(grep -c '^docker create .*--network host .*/npm/bin/npm-cli.js ci --ignore-scripts' "${log}")" = 30 ] ||
    fail "ok: docker create x30 with --ignore-scripts"
  [ "$(grep -c '"ci","--ignore-scripts"' "${case_dir}/fandhe-args")" = 30 ] || fail "ok: fandhe args x30"
  # 省略すると none（lo だけ）で registry に届かない
  [ "$(grep -c '^fandhe .* create --network host --bundle ' "${log}")" = 30 ] || fail "ok: fandhe create x30 with --network host"
  all_reclaimed ok 30
  pass ok
fi

# 2. fandhe の 1 件が期限を超える: 1 回で打ち切り、表に止まった件数 1、全体の時間は -、1 で終わり、KILL して回収する。
# pid（偽の proc の 403 は delete まで消えない）が分かった後は state を照会しない（照会は最初の 1 回と回収の数回だけ）
run STUB_FANDHE_STALL=3 STUB_RUNNING_PID=403 NPM_CI_COMPARE_DEADLINE=2
if expect_rc 1 fandhe-stall; then
  has "${case_dir}/stderr" "code=stalled" "fandhe-stall"
  has "${out}/summary.md" "| Stalled (over 2 s, all runs) | 0 | 1 | |" "fandhe-stall"
  jq -e '.fandhe.total_seconds == null and (.fandhe.runs | length) == 1 and .fandhe.runs[0].outcomes[2] == "stalled"' \
    "${out}/result.json" >/dev/null || fail "fandhe-stall: json"
  [ "$(grep -c '^fandhe .* state npm-3$' "${log}")" -le 5 ] || fail "fandhe-stall: state polled despite pid"
  has "${log}" "kill npm-3 KILL" "fandhe-stall"
  all_reclaimed fandhe-stall
  pass fandhe-stall
fi

# 3. Docker の 1 件が期限を超える: 同じく止まった件数 1 で 1、そのコンテナも rm -f で回収する
run STUB_DOCKER_STALL=2 NPM_CI_COMPARE_DEADLINE=2
if expect_rc 1 docker-stall; then
  has "${out}/summary.md" "| Stalled (over 2 s, all runs) | 1 | 0 | |" "docker-stall"
  # 期限で切れた Docker のコンテナは、fandhe を測る前に回収する
  [ "$(grep -n -m 1 '^docker rm -f ' "${log}" | cut -d: -f1)" -lt "$(grep -n -m 1 '^fandhe ' "${log}" | cut -d: -f1)" ] ||
    fail "docker-stall: docker rm -f before fandhe"
  all_reclaimed docker-stall
  pass docker-stall
fi
# 期限の TERM で終わらず KILL された 137 も止まった件数（期限前の 137 は docker-oom）
run STUB_DOCKER_STUBBORN=3 NPM_CI_COMPARE_DEADLINE=2
if expect_rc 1 docker-stall-kill; then
  has "${log}" "docker term-ignored 3" "docker-stall-kill"
  has "${case_dir}/stderr" "code=stalled" "docker-stall-kill"
  jq -e '.docker.stalled == 1 and .docker.runs[0].outcomes[2] == "stalled"' "${out}/result.json" >/dev/null ||
    fail "docker-stall-kill: json"
  all_reclaimed docker-stall-kill
  pass docker-stall-kill
fi

# 4. fandhe の npm ci が非 0 / Docker の start が失敗: 表も JSON も出さずに 1
run STUB_FANDHE_EXIT=4
if expect_rc 1 fandhe-exit; then
  has "${case_dir}/stderr" "code=npm_ci_failed message=npm ci in fandhe container npm-4 exited with 1" "fandhe-exit"
  [ ! -e "${out}/summary.md" ] && [ ! -e "${out}/result.json" ] || fail "fandhe-exit: no summary"
  all_reclaimed fandhe-exit
  pass fandhe-exit
fi
run STUB_DOCKER_FAIL=5
if expect_rc 1 docker-fail; then
  has "${case_dir}/stderr" "npm ci in docker container 5 exited with 1" "docker-fail"
  [ ! -e "${out}/summary.md" ] || fail "docker-fail: no summary"
  lacks "${log}" "fandhe " "docker-fail: fandhe not started"
  [ ! -e "${work}" ] || fail "docker-fail: work-dir removed"
  pass docker-fail
fi
# 期限前の 137（OOM などの SIGKILL）は止まった件数にせず、表を出さずに 1
run STUB_DOCKER_OOM=7
if expect_rc 1 docker-oom; then
  has "${case_dir}/stderr" "code=npm_ci_failed message=npm ci in docker container 7 exited with 137" "docker-oom"
  [ ! -e "${out}/summary.md" ] && [ ! -e "${out}/result.json" ] || fail "docker-oom: no summary"
  pass docker-oom
fi

# 生きているプロセスの PSS が読めなければ採取役の失敗にし、表を出さずに 1（0 として足さない）
run STUB_DOCKER_NOPSS=4
if expect_rc 1 sampler-read; then
  has "${case_dir}/stderr" "code=sampler_read message=no Pss for live pid 304" "sampler-read"
  [ ! -e "${out}/summary.md" ] || fail "sampler-read: no summary"
  pass sampler-read
fi

# 4a. 期限の後に見えた完了は stalled（3 番の最初の state が期限 2 秒を超えて 3 秒かかる。
# 同じ巡で後に照会する 4 番以降も期限内の完了を確かめられないので stalled になる）
run STUB_FANDHE_STATE_SLOW=3 NPM_CI_COMPARE_DEADLINE=2
if expect_rc 1 fandhe-late; then
  has "${case_dir}/stderr" "code=stalled" "fandhe-late"
  [ "$(jq -r '.fandhe.runs[0].outcomes | join(",")' "${out}/result.json")" = \
    ok,ok,stalled,stalled,stalled,stalled,stalled,stalled,stalled,stalled ] || fail "fandhe-late: outcomes"
  all_reclaimed fandhe-late
  pass fandhe-late
fi

# 4b. state の失敗は表を出さずに 1（stalled にしない）
run STUB_FANDHE_STATE_FAIL=6 NPM_CI_COMPARE_DEADLINE=2
if expect_rc 1 fandhe-state-fail; then
  has "${case_dir}/stderr" "code=state_failed message=fandhe state npm-6 exited with 1" "fandhe-state-fail"
  [ ! -e "${out}/summary.md" ] || fail "fandhe-state-fail: no summary"
  all_reclaimed fandhe-state-fail
  pass fandhe-state-fail
fi

# 4c. start の失敗は全部の start を待ってから 1 で終わり、回収はその後。採取役の終わりも待つ
run STUB_FANDHE_START_FAIL=2 STUB_FANDHE_START_SLOW=10 STUB_SAMPLER_SLOW=fandhe
if expect_rc 1 fandhe-start-fail; then
  has "${case_dir}/stderr" "code=start_failed message=fandhe start npm-2 failed" "fandhe-start-fail"
  [ "$(grep -n -m 1 '^fandhe start-done npm-10' "${log}" | cut -d: -f1)" -lt \
    "$(grep -n -m 1 '^fandhe .* delete npm-' "${log}" | cut -d: -f1)" ] || fail "fandhe-start-fail: reclaim after starts"
  sampler_waited fandhe-start-fail
  all_reclaimed fandhe-start-fail
  pass fandhe-start-fail
fi

# 4d. Docker の計測中の中断は、採取役の終わりを待ってから work-dir を消し、143 のまま終わる
run STUB_DOCKER_TERM=10 STUB_SAMPLER_SLOW=docker
if expect_rc 143 docker-term; then
  sampler_waited docker-term
  [ ! -e "${work}" ] || fail "docker-term: work-dir removed"
  pass docker-term
fi

# 4d1. ジョブの一覧が終わった start -a の待ちを Running と言い続けても（trap で中断した wait の子で起きる）、
# 後始末は期限まで待たずに work-dir を消す（#5676）。BASH_ENV の jobs が dpids を常に Running と返す
cat >"${tmp}/stale-jobs" <<'EOF'
jobs() { builtin jobs "$@"; [ "$*" != -rp ] || [ -z "${dpids[*]:-}" ] || printf '%s\n' "${dpids[@]}"; }
EOF
run BASH_ENV="${tmp}/stale-jobs" STUB_DOCKER_TERM=10 NPM_CI_COMPARE_CLI_TIMEOUT=5
if expect_rc 143 docker-term-stale; then
  lacks "${case_dir}/stderr" "cleanup_failed" "docker-term-stale"
  [ ! -e "${work}" ] || fail "docker-term-stale: work-dir removed"
  pass docker-term-stale
fi

# 4d1b. 採取役の待ち（sampler_stop の wait）を中断し、ジョブの一覧が終わった採取役を Running と言い続けても、
# 後始末は期限まで待たずに work-dir を消す（#5680）。BASH_ENV の jobs が採取役を常に Running と返す
cat >"${tmp}/stale-sampler" <<'EOF'
jobs() { builtin jobs "$@"; [ "$*" != -rp ] || [ -z "${sampler_pid:-}" ] || echo "${sampler_pid}"; }
EOF
run BASH_ENV="${tmp}/stale-sampler" STUB_SAMPLER_TERM=docker NPM_CI_COMPARE_CLI_TIMEOUT=5
if expect_rc 143 sampler-term-stale; then
  lacks "${case_dir}/stderr" "cleanup_failed" "sampler-term-stale"
  [ ! -e "${work}" ] || fail "sampler-term-stale: work-dir removed"
  pass sampler-term-stale
fi

# 4d2. 中断の後始末は、docker start -a を待つサブシェルが戻ってから work-dir を消す（#5630）
run STUB_DOCKER_TERM=10 STUB_DOCKER_LATE=3
if expect_rc 143 docker-term-late; then
  has "${log}" "docker start-exit 3" "docker-term-late"
  lacks "${case_dir}/stderr" "No such file" "docker-term-late"
  [ ! -e "${work}" ] || fail "docker-term-late: work-dir removed"
  pass docker-term-late
fi

# 4d3. docker start -a がコンテナを消しても期限までに戻らなければ、work-dir を残して知らせ、143 のまま終わる（#5667）
run STUB_DOCKER_TERM=10 STUB_DOCKER_HANG=3 NPM_CI_COMPARE_CLI_TIMEOUT=5
if expect_rc 143 docker-term-hang; then
  has "${case_dir}/stderr" "code=cleanup_failed message=kept ${work}: docker start -a is still running" "docker-term-hang"
  [ -e "${work}/dpids.kept" ] || fail "docker-term-hang: work-dir kept"
  [ ! -e "${work}/docker-3.rc" ] || fail "docker-term-hang: start -a still waiting"
  pass docker-term-hang
fi
: >"${case_dir}/start-release"

# 4e. 採取役が期限までに終わらなければ、コンテナは回収し、work-dir を残して知らせる。終了コードは元の失敗のまま
run STUB_FANDHE_START_FAIL=2 STUB_SAMPLER_HANG=fandhe NPM_CI_COMPARE_CLI_TIMEOUT=5
if expect_rc 1 sampler-hang; then
  has "${case_dir}/stderr" "code=start_failed message=fandhe start npm-2 failed" "sampler-hang"
  has "${case_dir}/stderr" "code=cleanup_failed message=kept ${work}: the resource sampler is still running" "sampler-hang"
  [ -e "${work}/sampler.kept" ] || fail "sampler-hang: work-dir kept"
  [ "$(grep -c '^fandhe .* delete npm-' "${log}")" = 10 ] || fail "sampler-hang: fandhe delete x10"
  pass sampler-hang
fi
: >"${case_dir}/sampler-release"

# 5. 回収できない（delete の失敗）は 4 で、状態ルートと印を残す
run STUB_FANDHE_DELETE_FAIL=1
if expect_rc 4 keep; then
  has "${case_dir}/stderr" "code=cleanup_failed message=fandhe container npm-1 may remain" "keep"
  [ -e "${work}/fandhe-1.owned" ] && [ -e "${work}/state/npm-1.status" ] || fail "keep: state kept"
  pass keep
fi

# 7. 両方の道（単一 ID）: 表に copy と overlay の列、JSON に道・ID の写し方・共有の下位層。overlay の 10 件は
# シードの digest と --rootfs-overlay で create し、10 件とも同じ下位層。両方の道の 30 件ずつを回収する
run NPM_CI_COMPARE_ROOTFS=both NPM_CI_COMPARE_ETC_DIR="${tmp}/etc1"
if expect_rc 0 both; then
  has "${out}/summary.md" "| | Docker | fandhe (copy) | fandhe (copy) / Docker | fandhe (overlay) | fandhe (overlay) / Docker |" both
  has "${out}/summary.md" "| Memory peak (MiB) | 21.07 | 10.49 | 0.498 | 10.49 | 0.498 |" both
  has "${out}/summary.md" "| Stalled (over 300 s, all runs) | 0 | 0 | | 0 | |" both
  has "${out}/summary.md" "Rootless ID model: single." both
  has "${out}/summary.md" "| 48483813665 | 1018 | 1123 |" both
  jq -e --arg l "${work}/images/rootfs/sha256/aa/rootfs" '.rootfs_paths == ["copy", "overlay"]
    and .id_model == "single" and .overlay_lower == $l and (.fandhe_overlay.runs | length) == 3
    and [.fandhe_overlay.runs[].pss_peak_kib] == [10740, 10740, 10740]' "${out}/result.json" >/dev/null ||
    fail "both: json"
  [ "$(grep -c "^fandhe .* create --image-root ${work}/images --image sha256:0\{63\}7 --rootfs-overlay --network host --bundle ${work}/bundle-overlay-[0-9]* npmov-[0-9]*$" "${log}")" = 30 ] ||
    fail "both: overlay create x30"
  [ "$(grep -c '^fandhe .* create --network host --bundle .*/bundle-fandhe-[0-9]* npm-[0-9]*$' "${log}")" = 30 ] ||
    fail "both: copy create x30"
  [ "$(grep -c "^seed ${work}/images ${work}/rootfs.tar$" "${log}")" = 1 ] || fail "both: seed once"
  [ "$(grep -c '^fandhe .* delete npmov-' "${log}")" = 30 ] || fail "both: overlay delete x30"
  all_reclaimed both 30
  pass both
fi

# 8. overlay だけ: JSON に copy の側が無い。10 件の下位層が分かれれば表を出さずに 1 で、両側を回収する
run NPM_CI_COMPARE_ROOTFS=overlay NPM_CI_COMPARE_ETC_DIR="${tmp}/etc1"
if expect_rc 0 overlay; then
  jq -e '.rootfs_paths == ["overlay"] and has("fandhe") == false and .fandhe_overlay.stalled == 0' \
    "${out}/result.json" >/dev/null || fail "overlay: json"
  has "${out}/summary.md" "| Memory peak (MiB) | 21.07 | 10.49 | 0.498 |" overlay
  lacks "${log}" " delete npm-" overlay
  pass overlay
fi
run NPM_CI_COMPARE_ROOTFS=overlay NPM_CI_COMPARE_ETC_DIR="${tmp}/etc1" STUB_OVERLAY_SPLIT=4
if expect_rc 1 overlay-split; then
  has "${case_dir}/stderr" "code=overlay_lower message=overlay containers do not share one lower" overlay-split
  [ ! -e "${out}/summary.md" ] || fail "overlay-split: no summary"
  lacks "${log}" " start npmov-" overlay-split
  [ "$(grep -c '^fandhe .* delete npmov-' "${log}")" = 10 ] || fail "overlay-split: overlay delete x10"
  [ ! -e "${work}" ] || fail "overlay-split: work-dir removed"
  pass overlay-split
fi

# 9. overlay は範囲写像でも測る（#5716）。subuid・subgid の片方だけに行があるのは 3。道の名前の誤りは 2
run NPM_CI_COMPARE_ROOTFS=overlay
if expect_rc 0 overlay-subordinate; then
  jq -e '.id_model == "subordinate" and .rootfs_paths == ["overlay"] and (.fandhe_overlay.runs | length) == 3' \
    "${out}/result.json" >/dev/null || fail "overlay-subordinate: json"
  has "${out}/summary.md" "Rootless ID model: subordinate." overlay-subordinate
  [ "$(grep -c '^fandhe .* create .* --rootfs-overlay .* npmov-[0-9]*$' "${log}")" = 30 ] ||
    fail "overlay-subordinate: overlay create x30"
  [ "$(grep -c '^fandhe .* delete npmov-' "${log}")" = 30 ] || fail "overlay-subordinate: overlay delete x30"
  [ ! -e "${work}" ] || fail "overlay-subordinate: work-dir removed"
  pass overlay-subordinate
fi
run NPM_CI_COMPARE_ETC_DIR="${tmp}/etc-mixed"
if expect_rc 3 mixed-ids; then has "${case_dir}/stderr" "must both have or both lack" mixed-ids; pass mixed-ids; fi
run NPM_CI_COMPARE_ROOTFS=lower
if expect_rc 2 bad-path; then has "${case_dir}/stderr" "NPM_CI_COMPARE_ROOTFS must be" bad-path; pass bad-path; fi

# 6. 前提の欠如（Docker の daemon）は 3、相対の work-dir は 2
run STUB_DOCKER_INFO_RC=1
if expect_rc 3 no-docker; then has "${case_dir}/stderr" "docker daemon is not reachable" no-docker; pass no-docker; fi
# 版が欠ければ測らずに 3（#5529）
run STUB_DOCKER_NORUNC=1
if expect_rc 3 no-runc; then
  has "${case_dir}/stderr" "runc or storage driver version is missing" no-runc
  lacks "${log}" "docker create" no-runc
  pass no-runc
fi
f0="${failures}" rc=0
bash "${target}" "${cli}" relative "${tmp}/o" >/dev/null 2>&1 || rc=$?
if [ "${rc}" = 2 ]; then pass usage; else fail "usage: rc=${rc} want 2"; fi

if [ "${failures}" -ne 0 ]; then
  echo "npm_ci_compare selftest: ${failures} failure(s)" >&2
  exit 1
fi
echo "npm_ci_compare selftest: all passed"
