#!/usr/bin/env bash
# scripts/bench/fio_bind_compare.sh の自己テスト（#5056・IO-8・REPAIR-12）。
#
# 役割: 実の fio・Docker・fandhe CLI・systemd を使わず、PATH のスタブ（docker・systemd-run・systemctl・
# python3・fio・ldd）と cli-dir のスタブ CLI で次を具体値で照合する。
# - 正常時の表の値・終了コードの読み取り（inspect）
# - 異常時の回収（fandhe は kill → delete → 不存在の確認、Docker は cidfile の ID だけ）
# - 応答待ちの期限（TERM を無視する相手も KILL で打ち切る）・中断（143）
# - 回収できないときの 4 と状態の保持・前提の欠如（3）・使い方の誤り（2）
# 実測は .github/workflows/bench-fio-docker.yml（dispatch）で行う。
# 前提: Linux（timeout・setsid・run-in-user-scope.sh の run_limited）・jq・python3。引数は取らない。
# 呼び出し元は Makefile の `fio-bind-compare-selftest` と ci.yml の `bench-regression`。fail-closed。

set -euo pipefail
umask 022

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib.sh
source "${script_dir}/../lib.sh"
target="${script_dir}/fio_bind_compare.sh"
fixture="${script_dir}/../testdata/fio-bench/fio-3-ok.json"

[ "$#" -eq 0 ] || { echo "usage: fio_bind_compare_selftest.sh (no arguments)" >&2; exit 2; }
[ "$(uname -s)" = Linux ] || { err_code precondition "Linux is required"; exit 3; }
for c in jq python3 timeout setsid; do
  command -v "${c}" >/dev/null 2>&1 || { err_code precondition "${c} is required"; exit 3; }
done
real_python="$(command -v python3)"

failures=0
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
fail() { echo "FAIL: $1" >&2; failures=$((failures + 1)); }
# pass <名前>: その項目の照合で fail が無かったときだけ PASS を出す（f0 は項目の開始時の件数）
pass() { if [ "${failures}" = "${f0}" ]; then echo "PASS: $1"; fi; }

stub="${tmp}/stub" cli="${tmp}/cli" sbin="${tmp}/sbin" etc="${tmp}/etc" xdg="${tmp}/xdg"
mkdir -p "${stub}" "${cli}" "${sbin}" "${etc}" "${xdg}/systemd"
chmod 0700 "${xdg}"
"${real_python}" -c 'import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "${xdg}/systemd/private"
for f in newuidmap newgidmap; do : >"${sbin}/${f}"; chmod 4755 "${sbin}/${f}"; done
for f in subuid subgid; do echo "$(id -un):100000:65536" >"${etc}/${f}"; done
: >"${tmp}/libstub.so"

# fio の JSON（fixture の direct・size・iops だけ差し替える）を $1 へ書く
cat >"${stub}/write-fio-json" <<EOF
#!/usr/bin/env bash
jq --arg d "\$2" --argjson iops "\$3" --arg size "\$4" \\
  '.jobs[0]."job options" += {direct: \$d, size: \$size} | .jobs[0].write.iops = \$iops' \\
  "${fixture}" >"\$1"
EOF

# ホストの fio（direct=1 の先書き）: 引数を記録し、ファイルを作る
cat >"${stub}/fio" <<'EOF'
#!/usr/bin/env bash
echo "lay $*" >>"${STUB_LOG}"
[ "${STUB_LAY_FAIL:-0}" = 0 ] || exit 1
for a in "$@"; do case "${a}" in --directory=*) dir="${a#*=}" ;; --filename=*) file="${a#*=}" ;; esac; done
: >"${dir}/${file}"
EOF
cat >"${stub}/ldd" <<EOF
#!/usr/bin/env bash
printf '\tlibstub.so => %s (0x0)\n' "${tmp}/libstub.so"
EOF
cat >"${stub}/python3" <<EOF
#!/usr/bin/env bash
case "\$*" in *syscall\(444*) echo "\${STUB_LANDLOCK_ABI:-6}" ;; *) exec "${real_python}" "\$@" ;; esac
EOF
cat >"${stub}/sync" <<'EOF'
#!/usr/bin/env bash
echo sync >>"${STUB_LOG}"
EOF
cat >"${stub}/df" <<'EOF'
#!/usr/bin/env bash
[ "${STUB_DF_NOT_GNU:-0}" = 0 ] || exit 1
printf 'Avail\n%s\n' "${STUB_DF_AVAIL:-1000000000000}"
EOF
cat >"${stub}/systemctl" <<'EOF'
#!/usr/bin/env bash
case "$*" in *is-system-running*) echo running ;; *) exit 1 ;; esac
EOF
cat >"${stub}/systemd-run" <<'EOF'
#!/usr/bin/env bash
while [ "$#" -gt 0 ] && [ "$1" != -- ]; do shift; done
shift
exec "$@"
EOF
# docker: run の失敗時だけコンテナが残る（${STUB_STATE}/docker-<cid>）。ps --filter id= と rm -f がそれを見る
cat >"${stub}/docker" <<'EOF'
#!/usr/bin/env bash
echo "docker $*" >>"${STUB_LOG}"
case "$1" in
  info) exit "${STUB_DOCKER_INFO_RC:-0}" ;;
  import) cat >/dev/null; exit "${STUB_DOCKER_IMPORT_RC:-0}" ;;
  ps) [ ! -e "${STUB_STATE}/docker-${6#id=}" ] || echo "${6#id=}" ;;
  rm) [ "${STUB_DOCKER_RM_FAIL:-0}" = 0 ] || exit 1; rm -f "${STUB_STATE}/docker-$3" ;;
  run)
    cidfile="" data="" direct="" size=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --cidfile) cidfile="$2"; shift ;;
        -v) data="${2%%:*}"; shift ;;
        --direct=*) direct="${1#--direct=}" ;;
        --size=*) size="${1#--size=}" ;;
      esac
      shift
    done
    cid="$(printf '%063d%s' 0 "${direct}")"
    echo "${cid}" >"${cidfile}"
    [ "${STUB_DOCKER_RUN_FAIL:-0}" = 0 ] || { : >"${STUB_STATE}/docker-${cid}"; exit 1; }
    write-fio-json "${data}/fio.json" "${direct}" 1000 "${size}"
    # STUB_LOCK_WORK=1: 書き込み権の無いディレクトリを残し、work-dir の rm -rf を失敗させる
    [ "${STUB_LOCK_WORK:-0}" = 0 ] || { mkdir -p "${data}/locked"; : >"${data}/locked/f"; chmod 0500 "${data}/locked"; }
    ;;
esac
EOF
# fandhe CLI: 状態は <root>/<id>.status。STUB_FANDHE_HANG=term|ignore-term で最初の state だけ 30 秒止まる
cat >"${cli}/fandhe-container" <<'EOF'
#!/usr/bin/env bash
echo "fandhe $*" >>"${STUB_LOG}"
root="$2"; shift 2
case "$1" in
  create) echo "$3" >"${root}/$4.bundle"; echo created >"${root}/$4.status" ;;
  start)
    cfg="$(cat "${root}/$2.bundle")/config.json"
    data="$(jq -r '.mounts[0].source' "${cfg}")"
    direct="$(jq -r '.process.args[] | select(startswith("--direct=")) | ltrimstr("--direct=")' "${cfg}")"
    size="$(jq -r '.process.args[] | select(startswith("--size=")) | ltrimstr("--size=")' "${cfg}")"
    # 2 巡目（fandhe が先）だけ 1100 を返し、巡ごとの行と平均の行を見分ける
    iops=900
    [ "$(grep -c "start $2\$" "${STUB_LOG}")" = 1 ] || iops=1100
    write-fio-json "${data}/fio.json" "${direct}" "${iops}" "${size}"
    echo "${STUB_FANDHE_START_STATUS:-stopped}" >"${root}/$2.status"
    ;;
  state)
    [ -e "${root}/$2.status" ] || {
      echo '{"level":"error","event":"cli_error","code":"NOT_FOUND","message":"container not found"}' >&2
      exit 3
    }
    if [ -n "${STUB_FANDHE_HANG:-}" ] && [ ! -e "${STUB_STATE}/hung" ]; then
      : >"${STUB_STATE}/hung"
      [ "${STUB_FANDHE_HANG}" != ignore-term ] || trap '' TERM
      exec sleep 30
    fi
    echo "{\"ociVersion\":\"1.2.0\",\"status\":\"$(cat "${root}/$2.status")\"}"
    ;;
  kill) echo stopped >"${root}/$2.status" ;;
  delete) [ "${STUB_FANDHE_DELETE_FAIL:-0}" = 0 ] || exit 1; rm -f "${root}/$2".* ;;
  inspect) echo "{\"exitCode\":${STUB_FANDHE_EXIT:-0}}" ;;
  logs) echo "stub fio log" ;;
esac
EOF
: >"${cli}/fandhe-container-supervisor"
chmod +x "${stub}"/* "${cli}"/*

n=0
# start_case [env...]: スタブの環境で対象を新しいセッションで背景に起動する（pid はプロセスグループ ID）
start_case() {
  f0="${failures}"
  n=$((n + 1))
  case_dir="${tmp}/case${n}"
  mkdir "${case_dir}"
  work="${case_dir}/work" out="${case_dir}/out" log="${case_dir}/stub.log"
  : >"${log}"
  t0="${SECONDS}"
  env PATH="${stub}:${PATH}" XDG_RUNTIME_DIR="${xdg}" STUB_LOG="${log}" STUB_STATE="${case_dir}" \
    USER="$(id -un)" FIO_BIND_COMPARE_SBIN_DIR="${sbin}" FIO_BIND_COMPARE_ETC_DIR="${etc}" \
    FIO_BIND_COMPARE_SETTLE=0 "$@" \
    setsid bash "${target}" "${cli}" "${work}" "${out}" >"${case_dir}/stdout" 2>"${case_dir}/stderr" &
  pid=$!
}
# finish_case: 終了を待って rc と経過秒（elapsed）を残す
finish_case() { rc=0; wait "${pid}" || rc=$?; elapsed=$((SECONDS - t0)); }
run() { start_case "$@"; finish_case; }
expect_rc() {
  [ "${rc}" = "$1" ] || { fail "$2: rc=${rc} want $1"; sed 's/^/  /' "${case_dir}/stderr" >&2; return 1; }
}
# has / lacks <file> <文字列> <名前>: 照合に外れたら必ず fail を呼ぶ
has() { grep -qF -- "$2" "$1" || fail "$3: '$2' not in $(basename "$1")"; }
lacks() { ! grep -qF -- "$2" "$1" || fail "$3: unexpected '$2' in $(basename "$1")"; }
# reclaimed <名前>: running だった fio-d1 を kill → state → delete の順で回収し、work-dir が消えたこと
reclaimed() {
  has "${log}" "kill fio-d1 KILL" "$1"
  [ "$(grep -A1 'kill fio-d1 KILL' "${log}" | grep -c 'state fio-d1')" = 1 ] || fail "$1: state after kill"
  has "${log}" "delete fio-d1" "$1"
  [ ! -e "${work}" ] || fail "$1: work-dir removed"
}

# 1. 正常: 表の値（Docker 1000・fandhe は 1 巡目 900 / 2 巡目 1100）・順番の入れ替え・size・後始末（rmi・work の削除・rm -f と kill なし）
run
if expect_rc 0 ok; then
  for d in 1 0; do
    for row in "| 1 (docker) | 1000 | 900 | 0.9 | 1 |" "| 2 (fandhe) | 1000 | 1100 | 1.1 | 1 |" "| mean | 1000 | 1000 | 1 | 1 |"; do
      has "${out}/summary.md" "| ${d} ${row}" "ok: summary row"
    done
  done
  # 測る順（1 巡目は Docker、2 巡目は fandhe が先）・毎回の直前の sync・direct ごとの size（#6032）・
  # direct=1 だけ sync の前に同じ size で全体を書く（#6036）
  order="$(grep -oE '^lay|^sync|^docker run|start fio-d[01]|--direct=[01]|--size=[0-9a-z]+' "${log}" | tr '\n' ' ')"
  D1="lay --direct=1 --size=256m sync docker run --direct=1 --size=256m " D0="sync docker run --direct=0 --size=2g "
  F1="lay --direct=1 --size=256m sync start fio-d1 " F0="sync start fio-d0 "
  want="${D1}${F1}${D0}${F0}${F1}${D1}${F0}${D0}"
  [ "${order}" = "${want}" ] || fail "ok: order: ${order}"
  [ "$(jq -r .params.size "${out}/fandhe-d0-r2.json")" = 2g ] || fail "ok: fandhe size"
  # 書く先は、測る側がそのまま上書きするファイル
  for who in docker fandhe; do
    has "${log}" "--directory=${work}/${who}-d1 --filename=fandhe-fio-randwrite-4k.dat --rw=write" "ok: lay ${who}"
  done
  has "${out}/summary.md" "Reference values on a CI virtual machine." "ok: reference-value note"
  [ "$(grep -c '^docker run .*--cidfile' "${log}")" = 4 ] || fail "ok: docker run with --cidfile x4"
  has "${log}" "docker rmi fandhe-fio-bench:" "ok: image removed"
  lacks "${log}" "docker rm " "ok: no docker rm on success"
  for d in 1 0; do has "${log}" "delete fio-d${d}" "ok: fandhe delete"; done
  lacks "${log}" "kill fio-d" "ok: no kill on success"
  [ ! -e "${work}" ] || fail "ok: work-dir removed"
  for f in {docker,fandhe,ratio,raw-docker,raw-fandhe}-d{1,0}-r{1,2}; do
    [ -s "${out}/${f}.json" ] || fail "ok: ${f}.json"
  done
  pass "ok"
fi

# 2. fandhe の fio が非 0: inspect の exitCode で失敗し、delete と不存在の確認で回収する
run STUB_FANDHE_EXIT=1
if expect_rc 1 fandhe-exit; then
  has "${case_dir}/stderr" "code=fio_failed" "fandhe-exit"
  has "${log}" "logs fio-d1" "fandhe-exit"
  [ "$(grep -A1 'delete fio-d1' "${log}" | grep -c 'state fio-d1')" = 1 ] || fail "fandhe-exit: state after delete"
  has "${log}" "docker rmi fandhe-fio-bench:" "fandhe-exit"
  [ ! -e "${work}" ] || fail "fandhe-exit: work-dir removed"
  pass "fandhe-exit"
fi

# 3. Docker の fio が失敗: cidfile の ID だけを消し、固定名・他のコンテナには触れない
cid1="$(printf '%063d1' 0)"
run STUB_DOCKER_RUN_FAIL=1
if expect_rc 1 docker-fail; then
  has "${case_dir}/stderr" "code=fio_failed" "docker-fail"
  [ "$(grep '^docker rm ' "${log}")" = "docker rm -f ${cid1}" ] || fail "docker-fail: rm only ${cid1}"
  [ ! -e "${case_dir}/docker-${cid1}" ] || fail "docker-fail: container removed"
  has "${log}" "docker rmi fandhe-fio-bench:" "docker-fail"
  lacks "${log}" "fandhe " "docker-fail: fandhe not started"
  pass "docker-fail"
fi

# 3b. 先書きの失敗は 1。測らずに終わる
run STUB_LAY_FAIL=1
if expect_rc 1 lay-fail; then
  has "${case_dir}/stderr" "code=fio_failed message=laying out the data file failed" "lay-fail"
  lacks "${log}" "docker run" "lay-fail"
  [ ! -e "${work}" ] || fail "lay-fail: work-dir removed"
  pass "lay-fail"
fi

# 4. 応答待ちが TERM を無視しても期限 1 秒 + KILL の猶予 5 秒で打ち切り、running のコンテナを回収する
run STUB_FANDHE_HANG=ignore-term STUB_FANDHE_START_STATUS=running FIO_BIND_COMPARE_CLI_TIMEOUT=1
if expect_rc 1 hang; then
  has "${case_dir}/stderr" "code=fio_failed" "hang"
  { [ "${elapsed}" -ge 6 ] && [ "${elapsed}" -le 20 ]; } || fail "hang: elapsed=${elapsed}s want 6..20"
  reclaimed hang
  pass "hang"
fi

# 5. 中断（プロセスグループへ TERM）: 143 で終わり、running のコンテナを回収する。止まりの 30 秒は待たない
start_case STUB_FANDHE_HANG=term STUB_FANDHE_START_STATUS=running
k=0
while [ ! -e "${case_dir}/hung" ] && [ "${k}" -lt 200 ]; do k=$((k + 1)); sleep 0.1; done
[ -e "${case_dir}/hung" ] || fail "interrupt: hang not reached"
t0="${SECONDS}"
kill -TERM -- "-${pid}" 2>/dev/null || true
finish_case
if expect_rc 143 interrupt; then
  [ "${elapsed}" -le 15 ] || fail "interrupt: elapsed=${elapsed}s want <=15"
  reclaimed interrupt
  pass "interrupt"
fi

# 6. 回収できない（delete・rm -f の失敗）: 4 で終わり、状態ルート・印・cidfile を残す
run STUB_FANDHE_EXIT=1 STUB_FANDHE_DELETE_FAIL=1
if expect_rc 4 fandhe-keep; then
  has "${case_dir}/stderr" "code=cleanup_failed message=fandhe container fio-d1 may remain" "fandhe-keep"
  { [ -e "${work}/fandhe-d1.owned" ] && [ -e "${work}/state/fio-d1.status" ]; } || fail "fandhe-keep: state kept"
  pass "fandhe-keep"
fi
run STUB_DOCKER_RUN_FAIL=1 STUB_DOCKER_RM_FAIL=1
if expect_rc 4 docker-keep; then
  has "${case_dir}/stderr" "code=cleanup_failed message=docker container ${cid1} may remain" "docker-keep"
  [ "$(cat "${work}/docker-d1.cid" 2>/dev/null)" = "${cid1}" ] || fail "docker-keep: cidfile kept"
  pass "docker-keep"
fi

# 6b. work-dir の rm -rf の失敗は 4。import の失敗は計測の失敗（1）で、rmi も後始末の失敗も出さない
run STUB_LOCK_WORK=1
chmod -R u+w "${work}" 2>/dev/null || true
if expect_rc 4 rm-fail; then
  has "${case_dir}/stderr" "code=cleanup_failed message=${work} may remain" "rm-fail"
  pass "rm-fail"
fi
run STUB_DOCKER_IMPORT_RC=1
if expect_rc 1 import-fail; then
  has "${case_dir}/stderr" "code=fio_failed message=docker import failed" "import-fail"
  lacks "${case_dir}/stderr" "cleanup_failed" "import-fail"
  lacks "${log}" "docker rmi" "import-fail"
  pass "import-fail"
fi

# 7. 前提の欠如は 3（Docker の daemon・Landlock ABI・GNU の df・numfmt）
run STUB_DOCKER_INFO_RC=1
if expect_rc 3 no-docker; then has "${case_dir}/stderr" "code=precondition" "no-docker"; pass "no-docker"; fi
run STUB_LANDLOCK_ABI=5
if expect_rc 3 landlock; then has "${case_dir}/stderr" "Landlock ABI >= 6 (got 5)" "landlock"; pass "landlock"; fi
run STUB_DF_NOT_GNU=1
if expect_rc 3 no-gnu-df; then has "${case_dir}/stderr" "code=precondition message=GNU df (--output) is required" "no-gnu-df"; pass "no-gnu-df"; fi
# numfmt だけを除いた PATH。同じ名前は先のディレクトリを残す（後の ln の失敗は無視する）
mkdir "${tmp}/no-numfmt"
IFS=: read -r -a path_dirs <<<"${PATH}"
for d in "${path_dirs[@]}"; do
  find -H "${d}" -maxdepth 1 ! -type d ! -name numfmt -exec ln -s -t "${tmp}/no-numfmt" {} + 2>/dev/null || true
done
run PATH="${stub}:${tmp}/no-numfmt"
if expect_rc 3 no-numfmt; then has "${case_dir}/stderr" "code=precondition message=numfmt is required" "no-numfmt"; pass "no-numfmt"; fi

# 7b. 空き容量: 要る量（256 MiB x 4 + 2 GiB x 4 + 512 MiB）ちょうどなら測り、1 バイト足りなければ何も作らず 3
need=10200547328
run STUB_DF_AVAIL="${need}"
if expect_rc 0 disk-enough; then pass "disk-enough"; fi
run STUB_DF_AVAIL=$((need - 1))
if expect_rc 3 disk-short; then
  has "${case_dir}/stderr" "code=precondition message=need ${need} bytes free" "disk-short"
  lacks "${log}" "docker import" "disk-short"
  [ ! -e "${work}" ] || fail "disk-short: work-dir not created"
  pass "disk-short"
fi

# 8. 使い方の誤り（FIO_BIND_COMPARE_SETTLE の範囲外・相対の work-dir）は 2
for v in 61 -1 x; do
  run FIO_BIND_COMPARE_SETTLE="${v}"
  if expect_rc 2 "settle=${v}"; then
    has "${case_dir}/stderr" "FIO_BIND_COMPARE_SETTLE must be 0..60" "settle=${v}"
    pass "settle=${v}"
  fi
done
f0="${failures}" rc=0
bash "${target}" "${cli}" relative "${tmp}/o" >/dev/null 2>&1 || rc=$?
if [ "${rc}" = 2 ]; then pass "usage"; else fail "usage: rc=${rc} want 2"; fi

if [ "${failures}" -ne 0 ]; then
  echo "fio_bind_compare selftest: ${failures} failure(s)" >&2
  exit 1
fi
echo "fio_bind_compare selftest: all passed"
