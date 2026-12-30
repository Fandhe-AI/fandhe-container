#!/usr/bin/env bash
# scripts/bench/startup_vs_docker_kiri.sh・memory_vs_docker_kiri.sh・startup_breakdown.sh・kiri_fixed.sh の自己テスト（#5985・REPAIR-12）。
# 実の Docker・Kiri・systemd・cc・CLI を使わず、PATH のスタブで次を照合する。
# - Kiri: 正常時の呼び出しの順・ハッシュの不一致で dpkg を呼ばない・起動しなければログを出して 1・版の不一致で 1
# - 比較: 4 側の件数・巡の順・表。途中の失敗・終了コードの違い・片付け残しで表も値も出さずに 1
# - メモリ: 偽の /proc で 4 側の合計と内訳。個数の不足・集合の外のコンテナ・読めない PSS で表も値も出さずに 1
# - 内訳: 作ったトレースで段・割合・fsync・眠りの値。取りこぼし・印の不足・余分なプロセスで値を出さずに 1。
#   途中の失敗では残ったコンテナを消し、消せなければ状態ルートを残す
# 前提: Linux（bash 5・timeout・jq・tar・python3）・非 root でも root でもよい。呼び出し元は Makefile と ci.yml の `bench-regression`
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib.sh
source "${script_dir}/../lib.sh"
[ "$#" -eq 0 ] || { echo "usage: startup_vs_docker_kiri_selftest.sh (no arguments)" >&2; exit 2; }
for c in timeout jq python3; do command -v "${c}" >/dev/null 2>&1 || { err_code precondition "${c} is required"; exit 3; }; done

failures=0
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
fail() { echo "FAIL: $1" >&2; failures=$((failures + 1)); }

SHA=f0fa753df65a348c59eee21121c4ca5844a915e56b1891a2a877fe8efb84bcbb
stub="${tmp}/stub" cli="${tmp}/cli"
mkdir -p "${stub}" "${cli}/examples"
mk() { printf '#!/usr/bin/env bash\n%s\n' "$2" >"$1"; chmod +x "$1"; }
# shellcheck disable=SC2016 # スタブの本文はスタブの中で展開する
{
  mk "${stub}/id" 'echo "${STUB_UID:-1000}"'
  mk "${stub}/curl" 'echo "curl $6" >>"${SELFTEST_LOG}"; echo deb >"$8"'
  mk "${stub}/sha256sum" 'echo "${STUB_SHA}  $1"'
  mk "${stub}/dpkg" 'echo "dpkg $1" >>"${SELFTEST_LOG}"'
  mk "${stub}/journalctl" 'echo "kiri-journal"'
  mk "${stub}/systemctl" 'echo "systemctl $*" >>"${SELFTEST_LOG}"; [ "$1" != --user ]'
  mk "${stub}/systemd-run" 'while [ "$1" != -- ]; do shift; done; shift; STUB_SCOPE=1 exec "$@"'
  mk "${stub}/cc" 'cat >/dev/null; while [ "$1" != -o ]; do shift; done; printf 12345 >"$2"'
  mk "${stub}/stat" 'echo tmpfs'
  mk "${stub}/sudo" '[ "$1" = -n ] && shift; exec "$@"'
  # proc <pid> <ppid> <comm> <cgroup> <Pss（KiB）> <argv...>: 偽の /proc に 1 件足す
  mk "${stub}/proc" 'd="${MEMORY_VS_PROC_DIR}/$1"; mkdir -p "${d}"
echo "$1 ($3) S $2 0" >"${d}/stat"; echo "0::$4" >"${d}/cgroup"
if [ "$5" = none ]; then : >"${d}/smaps_rollup"; else echo "Pss: $5 kB" >"${d}/smaps_rollup"; fi
printf "%s\\0" "${@:6}" >"${d}/cmdline"'
  mk "${stub}/docker" 'kind=docker
if [ "$1" = -H ]; then case "$2" in */kiri/*) kind=kiri ;; esac; shift 2; fi
case "$1" in
  version) [ "${kind}" != kiri ] || [ -z "${STUB_KIRI_DOWN:-}" ] || exit 1
    printf "{\"Components\":[{\"Name\":\"Engine\",\"Version\":\"29.10.2\"},{\"Name\":\"containerd\",\"Version\":\"v2\"},"
    printf "{\"Name\":\"runc\",\"Version\":\"1.5\"},{\"Name\":\"Kiri\",\"Version\":\"%s\"}]}\n" "${STUB_KIRI_VERSION:-0.3.4}" ;;
  info) echo overlayfs ;;
  import) echo "import ${kind}" >>"${SELFTEST_LOG}" ;;
  run) echo "${kind} ${*:2}" >>"${SELFTEST_LOG}"
    [ "$4" != "${STUB_FAIL:-}" ] || exit 125
    if [ "$2" = -d ]; then
      n="${4##*-}"
      [ "$4" != "${STUB_MISSING:-}" ] || exit 0
      if [ "${kind}" = kiri ]; then proc "30${n}" 1 exit42 "${STUB_KIRI_CGROUP:-/system.slice/kiri.service/c${n}}" 10 /exit42 wait
      else proc "10${n}" 1 containerd-shim /x 100 shim; proc "20${n}" "10${n}" exit42 /x "${STUB_PSS:-10}" /exit42 wait; fi
      exit 0
    fi
    exit 42 ;;
  rm) echo "${kind} rm ${*:3}" >>"${SELFTEST_LOG}"; rm -r "${MEMORY_VS_PROC_DIR}"/[123]0[0-9] ;;
  ps) [ "${kind}" = "${STUB_LEFT:-}" ] || exit 0
    if [ -n "${STUB_LATE:-}" ]; then # 1 回目の一覧の後に現れ、rm で消える
      [ -e "${SELFTEST_LOG}.ps" ] || { : >"${SELFTEST_LOG}.ps"; exit 0; }
      ! grep -q "rm 0123456789ab" "${SELFTEST_LOG}" || exit 0
    fi
    echo 0123456789ab ;;
esac'
  mk "${cli}/fandhe-container" 'root="$2"; shift 2; id="${!#}"
case "$1" in
  create) case "$*" in *--rootfs-overlay*) k=overlay ;; *) k=copy; [ -e "$5/rootfs/exit42" ] || exit 1 ;; esac
    mkdir -p "${root}/${id}"; echo "${k} create ${id}" >>"${SELFTEST_LOG}" ;;
  inspect) f="${SELFTEST_LOG}.${id}"
    if [ -e "${f}" ]; then printf "{\"id\":\"%s\",\"status\":\"stopped\",\"exitCode\":%s}\n" "${id}" "${STUB_CODE:-42}"
    else : >"${f}"; echo "{\"id\":\"${id}\",\"status\":\"running\",\"exitCode\":null}"; fi ;;
  start) case "${id}" in "${STUB_TERM:-}")
      until [ -s "${MEMORY_VS_PROC_DIR}/401/cmdline" ]; do sleep 0.05; done; kill -TERM "$(cat "${SELFTEST_LOG}.pid")" ;; memory-*) n="${id##*-}"
      proc "40${n}" 1 fandhe-containe /u 50 /w/bin/fandhe-container-supervisor start --root "${root}" "${id}"; proc "50${n}" "40${n}" exit42 /u 10 /exit42 wait ;;
    esac ;;
  kill) echo "kill $2 $3" >>"${SELFTEST_LOG}"; [ -n "${STUB_KILL_IGNORED:-}" ] || rm -r "${MEMORY_VS_PROC_DIR}"/[45]0"${2##*-}" ;;
  *) echo "$1 ${id}" >>"${SELFTEST_LOG}"
    [ -z "${STUB_TRACE:-}" ] || cp "${STUB_TRACE}" "${STARTUP_BREAKDOWN_TRACEFS}/instances/fandhe-startup/trace"
    [ "${id}" != "${STUB_BUSY:-}" ] || [ "$(grep -c "^delete ${id}$" "${SELFTEST_LOG}")" -gt "${STUB_BUSY_TIMES}" ] || exit 1
    [ -n "${STUB_SCOPE:-}" ] || exit 1 # 実物は委譲スコープの外の delete を拒む
    rm -r "${root:?}/${id}" ;;
esac'
  mk "${cli}/fandhe-container-supervisor" 'exit 1'
  mk "${cli}/examples/seed_rootfs_image" '[ -f "$2" ] && printf "sha256:%064d\n" 1'
}

# invoke <ケース> <コマンド...>: 終了コードを rc に入れる。STUB_* は呼び出し側の環境で渡す
invoke() {
  dir="${tmp}/$1" rc=0
  shift
  mkdir -p "${dir}"
  : >"${dir}/calls"
  STUB_SHA="${STUB_SHA:-${SHA}}" SELFTEST_LOG="${dir}/calls" KIRI_FIXED_ETC_DIR="${dir}/etc" KIRI_FIXED_POLL=0 \
    STARTUP_VS_WARMUP="${WARMUP:-1}" STARTUP_VS_RUNS="${RUNS:-2}" PATH="${stub}:${PATH}" "$@" >"${dir}/out" 2>"${dir}/err" || rc=$?
}
kiri() { local n="$1"; shift; invoke "${n}" "${script_dir}/kiri_fixed.sh" "$@"; }
compare() { invoke "$1" "${script_dir}/startup_vs_docker_kiri.sh" "${cli}" "${tmp}/$1/work" "${tmp}/$1/res"; }
# expect <ケース> <終了コード> <stdout・stderr のどちらかに含む文字列（空なら見ない）>
expect() {
  if [ "${rc}" = "$2" ] && { [ -z "$3" ] || grep -qF -- "$3" "${dir}/out" "${dir}/err"; }; then echo "PASS: $1"
  else fail "$1: rc ${rc}, want $2 and '$3': $(cat "${dir}/out" "${dir}/err")"; fi
}
same() { [ "$2" = "$3" ] || fail "$1: got '$2', want '$3'"; }

STUB_UID=0 kiri install install
expect install 0 ""
same install "$(cat "${dir}/calls")" "curl https://github.com/libracoder/kiri/releases/download/v0.3.4/kiri-lite_0.3.4_amd64.deb
dpkg -i
systemctl daemon-reload
systemctl restart kiri"
same install "$(cat "${dir}/etc/systemd/system/kiri.service.d/bench.conf")" "[Service]
Environment=KIRI_SOCKET_GROUP=docker"
STUB_UID=0 STUB_SHA=0000 kiri sha install
expect sha 1 "error: code=install message=unexpected sha256: 0000"
! grep -q '^dpkg\|^systemctl' "${dir}/calls" || fail "sha: the rejected package was installed"
STUB_UID=0 STUB_KIRI_DOWN=1 kiri down install
expect down 1 "error: code=install message=kiri did not become ready"
grep -q kiri-journal "${dir}/err" || fail "down: the journal is not shown"
kiri not-root install
expect not-root 3 "error: code=precondition message=must run as root"
kiri versions versions
expect versions 0 '{"kiri":"0.3.4","storage_driver":"overlayfs"}'
STUB_KIRI_VERSION=0.3.5 kiri other-version versions
expect other-version 1 "running engine is not kiri 0.3.4"

compare ok
expect ok 0 "| | Docker | Kiri | fandhe (copy) | fandhe (overlay) |"
same ok "$(jq -c '[.docker, .kiri, .fandhe_copy, .fandhe_overlay | .samples_ms | length] + [.rootfs_file_bytes]' "${dir}/res/result.json")" "[2,2,2,2,5]"
same ok "$(jq '[.docker, .kiri, .fandhe_copy, .fandhe_overlay
  | .min_ms > 0 and .min_ms <= .median_ms and .median_ms <= .max_ms and .median_ms == (.samples_ms | add / 2)] | all' "${dir}/res/result.json")" true
# 先頭が巡ごとに 1 つずれる
same ok "$(awk '$1 ~ /^(docker|kiri|copy|overlay)$/ { printf "%s ", $1 }' "${dir}/calls")" \
  "docker kiri copy overlay kiri copy overlay docker copy overlay docker kiri "
grep -qxF "kiri --rm --name startup-kiri-1 --pull never --network none fandhe-startup-bench:local /exit42" "${dir}/calls" ||
  fail "ok: unexpected kiri run arguments"
same ok "$(grep -c '^delete ' "${dir}/calls")" 6
same ok "$(find "${dir}/work" -maxdepth 1 -name 'bundle-*' | wc -l | tr -d ' ')" 0

# 先頭ゼロの回数は 10 進で数える
WARMUP=00 RUNS=08 compare zero
expect zero 0 "8 runs per column"
same zero "$(jq -c '[.warmup, .runs, (.docker, .kiri, .fandhe_copy, .fandhe_overlay | .samples_ms | length)]' "${dir}/res/result.json")" "[0,8,8,8,8,8]"

no_result() { [ ! -e "${dir}/res/result.json" ] && [ ! -e "${dir}/res/summary.md" ] || fail "$1: a result was written"; }

# memory <ケース>: compare ok の <work-dir> の写しで測る。常駐は dockerd・containerd・kiri と、数えない 1 件
memory() {
  mkdir -p "${tmp}/$1"
  cp -a "${tmp}/ok/work" "${tmp}/$1/work"
  export MEMORY_VS_PROC_DIR="${tmp}/$1/proc"
  "${stub}/proc" 1 0 systemd / 9999 init
  "${stub}/proc" 2 1 dockerd /system.slice/docker.service 1000 dockerd
  "${stub}/proc" 3 1 containerd /system.slice/containerd.service 500 containerd
  "${stub}/proc" 4 1 kiri /system.slice/kiri.service 300 kiri
  # shellcheck disable=SC2016 # 計測の pid を残して exec する（STUB_TERM の送り先）
  MEMORY_VS_COUNT=2 MEMORY_VS_TRIALS=2 MEMORY_VS_SETTLE=0 MEMORY_VS_LIMIT="${LIMIT:-1}" MEMORY_VS_CLEANUP="${CLEANUP:-1}" \
    invoke "$1" bash -c 'echo "$$" >"${SELFTEST_LOG}.pid"; exec "$@"' _ "${script_dir}/memory_vs_docker_kiri.sh" "${tmp}/$1/work" "${tmp}/$1/res"
}
no_memory() {
  expect "$1" 1 "error: code=run_failed message=measurement failed"
  grep -qF -- "$2" "${dir}/res/memory.log" || fail "$1: '$2' is not in the log: $(cat "${dir}/res/memory.log")"
  [ ! -e "${dir}/res/memory.json" ] && [ ! -e "${dir}/res/memory.md" ] || fail "$1: a result was written"
}
memory mem-ok
expect mem-ok 0 "## 2 idle containers: memory (PSS) of Docker, Kiri and fandhe"
# 合計・ランタイム・コンテナ・プロセス数
same mem-ok "$(jq -c '[.docker, .kiri, .fandhe_copy, .fandhe_overlay
  | [.median_kib, .runtime_median_kib, .containers_median_kib, .processes_median, (.trials | length)]]' "${dir}/res/memory.json")" \
  "[[1720,1700,20,6,2],[320,300,20,3,2],[120,100,20,4,2],[120,100,20,4,2]]"
same mem-ok "$(grep -c '^delete memory-' "${dir}/calls") $(grep -c '^kill memory-.* KILL$' "${dir}/calls") $(grep -c ' rm memory-' "${dir}/calls")" "8 8 4"
CLEANUP=6 STUB_LATE=1 STUB_LEFT=kiri STUB_FAIL=memory-kiri-1-2 memory mem-fail
no_memory mem-fail "kiri run failed"
same mem-fail "$(grep ' rm [0-9]' "${dir}/calls")" "kiri rm 0123456789ab" # 一覧の後に現れたコンテナも消す
STUB_MISSING=memory-docker-2-1 memory mem-missing
no_memory mem-missing "docker: 1 waiting, 1 counted, want 2"
STUB_KIRI_CGROUP=/system.slice/other.service memory mem-outside
no_memory mem-outside "kiri: 2 waiting, 0 counted, want 2"
STUB_PSS=none memory mem-unreadable
no_memory mem-unreadable "no Pss for live pid 20"
STUB_BUSY=memory-copy-1-2 STUB_BUSY_TIMES=2 memory mem-busy
expect mem-busy 0 "## 2 idle containers"
same mem-busy "$(grep -c 'attempt . of 3' "${dir}/res/memory.log")" 2
STUB_BUSY=memory-copy-1-2 STUB_BUSY_TIMES=3 memory mem-stuck
no_memory mem-stuck "fandhe delete memory-copy-1-2 failed"
# 中断: 計測を止めてから、動いている fandhe のコンテナを止める。sampler の上限（30 秒）は待たない。
# 期限は整数の秒で比べるので、1 秒だと KILL の間に秒が変わるだけで切れる。5 秒までなら、無い状態を見続ける時間（期限 / 6）は 0 秒のまま
CLEANUP=5 LIMIT=30 STUB_TERM=memory-copy-1-2 memory mem-term
expect mem-term 143 ""
same mem-term "$(grep '^kill' "${dir}/calls") $(cat "${MEMORY_VS_PROC_DIR}"/40*/cmdline 2>/dev/null)" "kill memory-copy-1-1 KILL
kill memory-copy-1-2 KILL "
! grep -q cleanup_failed "${dir}/err" || fail "mem-term: the cleanup reported leftovers"
STUB_KILL_IGNORED=1 STUB_LEFT=docker memory mem-left
no_memory mem-left "kiri: 4 waiting, 2 counted, want 2"
grep -q 'code=cleanup_failed message=fandhe processes' "${dir}/err" || fail "mem-left: fandhe leftovers are not reported"
grep -q 'code=cleanup_failed message=containers labelled .* /var/run/docker.sock' "${dir}/err" || fail "mem-left: docker leftovers are not reported"
invoke mem-order "${script_dir}/memory_vs_docker_kiri.sh" "${tmp}/none" "${tmp}/mem-order/res"
expect mem-order 3 "run startup_vs_docker_kiri.sh first"

# breakdown <ケース> [<トレースから除く行の正規表現> [<足す行>]]: compare ok の結果の続きで測り、トレースは下で作ったものを返す
# 段の長さは順に 1..11 ms（計 66 ms）。create に重なる fsync 2 件（計 1.5 ms）と fsync に一部重なる眠り、start の CLI に
# 報告まで続く眠り（数えない）、delete に閉じないまま終わる眠りを置く。copy の 2 巡目は delete をやり直す。
# 1 巡目は捨てる巡で、段の長さを 9 倍にする
breakdown() {
  mkdir -p "${tmp}/$1/fs/instances" "${tmp}/$1/res"
  cp -a "${tmp}/ok/work" "${tmp}/$1/work"
  cp "${tmp}/ok/res/result.json" "${tmp}/$1/res/"
  python3 - "${tmp}/$1/work/bin/fandhe-container" >"${tmp}/$1/full" <<'PY'
import sys
cli, t, pid, out = sys.argv[1], 1000.0, 100, []
def ev(at, p, text): out.append((at, f"  a b-{p} [000] ..... {at / 1000:.6f}: {text}"))
def fork(at, parent):
    global pid
    pid += 1
    ev(at, parent, f"sched_process_fork: comm=a b pid={parent} child_comm=a b child_pid={pid}")
    return pid
def ex(at, p, name): ev(at, p, f"sched_process_exec: filename={name} pid={p} old_pid={p}")
def end(at, p): ev(at, p, f"sched_process_exit: comm=a b pid={p} prio=120 group_dead=true")
def run(at, name):
    p = fork(at, 100)
    ex(at + .01, p, name)
    return p
sides = ["copy", "overlay", "copy_tmpfs", "overlay_tmpfs"]
for number in range(3):
    for side in sides:
        k, m = 9 if number == 0 else 1, [t]
        for i in range(1, 12): m.append(m[-1] + i * k)
        for i in range(3 if side.startswith("copy") else 2): run(t + i * .1, "/usr/bin/" + ("cp" if i else "mkdir"))
        create = run(m[1], cli)
        thread = fork(m[1] + .02, create)
        for p, a, b, call in (create, .1, 1.1, "fsync(fd: 3)"), (thread, .6, 1.6, "fdatasync(fd: 4)"), (create, 1.2, 1.9, "clock_nanosleep(x: 1)"):
            ev(m[1] + a, p, "sys_" + call)
            ev(m[1] + b, p, "sys_" + call.split("(")[0] + " -> 0x0")
        start = run(m[2], cli)
        sup = fork(m[2] + .1, start)
        ex(m[3], sup, "/usr/bin/systemd-run")
        ev(m[3] + .1, start, "sys_clock_nanosleep(x: 1)")
        ex(m[4], sup, cli + "-supervisor")
        mid = fork(m[5], sup)
        ev(m[6], mid, "sys_unshare(unshare_flags: 0x1)")
        ex(m[7], fork(m[6] + .1, mid), "/dev/fd/6")
        ev(m[8] - .1, start, "sys_clock_nanosleep -> 0x0")
        run(m[8], cli), run(m[8] + 1, cli)
        delete = run(m[9], cli)
        ev(m[9] + 1, delete, "sys_clock_nanosleep(x: 1)")
        end(m[9] + 4, delete)
        if (number, side) == (1, "copy"): run(m[9] + 5, "/usr/bin/sleep"), run(m[9] + 6, cli)
        end(m[11], run(m[10], "/usr/bin/rm"))
        t = m[11] + 1
    sides = sides[1:] + sides[:1]
print(f"# entries-in-buffer/entries-written: {len(out)}/{len(out)}   #P:4")
print("\n".join(text for _, text in sorted(out)))
PY
  { grep -vE -- "${2:-^$}" "${tmp}/$1/full"; [ -z "${3:-}" ] || echo "$3"; } >"${tmp}/$1/trace"
  STUB_TRACE="${tmp}/$1/trace" STARTUP_BREAKDOWN_TRACEFS="${tmp}/$1/fs" STARTUP_BREAKDOWN_CLEANUP="${CLEANUP:-10}" XDG_RUNTIME_DIR="${tmp}/$1" \
    invoke "$1" "${script_dir}/startup_breakdown.sh" "${tmp}/$1/work" "${tmp}/$1/res"
}
no_breakdown() {
  expect "$1" 1 "$2"
  [ ! -e "${dir}/res/breakdown.json" ] && [ ! -e "${dir}/res/breakdown.md" ] || fail "$1: a result was written"
}
STUB_BUSY=breakdown-copy-2 STUB_BUSY_TIMES=1 breakdown stages
expect stages 0 "| \`create\` | 2.0 (3%) | 2.0 (3%) | 2.0 (3%) | 2.0 (3%) |"
# + 0: jq の版によらず 2.0 を 2 と書かせる
same stages "$(jq -c '[.runs, .delete_retries, (.sides | length)], ([.sides[] | [.[] | .median_ms + 0]] | unique[])' "${dir}/res/breakdown.json")" \
  "[2,1,4]
[66,1,2,3,4,5,6,7,8,9,10,11]"
same stages "$(jq -c '[.sides[] | [.total, .create, .report, .delete | .fsync_median_ms, .fsync_calls_median, .sleep_median_ms | . + 0]] | unique' \
  "${dir}/res/breakdown.json")" "[[1.5,2,3.3,1.5,2,0.3,0,0,0,0,0,3]]"
same stages "$(cat "${dir}/fs/instances/fandhe-startup/trace_clock") $(find "${dir}" -name 'fandhe-breakdown.*' | wc -l | tr -d ' ')" "mono 0"
breakdown lost '^# entries' '# entries-in-buffer/entries-written: 10/11   #P:4'
no_breakdown lost "events were lost: ('10', '11')"
breakdown no-scope 'filename=/usr/bin/systemd-run '
no_breakdown no-scope "0 candidates for systemd-run, want 1"
breakdown extra '^$' '  x-100 [000] ..... 9.000000: sched_process_fork: comm=x pid=100 child_comm=x child_pid=9999'
no_breakdown extra "1 commands after the last run"
STUB_CODE=0 breakdown code
no_breakdown code "measurement failed (see breakdown.log)"
# 片付け: 残った記録は消えるまで delete をやり直す。期限までに消えなければ、状態ルートを残して場所を出す
STUB_BUSY=breakdown-copy_tmpfs-1 STUB_BUSY_TIMES=4 breakdown stuck
no_breakdown stuck "measurement failed (see breakdown.log)"
same stuck "$(grep -c '^delete breakdown-copy_tmpfs-1$' "${dir}/calls") $(grep -c '^kill breakdown-copy_tmpfs-1 KILL$' "${dir}/calls")" "5 2"
same stuck "$(find "${dir}" -name 'fandhe-breakdown.*' | wc -l | tr -d ' ')" 0
CLEANUP=1 STUB_BUSY=breakdown-copy_tmpfs-1 STUB_BUSY_TIMES=999 breakdown kept
no_breakdown kept "error: code=cleanup_failed message=containers may remain; their state is kept in ${dir}/work/state and ${dir}/fandhe-breakdown."
expect kept 1 "error: breakdown-copy_tmpfs-1 remains in ${dir}/fandhe-breakdown."
same kept "$(find "${dir}"/fandhe-breakdown.* -mindepth 1 -printf '%f\n')" breakdown-copy_tmpfs-1

STUB_BUSY=startup-copy-1 STUB_BUSY_TIMES=1 compare busy
expect busy 0 "attempt 1 of 3"
STUB_FAIL=startup-kiri-3 compare engine-fail
expect engine-fail 1 "kiri run startup-kiri-3 exited with 125, want 42"
no_result engine-fail
STUB_CODE=0 compare exit-code
expect exit-code 1 "fandhe startup-copy-1 did not exit with 42"
no_result exit-code
STUB_LEFT=docker compare left
expect left 1 "docker left containers after startup-docker-1"
no_result left
STUB_UID=0 compare root
expect root 3 "error: code=precondition message=must run as non-root"

[ "${failures}" = 0 ] || { echo "startup_vs_docker_kiri_selftest: ${failures} failure(s)" >&2; exit 1; }
echo "startup_vs_docker_kiri_selftest: all passed"
