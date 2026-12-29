#!/usr/bin/env bash
# scripts/bench/concurrent_50_memory.sh の自己テスト（TASK-50.1・TASK-50.2・CORE-9・SUP-1・REPAIR-12）。
#
# 役割: bash 製のスタブ（CLI の create・systemd-run・supervisor の `start --root <R> <id>`。supervisor スタブは子として
# sleep を起動し `FCSUP1 OK <pid>` を出して待つ。実バイナリの契約に合わせる）で計測スクリプトを実行し、終了コード・出力・後始末を具体値で照合する。実ランタイム・root・
# 実コンテナは使わない。docker モード・report モード（TASK-50.2）はスタブ docker CLI（bash）と疑似 /proc で
# 照合する（実 Docker・root は使わない。デーモンの列挙は疑似 /proc の comm 走査なので、ホストの dockerd の有無に
# 左右されない）。メモリ値の照合は、スタブが mktemp -d 配下の疑似 /proc（--proc-root）へ
# 書く値で行う。呼び出し元は Makefile の `concurrent-memory-selftest`。
# 期待と異なる結果が 1 件でもあれば非ゼロで終了する（fail-closed）。前提を満たさない環境では skip せず
# 失敗する（ci.md「skip で CI を通さない」）。
#
# スタブの挙動は環境変数で切り替える（計測スクリプトから launcher へ継承される）:
#   STUB_MODE: ok | nochild（子を作らない）| ignoreterm（SIGTERM を無視）| hang（何もせず待つ）|
#     dieafter（子を作った 1 秒後に launcher だけが終了し、子が孤児として残る）|
#     diefast（子を作って即座に launcher だけが終了。親子関係を一度も観測できない）|
#     noready（子は作るが READY 行を出さない）
#   STUB_PIDFILE: スタブが起動した sleep の「pid 起動時刻」を追記するファイル（孤児確認をこの
#     selftest が起動した sleep に限定するため。無関係な sleep 300 を数えない）
#   STUB_NO_READY=1: READY 行を出さない（STUB_MODE と併用できる）
#   STUB_BIGWRITE=<パス接頭辞>: READY の前に、子プロセス（head）で 3 MiB（3145728 バイト）のファイルを
#     <接頭辞>.<i> へ書く。書けなければ READY を出さずに終了する（launcher の子孫へのファイルサイズ
#     制限の有無を照合する）
#   STUB_TOUCH=<パス>: READY の前にそのパスへ `raced` と書く（計測中に出力先が作られる状況の模擬）
#   STUB_NOISE_KIB=<N>: READY の前に N KiB を標準出力へ書く（ログ上限超過の模擬）。書き終えたら
#     STUB_NOISE_DONE のパスへ `done` と書く（launcher が書き込みを止められていないことの照合用）
#   STUB_PREV_LOGS=<ファイル>: 2 試行目以降の launcher が、前の試行のログファイル数（自分の標準出力の
#     FIFO と同じディレクトリにある <prefix>-<前の試行>-*.log の数）をこのファイルへ 1 行追記する
#   STUB_LINES=<N>: READY の前に短い行を N 行、1 行ずつ標準出力へ書く（小さな書き込みの連続）
#   STUB_UNREADABLE_CHILDREN=1（疑似 /proc 使用時のみ）: launcher に読めない children 一覧を持つ
#     スレッド（task/999999）を足す
#   STUB_MID=launcher|child（疑似 /proc 使用時のみ）: 1 番目のコンテナが「自分の集計が始まった瞬間」に
#     launcher ごと（launcher）または子だけ（child）終了する。子の smaps_rollup を FIFO にして計測
#     スクリプトの読み取りと同期し、2 番目以降は 1 番目の終了を待ってから値を返す（集計中の終了を
#     時間待ちに頼らず決定的に再現する）。STUB_MID_DIR に同期用のファイルを置く
#   STUB_DEEP=1: 疑似 /proc に MAX_DEPTH（16）を超える深さの子孫チェーンを書く
#   STUB_DIE_I: i 番目（1 始まり）のコンテナは即終了する
#   STUB_CLI_LOG・STUB_STOP・STUB_DELETE: スタブ CLI の stop・delete の記録と挙動（スタブ CLI の定義の注記）
#   STUB_PSS_BY_TRIAL: 試行ごとの子の Pss（kB。カンマ区切り。疑似 /proc 使用時のみ）
#   STUB_LAUNCHER_PSS: launcher 自身の Pss（既定 100）
#   STUB_NO_SMAPS=1: smaps_rollup を書かない（読めない値の模擬）
#   FAKE_PROC: 疑似 /proc のルート（設定時のみ疑似エントリを書く）
#   案 A（SUP-14）の降格まわり（スタブの setpriv が `--` 以降を exec する。root は使わず、実効 uid は
#   FANDHE_CONCURRENT_MEMORY_SELFTEST_EUID=0 で注入し、--run-as には実行中の利用者を渡す）:
#   STUB_FAKE_ID=1: スタブ setpriv が降格後の `id -u/-g/-G` に 99999 を返す（降格の不一致の模擬）
#   STUB_STATUS_UID: 疑似 /proc の supervisor の status に書く Uid（既定は実行中の uid。起動後の不一致の模擬）
#   STUB_CGROUP: 疑似 /proc の supervisor の cgroup に書くパス（既定は期待どおりの user@<uid>.service 配下のスコープ）
#   STUB_CPU_FS=<dir>: スコープの cgroup に cpu.stat を置き（子は配下の cgroup に入れる）、終了時に消す
#   STUB_CGROUP_LEAK=1 と STUB_CGROUP_FS: スタブ systemd-run のスコープの cgroup ディレクトリを残す（残存報告の模擬）
#   STUB_STATE_LOG: スタブ supervisor が受けた状態ルート（利用者所有の作業ディレクトリ配下）を追記するファイル
#   STUB_SETPRIV_LOG / STUB_FD_LOG / STUB_ENV_DUMP: スタブの setpriv が受けた降格の引数、setpriv が受けた fd 3 以上、
#     systemd-run が受けた環境変数の記録先

set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
target="${script_dir}/concurrent_50_memory.sh"
bench_check="${script_dir}/../check-bench-regression.sh"
bash_bin="$(command -v bash)"

if [ "$(uname -s)" != "Linux" ] || [ ! -r /proc/self/smaps_rollup ]; then
  echo "FAIL: selftest requires Linux with /proc/<pid>/smaps_rollup" >&2
  exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "FAIL: selftest requires jq" >&2
  exit 1
fi

# pid の状態を判定する補助（stat の起動時刻と状態文字。pid 再利用・ゾンビを数えない）。
pid_starttime() { # <pid> → 22 番目のフィールド
  local s rest f
  { IFS= read -r s <"/proc/$1/stat"; } 2>/dev/null || return 1
  rest="${s##*) }"
  read -ra f <<<"$rest"
  printf '%s' "${f[19]:-}"
}
pid_state() { # <pid> → 状態文字
  local s rest
  { IFS= read -r s <"/proc/$1/stat"; } 2>/dev/null || return 1
  rest="${s##*) }"
  printf '%s' "${rest:0:1}"
}
# STUB_PIDFILE に記録された（pid, 起動時刻が一致する）生存中の sleep だけを列挙する。
recorded_alive() {
  local pid st cur state
  [ -f "$STUB_PIDFILE" ] || return 0
  while read -r pid st; do
    [ -n "${pid:-}" ] || continue
    cur="$(pid_starttime "$pid" 2>/dev/null || true)"
    [ "$cur" = "$st" ] || continue
    state="$(pid_state "$pid" 2>/dev/null || true)"
    case "$state" in Z | X | x | '') continue ;; esac
    printf '%s\n' "$pid"
  done <"$STUB_PIDFILE"
}
kill_recorded() {
  local pid
  for pid in $(recorded_alive); do kill -KILL "$pid" 2>/dev/null || true; done
}

work="$(mktemp -d)"
export STUB_PIDFILE="$work/stub-pids"
: >"$STUB_PIDFILE"
cleanup() {
  # 失敗時にスタブの残存があっても作業ディレクトリ配下の sleep は終了させる。
  pkill -f -- "${work}/" 2>/dev/null || true
  kill_recorded
  rm -rf "$work"
}
trap cleanup EXIT

failures=0
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1" >&2; failures=$((failures + 1)); }
expect_eq() { # <名前> <期待> <実際>
  if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (expected=$2, actual=$3)"; fi
}
expect_has() { # <名前> <ファイル> <部分文字列>
  if grep -qF -- "$3" "$2"; then pass "$1"; else fail "$1 (missing: $3)"; fi
}

# 終了コード 4（init を記録できず追跡不能）の経路が残した状態ディレクトリ（stderr の "state kept at <path>"）を
# 回収する。通知が無ければ失敗（4 の経路は残置を通知する契約。SUP-5）。
rm_user_kept() { # stderr の "user state kept at <パス>"（利用者所有の作業ディレクトリ）を片付ける
  local u
  for u in $(sed -n 's/.*user state kept at \(\/tmp\/fandhe-concurrent-user\.[A-Za-z0-9]*\).*/\1/p' "$errf"); do rm -rf -- "$u"; done
}
reclaim_kept() { # <名前>
  local k
  rm_user_kept
  k="$(sed -n 's/.*state kept at \(\/[^)]*\)).*/\1/p' "$errf" | head -n 1)"
  if [ -n "$k" ] && [ -d "$k" ]; then pass "$1-state-kept"; rm -rf -- "$k"; else fail "$1-state-kept"; fi
}

mkdir -p "$work/bundle/rootfs" "$work/fake" "$work/bin"
echo '{}' >"$work/bundle/config.json"
stub="$work/bin/fandhe-container-supervisor"
# スタブ CLI（`--root R create --bundle B <id>` は R/<id>/state.json を作る。`--root R stop|delete <id>` は
# STUB_CLI_LOG へ「<op> <id> unit=<委譲スコープ>」を記録し、stop はスタブ supervisor へ SIGTERM を送る）とスタブ
# systemd-run（`--user --scope --quiet -p Delegate=yes -- <cmd...>` を照合して exec する。pid は変わらない）。
# STUB_STOP / STUB_DELETE: ok（既定）| fail（exit 1）| hang（応答しない。stop のみ）| slow（delete のみ。STUB_CGROUP_FS に
# 委譲スコープの cgroup を作り、delete-begin を記録して 3 秒後に消し delete-end を記録する）
{
  printf '#!%s\n' "$bash_bin"
  cat <<'STUB'
if [ "$1" = --root ] && [ "$#" -eq 4 ] && { [ "$3" = stop ] || [ "$3" = delete ]; }; then
  [ -z "${STUB_CLI_LOG:-}" ] || echo "$3 $4 unit=${STUB_UNIT:-none}" >>"$STUB_CLI_LOG"
  if [ "$3" = stop ]; then
    case "${STUB_STOP:-ok}" in fail) exit 1 ;; hang) exec sleep 300 ;; esac
    kill -TERM "$(cat "$2/$4/sup.pid")" || exit 1
  else
    [ "${STUB_DELETE:-ok}" != fail ] || exit 1
    if [ "${STUB_DELETE:-ok}" = slow ]; then
      u="$(id -u)"
      sc="${STUB_CGROUP_FS:?}/user.slice/user-$u.slice/user@$u.service/app.slice/${STUB_UNIT:?}.scope"
      mkdir -p "$sc"
      echo "delete-begin $4" >>"$STUB_CLI_LOG"
      sleep 3
      rmdir "$sc"
      echo "delete-end $4" >>"$STUB_CLI_LOG"
    fi
    rm -rf -- "${2:?}/$4"
  fi
  exit 0
fi
[ "$1" = --root ] && [ "$3" = create ] && [ "$4" = --bundle ] && [ "$#" -eq 6 ] || exit 2
[ -f "$5/config.json" ] && [ -d "$5/rootfs" ] || exit 2
[ "${STUB_CREATE_FAIL:-}" != "$6" ] || exit 5
mkdir -p "$2/$6" && echo '{"status":"created"}' >"$2/$6/state.json"
STUB
} >"$work/bin/fandhe-container"
{
  printf '#!%s\n' "$bash_bin"
  cat <<'STUB'
[ "$1" = --user ] && [ "$2" = --scope ] && [ "$3" = --quiet ] && [ "$4" = --collect ] && [ "${5#--unit=fc-bench-}" != "$5" ] && [ "$6" = -p ] && [ "$7" = Delegate=yes ] && [ "$8" = -- ] || exit 2
unit="${5#--unit=}"
if [ -n "${STUB_ENV_DUMP:-}" ]; then env | sort >"$STUB_ENV_DUMP.$$"; fi
if [ -n "${STUB_CGROUP_LEAK:-}" ] && [ -n "${STUB_CGROUP_FS:-}" ]; then
  u="$(id -u)"
  mkdir -p "$STUB_CGROUP_FS/user.slice/user-$u.slice/user@$u.service/app.slice/$unit.scope"
fi
export STUB_UNIT="$unit"
shift 8
exec "$@"
STUB
} >"$work/systemd-run"
# スタブ setpriv（util-linux の setpriv の代役）。降格の引数を検証し、fd 3 以上の漏れを記録して `--` 以降を exec する（pid は変わらない）。
{
  printf '#!%s\n' "$bash_bin"
  cat <<'STUB'
[ "${1#--reuid=}" != "$1" ] && [ "${2#--regid=}" != "$2" ] && [ "$3" = --init-groups ] && [ "$4" = --inh-caps=-all ] && [ "$5" = --ambient-caps=-all ] && [ "$6" = -- ] || exit 2
[ -z "${STUB_SETPRIV_LOG:-}" ] || echo "$1 $2 $3 $4 $5" >>"$STUB_SETPRIV_LOG"
if [ -n "${STUB_FD_LOG:-}" ]; then
  fds=""
  for n in $(seq 3 40); do [ ! -e "/proc/$$/fd/$n" ] || fds="$fds $n"; done
  echo "fds:$fds" >>"$STUB_FD_LOG"
fi
shift 6
if [ -n "${STUB_FAKE_ID:-}" ] && [ "${*: -2:1}" = id ]; then echo 99999; exit 0; fi
if [ -n "${STUB_MKTEMP_PRINT:-}" ] && [ "${*: -3:1}" = mktemp ]; then mkdir -p -- "$STUB_MKTEMP_PRINT" && echo "$STUB_MKTEMP_PRINT"; exit 0; fi
exec "$@"
STUB
} >"$work/setpriv"
chmod +x "$work/bin/fandhe-container" "$work/systemd-run" "$work/setpriv"

# 案 A: 実効 uid の注入・user マネージャの bus・cgroupfs の差し替え（いずれも root 不要。FANDHE_CONCURRENT_MEMORY_SELFTEST=1 のときだけ有効）。
ra_name="$(id -un)"
ra=(--run-as "$ra_name" --setpriv "$work/setpriv")
mkdir -p "$work/rt" "$work/cgfs"
chmod 700 "$work/rt"
python3 -I -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1])' "$work/rt/bus" || { echo "FAIL: selftest requires python3 (AF_UNIX bind)" >&2; exit 1; }
export FANDHE_CONCURRENT_MEMORY_SELFTEST_EUID=0
export FANDHE_CONCURRENT_MEMORY_SELFTEST_RUNTIME_DIR="$work/rt"
export FANDHE_CONCURRENT_MEMORY_SELFTEST_CGROUP_FS="$work/cgfs"
# 実 /proc 上のスタブには systemd のスコープが無いため、cgroup の照合は疑似 /proc を使う run_fake だけで行う。
export FANDHE_CONCURRENT_MEMORY_SELFTEST_SCOPE_CHECK=off
{
  printf '#!%s\n' "$bash_bin"
  cat <<'STUB'
# スタブ supervisor。実バイナリの契約（#1717・#1819）に合わせ、`start --root <R> <id>` だけを受理する。create 済み
# （<R>/<id>/state.json がある）で、標準出力が FIFO のときだけ `FCSUP1 OK <コンテナ pid>` を出す。
[ "$1" = start ] && [ "$2" = --root ] && [ "$#" -eq 4 ] || exit 2
id="${!#}"
[ -f "$3/$id/state.json" ] || exit 2
echo "$$" >"$3/$id/sup.pid"
[ -z "${STUB_STATE_LOG:-}" ] || echo "$3" >>"$STUB_STATE_LOG"
if [ ! -p /dev/stdout ]; then echo "FCSUP1 ERR INVALID_ARGUMENT 2 stdout is not a fifo"; exit 2; fi
rest="${id#*-}"; rest="${rest#*-}"      # <trial>-<i>
trial="${rest%%-*}"; idx="${rest##*-}"
if [ -n "${STUB_DIE_I:-}" ] && [ "$idx" = "$STUB_DIE_I" ]; then echo "stub: boom" >&2; exit 7; fi
mode="${STUB_MODE:-ok}"
child=""
cpu_dir=""
cleanup() { [ -z "$cpu_dir" ] || rm -rf -- "$cpu_dir"; [ -z "$child" ] || kill "$child" 2>/dev/null || true; exit 0; }
if [ "$mode" = "ignoreterm" ]; then trap '' TERM; else trap cleanup TERM INT; fi
record_child() { # この selftest が起動した sleep の pid と起動時刻を記録する
  [ -n "${STUB_PIDFILE:-}" ] || return 0
  local s rest f
  { IFS= read -r s <"/proc/$1/stat"; } 2>/dev/null || return 0
  rest="${s##*) }"
  read -ra f <<<"$rest"
  printf '%s %s\n' "$1" "${f[19]:-}" >>"$STUB_PIDFILE"
}
# dieafter / diefast: コンテナ側プロセス（init）の pid を FCSUP1 OK で報告してから、launcher だけが先に死ぬ。
if [ "$mode" = "dieafter" ]; then sleep 300 & record_child $!; echo "FCSUP1 OK $!"; sleep 1; exit 0; fi
if [ "$mode" = "diefast" ]; then sleep 300 & record_child $!; echo "FCSUP1 OK $!"; exit 0; fi
# midonly: 一時的な中間プロセス（トークン継承・生存中の子孫として観測される）だけを残して約 1.5 秒後に死ぬ。init は報告せず、
# 二重 fork で木の外へ出し、トークンも継承しない（init の記録なしに中間プロセスだけが観測される経路）。
if [ "$mode" = "midonly" ]; then
  sleep 300 & record_child $!
  (env -u FANDHE_BENCH_OWNER sleep 300 & record_child $!)
  sleep 1.5
  exit 0
fi
# diefast_notoken: 実 supervisor と同じく、コンテナ側プロセスが FANDHE_BENCH_OWNER を継承せず、親（本スタブ）も即死する。
# diefast_mixed: 1 番目のコンテナはトークン非継承の子を残して即死し、それ以外はトークンを継承する子を残して即死する
# （別コンテナのトークン検出で、1 番目の追跡不能が解除されないことの照合用）。
if [ "$mode" = "diefast_mixed" ]; then
  if [ "$idx" = "1" ]; then env -u FANDHE_BENCH_OWNER sleep 300 & record_child $!; else sleep 300 & record_child $!; echo "FCSUP1 OK $!"; fi
  exit 0
fi
if [ "$mode" = "diefast_notoken" ]; then env -u FANDHE_BENCH_OWNER sleep 300 & record_child $!; exit 0; fi
if [ "$mode" != "nochild" ] && [ "$mode" != "hang" ]; then
  sleep 300 &
  child=$!
  record_child "$child"
fi
if [ -n "${STUB_BIGWRITE:-}" ]; then
  head -c 3145728 /dev/zero >"${STUB_BIGWRITE}.${idx}" || { echo "stub: bigwrite failed" >&2; exit 9; }
fi
if [ -n "${STUB_TOUCH:-}" ]; then echo raced >"$STUB_TOUCH"; fi
if [ -n "${STUB_PREV_LOGS:-}" ] && [ "$trial" -ge 2 ]; then
  logdir="$(dirname "$(readlink "/proc/$$/fd/1")")"
  find "$logdir" -maxdepth 1 -name "*-$((trial - 1))-*.log" | wc -l >>"$STUB_PREV_LOGS"
fi
if [ -n "${STUB_LINES:-}" ]; then
  for n in $(seq 1 "$STUB_LINES"); do echo "line $n"; done
fi
if [ -n "${STUB_NOISE_KIB:-}" ]; then
  head -c "$((STUB_NOISE_KIB * 1024))" /dev/zero | tr '\0' 'x'
  echo
  [ -z "${STUB_NOISE_DONE:-}" ] || echo done >"$STUB_NOISE_DONE"
fi
if [ -n "${FAKE_PROC:-}" ] && [ "$mode" != "hang" ]; then
  IFS=, read -ra vals <<<"${STUB_PSS_BY_TRIAL:-1000}"
  v="${vals[$((trial - 1))]:-${vals[0]}}"
  lp="${STUB_LAUNCHER_PSS:-100}"
  mk() { # <pid> <pss>
    mkdir -p "$FAKE_PROC/$1/task/$1"
    if [ -z "${STUB_NO_SMAPS:-}" ]; then printf 'Rss: 1 kB\nPss: %s kB\n' "$2" >"$FAKE_PROC/$1/smaps_rollup"; fi
    printf 'Name: x\nVmRSS: %s kB\n' "$(( ${2//[^0-9]/0} * 2 ))" >"$FAKE_PROC/$1/status"
    : >"$FAKE_PROC/$1/task/$1/children"
    if [ -z "${STUB_NO_ENVIRON:-}" ]; then printf 'FANDHE_BENCH_OWNER=%s\0' "${FANDHE_BENCH_OWNER:-}" >"$FAKE_PROC/$1/environ"; fi
  }
  [ -z "$child" ] || mk "$child" "$v"
  mk "$$" "$lp"
  # 案 A の検証対象（supervisor 自身）: 降格後の Uid・Gid・Groups と、user マネージャのスコープへ入った cgroup を疑似 /proc へ書く。
  su="$(id -u)"
  {
    printf 'Uid:\t%s\t%s\t%s\t%s\n' "${STUB_STATUS_UID:-$su}" "${STUB_STATUS_UID:-$su}" "${STUB_STATUS_UID:-$su}" "${STUB_STATUS_UID:-$su}"
    printf 'Gid:\t%s\t%s\t%s\t%s\n' "$(id -g)" "$(id -g)" "$(id -g)" "$(id -g)"
    printf 'Groups:\t%s \n' "$(id -G)"
  } >>"$FAKE_PROC/$$/status"
  printf '0::%s\n' "${STUB_CGROUP:-/user.slice/user-$su.slice/user@$su.service/app.slice/${STUB_UNIT:-none}.scope${STUB_CGROUP_SUFFIX:-}}" >"$FAKE_PROC/$$/cgroup"
  if [ -n "${STUB_CPU_FS:-}" ] && [ -n "$child" ]; then
    read -r cg <"$FAKE_PROC/$$/cgroup"
    printf '%s/container\n' "$cg" >"$FAKE_PROC/$child/cgroup"
    cpu_dir="$STUB_CPU_FS${cg#0::}"
    mkdir -p "$cpu_dir"
    printf 'usage_usec 5000000\nuser_usec 1\n' >"$cpu_dir/cpu.stat"
  fi
  [ -z "$child" ] || printf '%s \n' "$child" >"$FAKE_PROC/$$/task/$$/children"
  if [ -n "${STUB_GHOST:-}" ]; then
    # 実プロセスのない pid を木へ加える（起動時刻を記録できず、トークンも持たない = 帰属を証明できない）。
    ghost=$((899000 + idx))
    mkdir -p "$FAKE_PROC/$ghost/task/$ghost"
    : >"$FAKE_PROC/$ghost/task/$ghost/children"
    printf '%s %s \n' "$child" "$ghost" >"$FAKE_PROC/$$/task/$$/children"
  fi
  if [ -n "${STUB_UNREADABLE_CHILDREN:-}" ]; then
    mkdir -p "$FAKE_PROC/$$/task/999999"
    : >"$FAKE_PROC/$$/task/999999/children"
    chmod 000 "$FAKE_PROC/$$/task/999999/children"
  fi
  if [ -n "${STUB_MID:-}" ] && [ -n "$child" ]; then
    fifo="$FAKE_PROC/$child/smaps_rollup"
    rm -f "$fifo"
    mkfifo "$fifo"
    if [ "$idx" = "1" ]; then
      echo "$$" >"$STUB_MID_DIR/l1.pid"
      (
        # 計測スクリプトがこの FIFO を開く（= 1 番目の集計が始まる）まで書き込みの open で待つ。
        printf 'Rss: 1 kB\nPss: %s kB\n' "$v" >"$fifo"
        if [ "$STUB_MID" = "launcher" ]; then
          kill -KILL "$child" "$$" 2>/dev/null || true
        else
          kill -KILL "$child" 2>/dev/null || true
          : >"$FAKE_PROC/$$/task/$$/children"
        fi
        : >"$STUB_MID_DIR/done"
      ) &
    else
      (
        exec 3>"$fifo"
        # 1 番目の終了が完了する（launcher モードでは launcher が消滅・ゾンビになる）まで値を返さない。
        for _ in $(seq 1 100); do
          if [ -e "$STUB_MID_DIR/done" ]; then
            if [ "$STUB_MID" != "launcher" ]; then break; fi
            l1="$(cat "$STUB_MID_DIR/l1.pid" 2>/dev/null || true)"
            s=""
            { IFS= read -r s <"/proc/$l1/stat"; } 2>/dev/null || break
            s="${s##*) }"
            case "${s:0:1}" in Z | X | x) break ;; esac
          fi
          sleep 0.1
        done
        printf 'Rss: 1 kB\nPss: %s kB\n' "$v" >&3
      ) &
    fi
  fi
  if [ -n "${STUB_DEEP:-}" ]; then
    # launcher -> 900000+idx*100 -> 次 ... と 20 段のチェーン（実在しない pid。疑似 /proc 上のみ）。
    base=$((900000 + idx * 100))
    printf '%s \n' "$base" >"$FAKE_PROC/$$/task/$$/children"
    for d in $(seq 0 19); do
      mkdir -p "$FAKE_PROC/$((base + d))/task/$((base + d))"
      printf 'FANDHE_BENCH_OWNER=%s\0' "${FANDHE_BENCH_OWNER:-}" >"$FAKE_PROC/$((base + d))/environ"
      if [ "$d" -lt 19 ]; then printf '%s \n' "$((base + d + 1))" >"$FAKE_PROC/$((base + d))/task/$((base + d))/children"; else : >"$FAKE_PROC/$((base + d))/task/$((base + d))/children"; fi
    done
  fi
fi
# 起動完了の明示的な通知（ready 状態。FCSUP1 OK）。hang・noready は出さない。
if [ "$mode" != "hang" ] && [ "$mode" != "noready" ] && [ -z "${STUB_NO_READY:-}" ]; then echo "FCSUP1 OK ${child:-$$}"; fi
# SIGTERM を即座に処理するため、sleep を待つ形で待機する。
while :; do sleep 1 & wait $! || true; done
STUB
} >"$stub"
chmod +x "$stub"

out="$work/out.json"
errf="$work/err.txt"
rc=0
# 計測スクリプトの前に付けるコマンド（FIFO で同期するケースだけ timeout で包み、同期の失敗でハングさせない）。
run_wrap=()

# 計測スクリプトを実行し rc・$out・$errf を更新する。
run_target() {
  rc=0
  : >"$out"; : >"$errf"
  FANDHE_CONCURRENT_MEMORY_SELFTEST=1 "${run_wrap[@]}" "$bash_bin" "$target" --bin-dir "$work/bin" --systemd-run "$work/systemd-run" --bundle "$work/bundle" --target own "${ra[@]}" --settle 0 "$@" >"$out" 2>"$errf" || rc=$?
  [ -n "${NO_RM_USER_KEPT:-}" ] || rm_user_kept
}
run_fake() { # 疑似 /proc を使う（メモリ値の具体照合）
  rm -rf "$work/fake"; mkdir -p "$work/fake"
  FAKE_PROC="$work/fake" FANDHE_CONCURRENT_MEMORY_SELFTEST=1 FANDHE_CONCURRENT_MEMORY_SELFTEST_SCOPE_CHECK=on run_target --proc-root "$work/fake" "$@"
}
# SIGKILL 直後はカーネルが終了処理中のことがあるため、孤児 sleep の残数は最大 3 秒ポーリングして 0 を待つ。
# 数えるのはスタブが記録した pid（起動時刻一致）だけで、ホスト上の無関係な sleep 300 は数えない。
orphan_sleep_count() {
  local n=0
  for _ in $(seq 1 15); do
    n="$(recorded_alive | wc -l)"
    [ "${n:-0}" != "0" ] || break
    sleep 0.2
  done
  printf '%s' "${n:-0}"
}
alive_stub_count() { pgrep -fc -- "${work}/bin/fandhe-container-supervisor" 2>/dev/null || true; }

# --- 1. 正常系（疑似 /proc）: 5 個・3 試行。コンテナ PSS = 100 + 子 → 5*(100+x) ---
export STUB_PSS_BY_TRIAL="1000,3000,2000"
run_fake --count 5 --trials 3
expect_eq "ok-exit0" 0 "$rc"
expect_eq "ok-n-started-min" 5 "$(jq -r '.n_started_min' "$out")"
expect_eq "ok-pss-median" 10500 "$(jq -r '.metrics.concurrent_5_pss_median_kb.value' "$out")"
expect_eq "ok-rss-median" 21000 "$(jq -r '.metrics.concurrent_5_rss_median_kb.value' "$out")"
expect_eq "ok-trial-started" "5,5,5" "$(jq -r '[.trial_results[].n_started] | join(",")' "$out")"
expect_eq "ok-trial-pss" "5500,15500,10500" "$(jq -r '[.trial_results[].pss_total_kb] | join(",")' "$out")"
expect_eq "ok-process-count" 10 "$(jq -r '.trial_results[0].process_count' "$out")"
expect_eq "ok-behavior" "CORE-9,SUP-1" "$(jq -r '.behavior | join(",")' "$out")"
expect_eq "ok-no-path-leak" 0 "$(grep -c -F "$work" "$out" || true)"
expect_eq "ok-no-residual" 0 "$(alive_stub_count)"

# --- 1b. 終わったプロセスの /proc を読んでも、スクリプトごと終わらず「読めない」として呼び出し側へ返る（bash 5.2） ---
read_proc_src="$(sed -n '/^read_proc() {/,/^}/p' "$target")"
gone="$("$bash_bin" -c "set -euo pipefail
${read_proc_src}
probe() { read_proc \"\$1\" || return 1; }
if probe \"\$1\"; then echo readable; else echo unreadable; fi" _ "$work/no-such-pid/status" 2>&1 || true)"
expect_eq "read-proc-gone" unreadable "$gone"

# --- 1c. children の無いカーネルで、status を読む途中に State が縮んでも子を見落とさない ---
# 行読みする実装では、Pid 行を読んだ所で中身が縮み、次の行が Pid: から始まって子が抜ける。同じ inode を書き換えて再現する。
shift_proc="$work/shift-proc"
mkdir -p "$shift_proc/100/task/100" "$shift_proc/101"
printf 'State:\tS (sleeping)\nPid:\t100\nPPid:\t1\n' >"$shift_proc/100/status"
printf 'State:\tS (sleeping)\nPid:\t101\nPPid:\t100\n' >"$shift_proc/101/status"
printf 'State:\tR (running)\nPid:\t101\nPPid:\t100\n' >"$work/shift-short"
ln_children_src="$(sed -n '/^ln_children() {/,/^}/p' "$target")"
shifted="$("$bash_bin" -c "set -euo pipefail
${read_proc_src}
${ln_children_src}
proc=\"\$1\" short=\"\$2\"
read() {
  builtin read \"\$@\" || return
  case \"\${line:-}\" in Pid:*101) cat \"\$short\" >\"\$proc/101/status\" ;; esac
}
ln_children 100
echo \"\${children[*]}\"" _ "$shift_proc" "$work/shift-short" 2>&1 || true)"
expect_eq "ln-children-status-shifts" 101 "$shifted"
# 書き換えが起きていなければ、上の照合は何も確かめていない。
expect_eq "ln-children-status-shifted" "$(cat "$work/shift-short")" "$(cat "$shift_proc/101/status")"

# --- 2. 出力が check-bench-regression.sh のスキーマと互換 ---
cat >"$work/baseline.json" <<'JSON'
{
  "schema_version": 1,
  "metrics": {
    "concurrent_5_pss_median_kb": {"value": 100000, "unit": "kB", "direction": "lower_is_better"},
    "concurrent_5_rss_median_kb": {"value": 100000, "unit": "kB", "direction": "lower_is_better"}
  }
}
JSON
rc2=0
"$bash_bin" "$bench_check" "$work/baseline.json" "$out" >/dev/null 2>&1 || rc2=$?
expect_eq "bench-regression-schema-compat" 0 "$rc2"

# --- 3. 中央値の定義: 偶数試行は中央 2 値の平均（小数 1 桁） ---
export STUB_PSS_BY_TRIAL="1000,3000,2000,4000"
run_fake --count 5 --trials 4
expect_eq "even-trials-exit0" 0 "$rc"
expect_eq "even-trials-median" 13000.0 "$(jq -r '.metrics.concurrent_5_pss_median_kb.value | tostring | if test("\\.") then . else . + ".0" end' "$out")"
unset STUB_PSS_BY_TRIAL

# --- 3a. トークンを継承しない子孫でも、生存中に記録した pid・起動時刻の同一性で追跡できれば計測できる
#          （supervisor は dumpable=0 で environ を読めず、コンテナ側は環境変数を継承しない） ---
STUB_NO_ENVIRON=1 run_fake --count 2 --trials 1
expect_eq "tracked-without-token-exit0" 0 "$rc"
expect_eq "tracked-without-token-no-residual" 0 "$(alive_stub_count)"

# --- 3b. 帰属を証明できない子孫（実プロセスがなく起動時刻を記録できず、トークンも無い）は失敗にする（後始末で回収できない） ---
STUB_NO_ENVIRON=1 STUB_GHOST=1 run_fake --count 2 --trials 1
expect_eq "untracked-exit1" 1 "$rc"
expect_has "untracked-stderr" "$errf" "untracked-process"
expect_eq "untracked-no-residual" 0 "$(alive_stub_count)"

# --- 4. text 形式と --output（成功時のみ公開） ---
run_fake --count 3 --trials 1 --format text --output "$work/pub.txt"
expect_eq "text-exit0" 0 "$rc"
expect_has "text-started" "$work/pub.txt" "started=3/3"
expect_has "text-pss" "$work/pub.txt" "pss_median_kb=3300"
expect_eq "text-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "no-leftover-tmp" 1 "$(find "$work" -maxdepth 1 -name 'pub.txt*' | wc -l)"

# --- 4b. --output は新規ファイルに限る: 既存ファイルは計測前に拒否し、内容を変えない ---
echo keep >"$work/existing.json"
run_fake --count 2 --trials 1 --output "$work/existing.json"
expect_eq "output-exists-exit2" 2 "$rc"
expect_has "output-exists-stderr" "$errf" "output path already exists"
expect_eq "output-exists-unchanged" keep "$(cat "$work/existing.json")"
expect_eq "output-exists-no-residual" 0 "$(alive_stub_count)"
# 計測中に同名のファイルが作られた場合も上書きしない（公開は ln -T。一時ファイルも残さない）
STUB_TOUCH="$work/raced.json" run_fake --count 1 --trials 1 --output "$work/raced.json"
expect_eq "output-raced-exit2" 2 "$rc"
expect_has "output-raced-stderr" "$errf" "output-failed: cannot publish output"
expect_eq "output-raced-unchanged" raced "$(cat "$work/raced.json")"
expect_eq "output-raced-no-leftover-tmp" 1 "$(find "$work" -maxdepth 1 -name 'raced.json*' | wc -l)"
expect_eq "output-raced-stdout-empty" 0 "$(wc -c <"$out")"

# --- 5. 既定 --count は 50（実 /proc・疑似 /proc いずれでも 50/50 起動できる） ---
run_fake --trials 1 --timeout 60
expect_eq "default-count50-exit0" 0 "$rc"
expect_eq "default-count50-started" 50 "$(jq -r '.n_started_min' "$out")"
expect_eq "default-count50-metric" "concurrent_50_pss_median_kb" "$(jq -r '.metrics | keys[] | select(test("pss"))' "$out")"
expect_eq "default-count50-no-residual" 0 "$(alive_stub_count)"

# --- 6. 起動不足: 1 個が即終了 → exit 1・結果は公開されない ---
# 子孫を 1 つも記録できないまま消滅した supervisor は子プロセス不在の証明にならないため、追跡不能（exit 4）。
# 残存確認に必要な状態は削除せず保持する（stderr の "state kept at" のパス。確認後に本テストが片付ける）。
STUB_DIE_I=3 run_fake --count 5 --trials 1 --output "$work/never.json"
expect_eq "startup-incomplete-exit4" 4 "$rc"
expect_has "startup-incomplete-untracked-stderr" "$errf" "cleanup-failed: a launcher exited before the container init was recorded"
kept="$(sed -n 's/.*state kept at \(\/[^)]*\)).*/\1/p' "$errf" | head -n 1)"
if [ -n "$kept" ] && [ -d "$kept" ]; then pass "startup-incomplete-state-kept"; rm -rf -- "$kept"; else fail "startup-incomplete-state-kept"; fi
expect_eq "startup-incomplete-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "startup-incomplete-no-output-file" 0 "$(find "$work" -maxdepth 1 -name 'never.json*' | wc -l)"
expect_has "startup-incomplete-stderr" "$errf" "startup-incomplete: trial=1 started=4/5"
expect_has "startup-incomplete-id" "$errf" "id=fc-bench50-1-3"
expect_has "startup-incomplete-log-tail" "$errf" "stub: boom"
expect_eq "startup-incomplete-no-residual" 0 "$(alive_stub_count)"

# --- 6b. --failure-log: 失敗した回だけ、全コンテナのログを 1 つの新規ファイルへ写す ---
STUB_NO_ENVIRON=1 STUB_GHOST=1 run_fake --count 2 --trials 1 --failure-log "$work/failed.log"
expect_eq "failure-log-exit1" 1 "$rc"
expect_eq "failure-log-has-every-container" 2 "$(grep -c '^FCSUP1 OK ' "$work/failed.log")"
expect_has "failure-log-id" "$work/failed.log" "fc-bench50-1-2.log"
expect_eq "failure-log-tmpdir-removed" "" "$(find "$(sed -n 's/^==> \(.*\)\/[^/]* <==$/\1/p' "$work/failed.log" | head -n 1)" 2>/dev/null)"
echo keep >"$work/failed.log"
STUB_NO_ENVIRON=1 STUB_GHOST=1 run_fake --count 2 --trials 1 --failure-log "$work/failed.log"
expect_eq "failure-log-exists-exit1" 1 "$rc"
expect_has "failure-log-exists-stderr" "$errf" "cannot write --failure-log"
expect_eq "failure-log-exists-unchanged" keep "$(cat "$work/failed.log")"
run_fake --count 2 --trials 1 --failure-log "$work/success.log"
expect_eq "failure-log-success-exit0" 0 "$rc"
expect_eq "failure-log-success-absent" absent "$([ -e "$work/success.log" ] && echo present || echo absent)"

# --- 7. --min-procs 未達（子を作らない launcher）→ exit 1。期限は短く ---
start=$SECONDS
STUB_MODE=nochild run_fake --count 2 --trials 1 --timeout 2
expect_eq "min-procs-exit1" 1 "$rc"
expect_has "min-procs-stderr" "$errf" "started=0/2"
if [ $((SECONDS - start)) -le 20 ]; then pass "min-procs-bounded-time"; else fail "min-procs-bounded-time"; fi
expect_eq "min-procs-no-residual" 0 "$(alive_stub_count)"

# --- 8. 期限切れ（起動完了しない launcher）→ exit 1 かつ所定時間内 ---
start=$SECONDS
# init を報告しない launcher（FCSUP1 OK 無し）は、init を記録できないので追跡不能の経路（exit 4・状態保持。SUP-5）。
STUB_MODE=hang run_fake --count 2 --trials 1 --timeout 2
expect_eq "timeout-exit4-init-unrecorded" 4 "$rc"
reclaim_kept "timeout"
if [ $((SECONDS - start)) -le 20 ]; then pass "timeout-bounded-time"; else fail "timeout-bounded-time"; fi
expect_eq "timeout-no-residual" 0 "$(alive_stub_count)"

# --- 9. PSS 0 / 非数値 / 読めない値は合算せず exit 1 ---
STUB_PSS_BY_TRIAL="0" STUB_LAUNCHER_PSS=0 run_fake --count 3 --trials 1
expect_eq "zero-pss-exit1" 1 "$rc"
expect_has "zero-pss-stderr" "$errf" "zero_pss_count=3"
expect_eq "zero-pss-stdout-empty" 0 "$(wc -c <"$out")"
STUB_PSS_BY_TRIAL="12abc" run_fake --count 2 --trials 1
expect_eq "non-numeric-exit1" 1 "$rc"
expect_has "non-numeric-stderr" "$errf" "non-numeric-memory-value"
STUB_NO_SMAPS=1 run_fake --count 2 --trials 1
expect_eq "unreadable-exit1" 1 "$rc"
expect_has "unreadable-stderr" "$errf" "unreadable-memory-value"
expect_eq "measure-failure-no-residual" 0 "$(alive_stub_count)"

# --- 10. 実 /proc での正常系（スタブ sleep の実 Pss は正の値になる） ---
run_target --count 2 --trials 1
expect_eq "real-proc-exit0" 0 "$rc"
if [ "$(jq -r '.metrics.concurrent_2_pss_median_kb.value > 0' "$out")" = "true" ]; then pass "real-proc-pss-positive"; else fail "real-proc-pss-positive"; fi
expect_eq "real-proc-no-residual" 0 "$(alive_stub_count)"

# --- 11. SIGTERM を無視する launcher は SIGKILL で回収され、終了コードは元のまま ---
: >"$STUB_PIDFILE"
STUB_MODE=ignoreterm run_fake --count 2 --trials 1 --timeout 2
expect_eq "ignoreterm-exit0" 0 "$rc"
expect_eq "ignoreterm-no-residual" 0 "$(alive_stub_count)"
expect_eq "ignoreterm-no-orphan-child" 0 "$(orphan_sleep_count)"

# --- 11b. 後始末は CLI の stop を先に使い、自分から終わったスロットだけ委譲スコープで delete する（SUP-9・OCI-6） ---
: >"$work/cli.log"
STUB_CLI_LOG="$work/cli.log" run_fake --count 2 --trials 2
expect_eq "cli-stop-exit0" 0 "$rc"
expect_eq "cli-stop-calls" "stop fc-bench50-1-1 unit=none,stop fc-bench50-1-2 unit=none,stop fc-bench50-2-1 unit=none,stop fc-bench50-2-2 unit=none" \
  "$(grep '^stop ' "$work/cli.log" | sort | paste -sd, -)"
expect_eq "cli-delete-calls" "delete fc-bench50-1-1,delete fc-bench50-1-2,delete fc-bench50-2-1,delete fc-bench50-2-2" \
  "$(sed -n 's/^delete fc-bench50-\([12]\)-\([12]\) unit=fc-bench-[A-Za-z0-9]*-\1-\2-d$/delete fc-bench50-\1-\2/p' "$work/cli.log" | sort | paste -sd, -)"
expect_has "cli-stop-info" "$errf" "info: cli-stop: 2/2 ok"
expect_has "cli-delete-info" "$errf" "info: cli-delete: 2/2 ok"
expect_eq "cli-stop-no-residual" 0 "$(alive_stub_count)"

# --- 11c. stop の失敗・ハング・stop を受けても終わらない supervisor は、照合つきの fallback で回収する（REPAIR-5）。
#          delete は stop で終わったスロットだけで、delete の失敗は後始末の失敗にしない ---
for c in "fail:STUB_STOP=fail:cli-stop: 0/2 ok" "hang:STUB_STOP=hang:cli-stop: 0/2 ok" \
  "noexit:STUB_MODE=ignoreterm:cli-stop: 2/2 ok" "delete-fail:STUB_DELETE=fail:cli-delete: 0/2 ok"; do
  : >"$work/cli.log"
  IFS=: read -r name envset info <<<"$c"
  export "${envset?}"
  STUB_CLI_LOG="$work/cli.log" run_fake --count 2 --trials 1 --timeout 2
  unset "${envset%%=*}"
  expect_eq "cli-$name-exit0" 0 "$rc"
  expect_has "cli-$name-info" "$errf" "info: $info"
  expect_eq "cli-$name-no-residual" 0 "$(alive_stub_count)"
  expect_eq "cli-$name-no-orphan-child" 0 "$(orphan_sleep_count)"
  case "$name" in
    delete-fail) expect_eq "cli-$name-delete-tried" 2 "$(grep -c '^delete ' "$work/cli.log" || true)" ;;
    *) expect_eq "cli-$name-no-delete" 0 "$(grep -c '^delete ' "$work/cli.log" || true)" ;;
  esac
done

# --- 11d. 試行間の後始末の delete 待ちに受けたシグナルは保留し、delete の終了とスコープの消滅を待ってから
#          143 で終わる（REPAIR-5・OCI-6） ---
: >"$work/cli.log"
rm -rf "$work/cgfs" "$work/fake"; mkdir -p "$work/fake"
: >"$out"; : >"$errf"
STUB_DELETE=slow STUB_CLI_LOG="$work/cli.log" STUB_CGROUP_FS="$work/cgfs" FAKE_PROC="$work/fake" \
  FANDHE_CONCURRENT_MEMORY_SELFTEST=1 FANDHE_CONCURRENT_MEMORY_SELFTEST_SCOPE_CHECK=on \
  FANDHE_CONCURRENT_MEMORY_SELFTEST_CGROUP_FS="$work/cgfs" "$bash_bin" "$target" --bin-dir "$work/bin" \
  --systemd-run "$work/systemd-run" --bundle "$work/bundle" --target own "${ra[@]}" --settle 0 \
  --proc-root "$work/fake" --count 1 --trials 1 >"$out" 2>"$errf" &
sig_pid=$!
for _ in $(seq 1 100); do
  if grep -q '^delete-begin ' "$work/cli.log"; then break; fi
  sleep 0.1
done
expect_has "held-delete-begun" "$work/cli.log" "delete-begin fc-bench50-1-1"
kill -TERM "$sig_pid"
r=0
wait "$sig_pid" || r=$?
expect_eq "held-delete-exit143" 143 "$r"
expect_has "held-delete-finished" "$work/cli.log" "delete-end fc-bench50-1-1"
expect_eq "held-delete-scope-gone" 0 "$(find "$work/cgfs" -name '*.scope' 2>/dev/null | wc -l)"
if grep -q "scopes still present" "$errf"; then fail "held-delete-no-scope-error"; else pass "held-delete-no-scope-error"; fi
expect_eq "held-delete-no-residual" 0 "$(alive_stub_count)"
# 直しが無いと delete が後に残るので、終わるまで待ってから次へ進む。
for _ in $(seq 1 50); do
  if grep -q '^delete-end ' "$work/cli.log"; then break; fi
  sleep 0.1
done
rm_user_kept

# --- 12. 回収不能（selftest 専用フックで SIGKILL を抑止）は exit 4 ---
STUB_MODE=ignoreterm FANDHE_CONCURRENT_MEMORY_SELFTEST_NOKILL=1 run_fake --count 2 --trials 1 --timeout 1
expect_eq "cleanup-failed-exit4" 4 "$rc"
expect_has "cleanup-failed-stderr" "$errf" "cleanup-failed"
kept="$(sed -n 's/.*state kept at \(\/[^)]*\)).*/\1/p' "$errf" | head -n 1)"
if [ -n "$kept" ] && [ -d "$kept" ]; then pass "cleanup-failed-state-kept"; rm -rf -- "$kept"; else fail "cleanup-failed-state-kept"; fi
# 残存を片付ける（stderr に出た pid のみ）。
for p in $(grep -o 'pid=[0-9]*' "$errf" | cut -d= -f2); do kill -KILL "$p" 2>/dev/null || true; done
kill_recorded
sleep 0.5

# --- 12b. 深さ上限（MAX_DEPTH=16）超のツリーは過少計上になるため成功にしない ---
# 深さ上限で木を辿れず init を記録できない経路なので追跡不能（exit 4・状態保持。SUP-5）。
STUB_DEEP=1 run_fake --count 2 --trials 1 --timeout 2
expect_eq "deep-tree-exit4-init-unrecorded" 4 "$rc"
reclaim_kept "deep-tree"
expect_eq "deep-tree-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "deep-tree-no-residual" 0 "$(alive_stub_count)"

# --- 12c. launcher が子孫より先に死んでも、孫は所有トークンで追跡して後始末で回収する ---
: >"$STUB_PIDFILE"
STUB_MODE=dieafter run_target --count 2 --trials 1 --settle 3 --timeout 10
expect_eq "dead-launcher-exit1" 1 "$rc"
expect_has "dead-launcher-stderr" "$errf" "startup-incomplete"
expect_eq "dead-launcher-no-orphan-child" 0 "$(orphan_sleep_count)"

# --- 12d. launcher が子を作って即死しても（親子関係を一度も観測できなくても）残存させない ---
: >"$STUB_PIDFILE"
STUB_MODE=diefast run_target --count 2 --trials 1 --settle 1 --timeout 5
expect_eq "diefast-exit1" 1 "$rc"
expect_eq "diefast-no-orphan-child" 0 "$(orphan_sleep_count)"

# --- 12d2. 環境変数を継承しないコンテナ側プロセスを残して launcher が即死 → 追跡不能（exit 4）・状態保持 ---
: >"$STUB_PIDFILE"
STUB_MODE=diefast_notoken run_target --count 2 --trials 1 --settle 1 --timeout 5
expect_eq "untracked-notoken-exit4" 4 "$rc"
expect_has "untracked-notoken-stderr" "$errf" "cleanup-failed: a launcher exited before the container init was recorded"
kept="$(sed -n 's/.*state kept at \(\/[^)]*\)).*/\1/p' "$errf" | head -n 1)"
if [ -n "$kept" ] && [ -d "$kept" ]; then pass "untracked-notoken-state-kept"; rm -rf -- "$kept"; else fail "untracked-notoken-state-kept"; fi
# 未回収の sleep（記録した pid・起動時刻が一致するものだけ）を片付ける。
while read -r p st; do
  [ -n "$p" ] && [ "$(awk '{print $22}' "/proc/$p/stat" 2>/dev/null)" = "$st" ] && kill -KILL "$p" 2>/dev/null
done <"$STUB_PIDFILE" || true

# --- 12d2b. 一時的な中間プロセスだけを記録して launcher が死に、init は報告も記録もされない → 追跡不能（exit 4）・状態保持。
#           中間プロセスの記録をコンテナ全体の追跡の証明にしない（SUP-5） ---
: >"$STUB_PIDFILE"
STUB_MODE=midonly run_target --count 2 --trials 1 --settle 1 --timeout 5
expect_eq "midonly-exit4" 4 "$rc"
expect_has "midonly-stderr" "$errf" "cleanup-failed: a launcher exited before the container init was recorded"
expect_eq "midonly-stdout-empty" 0 "$(wc -c <"$out")"
kept="$(sed -n 's/.*state kept at \(\/[^)]*\)).*/\1/p' "$errf" | head -n 1)"
if [ -n "$kept" ] && [ -d "$kept" ]; then pass "midonly-state-kept"; rm -rf -- "$kept"; else fail "midonly-state-kept"; fi
while read -r p st; do
  [ -n "$p" ] && [ "$(awk '{print $22}' "/proc/$p/stat" 2>/dev/null)" = "$st" ] && kill -KILL "$p" 2>/dev/null
done <"$STUB_PIDFILE" || true

# --- 12d3. 別コンテナのトークン検出で追跡不能が解除されない（コンテナごとの照合）→ exit 4・状態保持 ---
: >"$STUB_PIDFILE"
STUB_MODE=diefast_mixed run_target --count 2 --trials 1 --settle 1 --timeout 5
expect_eq "untracked-mixed-exit4" 4 "$rc"
expect_has "untracked-mixed-stderr" "$errf" "cleanup-failed: a launcher exited before the container init was recorded"
kept="$(sed -n 's/.*state kept at \(\/[^)]*\)).*/\1/p' "$errf" | head -n 1)"
if [ -n "$kept" ] && [ -d "$kept" ]; then pass "untracked-mixed-state-kept"; rm -rf -- "$kept"; else fail "untracked-mixed-state-kept"; fi
while read -r p st; do
  [ -n "$p" ] && [ "$(awk '{print $22}' "/proc/$p/stat" 2>/dev/null)" = "$st" ] && kill -KILL "$p" 2>/dev/null
done <"$STUB_PIDFILE" || true

# --- 12d4. 残存があっても追跡不能を確定し、状態（tmpdir）を残す ---
: >"$STUB_PIDFILE"
STUB_MODE=diefast_mixed FANDHE_CONCURRENT_MEMORY_SELFTEST=1 FANDHE_CONCURRENT_MEMORY_SELFTEST_NOKILL=1 run_target --count 2 --trials 1 --settle 1 --timeout 5
expect_eq "untracked-residual-exit4" 4 "$rc"
expect_has "untracked-residual-stderr" "$errf" "processes still running"
expect_has "untracked-residual-kept-msg" "$errf" "a launcher exited before the container init was recorded (state kept at"
kept="$(sed -n 's/.*state kept at \(\/[^)]*\)).*/\1/p' "$errf" | head -n 1)"
if [ -n "$kept" ] && [ -d "$kept" ]; then pass "untracked-residual-state-kept"; rm -rf -- "$kept"; else fail "untracked-residual-state-kept"; fi
while read -r p st; do
  [ -n "$p" ] && [ "$(awk '{print $22}' "/proc/$p/stat" 2>/dev/null)" = "$st" ] && kill -KILL "$p" 2>/dev/null
done <"$STUB_PIDFILE" || true

# --- 12e. READY 行を出さない launcher は、プロセス数が足りていても起動完了と見なさない ---
STUB_MODE=noready run_target --count 2 --trials 1 --timeout 2
# 報告が無いので init を記録できない経路（exit 4・状態保持。SUP-5）。
expect_eq "noready-exit4-init-unrecorded" 4 "$rc"
reclaim_kept "noready"
expect_has "noready-stderr" "$errf" "started=0/2"
expect_eq "noready-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "noready-no-residual" 0 "$(alive_stub_count)"

# --- 12f. launcher の子孫へファイルサイズ制限を掛けない（CORE-9。ulimit -f を継承させると、コンテナ内の
#          書き込みが SIGXFSZ で失敗して計測条件が変わる）。子が 3 MiB を書けて N/N 起動になる ---
STUB_BIGWRITE="$work/big" run_fake --count 2 --trials 1
expect_eq "bigwrite-exit0" 0 "$rc"
expect_eq "bigwrite-started" 2 "$(jq -r '.n_started_min' "$out")"
expect_eq "bigwrite-size-1" 3145728 "$(wc -c <"$work/big.1" 2>/dev/null || echo missing)"
expect_eq "bigwrite-size-2" 3145728 "$(wc -c <"$work/big.2" 2>/dev/null || echo missing)"
expect_eq "bigwrite-no-residual" 0 "$(alive_stub_count)"

# --- 12g. ログの上限は収集側で設ける（REPAIR-5）: 上限（256 KiB = 262144 バイト）を超えた分は記録せず
#          読み捨てる。launcher は 3 MiB を書き切れる（書き込みを止められず、SIGPIPE も受けない）。上限より
#          後の READY は記録されないので起動未完了になり、ログが上限ちょうどで打ち切られたことを報告する ---
rm -f "$work/noise-done"
STUB_NOISE_KIB=3072 STUB_NOISE_DONE="$work/noise-done" run_fake --count 1 --trials 1 --timeout 3
# 上限より後の FCSUP1 OK は記録されず、init を記録できない経路（exit 4・状態保持。SUP-5）。
expect_eq "log-limit-exit4-init-unrecorded" 4 "$rc"
reclaim_kept "log-limit"
expect_has "log-limit-startup-incomplete" "$errf" "startup-incomplete: trial=1 started=0/1"
expect_has "log-limit-truncated" "$errf" "unstarted-log-truncated: id=fc-bench50-1-1 bytes=262144 limit_kib=256"
expect_eq "log-limit-launcher-wrote-all" "done" "$(cat "$work/noise-done" 2>/dev/null || echo missing)"
expect_eq "log-limit-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "log-limit-no-residual" 0 "$(alive_stub_count)"
# 上限内（100 KiB の出力の後）の READY は記録され、N/N 起動として計測できる
STUB_NOISE_KIB=100 run_fake --count 2 --trials 1
expect_eq "log-within-limit-exit0" 0 "$rc"
expect_eq "log-within-limit-started" 2 "$(jq -r '.n_started_min' "$out")"
expect_eq "log-within-limit-no-residual" 0 "$(alive_stub_count)"

# 短い行を 300 行（上限よりずっと少ないバイト数）出した後の READY も記録される（収集は書き込み回数では
# なくバイト数で打ち切る。FIFO からの部分読みを 1 レコードと数えて早く打ち切らない）
STUB_LINES=300 run_fake --count 2 --trials 1
expect_eq "log-short-lines-exit0" 0 "$rc"
expect_eq "log-short-lines-started" 2 "$(jq -r '.n_started_min' "$out")"
expect_eq "log-short-lines-no-residual" 0 "$(alive_stub_count)"
# 途中のコンテナで FIFO を作れない場合（selftest 専用フック）、先に起動した収集プロセスを残さない
FANDHE_CONCURRENT_MEMORY_SELFTEST_FIFO_FAIL_AT=3 run_fake --count 4 --trials 1
expect_eq "fifo-fail-exit1" 1 "$rc"
expect_has "fifo-fail-stderr" "$errf" "measurement-failed: trial=1 id=fc-bench50-1-3 reason=cannot-create-log-fifo"
expect_eq "fifo-fail-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "fifo-fail-no-leaked-collector" 0 "$(alive_stub_count)"

# 試行ごとのログは次の試行の前に削除する（ディスク消費を「起動数 × 256 KiB」に保つ。REPAIR-5）。2・3 試行目の
# launcher 各 2 個が見た「前の試行のログ数」がすべて 0 であること
rm -f "$work/prev-logs"
STUB_PREV_LOGS="$work/prev-logs" run_fake --count 2 --trials 3
expect_eq "trial-logs-removed-exit0" 0 "$rc"
expect_eq "trial-logs-removed-counts" "0,0,0,0" "$(tr -d ' ' <"$work/prev-logs" | paste -sd, -)"

# --- 12g2. 子プロセス一覧（task/<tid>/children）に読めないものがあれば、読めた分だけで集計しない
#           （CORE-9・SUP-1。過少計上を成功にしない。非 root で実行されるため chmod 000 で模擬できる） ---
STUB_UNREADABLE_CHILDREN=1 run_fake --count 2 --trials 1 --timeout 2
# 読めない children があり木を確定できず init を記録できない経路（exit 4・状態保持。SUP-5）。
expect_eq "unreadable-children-exit4-init-unrecorded" 4 "$rc"
reclaim_kept "unreadable-children"
expect_has "unreadable-children-stderr" "$errf" "startup-incomplete: trial=1 started=0/2"
expect_eq "unreadable-children-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "unreadable-children-no-residual" 0 "$(alive_stub_count)"

# --- 12h. 集計中に終了したコンテナを検出する（CORE-9・SUP-1。先に集計したコンテナの launcher が、後続の
#          集計中に終了しても N/N として公開しない） ---
mkdir -p "$work/mid"
run_wrap=(timeout --kill-after=5 60)
rm -f "$work/mid/"*
STUB_MID=launcher STUB_MID_DIR="$work/mid" run_fake --count 2 --trials 1 --output "$work/mid-never.json"
expect_eq "mid-launcher-exit1" 1 "$rc"
expect_has "mid-launcher-stderr" "$errf" "measurement-failed: trial=1 running_after_measurement=1/2 reason=container-exited-during-measurement"
expect_has "mid-launcher-id" "$errf" "unstarted: id=fc-bench50-1-1"
expect_eq "mid-launcher-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "mid-launcher-no-output-file" 0 "$(find "$work" -maxdepth 1 -name 'mid-never.json*' | wc -l)"
expect_eq "mid-launcher-no-residual" 0 "$(alive_stub_count)"

# --- 12i. 集計中に launcher は残り子プロセスだけが終了した場合も検出する（必要な子プロセスの生存） ---
rm -f "$work/mid/"*
STUB_MID=child STUB_MID_DIR="$work/mid" run_fake --count 2 --trials 1
expect_eq "mid-child-exit1" 1 "$rc"
expect_has "mid-child-stderr" "$errf" "measurement-failed: trial=1 running_after_measurement=1/2 reason=container-exited-during-measurement"
expect_eq "mid-child-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "mid-child-no-residual" 0 "$(alive_stub_count)"
run_wrap=()

# --- 12j. 記録した起動時刻と一致しない pid（再利用された pid の模擬。selftest 専用フック）へはシグナルを
#          送らない。launcher は生存扱いにもならず起動数不足になり、プロセスは終了させられずに残る
#          （環境変数トークンを持たないので所有プロセスとしても回収されない）。直接の子として生存して
#          いるものは黙って残さず、後始末失敗（exit 4）として pid を報告する ---
: >"$STUB_PIDFILE"
STUB_NO_ENVIRON=1 FANDHE_CONCURRENT_MEMORY_SELFTEST_STALE_START=1 run_fake --count 2 --trials 1 --timeout 2
expect_eq "stale-start-exit4" 4 "$rc"
expect_has "stale-start-stderr" "$errf" "startup-incomplete: trial=1 started=0/2"
expect_has "stale-start-reported" "$errf" "cleanup-failed: processes still running: pid="
kept="$(sed -n 's/.*state kept at \(\/[^)]*\)).*/\1/p' "$errf" | head -n 1)"
if [ -n "$kept" ] && [ -d "$kept" ]; then pass "stale-start-state-kept"; rm -rf -- "$kept"; else fail "stale-start-state-kept"; fi
expect_eq "stale-start-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "stale-start-not-signalled" 2 "$(alive_stub_count)"
pkill -TERM -f -- "${work}/bin/fandhe-container-supervisor" 2>/dev/null || true
kill_recorded
for _ in $(seq 1 15); do [ "$(alive_stub_count)" != "0" ] || break; sleep 0.2; done
expect_eq "stale-start-test-cleanup" 0 "$(alive_stub_count)"

# --- 12k. 後始末中に 2 回目以降のシグナル（TERM・HUP）を受けても後始末を最後まで行う（REPAIR-5。
#          SIGTERM を無視する launcher の終了待ち中に再送しても、launcher・子を残さない） ---
: >"$STUB_PIDFILE"
: >"$out"; : >"$errf"
STUB_MODE=ignoreterm STUB_NO_READY=1 FANDHE_CONCURRENT_MEMORY_SELFTEST=1 "$bash_bin" "$target" --bin-dir "$work/bin" --systemd-run "$work/systemd-run" --bundle "$work/bundle" --target own "${ra[@]}" \
  --count 2 --trials 1 --timeout 20 >"$out" 2>"$errf" &
sig_pid=$!
for _ in $(seq 1 50); do [ "$(wc -l <"$STUB_PIDFILE")" -lt 2 ] || break; sleep 0.2; done
expect_eq "resignal-stubs-started" 2 "$(wc -l <"$STUB_PIDFILE")"
kill -TERM "$sig_pid"
# 1 回目のシグナルが処理され後始末が始まった（interrupted が出た）ことを確認してから再送する。
for _ in $(seq 1 50); do
  if grep -qF "interrupted" "$errf"; then break; fi
  sleep 0.1
done
expect_has "resignal-first-signal-handled" "$errf" "interrupted: received signal (exit 143); running cleanup"
kill -TERM "$sig_pid" 2>/dev/null || true
sleep 0.3
kill -HUP "$sig_pid" 2>/dev/null || true
r=0
wait "$sig_pid" || r=$?
# READY 無し（STUB_NO_READY）で init の報告が無いため、中断でも追跡不能の経路（exit 4・状態保持。SUP-5）。
expect_eq "resignal-exit4-init-unrecorded" 4 "$r"
reclaim_kept "resignal"
expect_eq "resignal-no-residual" 0 "$(alive_stub_count)"
expect_eq "resignal-no-orphan-child" 0 "$(orphan_sleep_count)"

# --- 12k2. init を報告・記録した後の中断は 143（init を記録して回収できた経路。状態は削除される） ---
: >"$STUB_PIDFILE"
: >"$out"; : >"$errf"
FANDHE_CONCURRENT_MEMORY_SELFTEST=1 "$bash_bin" "$target" --bin-dir "$work/bin" --systemd-run "$work/systemd-run" --bundle "$work/bundle" --target own "${ra[@]}" \
  --count 2 --trials 1 --settle 30 --timeout 20 >"$out" 2>"$errf" &
sig_pid=$!
for _ in $(seq 1 50); do [ "$(wc -l <"$STUB_PIDFILE")" -lt 2 ] || break; sleep 0.2; done
sleep 2
kill -TERM "$sig_pid"
r=0
wait "$sig_pid" || r=$?
expect_eq "interrupt-recorded-exit143" 143 "$r"
if grep -q "state kept at" "$errf"; then fail "interrupt-recorded-state-removed"; else pass "interrupt-recorded-state-removed"; fi
expect_eq "interrupt-recorded-no-residual" 0 "$(alive_stub_count)"

# --- 12l. launcher を起動した直後・pid を登録する前にシグナルを受けても（selftest 専用フックで模擬）、
#          その launcher を登録してから後始末へ進み、残さない（REPAIR-5） ---
: >"$STUB_PIDFILE"
FANDHE_CONCURRENT_MEMORY_SELFTEST=1 FANDHE_CONCURRENT_MEMORY_SELFTEST_SIGNAL_IN_SPAWN=1 run_target --count 2 --trials 1 --timeout 5
# 起動直後（報告前）の中断なので init を記録できず、追跡不能の経路（exit 4・状態保持。SUP-5）。
expect_eq "signal-in-spawn-exit4-init-unrecorded" 4 "$rc"
reclaim_kept "signal-in-spawn"
expect_has "signal-in-spawn-stderr" "$errf" "interrupted: received signal (exit 143); running cleanup"
expect_eq "signal-in-spawn-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "signal-in-spawn-no-residual" 0 "$(alive_stub_count)"
expect_eq "signal-in-spawn-no-orphan-child" 0 "$(orphan_sleep_count)"

# --- 12m. create の失敗は計測失敗（exit 1。結果は公開せず、supervisor は 1 つも起動しない）。bundle の複製の失敗は exit 2
#           ---
STUB_CREATE_FAIL="fc-bench50-1-1" run_fake --count 2 --trials 1 --timeout 5
expect_eq "create-fail-exit1" 1 "$rc"
expect_has "create-fail-stderr" "$errf" "reason=create-failed exit=5"
expect_eq "create-fail-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "create-fail-no-residual" 0 "$(alive_stub_count)"
mkdir -p "$work/bundle-bad/rootfs/sub"
echo '{}' >"$work/bundle-bad/config.json"
chmod 000 "$work/bundle-bad/rootfs/sub"
run_target --count 2 --trials 1 --timeout 5 --bundle "$work/bundle-bad"
chmod 700 "$work/bundle-bad/rootfs/sub"
expect_eq "bundle-copy-fail-exit2" 2 "$rc"
expect_has "bundle-copy-fail-stderr" "$errf" "cannot copy the bundle template"
expect_eq "bundle-copy-fail-no-residual" 0 "$(alive_stub_count)"

# --- 12n. config.json の root.path が複製内の相対パスでなければ、複製・create・起動の前に exit 2 で拒否する。
#          cp -a は root.path を書き換えず、絶対パスだと全コンテナが同じ rootfs を共有する ---
mk_rp_bundle() { # <名前> <config.json の内容>
  mkdir -p "$work/$1/rootfs"
  printf '%s\n' "$2" >"$work/$1/config.json"
}
mk_rp_bundle bundle-abs "{\"root\":{\"path\":\"$work/bundle/rootfs\"}}"
mk_rp_bundle bundle-dotdot '{"root":{"path":"../bundle/rootfs"}}'
mk_rp_bundle bundle-nonstring '{"root":{"path":7}}'
mk_rp_bundle bundle-symlink '{"root":{"path":"link"}}'
ln -s "$work/bundle/rootfs" "$work/bundle-symlink/link"
for b in bundle-abs bundle-dotdot bundle-nonstring bundle-symlink; do
  run_target --count 2 --trials 1 --timeout 5 --bundle "$work/$b"
  expect_eq "root-path-${b}-exit2" 2 "$rc"
  expect_has "root-path-${b}-stderr" "$errf" "root.path"
  expect_eq "root-path-${b}-no-residual" 0 "$(alive_stub_count)"
done

# ==========================================================================================
# 案 A: 計測だけを root で行い、create・systemd-run・supervisor の起動は --run-as の利用者へ降格する（SUP-2・CORE-9・SUP-14）。
# 実 root は使わない。実効 uid は FANDHE_CONCURRENT_MEMORY_SELFTEST_EUID で注入し、降格はスタブ setpriv（pid を変えずに exec）で模す。
# ==========================================================================================

# --- 12p. 非 root での実行は前提欠如（exit 3）。降格コマンドも supervisor も起動しない ---
: >"$work/setpriv.log"
STUB_SETPRIV_LOG="$work/setpriv.log" FANDHE_CONCURRENT_MEMORY_SELFTEST_EUID=1000 run_target --count 2 --trials 1
expect_eq "nonroot-exit3" 3 "$rc"
expect_has "nonroot-stderr" "$errf" "unsupported-os: --mode own must run as root"
expect_eq "nonroot-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "nonroot-setpriv-not-called" 0 "$(wc -c <"$work/setpriv.log")"
expect_eq "nonroot-no-residual" 0 "$(alive_stub_count)"

# --- 12q. --run-as の欠如・uid 0・不正な名前・存在しない利用者は exit 2（fail-closed。降格コマンドを呼ばない） ---
run_target --count 2 --trials 1 --run-as root
expect_eq "run-as-root-exit2" 2 "$rc"
expect_has "run-as-root-stderr" "$errf" "invalid-argument: --run-as must resolve to a non-root user (uid 0 refused)"
rc=0
FANDHE_CONCURRENT_MEMORY_SELFTEST=1 "$bash_bin" "$target" --bin-dir "$work/bin" --systemd-run "$work/systemd-run" --bundle "$work/bundle" --target own --count 2 --trials 1 --setpriv "$work/setpriv" >"$out" 2>"$errf" || rc=$?
expect_eq "run-as-missing-exit2" 2 "$rc"
expect_has "run-as-missing-stderr" "$errf" "--run-as is required"
run_target --count 2 --trials 1 --run-as 'Bad;name'
expect_eq "run-as-badname-exit2" 2 "$rc"
run_target --count 2 --trials 1 --run-as no_such_user_2099
expect_eq "run-as-unknown-exit2" 2 "$rc"
expect_has "run-as-unknown-stderr" "$errf" "--run-as user was not found"
run_target --count 2 --trials 1 --setpriv relative/setpriv
expect_eq "setpriv-relative-exit2" 2 "$rc"
rc=0
"$bash_bin" "$target" --mode docker --docker /bin/true --target docker --run-as "$ra_name" >"$out" 2>"$errf" || rc=$?
expect_eq "run-as-with-docker-mode-exit2" 2 "$rc"

# --- 12r. user マネージャの bus が無ければ exit 3（linger なし等。supervisor は 1 つも起動しない） ---
FANDHE_CONCURRENT_MEMORY_SELFTEST_RUNTIME_DIR="$work/no-such-rt" run_target --count 2 --trials 1
expect_eq "no-bus-exit3" 3 "$rc"
expect_has "no-bus-stderr" "$errf" "user manager bus for uid"
expect_eq "no-bus-no-residual" 0 "$(alive_stub_count)"

# --- 12s. 降格の不一致（降格した id が passwd と違う）は起動前に exit 3 ---
STUB_FAKE_ID=1 run_target --count 2 --trials 1
expect_eq "demotion-probe-mismatch-exit3" 3 "$rc"
expect_has "demotion-probe-mismatch-stderr" "$errf" "demotion-mismatch"
expect_eq "demotion-probe-mismatch-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "demotion-probe-mismatch-no-residual" 0 "$(alive_stub_count)"

# --- 12t. 起動後の Uid の不一致（降格できていない supervisor）は exit 1・結果は公開せず、後始末は完了する ---
STUB_STATUS_UID=99999 run_fake --count 2 --trials 1
expect_eq "status-uid-mismatch-exit1" 1 "$rc"
expect_has "status-uid-mismatch-stderr" "$errf" "reason=demotion-mismatch"
expect_eq "status-uid-mismatch-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "status-uid-mismatch-no-residual" 0 "$(alive_stub_count)"

# --- 12u. cgroup が user マネージャの委譲スコープでなければ exit 1（system.slice・root の user@0.service・別名のスコープ） ---
for cg in "/system.slice/run-x.scope" "/user.slice/user-0.slice/user@0.service/app.slice/x.scope" "/user.slice/user-$(id -u).slice/user@$(id -u).service/app.slice/other.scope"; do
  STUB_CGROUP="$cg" run_fake --count 2 --trials 1
  expect_eq "scope-mismatch-exit1" 1 "$rc"
  expect_has "scope-mismatch-stderr" "$errf" "reason=scope-mismatch"
  expect_eq "scope-mismatch-no-residual" 0 "$(alive_stub_count)"
done
# supervisor が退避リーフ（fc-runtime）へ移った場合は受け入れる
STUB_CGROUP_SUFFIX="/fc-runtime" run_fake --count 2 --trials 1
expect_eq "scope-fc-runtime-leaf-exit0" 0 "$rc"

# --- 12u2. アイドル時の CPU 使用量（--idle-window） ---
# 計測スクリプトの `sleep 1`（計測区間）だけ、疑似の cpu.stat を CPU_STEP・デーモンの utime を 1 tick 進める。
sleep() {
  command sleep "$@"
  [ "$1" = 1 ] && [ -n "${CPU_STEP:-}" ] || return 0
  local c v
  while IFS= read -r c; do
    read -r _ v <"$c"
    printf 'usage_usec %s\nuser_usec 1\n' "$((v + CPU_STEP))" >"$c"
  done < <(find "$FANDHE_CONCURRENT_MEMORY_SELFTEST_CGROUP_FS" -name cpu.stat)
  for c in "$FAKE_PROC"/50000[12]/stat; do
    [ ! -f "$c" ] || sed -i "s/ 100 50 / 101 50 /; s/ 7777\$/ ${CPU_START:-7777}/" "$c"
  done
}
export -f sleep
# 子の cgroup はスコープの配下なので足さない: 5 スコープ * 10000 usec * 2 秒
STUB_CPU_FS="$work/cgfs" CPU_STEP=10000 run_fake --count 5 --trials 1 --idle-window 2
expect_eq "idle-own-exit0" 0 "$rc"
expect_eq "idle-own-values" "100000,0,5" "$(jq -r '.trial_results[0].idle_cpu | [.usage_usec, .daemon_usec, .cgroup_count] | join(",")' "$out")"
expect_eq "idle-own-window" true "$(jq '.trial_results[0].idle_cpu.window_usec | . >= 2000000 and . < 20000000' "$out")"
# 経過時間は /proc/uptime（10 ms 刻み）から取る。壁時計（1 usec 刻み）なら端数が出る
expect_eq "idle-own-window-uptime" 0 "$(jq '.trial_results[0].idle_cpu.window_usec % 10000' "$out")"
expect_has "idle-own-counted" "$out" '"counted": "cpu.stat usage_usec of every cgroup'
jq '.trial_results[0].idle_cpu' "$out" >"$work/idle.json"
STUB_CPU_FS="$work/cgfs" CPU_STEP=-1 run_fake --count 2 --trials 1 --idle-window 1
expect_eq "idle-own-decrease-exit1" 1 "$rc"
expect_has "idle-own-decrease-stderr" "$errf" "reason=idle-cpu-unavailable"
expect_eq "idle-own-decrease-stdout-empty" 0 "$(wc -c <"$out")"
run_fake --count 2 --trials 1 --idle-window 1
expect_eq "idle-own-unreadable-exit1" 1 "$rc"
run_fake --count 2 --trials 1
expect_eq "idle-own-off-by-default" null "$(jq '.trial_results[0].idle_cpu' "$out")"

# --- 12v. 環境変数は許可リストだけを降格後へ渡す（root の HOME・PATH・秘密情報を持ち込まない） ---
rm -f "$work"/envdump.*
SECRET_SENTINEL=leak-me HOME=/nonexistent-root-home PATH="$PATH:/opt/extra-root-path" STUB_ENV_DUMP="$work/envdump" run_target --count 2 --trials 1
expect_eq "env-allowlist-exit0" 0 "$rc"
envfile="$(ls "$work"/envdump.* 2>/dev/null | head -n 1)"
if [ -n "$envfile" ]; then
  keys="$(sed 's/=.*//' "$envfile" | grep -vxE 'PWD|SHLVL|_|OLDPWD' | grep -vE '^(STUB_|FAKE_PROC$)' | sort | tr '\n' ' ')"
  expect_eq "env-allowlist-keys" "DBUS_SESSION_BUS_ADDRESS FANDHE_BENCH_OWNER HOME LOGNAME PATH USER XDG_RUNTIME_DIR " "$keys"
  expect_eq "env-allowlist-home" "HOME=$(getent passwd "$ra_name" | cut -d: -f6)" "$(grep '^HOME=' "$envfile")"
  expect_eq "env-allowlist-path" "PATH=/usr/bin:/bin" "$(grep '^PATH=' "$envfile")"
  expect_eq "env-allowlist-user" "USER=$ra_name" "$(grep '^USER=' "$envfile")"
  expect_eq "env-allowlist-xdg" "XDG_RUNTIME_DIR=$work/rt" "$(grep '^XDG_RUNTIME_DIR=' "$envfile")"
  expect_eq "env-allowlist-dbus" "DBUS_SESSION_BUS_ADDRESS=unix:path=$work/rt/bus" "$(grep '^DBUS_SESSION_BUS_ADDRESS=' "$envfile")"
  expect_eq "env-allowlist-no-secret" 0 "$(grep -c 'SECRET_SENTINEL\|nonexistent-root-home\|extra-root-path' "$envfile" || true)"
else
  fail "env-allowlist-dump-missing"
fi
rm -f "$work"/envdump.*

# --- 12w. root が開いた fd（3 以上）を降格後へ漏らさない ---
: >"$work/fd.log"
exec 7>"$work/fd7"
STUB_FD_LOG="$work/fd.log" run_target --count 2 --trials 1
exec 7>&-
expect_eq "fd-leak-exit0" 0 "$rc"
expect_eq "fd-leak-setpriv-calls-recorded" "true" "$([ "$(wc -l <"$work/fd.log")" -ge 4 ] && echo true || echo false)"
expect_eq "fd-leak-none" 0 "$(grep -vxc 'fds:' "$work/fd.log" || true)"

# --- 12x. 降格の引数（reuid・regid・init-groups・capability の消去）と、状態ルートが利用者の作業ディレクトリ配下であること ---
: >"$work/setpriv.log"
: >"$work/state.log"
STUB_SETPRIV_LOG="$work/setpriv.log" STUB_STATE_LOG="$work/state.log" run_target --count 2 --trials 1
expect_eq "demote-args-exit0" 0 "$rc"
expect_has "demote-args-logged" "$work/setpriv.log" "--reuid=$(id -u) --regid=$(id -g) --init-groups --inh-caps=-all --ambient-caps=-all"
state_root="$(head -n 1 "$work/state.log")"
case "$state_root" in /tmp/fandhe-concurrent-user.*/state) pass "user-state-root-under-user-tmp" ;; *) fail "user-state-root-under-user-tmp (actual=$state_root)" ;; esac
if [ -e "$(dirname "$state_root")" ]; then fail "user-tmp-removed-after-success"; else pass "user-tmp-removed-after-success"; fi

# --- 12y. 中断（TERM）でも利用者の作業ディレクトリ・supervisor を回収する（143） ---
: >"$STUB_PIDFILE"
: >"$work/state.log"
: >"$out"; : >"$errf"
STUB_STATE_LOG="$work/state.log" FANDHE_CONCURRENT_MEMORY_SELFTEST=1 "$bash_bin" "$target" --bin-dir "$work/bin" --systemd-run "$work/systemd-run" --bundle "$work/bundle" --target own "${ra[@]}" \
  --count 2 --trials 1 --settle 30 --timeout 20 >"$out" 2>"$errf" &
sig_pid=$!
for _ in $(seq 1 50); do [ "$(wc -l <"$STUB_PIDFILE")" -lt 2 ] || break; sleep 0.2; done
sleep 2
kill -TERM "$sig_pid"
r=0
wait "$sig_pid" || r=$?
expect_eq "interrupt-user-tmp-exit143" 143 "$r"
state_root="$(head -n 1 "$work/state.log")"
if [ -n "$state_root" ] && [ ! -e "$(dirname "$state_root")" ]; then pass "interrupt-user-tmp-removed"; else fail "interrupt-user-tmp-removed (state_root=$state_root)"; rm -rf -- "$(dirname "${state_root:-/nonexistent}")"; fi
expect_eq "interrupt-user-tmp-no-residual" 0 "$(alive_stub_count)"

# --- 12z. スコープの cgroup が残れば識別子つきで報告して exit 4 ---
STUB_CGROUP_LEAK=1 STUB_CGROUP_FS="$work/cgfs" run_fake --count 2 --trials 1
expect_eq "scope-leak-exit4" 4 "$rc"
expect_has "scope-leak-stderr" "$errf" "cleanup-failed: scopes still present: fc-bench-"
expect_eq "scope-leak-no-residual" 0 "$(alive_stub_count)"
rm -rf -- "$work/cgfs/user.slice"

# --- 12za. 利用者の領域に root 所有のファイルが残れば、削除せず識別子（パス）つきで報告して exit 4 ---
# （自己テストでは root 所有ファイルを作れないため、検査対象の uid を実行中の uid に差し替えて、検出経路を決定的に通す）
NO_RM_USER_KEPT=1 FANDHE_CONCURRENT_MEMORY_SELFTEST_ROOT_UID="$(id -u)" run_target --count 2 --trials 1
expect_eq "root-owned-leftover-exit4" 4 "$rc"
expect_has "root-owned-leftover-stderr" "$errf" "cleanup-failed: root-owned files remain under the user work directory"
kept_user="$(sed -n 's/.*user state kept at \(\/tmp\/fandhe-concurrent-user\.[A-Za-z0-9]*\).*/\1/p' "$errf" | head -n 1)"
if [ -n "$kept_user" ] && [ -d "$kept_user" ]; then pass "root-owned-leftover-kept"; rm -rf -- "$kept_user"; else fail "root-owned-leftover-kept"; fi

# --- 12zb. 利用者の作業ディレクトリを回収できなければ、成功形式の結果を公開せず exit 4（SUP-2・CORE-9） ---
# JSON を --output へ出す経路と、標準出力へ出す経路の両方で、公開が起きていないことを具体値で確かめる。
rm -f -- "$work/published.json"
NO_RM_USER_KEPT=1 FANDHE_CONCURRENT_MEMORY_SELFTEST_ROOT_UID="$(id -u)" run_target --count 2 --trials 1 --format json --output "$work/published.json"
expect_eq "no-publish-on-cleanup-failure-exit4" 4 "$rc"
if [ -e "$work/published.json" ]; then fail "no-publish-on-cleanup-failure-output-absent"; else pass "no-publish-on-cleanup-failure-output-absent"; fi
expect_has "no-publish-on-cleanup-failure-stderr" "$errf" "cleanup-failed: root-owned files remain under the user work directory"
kept_user="$(sed -n 's/.*user state kept at \(\/tmp\/fandhe-concurrent-user\.[A-Za-z0-9]*\).*/\1/p' "$errf" | head -n 1)"
[ -z "$kept_user" ] || rm -rf -- "$kept_user"
NO_RM_USER_KEPT=1 FANDHE_CONCURRENT_MEMORY_SELFTEST_ROOT_UID="$(id -u)" run_target --count 2 --trials 1 --format json
expect_eq "no-publish-on-cleanup-failure-stdout-exit4" 4 "$rc"
expect_eq "no-publish-on-cleanup-failure-stdout-bytes" 0 "$(wc -c <"$out" | tr -d ' ')"
kept_user="$(sed -n 's/.*user state kept at \(\/tmp\/fandhe-concurrent-user\.[A-Za-z0-9]*\).*/\1/p' "$errf" | head -n 1)"
[ -z "$kept_user" ] || rm -rf -- "$kept_user"
# 回収できた場合は公開される（exit 0・JSON が具体値で出る）。
rm -f -- "$work/published.json"
run_target --count 2 --trials 1 --format json --output "$work/published.json"
expect_eq "publish-after-cleanup-exit0" 0 "$rc"
expect_eq "publish-after-cleanup-benchmark" '"concurrent_memory"' "$(jq -c '.benchmark' "$work/published.json" 2>/dev/null)"
rm -f -- "$work/published.json"

# --- 12zc. root で実行する setpriv・env は根から全要素を検証する（SUP-14・SUP-2。privilege-separation.md 7 章） ---
# 本物の root は使わない。所有者 uid は FANDHE_CONCURRENT_MEMORY_SELFTEST_EXE_OWNER_UID、検証の起点は ..._EXE_WALK_BASE で差し替え、
# root_exe_is_safe を本体のスクリプトから取り出して直接呼ぶ（起点より上の /tmp 等は検査しない）。
walk="$work/walk"
rm -rf -- "$walk"; mkdir -p "$walk/ok/bin" "$walk/gw/bin" "$walk/ow/bin" "$walk/st/bin" "$walk/lk/real"
chmod 755 "$walk" "$walk/ok" "$walk/ok/bin" "$walk/lk" "$walk/lk/real"
chmod 775 "$walk/gw"; chmod 755 "$walk/gw/bin"
chmod 757 "$walk/ow"; chmod 755 "$walk/ow/bin"
chmod 1777 "$walk/st"; chmod 755 "$walk/st/bin"
for d in ok gw ow st; do printf '#!/bin/sh\nexit 0\n' >"$walk/$d/bin/tool"; chmod 755 "$walk/$d/bin/tool"; done
printf '#!/bin/sh\nexit 0\n' >"$walk/lk/real/tool"; chmod 755 "$walk/lk/real/tool"
printf '#!/bin/sh\nexit 0\n' >"$walk/ok/bin/tool-gwx"; chmod 775 "$walk/ok/bin/tool-gwx"
ln -s real "$walk/lk/dirlink"                     # 相対 symlink（解決先は安全）
ln -s ../ow/bin/tool "$walk/lk/to-unsafe-file"    # 解決先の祖先（ow）が other 書き込み可
ln -s "$walk/ok/bin/tool" "$walk/lk/abs"          # 起点指定では絶対 symlink を拒否する
ln -s loop2 "$walk/lk/loop1"; ln -s loop1 "$walk/lk/loop2"
walk_defs="$(sed -n '/^root_exe_is_safe()/,/^if \[ "\$mode" = "own" \]; then$/p' "$target" | sed '$d')"
[ -n "$walk_defs" ] || { fail "walk-extract-definitions"; walk_defs=':'; }
walk_check() { # <名前> <期待 rc> <パス> [所有者 uid]
  local name="$1" want="$2" path="$3" owner="${4:-$(id -u)}" r=0
  (
    eval "$walk_defs"
    FANDHE_CONCURRENT_MEMORY_SELFTEST=1 FANDHE_CONCURRENT_MEMORY_SELFTEST_EXE_WALK=1 \
      FANDHE_CONCURRENT_MEMORY_SELFTEST_EXE_OWNER_UID="$owner" FANDHE_CONCURRENT_MEMORY_SELFTEST_EXE_WALK_BASE="$walk" \
      root_exe_is_safe "$path"
  ) || r=$?
  [ "$r" = 0 ] || r=1
  expect_eq "$name" "$want" "$r"
}
walk_check "exe-walk-safe-chain-accepted" 0 "$walk/ok/bin/tool"
walk_check "exe-walk-safe-relative-symlink-accepted" 0 "$walk/lk/dirlink/tool"
walk_check "exe-walk-group-writable-ancestor-rejected" 1 "$walk/gw/bin/tool"
walk_check "exe-walk-other-writable-ancestor-rejected" 1 "$walk/ow/bin/tool"
walk_check "exe-walk-sticky-world-writable-ancestor-rejected" 1 "$walk/st/bin/tool"
walk_check "exe-walk-group-writable-file-rejected" 1 "$walk/ok/bin/tool-gwx"
walk_check "exe-walk-symlink-into-unsafe-ancestor-rejected" 1 "$walk/lk/to-unsafe-file"
walk_check "exe-walk-absolute-symlink-outside-base-rejected" 1 "$walk/lk/abs"
walk_check "exe-walk-symlink-loop-rejected" 1 "$walk/lk/loop1"
walk_check "exe-walk-directory-final-rejected" 1 "$walk/ok/bin"
walk_check "exe-walk-missing-rejected" 1 "$walk/ok/bin/nothing"
walk_check "exe-walk-dotdot-escape-rejected" 1 "$walk/../walk/ok/bin/tool"
walk_check "exe-walk-wrong-owner-rejected" 1 "$walk/ok/bin/tool" "$(($(id -u) + 1))"
# 英語以外のロケールでも / と安全な経路が拒否されない（種別を翻訳される %F でなく生のモードで判定する）。
# ja ロケールの stat を模すスタブを PATH の先頭に置く（種別名を日本語に翻訳して返す。%F を使う実装だと全要素が拒否される）。
mkdir -p "$work/jastat"
{
  printf '#!%s\n' "$bash_bin"
  cat <<'STUB'
out="$(/usr/bin/stat "$@")" || exit $?
printf '%s\n' "$out" | sed 's/regular empty file/通常の空ファイル/; s/regular file/通常ファイル/; s/symbolic link/シンボリックリンク/; s/directory/ディレクトリ/'
STUB
} >"$work/jastat/stat"
chmod +x "$work/jastat/stat"
walk_check_ja() { # <名前> <期待 rc> <パス>
  local name="$1" want="$2" path="$3" r=0
  (
    eval "$walk_defs"
    PATH="$work/jastat:$PATH" FANDHE_CONCURRENT_MEMORY_SELFTEST=1 FANDHE_CONCURRENT_MEMORY_SELFTEST_EXE_WALK=1 \
      FANDHE_CONCURRENT_MEMORY_SELFTEST_EXE_OWNER_UID="$(id -u)" FANDHE_CONCURRENT_MEMORY_SELFTEST_EXE_WALK_BASE="$walk" \
      root_exe_is_safe "$path"
  ) || r=$?
  [ "$r" = 0 ] || r=1
  expect_eq "$name" "$want" "$r"
}
walk_check_ja "exe-walk-ja-locale-safe-chain-accepted" 0 "$walk/ok/bin/tool"
walk_check_ja "exe-walk-ja-locale-symlink-accepted" 0 "$walk/lk/dirlink/tool"
walk_check_ja "exe-walk-ja-locale-group-writable-ancestor-rejected" 1 "$walk/gw/bin/tool"
# 本物の / も英語以外のロケールで受理される（root 所有の環境のときだけ。root_dir_ok は起点の / を検査する）。
if [ "$(stat -c %u /)" = 0 ] && [ -n "$(find / -maxdepth 0 ! -perm /022 -print 2>/dev/null)" ]; then
  r=0
  (
    eval "$walk_defs"
    PATH="$work/jastat:$PATH" root_dir_ok / 0
  ) || r=$?
  expect_eq "exe-walk-ja-locale-real-root-accepted" 0 "$r"
fi
# 実行全体: 祖先が group 書き込み可の setpriv は起動前に exit 2 で拒否し、降格コマンドも supervisor も起動しない。
cp -- "$work/setpriv" "$walk/gw/bin/setpriv"; chmod 755 "$walk/gw/bin/setpriv"
: >"$STUB_PIDFILE"
FANDHE_CONCURRENT_MEMORY_SELFTEST_EXE_WALK=1 FANDHE_CONCURRENT_MEMORY_SELFTEST_EXE_OWNER_UID="$(id -u)" \
  FANDHE_CONCURRENT_MEMORY_SELFTEST_EXE_WALK_BASE="$walk" run_target --count 2 --trials 1 --setpriv "$walk/gw/bin/setpriv"
expect_eq "exe-walk-setpriv-unsafe-ancestor-exit2" 2 "$rc"
expect_has "exe-walk-setpriv-unsafe-ancestor-stderr" "$errf" "--setpriv must be a regular root-owned executable"
expect_eq "exe-walk-setpriv-unsafe-ancestor-no-residual" 0 "$(alive_stub_count)"
rm -rf -- "$walk"

# --- 12zd. 作業ディレクトリの検証に失敗しても、作ったディレクトリを黙って残さず場所を報告する（SUP-2・CORE-9） ---
# 形式が合わない場合: 何を指すか信用できないので削除せず、表示できるパスを報告する（exit 2）。
rm -rf -- "$work/oddtmp"
STUB_MKTEMP_PRINT="$work/oddtmp" run_target --count 2 --trials 1
expect_eq "user-tmp-bad-format-exit2" 2 "$rc"
expect_has "user-tmp-bad-format-stderr" "$errf" "the user work directory has an unexpected path format; it was left in place and not removed (path: $work/oddtmp)"
if [ -d "$work/oddtmp" ]; then pass "user-tmp-bad-format-left-in-place"; else fail "user-tmp-bad-format-left-in-place"; fi
expect_eq "user-tmp-bad-format-no-residual" 0 "$(alive_stub_count)"
rm -rf -- "$work/oddtmp"
# 表示できない文字を含むパスは、パスを出さずに「表示不能」とだけ報告する。
STUB_MKTEMP_PRINT="$work/odd tmp" run_target --count 2 --trials 1
expect_eq "user-tmp-unprintable-exit2" 2 "$rc"
expect_has "user-tmp-unprintable-stderr" "$errf" "unexpected path format (unprintable); it was left in place and not removed"
rm -rf -- "$work/odd tmp"
# 形式は合うが所有者が違う場合: 形式不一致とは別のメッセージで、パスを報告して削除しない（exit 2）。
owner_dir="/tmp/fandhe-concurrent-user.Zz9Zz9"
rm -rf -- "$owner_dir"
STUB_MKTEMP_PRINT="$owner_dir" FANDHE_CONCURRENT_MEMORY_SELFTEST_USER_TMP_OWNER_UID="$(($(id -u) + 1))" run_target --count 2 --trials 1
expect_eq "user-tmp-wrong-owner-exit2" 2 "$rc"
expect_has "user-tmp-wrong-owner-stderr" "$errf" "the user work directory is not owned by --run-as user; it was left in place and not removed (path: $owner_dir)"
if [ -d "$owner_dir" ]; then pass "user-tmp-wrong-owner-left-in-place"; else fail "user-tmp-wrong-owner-left-in-place"; fi
rm -rf -- "$owner_dir"

# --- 13. 引数エラーは exit 2 ---
expect_rc2() { # <名前> <引数...>
  local name="$1"; shift
  local r=0
  "$bash_bin" "$target" "$@" >/dev/null 2>&1 || r=$?
  expect_eq "$name" 2 "$r"
}
base=(--bin-dir "$work/bin" --systemd-run "$work/systemd-run" --bundle "$work/bundle" --target own "${ra[@]}")
expect_rc2 "arg-relative-bin-dir" --bin-dir bin --bundle "$work/bundle" --target own
expect_rc2 "arg-legacy-launcher" --launcher "$stub" --bundle "$work/bundle" --target own
expect_rc2 "arg-bin-dir-missing-supervisor" --bin-dir "$work" --bundle "$work/bundle" --target own
expect_rc2 "arg-missing-bin-dir" --bundle "$work/bundle" --target own
expect_rc2 "arg-count-zero" "${base[@]}" --count 0
expect_rc2 "arg-count-over-limit" "${base[@]}" --count 1025
expect_rc2 "arg-count-leading-zero" "${base[@]}" --count 08
expect_rc2 "arg-trials-zero" "${base[@]}" --trials 0
expect_rc2 "arg-bad-target" --bin-dir "$work/bin" --systemd-run "$work/systemd-run" --bundle "$work/bundle" --target 'Bad Target'
expect_rc2 "arg-missing-target" --bin-dir "$work/bin" --systemd-run "$work/systemd-run" --bundle "$work/bundle"
expect_rc2 "arg-mode-docker-with-launcher" "${base[@]}" --mode docker
expect_rc2 "arg-proc-root-without-env" "${base[@]}" --proc-root "$work/fake"
expect_rc2 "arg-bad-bundle" --bin-dir "$work/bin" --systemd-run "$work/systemd-run" --bundle "$work/nonexistent" --target own
expect_rc2 "arg-bad-format" "${base[@]}" --format yaml
expect_rc2 "arg-unknown" "${base[@]}" --bogus
expect_rc2 "arg-output-dir" "${base[@]}" --output "$work"
mkdir -p "$work/ow" "$work/oreal"
chmod 777 "$work/ow"
chmod 700 "$work/oreal"
ln -s "$work/oreal" "$work/olink"
expect_rc2 "arg-output-parent-world-writable" "${base[@]}" --output "$work/ow/o.json"
expect_rc2 "arg-output-parent-symlink" "${base[@]}" --output "$work/olink/o.json"
mkdir -p "$work/oreal/sub"
chmod 700 "$work/oreal/sub"
expect_rc2 "arg-output-ancestor-symlink" "${base[@]}" --output "$work/olink/sub/o.json"
# 親が安全でも、他のユーザーが書き込める祖先（sticky なし）があれば拒否する（検査後の差し替え防止）
mkdir -p "$work/oanc/sub"
chmod 700 "$work/oanc/sub"
chmod 777 "$work/oanc"
expect_rc2 "arg-output-ancestor-world-writable" "${base[@]}" --output "$work/oanc/sub/o.json"
# sticky 付きの共有ディレクトリ（/tmp と同じ形）は祖先として受け入れる。出力先の検証を通過したことを、
# その後段の前提確認（uname を差し替えて非 Linux を模擬）で止まる終了コード 3 で照合する
chmod 1777 "$work/oanc"
mkdir -p "$work/fakebin-anc"
printf '#!%s\necho Darwin\n' "$bash_bin" >"$work/fakebin-anc/uname"
chmod +x "$work/fakebin-anc/uname"
r=0
PATH="$work/fakebin-anc:$PATH" "$bash_bin" "$target" "${base[@]}" --output "$work/oanc/sub/o.json" >/dev/null 2>"$errf" || r=$?
expect_eq "arg-output-ancestor-sticky-accepted" 3 "$r"
expect_has "arg-output-ancestor-sticky-reaches-prereq" "$errf" "unsupported-os: only Linux is supported"
expect_rc2 "arg-output-dotdot" "${base[@]}" --output "$work/oreal/../oreal/o.json"
expect_rc2 "arg-min-procs-one" "${base[@]}" --min-procs 1
expect_rc2 "arg-idle-window-range" "${base[@]}" --idle-window 601
expect_rc2 "arg-bad-id-prefix" "${base[@]}" --id-prefix 'A;b'

# --help は 0
r=0
"$bash_bin" "$target" --help >"$out" 2>/dev/null || r=$?
expect_eq "help-exit0" 0 "$r"
expect_has "help-mentions-task" "$out" "TASK-50.1"
expect_has "help-mentions-task-50-2" "$out" "TASK-50.2"

# ==========================================================================================
# docker モード・report モード（TASK-50.2・CORE-9・SUP-1。実 Docker は使わず、スタブ docker CLI と疑似 /proc で照合する）
# ==========================================================================================
# スタブ docker CLI の挙動は環境変数で切り替える（計測スクリプトから継承される）:
#   STUB_DK_DIR: スタブの状態ディレクトリ（c/<id>/ にコンテナ記録、rm.log に docker rm -f の対象 ID を追記）
#   FAKE_PROC: 疑似 /proc のルート。コンテナごとに shim（comm=containerd-shim）と init（shim の子）を書く
#   STUB_DK_INIT_BY_TRIAL: 試行ごとの init の Pss（kB。カンマ区切り。既定 1000）。shim の Pss は STUB_DK_SHIM_PSS（既定 100）
#   STUB_DK_NO_IMAGE=1: image inspect を失敗させる / STUB_DK_FOREIGN=1: 計測前から他のコンテナが稼働している
#   STUB_DK_RUN_FAIL_I=<i ...>: i 番目（空白区切りで複数可）の docker run が失敗する / STUB_DK_EXITED_I=<i>: i 番目が exited で起動する
#   STUB_DK_NO_CIDFILE_I=<i>: i 番目はコンテナを作るが cidfile を書かない（所有を証明できないコンテナの模擬）
#   STUB_DK_REMOTE=1: running を報告するが Pid がローカルの /proc に無い（リモートデーモンの模擬）
#   STUB_DK_EXIT_AFTER=<n>: 1 番目のコンテナが n 回目の inspect の後に exited を報告する（集計中の終了の模擬）
#   STUB_DK_ZERO_PSS=1 / STUB_DK_BAD_PSS=<文字列> / STUB_DK_NO_SMAPS=1: 値の異常 / STUB_DK_SHIM_COMM=<名前>: shim の comm
#   STUB_DK_RM_FAIL=1: docker rm -f が何もせず失敗する / STUB_DK_RUN_SLEEP=<秒>: docker run が作成前に待つ
#   STUB_DK_RUN_HANG_I=<i>: i 番目の docker run がコンテナを作って cidfile を書いた後、終わらない
#   STUB_DK_RUN_IGNORE_TERM=1: docker run が TERM を無視する（待機中の sleep も無視を継承する）
#   STUB_DK_FOREIGN_LATE=1 / STUB_DK_FOREIGN_AFTER_RM=1: 集計後 / 1 試行目の後始末後に別コンテナが稼働している
#   STUB_SEED_EXTRA_DAEMON=<comm>: 疑似 /proc に 2 つ目のデーモン（別 pid）を置く
#   STUB_SEED_NO_DOCKERD=1: 疑似 /proc に dockerd を置かない
#   STUB_SEED_NO_CONTAINERD=1: 疑似 /proc に containerd を置かない
dkstub="$work/stub-docker"
{
  printf '#!%s\n' "$bash_bin"
  cat <<'STUB'
# スタブ docker CLI。デーモン起動・実コンテナは使わない。
st="$STUB_DK_DIR"
cmd="${1:-}"
shift || true
mkproc() { # <pid> <comm> <ppid> <pss 表記> <rss 用の数値> <children> <cgroup>
  mkdir -p "$FAKE_PROC/$1/task/$1"
  printf '%s\n' "$2" >"$FAKE_PROC/$1/comm"
  printf 'Name: %s\nPPid:\t%s\nVmRSS: %s kB\n' "$2" "$3" "$(($5 * 2))" >"$FAKE_PROC/$1/status"
  if [ -z "${STUB_DK_NO_SMAPS:-}" ]; then printf 'Rss: 1 kB\nPss: %s kB\n' "$4" >"$FAKE_PROC/$1/smaps_rollup"; fi
  printf '%s \n' "$6" >"$FAKE_PROC/$1/task/$1/children"
  printf '0::%s\n' "$7" >"$FAKE_PROC/$1/cgroup"
}
case "$cmd" in
  image)
    [ -z "${STUB_DK_NO_IMAGE:-}" ] || { echo "stub: no such image" >&2; exit 1; }
    exit 0
    ;;
  ps)
    filter=""
    while [ $# -gt 0 ]; do
      if [ "$1" = "--filter" ]; then filter="${2#label=}"; shift; fi
      shift
    done
    if [ -z "$filter" ]; then
      if [ -n "${STUB_DK_FOREIGN:-}" ]; then printf '%064d\n' 7; fi
      # 実 docker は所有コンテナも列挙する（running のものだけ）。
      for d in "$st"/c/*/; do
        [ -d "$d" ] || continue
        read -r cs _ <"$d/state" || true
        if [ "$cs" = "running" ]; then basename "$d"; fi
      done
      # 計測中に別コンテナが起動した模擬: 所有コンテナが存在する間（集計後の確認）に現れる。
      if [ -n "${STUB_DK_FOREIGN_LATE:-}" ] && [ -n "$(ls -A "$st/c" 2>/dev/null)" ]; then printf '%064d\n' 8; fi
      # 後続試行の開始時の模擬: 1 試行目の後始末（rm -f）の後に現れる。
      if [ -n "${STUB_DK_FOREIGN_AFTER_RM:-}" ] && [ -s "$st/rm.log" ]; then printf '%064d\n' 9; fi
      exit 0
    fi
    for d in "$st"/c/*/; do
      [ -d "$d" ] || continue
      if [ "$(cat "$d/label" 2>/dev/null)" = "$filter" ]; then basename "$d"; fi
    done
    exit 0
    ;;
  run)
    cidfile=""
    label=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --cidfile) cidfile="$2"; shift 2 ;;
        --label) label="$2"; shift 2 ;;
        --pull) shift 2 ;;
        -d) shift ;;
        *) break ;;
      esac
    done
    base="$(basename "$cidfile" .cid)"
    idx="${base##*-}"
    rest="${base%-*}"
    trial="${rest##*-}"
    [ -z "${STUB_DK_RUN_IGNORE_TERM:-}" ] || trap '' TERM
    [ -z "${STUB_DK_RUN_SLEEP:-}" ] || sleep "$STUB_DK_RUN_SLEEP"
    if [[ " ${STUB_DK_RUN_FAIL_I:-} " = *" $idx "* ]]; then echo "stub: run failed" >&2; exit 125; fi
    id="$(printf '%016x%016x%016x%016x' "$BASHPID" "${EPOCHREALTIME//./}" "$RANDOM" "$RANDOM")"
    mkdir -p "$st/c/$id"
    printf '%s' "$label" >"$st/c/$id/label"
    printf '%s' "$idx" >"$st/c/$id/idx"
    state=running
    shim=$((600000 + idx * 10))
    init=$((shim + 1))
    if [ "${STUB_DK_EXITED_I:-}" = "$idx" ]; then state=exited; init=0; fi
    printf '%s %s' "$state" "$init" >"$st/c/$id/state"
    if [ "$state" = "running" ] && [ -z "${STUB_DK_REMOTE:-}" ]; then
      IFS=, read -ra vals <<<"${STUB_DK_INIT_BY_TRIAL:-1000}"
      v="${vals[$((trial - 1))]:-${vals[0]}}"
      sp="${STUB_DK_SHIM_PSS:-100}"
      vtxt="$v"
      stxt="$sp"
      if [ -n "${STUB_DK_ZERO_PSS:-}" ]; then v=0; sp=0; vtxt=0; stxt=0; fi
      if [ -n "${STUB_DK_BAD_PSS:-}" ]; then vtxt="$STUB_DK_BAD_PSS"; fi
      mkproc "$shim" "${STUB_DK_SHIM_COMM:-containerd-shim}" 1 "$stxt" "$sp" "$init" /system.slice/containerd.service
      mkproc "$init" sleep "$shim" "$vtxt" "$v" "" "/system.slice/docker-$idx.scope"
      printf '%s %s' "$shim" "$init" >"$st/c/$id/pids"
    fi
    [ "${STUB_DK_NO_CIDFILE_I:-}" = "$idx" ] || printf '%s' "$id" >"$cidfile"
    [ "${STUB_DK_RUN_HANG_I:-}" != "$idx" ] || exec sleep 60
    echo "$id"
    exit 0
    ;;
  inspect)
    if [ "$2" = '{{.State.Status}} {{.Created}} {{.State.StartedAt}}' ]; then
      read -r state _ <"$st/c/$3/state"
      echo "$state ${STUB_DK_CREATED:-2026-01-02T03:04:05.6Z} 0001-01-01T00:00:00Z"
      exit 0
    fi
    [ "$1" = "-f" ] && [ "$2" = '{{.State.Status}} {{.State.Pid}}' ] || { echo "stub: unexpected inspect format" >&2; exit 1; }
    id="$3"
    [ -d "$st/c/$id" ] || { echo "stub: no such container" >&2; exit 1; }
    n=0
    [ ! -f "$st/c/$id/calls" ] || n="$(cat "$st/c/$id/calls")"
    n=$((n + 1))
    printf '%s' "$n" >"$st/c/$id/calls"
    read -r state pid <"$st/c/$id/state"
    if [ -n "${STUB_DK_EXIT_AFTER:-}" ] && [ "$(cat "$st/c/$id/idx")" = "1" ] && [ "$n" -gt "$STUB_DK_EXIT_AFTER" ]; then
      state=exited
      pid=0
      read -r shim init <"$st/c/$id/pids" || true
      rm -rf "$FAKE_PROC/${init:-0}" "$FAKE_PROC/${shim:-0}"
    fi
    echo "$state $pid"
    exit 0
    ;;
  rm)
    shift   # -f
    for id in "$@"; do echo "$id" >>"$st/rm.log"; done
    [ -z "${STUB_DK_RM_FAIL:-}" ] || { echo "stub: rm failed" >&2; exit 1; }
    for id in "$@"; do
      if [ -f "$st/c/$id/pids" ]; then
        read -r shim init <"$st/c/$id/pids"
        rm -rf "$FAKE_PROC/$init" "$FAKE_PROC/$shim"
      fi
      rm -rf "$st/c/$id"
    done
    exit 0
    ;;
  *) echo "stub: unsupported command: $cmd" >&2; exit 1 ;;
esac
STUB
} >"$dkstub"
chmod +x "$dkstub"

# 疑似 /proc と状態ディレクトリを初期化し、デーモン（dockerd: Pss 2000kB・containerd: Pss 500kB）を置く。
dk_reset() {
  rm -rf "$work/fake" "$work/dk"
  mkdir -p "$work/fake" "$work/dk/c"
  : >"$work/dk/rm.log"
  local pid comm pss
  local specs=("500001 dockerd 2000" "500002 containerd 500")
  if [ -n "${STUB_SEED_EXTRA_DAEMON:-}" ]; then specs+=("500003 ${STUB_SEED_EXTRA_DAEMON} 700"); fi
  for spec in "${specs[@]}"; do
    read -r pid comm pss <<<"$spec"
    if [ "$comm" = "dockerd" ] && [ -n "${STUB_SEED_NO_DOCKERD:-}" ]; then continue; fi
    if [ "$comm" = "containerd" ] && [ -n "${STUB_SEED_NO_CONTAINERD:-}" ]; then continue; fi
    mkdir -p "$work/fake/$pid/task/$pid"
    printf '%s\n' "$comm" >"$work/fake/$pid/comm"
    printf 'Name: %s\nVmRSS: %s kB\n' "$comm" "$((pss * 2))" >"$work/fake/$pid/status"
    printf 'Rss: 1 kB\nPss: %s kB\n' "$pss" >"$work/fake/$pid/smaps_rollup"
    : >"$work/fake/$pid/task/$pid/children"
    printf '0::/system.slice/%s.service\n' "${comm/dockerd/docker}" >"$work/fake/$pid/cgroup"
    printf '%s (%s) S 1 0 0 0 0 0 0 0 0 0 100 50 0 0 0 0 1 0 7777\n' "$pid" "$comm" >"$work/fake/$pid/stat"
  done
}
run_dk() { # <計測スクリプトへの引数...>
  rc=0
  dk_reset
  ${DK_SEED:-:}
  : >"$out"; : >"$errf"
  STUB_DK_DIR="$work/dk" FAKE_PROC="$work/fake" FANDHE_CONCURRENT_MEMORY_SELFTEST=1 \
    "${run_wrap[@]}" "$bash_bin" "$target" --mode docker --docker "$dkstub" --target docker --settle 0 --proc-root "$work/fake" "$@" >"$out" 2>"$errf" || rc=$?
}
dk_remaining() { find "$work/dk/c" -mindepth 1 -maxdepth 1 -type d | wc -l; }
dk_rm_count() { wc -l <"$work/dk/rm.log"; }
# スタブ docker CLI（とそれを包む timeout）の生存数。cmdline にスタブのパスを含むプロセスを数える。
alive_dk_client_count() { pgrep -fc -- "${work}/stub-docker" 2>/dev/null || true; }
# docker モードを起動し、1 秒後（docker run の待機中）に SIGTERM を送って終了コードを r へ入れる。
run_dk_sigterm() { # <計測スクリプトへの引数...>
  local sig_pid
  dk_reset
  : >"$out"; : >"$errf"
  STUB_DK_DIR="$work/dk" FAKE_PROC="$work/fake" FANDHE_CONCURRENT_MEMORY_SELFTEST=1 \
    "$bash_bin" "$target" --mode docker --docker "$dkstub" --target docker --settle 0 --proc-root "$work/fake" "$@" >"$out" 2>"$errf" &
  sig_pid=$!
  sleep 1
  kill -TERM "$sig_pid"
  r=0
  wait "$sig_pid" || r=$?
}

# --- D1. 正常系: 5 個・3 試行。デーモン 2500 + 5 * (shim 100 + init x) ---
export STUB_DK_INIT_BY_TRIAL="1000,3000,2000"
run_dk --count 5 --trials 3
expect_eq "dk-ok-exit0" 0 "$rc"
expect_eq "dk-ok-mode" docker "$(jq -r '.mode' "$out")"
expect_eq "dk-ok-method" docker-daemons-and-shim-trees "$(jq -r '.method' "$out")"
expect_eq "dk-ok-image" alpine:3.20 "$(jq -r '.params.image' "$out")"
expect_eq "dk-ok-n-started-min" 5 "$(jq -r '.n_started_min' "$out")"
expect_eq "dk-ok-trial-pss" "8000,18000,13000" "$(jq -r '[.trial_results[].pss_total_kb] | join(",")' "$out")"
expect_eq "dk-ok-pss-median" 13000 "$(jq -r '.metrics.concurrent_5_pss_median_kb.value' "$out")"
expect_eq "dk-ok-rss-median" 26000 "$(jq -r '.metrics.concurrent_5_rss_median_kb.value' "$out")"
expect_eq "dk-ok-daemon-pss" "2500,2500,2500" "$(jq -r '[.trial_results[].daemon_pss_kb] | join(",")' "$out")"
expect_eq "dk-ok-containers-pss" "5500,15500,10500" "$(jq -r '[.trial_results[].containers_pss_kb] | join(",")' "$out")"
expect_eq "dk-ok-daemon-process-count" 2 "$(jq -r '.trial_results[0].daemon_process_count' "$out")"
expect_eq "dk-ok-process-count" 12 "$(jq -r '.trial_results[0].process_count' "$out")"
expect_eq "dk-ok-behavior" "CORE-9,SUP-1" "$(jq -r '.behavior | join(",")' "$out")"
expect_eq "dk-ok-no-path-leak" 0 "$(grep -c -F "$work" "$out" || true)"
expect_eq "dk-ok-no-container-id-leak" 0 "$(grep -c -E '[0-9a-f]{64}' "$out" || true)"
# 試行ごとに所有 ID 5 件を docker rm -f し（3 試行で 15 件）、残存は 0
expect_eq "dk-ok-rm-count" 15 "$(dk_rm_count)"
expect_eq "dk-ok-no-residual" 0 "$(dk_remaining)"
expect_eq "dk-ok-unique-rm-ids" 15 "$(sort -u "$work/dk/rm.log" | wc -l)"
# own と同じ check-bench-regression.sh のスキーマ互換
rc2=0
"$bash_bin" "$bench_check" "$work/baseline.json" "$out" >/dev/null 2>&1 || rc2=$?
expect_eq "dk-bench-regression-schema-compat" 0 "$rc2"
cp "$out" "$work/dk-ok.json"
unset STUB_DK_INIT_BY_TRIAL

# --- D1b. アイドル時の CPU 使用量: shim は containerd と同じ cgroup なので 2 + コンテナ 2 = 4 cgroup。デーモンは 1 tick ずつ ---
for c in docker.service containerd.service docker-1.scope docker-2.scope; do
  mkdir -p "$work/cgfs/system.slice/$c"
  printf 'usage_usec 5000000\n' >"$work/cgfs/system.slice/$c/cpu.stat"
done
CPU_STEP=100000 run_dk --count 2 --trials 1 --idle-window 1
expect_eq "idle-dk-exit0" 0 "$rc"
expect_eq "idle-dk-values" "400000,$((2 * 1000000 / $(getconf CLK_TCK))),4" "$(jq -r '.trial_results[0].idle_cpu | [.usage_usec, .daemon_usec, .cgroup_count] | join(",")' "$out")"
CPU_STEP=100000 CPU_START=8888 run_dk --count 2 --trials 1 --idle-window 1
expect_eq "idle-dk-daemon-restart-exit1" 1 "$rc"
expect_has "idle-dk-daemon-restart-stderr" "$errf" "reason=idle-cpu-unavailable"
expect_eq "idle-dk-daemon-restart-no-residual" 0 "$(dk_remaining)"
rm -rf -- "$work/cgfs/system.slice"

# --- D2. 既定 --count は 50（50/50 起動）。デーモン 2500 + 50 * (100 + 1000) ---
run_dk --trials 1 --timeout 60
expect_eq "dk-default-count50-exit0" 0 "$rc"
expect_eq "dk-default-count50-started" 50 "$(jq -r '.n_started_min' "$out")"
expect_eq "dk-default-count50-pss" 57500 "$(jq -r '.metrics.concurrent_50_pss_median_kb.value' "$out")"
expect_eq "dk-default-count50-rm-count" 50 "$(dk_rm_count)"
expect_eq "dk-default-count50-no-residual" 0 "$(dk_remaining)"

# --- D3. text 形式は own と共通の 4 行、--output は成功時のみ公開 ---
run_dk --count 3 --trials 1 --format text --output "$work/dk-pub.txt"
expect_eq "dk-text-exit0" 0 "$rc"
expect_has "dk-text-started" "$work/dk-pub.txt" "started=3/3"
expect_has "dk-text-pss" "$work/dk-pub.txt" "pss_median_kb=5800"
expect_eq "dk-text-stdout-empty" 0 "$(wc -c <"$out")"
echo keep >"$work/dk-existing.json"
run_dk --count 2 --trials 1 --output "$work/dk-existing.json"
expect_eq "dk-output-exists-exit2" 2 "$rc"
expect_eq "dk-output-exists-unchanged" keep "$(cat "$work/dk-existing.json")"

# --- D4. 起動不足: 1 個が exited → exit 1・結果は公開されない・後始末 ---
STUB_DK_EXITED_I=3 run_dk --count 5 --trials 1 --output "$work/dk-never.json"
expect_eq "dk-exited-exit1" 1 "$rc"
expect_has "dk-exited-stderr" "$errf" "startup-incomplete: trial=1 started=4/5"
expect_eq "dk-exited-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "dk-exited-no-output-file" 0 "$(find "$work" -maxdepth 1 -name 'dk-never.json*' | wc -l)"
expect_eq "dk-exited-rm-count" 5 "$(dk_rm_count)"
expect_eq "dk-exited-no-residual" 0 "$(dk_remaining)"

# docker run の失敗 → exit 1（残りは後始末される）
STUB_DK_RUN_FAIL_I=2 run_dk --count 5 --trials 1
expect_eq "dk-run-fail-exit1" 1 "$rc"
expect_has "dk-run-fail-reported" "$errf" "docker-run-failed: trial=1 failed=1/5"
expect_eq "dk-run-fail-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "dk-run-fail-no-residual" 0 "$(dk_remaining)"

# 期限切れ（docker run が --timeout を超える）→ exit 1 かつ所定時間内。作成済みの分は後始末される
start=$SECONDS
STUB_DK_RUN_SLEEP=30 run_dk --count 3 --trials 1 --timeout 2
expect_eq "dk-timeout-exit1" 1 "$rc"
if [ $((SECONDS - start)) -le 25 ]; then pass "dk-timeout-bounded-time"; else fail "dk-timeout-bounded-time"; fi
expect_eq "dk-timeout-no-residual" 0 "$(dk_remaining)"
expect_eq "dk-timeout-before-create-reported" 1 "$(grep -cE 'docker-run-timeout: id=fc-bench50-1-1 elapsed_secs=[0-9]* now=[0-9TZ:-]* cid=no' "$errf")"

# 作成の後で止まった docker run → 期限切れの記録に docker 側の状態と時刻・ホストの負荷が残る（合否は exit 1 のまま。#5994）
dk_hang_load() { mkdir -p "$work/fake/pressure"; echo "1.50 2.00 3.00 1/200 999" >"$work/fake/loadavg"; echo "some avg10=12.00" >"$work/fake/pressure/io"; }
DK_SEED=dk_hang_load STUB_DK_RUN_HANG_I=2 run_dk --count 3 --trials 1 --timeout 2
expect_eq "dk-hang-exit1" 1 "$rc"
expect_eq "dk-hang-state" 1 "$(grep -cE 'docker-run-timeout: id=fc-bench50-1-2 elapsed_secs=[0-9]* now=[0-9TZ:-]* cid=yes state=running created=2026-01-02T03:04:05.6Z started=0001-01-01T00:00:00Z' "$errf")"
expect_eq "dk-hang-only-timed-out" 1 "$(grep -c 'docker-run-timeout:' "$errf")"
expect_has "dk-hang-loadavg" "$errf" "docker-run-timeout-host: trial=1 loadavg: 1.50 2.00 3.00 1/200 999"
expect_has "dk-hang-pressure" "$errf" "docker-run-timeout-host: trial=1 pressure/io: some avg10=12.00"
expect_eq "dk-hang-no-container-id-leak" 0 "$(grep -c -E '[0-9a-f]{64}' "$errf" || true)"
expect_eq "dk-hang-no-residual" 0 "$(dk_remaining)"
STUB_DK_CREATED='bad;value' STUB_DK_RUN_HANG_I=1 run_dk --count 1 --trials 1 --timeout 2
expect_eq "dk-hang-bad-inspect" 1 "$(grep -cE 'docker-run-timeout: id=fc-bench50-1-1 .*cid=yes inspect=failed' "$errf")"
# 先頭 5 件（表示の上限）が通常の失敗で 6 件目だけが期限切れ → 個別の行は出ず、ホストの負荷は残る（#5998）
DK_SEED=dk_hang_load STUB_DK_RUN_FAIL_I="1 2 3 4 5" STUB_DK_RUN_HANG_I=6 run_dk --count 6 --trials 1 --timeout 2
expect_eq "dk-late-timeout-exit1" 1 "$rc"
expect_has "dk-late-timeout-failed" "$errf" "docker-run-failed: trial=1 failed=6/6"
expect_eq "dk-late-timeout-shown" 5 "$(grep -c 'docker-run-failed: id=.* exit=125' "$errf")"
expect_eq "dk-late-timeout-no-id-line" 0 "$(grep -c 'docker-run-timeout:' "$errf" || true)"
expect_has "dk-late-timeout-loadavg" "$errf" "docker-run-timeout-host: trial=1 loadavg: 1.50 2.00 3.00 1/200 999"
expect_eq "dk-late-timeout-no-residual" 0 "$(dk_remaining)"

# --- D5. 値の異常は合算せず exit 1 ---
STUB_DK_ZERO_PSS=1 run_dk --count 3 --trials 1
expect_eq "dk-zero-pss-exit1" 1 "$rc"
expect_has "dk-zero-pss-stderr" "$errf" "zero_pss_count=3"
expect_eq "dk-zero-pss-no-residual" 0 "$(dk_remaining)"
STUB_DK_BAD_PSS=abc run_dk --count 3 --trials 1
expect_eq "dk-nonnumeric-exit1" 1 "$rc"
expect_has "dk-nonnumeric-stderr" "$errf" "non-numeric-memory-value"
STUB_DK_NO_SMAPS=1 run_dk --count 3 --trials 1
expect_eq "dk-unreadable-exit1" 1 "$rc"
expect_has "dk-unreadable-stderr" "$errf" "unreadable-memory-value"
expect_eq "dk-unreadable-no-residual" 0 "$(dk_remaining)"

# --- D6. shim の検証: comm 不一致・Pid がローカルに無い（リモートデーモン）は exit 1 ---
STUB_DK_SHIM_COMM=runc run_dk --count 3 --trials 1
expect_eq "dk-shim-comm-exit1" 1 "$rc"
expect_has "dk-shim-comm-stderr" "$errf" "shim-comm-mismatch"
expect_eq "dk-shim-comm-no-residual" 0 "$(dk_remaining)"
STUB_DK_REMOTE=1 run_dk --count 3 --trials 1
expect_eq "dk-remote-exit1" 1 "$rc"
expect_has "dk-remote-stderr" "$errf" "startup-incomplete: trial=1 started=0/3"
expect_eq "dk-remote-no-residual" 0 "$(dk_remaining)"

# --- D7. 計測前の拒否: 他コンテナ稼働・イメージ未取得・dockerd 不在（いずれも docker run を起動しない） ---
STUB_DK_FOREIGN=1 run_dk --count 3 --trials 1
expect_eq "dk-foreign-exit1" 1 "$rc"
expect_has "dk-foreign-stderr" "$errf" "foreign-containers-running"
expect_eq "dk-foreign-no-run" 0 "$(dk_remaining)"
STUB_DK_NO_IMAGE=1 run_dk --count 3 --trials 1
expect_eq "dk-no-image-exit1" 1 "$rc"
expect_has "dk-no-image-stderr" "$errf" "image-not-present"
STUB_SEED_NO_DOCKERD=1 run_dk --count 3 --trials 1
expect_eq "dk-no-dockerd-exit1" 1 "$rc"
expect_has "dk-no-dockerd-stderr" "$errf" "docker-daemon-not-local"
expect_eq "dk-no-dockerd-rm-count" 0 "$(dk_rm_count)"
STUB_SEED_NO_CONTAINERD=1 run_dk --count 3 --trials 1
expect_eq "dk-no-containerd-exit1" 1 "$rc"
expect_has "dk-no-containerd-stderr" "$errf" "no containerd process found locally"
expect_eq "dk-no-containerd-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "dk-no-containerd-rm-count" 0 "$(dk_rm_count)"

STUB_SEED_EXTRA_DAEMON=dockerd run_dk --count 3 --trials 1
expect_eq "dk-two-dockerd-exit1" 1 "$rc"
expect_has "dk-two-dockerd-stderr" "$errf" "docker-daemon-ambiguous"
expect_eq "dk-two-dockerd-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "dk-two-dockerd-no-run" 0 "$(dk_remaining)"
STUB_SEED_EXTRA_DAEMON=containerd run_dk --count 3 --trials 1
expect_eq "dk-two-containerd-exit1" 1 "$rc"
expect_has "dk-two-containerd-stderr" "$errf" "docker-daemon-ambiguous"
STUB_DK_FOREIGN_LATE=1 run_dk --count 3 --trials 1
expect_eq "dk-foreign-late-exit1" 1 "$rc"
expect_has "dk-foreign-late-stderr" "$errf" "phase=after-measurement"
expect_eq "dk-foreign-late-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "dk-foreign-late-no-residual" 0 "$(dk_remaining)"
STUB_DK_FOREIGN_AFTER_RM=1 run_dk --count 3 --trials 2
expect_eq "dk-foreign-trial2-exit1" 1 "$rc"
expect_has "dk-foreign-trial2-stderr" "$errf" "trial=2 phase=trial-start"
expect_eq "dk-foreign-trial2-stdout-empty" 0 "$(wc -c <"$out")"

# --- D8. 集計中にコンテナが終了したら exit 1（CORE-9。N 個同時稼働時の値ではない） ---
STUB_DK_EXIT_AFTER=2 run_dk --count 3 --trials 1
expect_eq "dk-mid-exit-exit1" 1 "$rc"
expect_has "dk-mid-exit-stderr" "$errf" "container-exited-during-measurement"
expect_eq "dk-mid-exit-stdout-empty" 0 "$(wc -c <"$out")"
expect_eq "dk-mid-exit-no-residual" 0 "$(dk_remaining)"

# --- D9. 後始末: rm -f の失敗は exit 4（他の失敗より優先）。所有を証明できないコンテナには rm を呼ばない ---
STUB_DK_RM_FAIL=1 run_dk --count 3 --trials 1
expect_eq "dk-rm-fail-exit4" 4 "$rc"
expect_has "dk-rm-fail-stderr" "$errf" "cleanup-failed"
expect_eq "dk-rm-fail-stdout-empty" 0 "$(wc -c <"$out")"
STUB_DK_NO_CIDFILE_I=3 run_dk --count 5 --trials 1
expect_eq "dk-unowned-exit4" 4 "$rc"
expect_has "dk-unowned-stderr" "$errf" "not provable by cidfile, left untouched: 1"
expect_eq "dk-unowned-rm-count" 4 "$(dk_rm_count)"
expect_eq "dk-unowned-remaining" 1 "$(dk_remaining)"

# --- D10. SIGTERM 中断でも所有 ID を後始末して 143（作成途中のクライアントを待ってから rm -f する） ---
STUB_DK_RUN_SLEEP=2 run_dk_sigterm --count 4 --trials 1 --timeout 20
expect_eq "dk-sigterm-exit143" 143 "$r"
expect_has "dk-sigterm-stderr" "$errf" "interrupted: received signal (exit 143); running cleanup"
expect_eq "dk-sigterm-rm-count" 4 "$(dk_rm_count)"
expect_eq "dk-sigterm-no-residual" 0 "$(dk_remaining)"

# --- D10b. 中断時、終わらない docker run クライアントは timeout と docker CLI の両方を終了・回収してから
#     後始末を終える（REPAIR-5。timeout だけを SIGKILL すると、docker CLI が孤児として残り、cidfile の削除後に
#     コンテナを作り得る）。docker run は TERM を無視して 40 秒待つ。計測側の TERM → timeout の --kill-after で
#     終了し、終了後にクライアントが 1 つも残らず、コンテナも作られない ---
export STUB_DK_RUN_SLEEP=40 STUB_DK_RUN_IGNORE_TERM=1
run_dk_sigterm --count 3 --trials 1 --timeout 120
expect_eq "dk-sigterm-stuck-client-exit143" 143 "$r"
expect_eq "dk-sigterm-stuck-client-none-alive" 0 "$(alive_dk_client_count)"
expect_eq "dk-sigterm-stuck-client-rm-count" 0 "$(dk_rm_count)"
expect_eq "dk-sigterm-stuck-client-no-container" 0 "$(dk_remaining)"
expect_eq "dk-sigterm-stuck-client-stdout-empty" 0 "$(wc -c <"$out")"
# TERM の段階を省いても（selftest 専用フック）、timeout とその子の docker CLI を SIGKILL して回収する
FANDHE_CONCURRENT_MEMORY_SELFTEST_DK_NO_TERM=1 run_dk_sigterm --count 3 --trials 1 --timeout 120
expect_eq "dk-sigterm-kill-client-exit143" 143 "$r"
expect_eq "dk-sigterm-kill-client-none-alive" 0 "$(alive_dk_client_count)"
expect_eq "dk-sigterm-kill-client-no-container" 0 "$(dk_remaining)"
# クライアントを回収できない場合（selftest 専用フックでシグナルを抑止）は、シグナルの 143 より 4 を優先する
FANDHE_CONCURRENT_MEMORY_SELFTEST_NOKILL=1 run_dk_sigterm --count 3 --trials 1 --timeout 120
expect_eq "dk-client-residual-exit4" 4 "$r"
expect_has "dk-client-residual-stderr" "$errf" "cleanup-failed: docker clients still running: pid="
expect_eq "dk-client-residual-count" 3 "$(grep -o 'pid=[0-9]*' "$errf" | wc -l)"
expect_eq "dk-client-residual-stdout-empty" 0 "$(wc -c <"$out")"
# 残存を片付ける（この selftest が起動したスタブと、それを包む timeout だけ）。
pkill -KILL -f -- "${work}/stub-docker" 2>/dev/null || true
sleep 0.5
expect_eq "dk-client-residual-cleaned" 0 "$(alive_dk_client_count)"
unset STUB_DK_RUN_SLEEP STUB_DK_RUN_IGNORE_TERM

# --- D11. 引数: モードごとの必須・拒否（exit 2） ---
dkbase=(--mode docker --docker "$dkstub" --target docker)
expect_rc2 "dk-arg-missing-docker" --mode docker --target docker
expect_rc2 "dk-arg-relative-docker" --mode docker --docker stub-docker --target docker
expect_rc2 "dk-arg-docker-not-executable" --mode docker --docker "$work/bundle" --target docker
expect_rc2 "dk-arg-launcher-rejected" "${dkbase[@]}" --launcher "$stub"
expect_rc2 "dk-arg-bundle-rejected" "${dkbase[@]}" --bundle "$work/bundle"
expect_rc2 "dk-arg-image-dash" "${dkbase[@]}" --image -x
expect_rc2 "dk-arg-image-semicolon" "${dkbase[@]}" --image 'a;b'
expect_rc2 "dk-arg-missing-target" --mode docker --docker "$dkstub"
expect_rc2 "own-arg-docker-rejected" "${base[@]}" --docker "$dkstub"
expect_rc2 "own-arg-image-rejected" "${base[@]}" --image alpine:3.20
expect_rc2 "arg-bad-mode" "${base[@]}" --mode bogus
expect_rc2 "dk-arg-proc-root-without-env" "${dkbase[@]}" --proc-root "$work/fake"

# --- R1. report: own・docker の結果を 1 つにまとめる（own 10500・docker 13000。比 0.8077・削減率 19.23%） ---
export STUB_PSS_BY_TRIAL="1000,3000,2000"
run_fake --count 5 --trials 3
expect_eq "report-own-fixture-exit0" 0 "$rc"
expect_eq "report-own-method" launcher-tree "$(jq -r '.method' "$out")"
cp "$out" "$work/own-ok.json"
unset STUB_PSS_BY_TRIAL
rep_out="$work/report.json"
run_report() { # <引数...>
  rc=0
  : >"$out"; : >"$errf"
  "$bash_bin" "$target" --mode report "$@" >"$out" 2>"$errf" || rc=$?
}
run_report --own-result "$work/own-ok.json" --docker-result "$work/dk-ok.json"
expect_eq "report-ok-exit0" 0 "$rc"
expect_eq "report-ok-benchmark" concurrent_memory_report "$(jq -r '.benchmark' "$out")"
expect_eq "report-ok-count" 5 "$(jq -r '.comparison.count' "$out")"
expect_eq "report-ok-own-median" 10500 "$(jq -r '.comparison.own_pss_median_kb' "$out")"
expect_eq "report-ok-docker-median" 13000 "$(jq -r '.comparison.docker_pss_median_kb' "$out")"
expect_eq "report-ok-ratio" 807 "$(jq -r '(.comparison.pss_ratio_own_to_docker * 1000) | floor' "$out")"
expect_eq "report-ok-reduction" 1923 "$(jq -r '(.comparison.pss_reduction_percent * 100) | floor' "$out")"
expect_eq "report-ok-methods-differ" true "$(jq -r '.comparison.methods_differ' "$out")"
expect_eq "report-ok-modes" "own,docker" "$(jq -r '[.results.own.mode, .results.docker.mode] | join(",")' "$out")"
expect_eq "report-ok-no-verdict" null "$(jq -r '.comparison.verdict // .verdict // "null"' "$out")"
expect_has "report-ok-notes-human" "$out" "made by a human (issue 219)"
run_report --own-result "$work/own-ok.json" --docker-result "$work/dk-ok.json" --output "$rep_out"
expect_eq "report-output-exit0" 0 "$rc"
expect_eq "report-output-count" 5 "$(jq -r '.comparison.count' "$rep_out")"
expect_eq "report-output-stdout-empty" 0 "$(wc -c <"$out")"
# 既存の出力先は上書きしない
run_report --own-result "$work/own-ok.json" --docker-result "$work/dk-ok.json" --output "$rep_out"
expect_eq "report-output-exists-exit2" 2 "$rc"
expect_eq "report-output-exists-unchanged" 5 "$(jq -r '.comparison.count' "$rep_out")"

# 許容サイズ（1 MiB）以内なら、1 引数の長さ上限（128 KiB）を超える結果も統合できる（CORE-9・SUP-1）
jq '.padding = ("x" * 300000)' "$work/own-ok.json" >"$work/own-large.json"
jq '.padding = ("x" * 300000)' "$work/dk-ok.json" >"$work/dk-large.json"
run_report --own-result "$work/own-large.json" --docker-result "$work/dk-large.json"
expect_eq "report-large-input-exit0" 0 "$rc"
expect_eq "report-large-input-medians" "10500,13000" "$(jq -r '.comparison | "\(.own_pss_median_kb),\(.docker_pss_median_kb)"' "$out")"
expect_eq "report-large-input-padding-kept" 300000 "$(jq -r '.results.docker.padding | length' "$out")"

# --- R2. report: 非信頼入力の検証（いずれも exit 2・標準出力は空） ---
expect_report_rc2() { # <名前> <own> <docker>
  run_report --own-result "$2" --docker-result "$3"
  expect_eq "$1" 2 "$rc"
  expect_eq "$1-stdout-empty" 0 "$(wc -c <"$out")"
}
# count 不一致（分母が揃わない）
run_dk --count 4 --trials 1
cp "$out" "$work/dk-count4.json"
expect_report_rc2 "report-count-mismatch" "$work/own-ok.json" "$work/dk-count4.json"
expect_has "report-count-mismatch-stderr" "$errf" "count differs between own (5) and docker (4)"
# mode の取り違え
expect_report_rc2 "report-mode-swapped" "$work/dk-ok.json" "$work/own-ok.json"
expect_report_rc2 "report-own-given-twice" "$work/own-ok.json" "$work/own-ok.json"
# symlink・存在しない・大きすぎる
ln -s "$work/own-ok.json" "$work/own-link.json"
expect_report_rc2 "report-symlink" "$work/own-link.json" "$work/dk-ok.json"
expect_report_rc2 "report-missing-file" "$work/nonexistent.json" "$work/dk-ok.json"
{ cat "$work/own-ok.json"; head -c 1100000 /dev/zero | tr '\0' ' '; } >"$work/own-big.json"
expect_report_rc2 "report-over-1mib" "$work/own-big.json" "$work/dk-ok.json"
# 中央値の改ざん・起動数不足の自己申告・PSS 0 の混入・単一でない JSON
jq '.metrics.concurrent_5_pss_median_kb.value = 1' "$work/own-ok.json" >"$work/own-median.json"
expect_report_rc2 "report-median-tampered" "$work/own-median.json" "$work/dk-ok.json"
jq '.n_started_min = 4' "$work/own-ok.json" >"$work/own-short.json"
expect_report_rc2 "report-n-started-min-short" "$work/own-short.json" "$work/dk-ok.json"
jq '.trial_results[0].zero_pss_count = 1' "$work/own-ok.json" >"$work/own-zero.json"
expect_report_rc2 "report-zero-pss" "$work/own-zero.json" "$work/dk-ok.json"
jq '.trial_results[0].n_started = 4' "$work/own-ok.json" >"$work/own-partial.json"
expect_report_rc2 "report-trial-partial-start" "$work/own-partial.json" "$work/dk-ok.json"
jq '.method = "docker-daemons-and-shim-trees"' "$work/own-ok.json" >"$work/own-method.json"
expect_report_rc2 "report-method-forged" "$work/own-method.json" "$work/dk-ok.json"
# docker の内訳（daemon_pss_kb・containers_pss_kb・daemon_process_count）の型・範囲・合計（CORE-9・SUP-1）。
# 正常な結果の 1 試行目は daemon 2500 + containers 5500 = pss_total 8000
expect_eq "report-ok-docker-breakdown" "2500+5500=8000" "$(jq -r '.trial_results[0] | "\(.daemon_pss_kb)+\(.containers_pss_kb)=\(.pss_total_kb)"' "$work/dk-ok.json")"
jq '.trial_results[0].daemon_pss_kb = -1 | .trial_results[0].containers_pss_kb = 8001' "$work/dk-ok.json" >"$work/dk-neg-daemon.json"
expect_report_rc2 "report-docker-daemon-negative" "$work/own-ok.json" "$work/dk-neg-daemon.json"
jq '.trial_results[0].containers_pss_kb = -1 | .trial_results[0].daemon_pss_kb = 8001' "$work/dk-ok.json" >"$work/dk-neg-containers.json"
expect_report_rc2 "report-docker-containers-negative" "$work/own-ok.json" "$work/dk-neg-containers.json"
jq '.trial_results[1].daemon_pss_kb = 2501' "$work/dk-ok.json" >"$work/dk-sum.json"
expect_report_rc2 "report-docker-breakdown-sum-mismatch" "$work/own-ok.json" "$work/dk-sum.json"
jq '.trial_results[0].containers_pss_kb = "5500"' "$work/dk-ok.json" >"$work/dk-str.json"
expect_report_rc2 "report-docker-containers-string" "$work/own-ok.json" "$work/dk-str.json"
jq '.trial_results[0].daemon_pss_kb = 2500.5 | .trial_results[0].containers_pss_kb = 5499.5' "$work/dk-ok.json" >"$work/dk-frac.json"
expect_report_rc2 "report-docker-breakdown-fraction" "$work/own-ok.json" "$work/dk-frac.json"
jq 'del(.trial_results[2].daemon_pss_kb)' "$work/dk-ok.json" >"$work/dk-nodaemon.json"
expect_report_rc2 "report-docker-daemon-missing" "$work/own-ok.json" "$work/dk-nodaemon.json"
jq '.trial_results[0].daemon_process_count = 0' "$work/dk-ok.json" >"$work/dk-dn.json"
expect_report_rc2 "report-docker-daemon-count-zero" "$work/own-ok.json" "$work/dk-dn.json"
# 試行の pss_total_kb は整数（kB）に限る。1 試行目（最小値 5500）を 5500.5 にしても中央値 10500 は変わらない
jq '.trial_results[0].pss_total_kb = 5500.5' "$work/own-ok.json" >"$work/own-frac.json"
expect_report_rc2 "report-own-total-fraction" "$work/own-frac.json" "$work/dk-ok.json"
# idle_cpu（CPU 使用量）の型・範囲・欠け。daemon_usec > usage_usec は刻みの差で起こりうるため受ける
for side in own dk; do
  jq --slurpfile i "$work/idle.json" '.trial_results[].idle_cpu = $i[0]' "$work/$side-ok.json" >"$work/$side-idle.json"
done
jq '.trial_results[0].idle_cpu |= (.usage_usec = 0 | .daemon_usec = 10000)' "$work/dk-idle.json" >"$work/dk-idle-tick.json"
run_report --own-result "$work/own-idle.json" --docker-result "$work/dk-idle-tick.json"
expect_eq "report-idle-exit0" 0 "$rc"
expect_eq "report-idle-kept" 100000 "$(jq '.results.own.trial_results[2].idle_cpu.usage_usec' "$out")"
while IFS='|' read -r name edit; do
  jq ".trial_results[1] |= ($edit)" "$work/own-idle.json" >"$work/own-idle-bad.json"
  expect_report_rc2 "report-own-idle-$name" "$work/own-idle-bad.json" "$work/dk-idle.json"
  jq ".trial_results[1] |= ($edit)" "$work/dk-idle.json" >"$work/dk-idle-bad.json"
  expect_report_rc2 "report-docker-idle-$name" "$work/own-idle.json" "$work/dk-idle-bad.json"
done <<'CASES'
window-zero|.idle_cpu.window_usec = 0
window-negative|.idle_cpu.window_usec = -1
window-fraction|.idle_cpu.window_usec = 1.5
usage-negative|.idle_cpu.usage_usec = -1
usage-fraction|.idle_cpu.usage_usec = 0.5
usage-string|.idle_cpu.usage_usec = "1"
usage-missing|del(.idle_cpu.usage_usec)
daemon-negative|.idle_cpu.daemon_usec = -1
daemon-null|.idle_cpu.daemon_usec = null
cgroup-count-zero|.idle_cpu.cgroup_count = 0
counted-other|.idle_cpu.counted = "other"
null|.idle_cpu = null
trial-missing|del(.idle_cpu)
CASES
expect_report_rc2 "report-idle-own-only" "$work/own-idle.json" "$work/dk-ok.json"
expect_has "report-idle-own-only-stderr" "$errf" "idle_cpu is present in only one of own and docker"
expect_report_rc2 "report-idle-docker-only" "$work/own-ok.json" "$work/dk-idle.json"
cat "$work/own-ok.json" "$work/own-ok.json" >"$work/own-two.json"
expect_report_rc2 "report-two-json-values" "$work/own-two.json" "$work/dk-ok.json"
printf 'not json' >"$work/own-garbage.json"
expect_report_rc2 "report-not-json" "$work/own-garbage.json" "$work/dk-ok.json"
# 引数: 必須・無関係なオプションの拒否
expect_rc2 "report-arg-missing-docker-result" --mode report --own-result "$work/own-ok.json"
expect_rc2 "report-arg-missing-own-result" --mode report --docker-result "$work/dk-ok.json"
expect_rc2 "report-arg-launcher-rejected" --mode report --own-result "$work/own-ok.json" --docker-result "$work/dk-ok.json" --launcher "$stub"
expect_rc2 "report-arg-count-rejected" --mode report --own-result "$work/own-ok.json" --docker-result "$work/dk-ok.json" --count 5
expect_rc2 "report-arg-text-format-rejected" --mode report --own-result "$work/own-ok.json" --docker-result "$work/dk-ok.json" --format text
expect_rc2 "own-arg-own-result-rejected" "${base[@]}" --own-result "$work/own-ok.json"

# --- 14. 前提欠如（bash 5 未満・非 Linux）は 0 を返さない。非 Linux は uname を差し替えて模擬 ---
mkdir -p "$work/fakebin"
printf '#!%s\necho Darwin\n' "$bash_bin" >"$work/fakebin/uname"
chmod +x "$work/fakebin/uname"
r=0
PATH="$work/fakebin:$PATH" "$bash_bin" "$target" "${base[@]}" >/dev/null 2>"$errf" || r=$?
expect_eq "non-linux-exit3" 3 "$r"
expect_has "non-linux-stderr" "$errf" "unsupported-os"

if [ "$failures" -ne 0 ]; then
  echo "concurrent_50_memory selftest: ${failures} failure(s)" >&2
  exit 1
fi
echo "concurrent_50_memory selftest: all passed"
