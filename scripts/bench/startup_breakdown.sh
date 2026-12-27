#!/usr/bin/env bash
# fandhe のコンテナ 1 個の起動から片付けまでの時間を段ごとに分ける（#6000・CORE-10）。参考値で、合否は出さない。
# - 動かし方と回数は startup_vs_docker_kiri.sh の fandhe と同じ。4 列を 1 回ずつ順に回す
#   - copy・overlay: 状態ルートも比較と同じ <work-dir>（ディスク）
#   - copy_tmpfs・overlay_tmpfs: 状態ルートだけ $XDG_RUNTIME_DIR の下（CLI の既定と同じ tmpfs）。fsync の待ちの差を見る
# - 時刻は ftrace の専用 instance で取り、製品には手を入れない。段の境目と根拠は ANALYZE の上
# - イベントの取りこぼし・印の不足・想定と違うプロセスの並びがあれば、値を出さずに 1
# - 前提: startup_vs_docker_kiri.sh の成功の後（<work-dir> と result.json を使う）、非 root、sudo（tracefs）、使い捨ての runner
# 使い方: startup_breakdown.sh <work-dir> <out-dir>（どちらも絶対パス。breakdown.json・breakdown.md・breakdown.trace）
# 内部用: startup_breakdown.sh --measure <work-dir> <tmpfs の状態ルート> <捨てる巡> <測る巡>（委譲スコープの中で動かす）
# 内部用: startup_breakdown.sh --reclaim <work-dir> <tmpfs の状態ルート>（同上。残ったコンテナを消す）
# 終了コード: 0 成功 / 1 計測の失敗 / 2 使い方の誤り / 3 前提の欠如
# 自己テスト: scripts/bench/startup_vs_docker_kiri_selftest.sh。その差し替え口は STARTUP_BREAKDOWN_TRACEFS と
#   STARTUP_BREAKDOWN_CLEANUP（残ったコンテナを消す上限の秒数）
set -euo pipefail
export LC_ALL=C

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
SCRIPTS="$(dirname "$(dirname "${SELF}")")"
# shellcheck source=../lib.sh
source "${SCRIPTS}/lib.sh"

CLEANUP="${STARTUP_BREAKDOWN_CLEANUP:-30}"
INSTANCE="${STARTUP_BREAKDOWN_TRACEFS:-/sys/kernel/tracing}/instances/fandhe-startup"
EVENTS=(sched:sched_process_fork sched:sched_process_exec sched:sched_process_exit syscalls:sys_enter_unshare
  syscalls:sys_{enter,exit}_{fsync,fdatasync,clock_nanosleep})

die() { err_code "$1" "$2"; exit "$3"; }

# measure: 計測の bash の子は、段の並びの照合に使うため下のコマンドだけにする（$(cat)・seq・jq などを足さない）
measure() {
  local r side sides=(copy overlay copy_tmpfs overlay_tmpfs) digest cli image b id s n
  read -r digest <"${work}/image.digest"
  : >"${work}/breakdown.plan"
  for ((r = 1; r <= warmup + runs; r++)); do
    for side in "${sides[@]}"; do
      id="breakdown-${side}-${r}" b="${work}/bundle-breakdown-${side}-${r}" n=0 image=()
      cli=("${work}/bin/fandhe-container" --root "${work}/state")
      case "${side}" in *_tmpfs) cli[2]="${tmpfs_state}" ;; esac
      case "${side}" in overlay*) image=(--image-root "${work}/images" --image "${digest}" --rootfs-overlay) ;; esac
      mkdir "${b}"
      cp "${work}/config.json" "${b}/"
      case "${side}" in copy*) cp -a "${work}/rootfs" "${b}/" ;; esac
      "${cli[@]}" create "${image[@]}" --network none --bundle "${b}" "${id}" || die run_failed "create ${id} failed" 1
      "${cli[@]}" start "${id}" || die run_failed "start ${id} failed" 1
      while :; do
        s="$("${cli[@]}" inspect "${id}")" || die run_failed "inspect ${id} failed" 1
        n=$((n + 1))
        case "${s}" in *'"status":"stopped"'*) break ;; esac
      done
      fandhe_delete "${id}" "${cli[@]}" || die run_failed "delete ${id} failed" 1
      rm -r "${b}"
      case "${s}" in *'"exitCode":42'[,\}]*) ;; *) die run_failed "${id} did not exit with 42: ${s}" 1 ;; esac
      echo "${side} ${r} ${n}" >>"${work}/breakdown.plan"
    done
    sides=("${sides[@]:1}" "${sides[0]}")
  done
}

# reclaim: bundle の残る ID のコンテナを、状態の記録が消えるまで期限つきで止めて消す。残れば 1。
# delete は委譲された cgroup の外では拒否されるため、計測と同じく委譲スコープの中で動かす
reclaim() {
  local b id cli end=$((SECONDS + CLEANUP)) left=0
  for b in "${work}"/bundle-breakdown-*; do
    id="${b##*/bundle-}"
    cli=(timeout --kill-after=1 5 "${work}/bin/fandhe-container" --root "${work}/state")
    case "${id}" in *_tmpfs-*) cli[5]="${tmpfs_state}" ;; esac
    while [ -e "${cli[5]}/${id}" ] && [ "${SECONDS}" -lt "${end}" ]; do
      "${cli[@]}" kill "${id}" KILL || true
      "${cli[@]}" delete "${id}" || sleep 0.2
    done
    [ ! -e "${cli[5]}/${id}" ] || { echo "error: ${id} remains in ${cli[5]}" >&2; left=1; }
  done
  return "${left}"
}

# 段の境目。始まりの印だけを書く（終わりは次の段の始まり）。隙間が無いので、1 回ごとの合計は全体と一致する
#   bundle     計測の bash が mkdir を fork
#   create     bash が create の CLI を fork
#   start_cli  bash が start の CLI を fork
#   scope      start の子が systemd-run を exec（start_client::scoped_command）
#   prepare    同じ pid が supervisor を exec（委譲スコープが取れた印。CORE-4）。cgroup・監査・状態の予約（start_entry）
#   id_map     supervisor が中間プロセスを fork。newuidmap・newgidmap を子で走らせて待つ（CORE-6）
#   sandbox    中間プロセスの最初の unshare。namespace・マウント・pivot_root・Landlock・seccomp（exec::stages）
#   report     PID 1 がコンテナのコマンドを exec。Running の記録と start の CLI への報告
#   stop_wait  bash が最初の inspect を fork。コマンドはすぐ終わり、stopped の記録を待つ
#   delete     bash が delete の CLI を fork。失敗の後の待ち（sleep）とやり直し（fandhe_delete。3 回まで）もこの段に入る
#   bundle_rm  bash が rm を fork（終わりは rm の終了）
# 段の中の待ち。fsync: fsync・fdatasync の中にいた時間（重なりは 1 回に数える）。sleep: それ以外で、どれかのスレッドが
# clock_nanosleep（一定時間ごとの見直し）にいた時間。裏で進む処理の分も含むため上限の値。supervisor の報告を待つ
# start の CLI の眠りは、報告までずっと続くので数えない
# 引数: <トレース> <plan> <CLI の絶対パス> <result.json> <出力先>
# shellcheck disable=SC2016 # Python の本文
ANALYZE='
import json, os, re, sys
from collections import defaultdict
from statistics import median

trace, plan, cli, compare, out = sys.argv[1:]
STAGES = ["bundle", "create", "start_cli", "scope", "prepare", "id_map", "sandbox", "report", "stop_wait", "delete", "bundle_rm"]
NAMES = ["Bundle setup", "`create`", "`start`: CLI, up to systemd-run", "`start`: delegated scope (systemd-run)",
         "`start`: supervisor preparation", "`start`: ID mapping", "`start`: namespaces, mounts, restrictions, exec",
         "`start`: record Running, report", "Wait until `inspect` says stopped", "`delete`", "Bundle removal"]
SIDES = ["copy", "overlay", "copy_tmpfs", "overlay_tmpfs"]
LINE = re.compile(r"^.*?-(\d+)\s+\[\d+\]\s+\S+\s+(\d+\.\d+): (\w+)(.*)$")
WAITS = {"sys_fsync": "fsync", "sys_fdatasync": "fsync", "sys_clock_nanosleep": "sleep"}

def bad(message):
    sys.exit("error: code=trace message=" + message)

kids, execs, exits, unshares = defaultdict(list), defaultdict(list), {}, {}
waits, opened, written = defaultdict(list), {}, None
for line in open(trace, errors="replace"):
    if line.startswith("#"):
        m = re.search(r"entries-in-buffer/entries-written: (\d+)/(\d+)", line)
        written = m.groups() if m else written
        continue
    m = LINE.match(line) or bad("unexpected trace line: " + line.strip()[:120])
    pid, t, event, rest = int(m[1]), float(m[2]) * 1000, m[3], m[4]
    if event == "sched_process_fork":
        kids[int(re.match(r": .*?\bpid=(\d+) child_comm=", rest)[1])].append((t, int(re.search(r"child_pid=(\d+)$", rest)[1])))
    elif event == "sched_process_exec":
        execs[pid].append((t, re.match(r": filename=(.*) pid=\d+ old_pid=\d+$", rest)[1]))
    elif event == "sys_unshare":
        unshares.setdefault(pid, t)
    if event == "sched_process_exit" or (event in WAITS and rest.startswith(" ->")):
        if pid in opened:  # 眠ったまま終わったスレッドは終了の時刻で閉じる
            kind, since = opened.pop(pid)
            waits[pid].append((kind, since, t))
        if event == "sched_process_exit":
            exits[pid] = t
    elif event in WAITS:
        opened[pid] = (WAITS[event], t)
if not written or written[0] != written[1]:
    bad(f"events were lost: {written}")

def one(found, what):
    if len(found) != 1:
        bad(f"{len(found)} candidates for {what}, want 1")
    return found[0]

def tree(pid, skip=None):
    return [] if pid == skip else [pid] + [p for _, child in kids[pid] for p in tree(child, skip)]

def covered(spans, lo, hi):
    total, end = 0.0, lo
    for a, b in sorted(spans):
        a, b = max(a, end), min(b, hi)
        if b > a:
            total, end = total + b - a, b
    return total

shell = one([p for p, c in list(kids.items()) if any(execs[k] and execs[k][0][1] == cli for _, k in c)], "the measuring shell")
steps = [(t, p, execs[p][0][1] if execs[p] else "") for t, p in kids[shell]]
while steps and os.path.basename(steps[0][2]) != "mkdir":
    steps.pop(0)  # ループに入る前の子
base, runs = json.load(open(compare)), defaultdict(list)
retries = 0
for entry in open(plan):
    side, number, inspects = entry.split()
    first = 3 if side.startswith("copy") else 2
    delete = first + 2 + int(inspects)
    want = ["mkdir"] + ["cp"] * (first - 1) + [cli] * (delete + 1 - first)
    while len(want) < delete + 5 and steps[len(want):] and os.path.basename(steps[len(want)][2]) == "sleep":
        want += ["sleep", cli]
        retries += int(number) > base["warmup"]
    want.append("rm")
    mine, steps = steps[:len(want)], steps[len(want):]
    if [n if n == cli else os.path.basename(n) for _, _, n in mine] != want:
        bad(f"unexpected commands in {side} {number}: {[n for _, _, n in mine]}")
    start = mine[first + 1][1]
    sup = one([p for _, p in kids[start] if execs[p] and os.path.basename(execs[p][0][1]) == "systemd-run"], "systemd-run")
    if [n for _, n in execs[sup][1:]] != [cli + "-supervisor"]:
        bad(f"systemd-run did not become the supervisor in {side} {number}")
    mid_t, mid, init = one([(t, p, c) for t, p in kids[sup] for _, c in kids[p] if execs[c]], "the container command")
    if mid not in unshares or mine[-1][1] not in exits:
        bad(f"missing marks in {side} {number}")
    marks = [mine[0][0], mine[first][0], mine[first + 1][0], execs[sup][0][0], execs[sup][1][0], mid_t, unshares[mid],
             execs[init][0][0], mine[first + 2][0], mine[delete][0], mine[-1][0], exits[mine[-1][1]]]
    if marks != sorted(marks):
        bad(f"marks out of order in {side} {number}")
    if int(number) <= base["warmup"]:
        continue
    waiting = set(tree(start, sup))
    calls = [(k, a, b) for _, top, _ in mine for p in tree(top) for k, a, b in waits[p]
             if not (k == "sleep" and p in waiting and b > marks[3])]
    fsync = [(a, b) for k, a, b in calls if k == "fsync"]
    record = {"total": {"ms": marks[-1] - marks[0], "fsync": 0.0, "calls": 0, "sleep": 0.0}}
    for stage, lo, hi in zip(STAGES, marks, marks[1:]):
        synced = covered(fsync, lo, hi)
        record[stage] = {"ms": hi - lo, "fsync": synced, "calls": sum(lo <= a < hi for a, _ in fsync),
                         "sleep": covered([(a, b) for _, a, b in calls], lo, hi) - synced}
        for key in ("fsync", "calls", "sleep"):
            record["total"][key] += record[stage][key]
    runs[side].append(record)
if steps:
    bad(f"{len(steps)} commands after the last run")

result = {"runs": base["runs"], "warmup": base["warmup"], "delete_retries": retries, "docker_median_ms": base["docker"]["median_ms"],
          "untraced_median_ms": {s: base["fandhe_" + s]["median_ms"] for s in SIDES[:2]}, "sides": {}}
docker, count = result["docker_median_ms"], result["runs"]
half = docker / 2
for side in SIDES:
    rs = runs[side]
    if len(rs) != result["runs"]:
        bad(f"incomplete: {side}")
    med = lambda f: round(median(f(r) for r in rs), 4)
    result["sides"][side] = {stage: {
        "median_ms": med(lambda r: r[stage]["ms"]), "share": med(lambda r: r[stage]["ms"] / r["total"]["ms"]),
        "fsync_median_ms": med(lambda r: r[stage]["fsync"]), "fsync_calls_median": med(lambda r: r[stage]["calls"]),
        "sleep_median_ms": med(lambda r: r[stage]["sleep"])} for stage in ["total"] + STAGES}
    result["sides"][side]["total"]["without_waits_median_ms"] = med(
        lambda r: r["total"]["ms"] - r["total"]["fsync"] - r["total"]["sleep"])

def row(label, cell):
    return f"| {label} | " + " | ".join(cell(side, result["sides"][side]) for side in SIDES) + " |"

head = ["| | copy | overlay | copy, state on tmpfs | overlay, state on tmpfs |", "| ---- | ---- | ---- | ---- | ---- |"]
total = lambda key: lambda _, s: format(s["total"][key], ".1f")
text = ["## fandhe start-up, stage by stage", "",
    f"Reference values on one CI virtual machine; no pass/fail. {count} runs per column, the columns taking turns.",
    "Median ms, with the median share of the run in brackets. Times come from kernel trace events; the product is unchanged.", "", *head,
    *[row(name, lambda _, s: "{:.1f} ({:.0%})".format(s[stage]["median_ms"], s[stage]["share"])) for stage, name in zip(STAGES, NAMES)],
    row("**Total**", total("median_ms")), "",
    "### Distance to half of Docker", "", f"Docker in the same job: {docker:.1f} ms, half of it: {half:.1f} ms.", "", *head,
    row("Without tracing, same job (ms)", lambda n, _: format(result["untraced_median_ms"][n], ".1f") if n in SIDES[:2] else "-"),
    row("To cut from the traced total (ms)", lambda _, s: format(max(0, s["total"]["median_ms"] - half), ".1f")),
    row("Waiting for fsync (ms)", total("fsync_median_ms")), row("fsync calls", total("fsync_calls_median")),
    row("Timed sleeps, at most (ms)", total("sleep_median_ms")),
    row("Total minus both (ms)", total("without_waits_median_ms")), "",
    "### Waits inside each stage: fsync / timed sleeps, at most (ms)", "", *head,
    *[row(name, lambda _, s: "{fsync_median_ms:.1f} / {sleep_median_ms:.1f}".format(**s[stage])) for stage, name in zip(STAGES, NAMES)], "",
    "- copy and overlay keep the state directory on disk, as in the comparison with Docker and Kiri. The tmpfs columns move only",
    "  the state directory to `$XDG_RUNTIME_DIR`, the default place of the CLI.",
    f"- Failed `delete` calls that were retried, inside the measured time: {retries}.",
    "- The stages of each run add up to its total; their medians need not.",
    "- Timed sleeps are an upper bound: another process may be working meanwhile."]
for name, body in ("breakdown.json", json.dumps(result, indent=1)), ("breakdown.md", "\n".join(text)):
    open(os.path.join(out, name), "w").write(body + "\n")
'

if [ "${1:-}" = --reclaim ] && [ "$#" -eq 3 ]; then
  work="$2" tmpfs_state="$3"
  reclaim
  exit 0
fi
if [ "${1:-}" = --measure ] && [ "$#" -eq 5 ]; then
  work="$2" tmpfs_state="$3" warmup="$4" runs="$5"
  measure
  exit 0
fi

[ "$#" -eq 2 ] || die usage "startup_breakdown.sh <work-dir> <out-dir>" 2
work="$1" out="$2"
case "${work}:${out}" in /*:/*) ;; *) die usage "work-dir and out-dir must be absolute" 2 ;; esac
[ "$(id -u)" != 0 ] || die precondition "must run as non-root" 3
for f in "${work}/image.digest" "${out}/result.json"; do
  [ -s "${f}" ] || die precondition "run startup_vs_docker_kiri.sh first: ${f} is missing" 3
done
for c in jq python3 sudo; do command -v "${c}" >/dev/null 2>&1 || die precondition "${c} is required" 3; done
[ "$(stat -f -c %T "${XDG_RUNTIME_DIR:-}" 2>/dev/null)" = tmpfs ] || die precondition "XDG_RUNTIME_DIR must be on tmpfs" 3
counts="$(jq -er '"\(.warmup) \(.runs)" | select(test("^[0-9]+ [1-9][0-9]*$"))' "${out}/result.json")" ||
  die precondition "unexpected counts in result.json" 3

tmpfs_state="$(mktemp -d "${XDG_RUNTIME_DIR}/fandhe-breakdown.XXXXXX")"
# cleanup: 計測を止め、bundle の残るコンテナを消す（EXIT trap）。INT・TERM・HUP も下の trap で exit に変えてここを通す。
# 消えたと確かめられなければ、回収に要る状態ルートを残して場所を出す
cleanup() {
  trap '' INT TERM HUP
  local b left=0
  for b in $(jobs -p); do
    kill -TERM "${b}" 2>/dev/null || true
    wait "${b}" || true
  done
  if compgen -G "${work}/bundle-breakdown-*" >/dev/null; then
    "${SCRIPTS}/run-in-user-scope.sh" --name startup_breakdown_cleanup --deadline $((CLEANUP + 30)) \
      --log "${out}/breakdown-cleanup.log" -- "${SELF}" --reclaim "${work}" "${tmpfs_state}" || left=1
  fi
  # shellcheck disable=SC2016 # sudo の先の sh が展開する
  sudo -n sh -c '[ ! -d "$1" ] || { echo 0 >"$1/tracing_on"; echo >"$1/set_event"; rmdir "$1"; }' _ "${INSTANCE}" ||
    echo "warning: the trace instance is left: ${INSTANCE}" >&2
  if [ "${left}" = 0 ]; then
    rm -rf "${tmpfs_state}"
  else
    err_code cleanup_failed "containers may remain; their state is kept in ${work}/state and ${tmpfs_state}"
  fi
}
trap cleanup EXIT
trap 'trap "" INT TERM HUP; exit 130' INT
trap 'trap "" INT TERM HUP; exit 143' TERM
trap 'trap "" INT TERM HUP; exit 129' HUP
# shellcheck disable=SC2016 # 同上。バッファは CPU ごとに 16 MiB（足りなければ取りこぼしとして止まる）
sudo -n sh -euc 'd="$1"; shift; mkdir "$d"; echo mono >"$d/trace_clock"; echo 16384 >"$d/buffer_size_kb"
  for e; do echo "$e" >>"$d/set_event"; done' _ "${INSTANCE}" "${EVENTS[@]}" || die precondition "cannot set up tracing" 3
# 背景で動かして wait する（前面だと、終わるまでシグナルの trap が動かない）
"${SCRIPTS}/run-in-user-scope.sh" --name startup_breakdown --deadline 600 --log "${out}/breakdown.log" -- \
  "${SELF}" --measure "${work}" "${tmpfs_state}" "${counts% *}" "${counts#* }" &
wait "$!" || die run_failed "measurement failed (see breakdown.log)" 1
# shellcheck disable=SC2016,SC2024 # 同上。書き出しは自分の権限でよい
sudo -n sh -euc 'echo 0 >"$1/tracing_on"; cat "$1/trace"' _ "${INSTANCE}" >"${out}/breakdown.trace" ||
  die run_failed "cannot read the trace" 1
python3 -c "${ANALYZE}" "${out}/breakdown.trace" "${work}/breakdown.plan" "${work}/bin/fandhe-container" \
  "${out}/result.json" "${out}" || die run_failed "the trace is incomplete" 1
cat "${out}/breakdown.md"
