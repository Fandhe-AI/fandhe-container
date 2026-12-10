#!/usr/bin/env bash
# npm ci を 10 コンテナで同時に走らせ、全部が終わるまでの時間を fandhe（rootless）と Docker で比べる（#5332）。
# .github/workflows/bench-fio-docker.yml（dispatch のみ）が呼ぶ。CI の仮想機での参考値で、合否は出さない。
# - 入れるもの: scripts/bench/npm-ci/ の lockfile（版を固定）。`npm ci --ignore-scripts` でスクリプトを動かさない
# - 両側とも同じ rootfs（ホストの node・npm・共有ライブラリ・resolv.conf・/app）。各コンテナは自分の /app に書き、
#   キャッシュも /app/.npm（共有しない）。network は両側ともホストのもの（--network host。fandhe の create は省略すると
#   none〔lo だけ〕になり registry の名前解決ができない。docs/api/network.md）
# - 10 件を create してから（時間に含めない）10 件の start を同時に投げる。Docker は start -a の戻り、fandhe は
#   state の stopped を POLL 秒ごとに見る。全体は最初の start から最後の終了まで。Docker、fandhe の順に測り、
#   Docker の 10 件は fandhe の前に消す。期限の後に見えた完了・残り時間で切った照会は止まった件数に数える
# - 期限（DEADLINE 秒）を超えたものは止まった件数に数え、表と JSON を出して 1。非 0 の終了・start と state の失敗・
#   10 件そろわないときは表を出さずに 1（0 件で緑にしない）
# - 前提は fio_bind_compare.sh と同じ（加えて node・npm）。欠ければ 3。AppArmor の緩和は呼び出し側
# 使い方: npm_ci_compare.sh <cli-dir> <work-dir>（存在しない絶対パス） <out-dir>（result.json・summary.md）
# 内部用: npm_ci_compare.sh --fandhe-all <work-dir>（委譲スコープの中で 10 件を測る）
# 終了コード: 0 成功 / 1 計測の失敗・止まったものあり / 2 使い方の誤り / 3 前提の欠如 / 4 後始末の失敗（143 は中断）
# 後始末は fio_bind_compare.sh と同じ形（印のものだけ消し、確かめられなければ 4 で <work-dir> を残す）
# 自己テスト: scripts/bench/npm_ci_compare_selftest.sh
set -euo pipefail

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
SCRIPTS="$(dirname "$(dirname "${SELF}")")"
# shellcheck source=../lib.sh
source "${SCRIPTS}/lib.sh"

COUNT=10
# 1 コンテナの期限。68 パッケージの npm ci は単独で十数秒の見込みで、10 並列でもその数倍に収まる想定。
# 期限はその 10 倍ほどに取り、遅いだけのものを止まったと数えない。自己テストが縮める
DEADLINE="${NPM_CI_COMPARE_DEADLINE:-300}"
CLI_TIMEOUT="${NPM_CI_COMPARE_CLI_TIMEOUT:-60}"
POLL=0.5
int_in_range "${DEADLINE}" 1 1800 || { err_code usage "NPM_CI_COMPARE_DEADLINE must be 1..1800"; exit 2; }
int_in_range "${CLI_TIMEOUT}" 1 600 || { err_code usage "NPM_CI_COMPARE_CLI_TIMEOUT must be 1..600"; exit 2; }
NPM_ARGS='["/node","/npm/bin/npm-cli.js","ci","--ignore-scripts","--no-audit","--no-fund",
  "--no-update-notifier","--cache=/app/.npm","--loglevel=warn"]'

die() { err_code "$1" "$2"; exit "$3"; }
# lim <秒> <コマンド...>: 期限で TERM、無視されても 5 秒後に KILL（REPAIR-5）
lim() { local s="$1"; shift; timeout --foreground --kill-after=5 "${s}" "$@"; }
now_ns() { date +%s%N; }

# fandhe_gone <id>: state が NOT_FOUND（終了コード 3）なら 0。それ以外は state の出力を ${work}/reclaim.out に残す
fandhe_gone() {
  local rc=0
  lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" state "$1" >"${work}/reclaim.out" 2>"${work}/reclaim.err" || rc=$?
  [ "${rc}" = 3 ] && [ "$(jq -R -r 'fromjson? | .code? // empty' "${work}/reclaim.err" | head -n 1)" = NOT_FOUND ]
}

# fandhe_reclaim <i>: 印があれば、running なら KILL して止まるのを待つ → delete → 無いことを確かめて印を下ろす。だめなら 1
fandhe_reclaim() {
  local id="npm-$1" mark="${work}/fandhe-$1.owned" k=0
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
  rm -f "${mark}"
}

# 委譲スコープの中で 10 件を測る。結果は ${work}/fandhe.res に「outcome t0 t1」を 1 行ずつ（stalled の t1 は -）
fandhe_all() {
  local i pids=() t0=() t1=() pending code failed=0 left wait_s rc state status t
  local dl_ns=$((DEADLINE * 1000000000))
  for i in $(seq 1 "${COUNT}"); do
    mkdir "${work}/bundle-${i}"
    cp -a "${work}/rootfs" "${work}/bundle-${i}/rootfs"
    cp "${work}/config.json" "${work}/bundle-${i}/config.json"
    : >"${work}/fandhe-${i}.owned"
    lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" create --network host --bundle "${work}/bundle-${i}" "npm-${i}"
  done
  for i in $(seq 1 "${COUNT}"); do
    t0[i]="$(now_ns)"
    lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" start "npm-${i}" &
    pids[i]=$!
  done
  # 起動中のものを残して回収に入らないよう、全部を待ってから失敗を判定する
  for i in $(seq 1 "${COUNT}"); do
    wait "${pids[i]}" || { [ "${failed}" != 0 ] || failed="${i}"; }
  done
  [ "${failed}" = 0 ] || die start_failed "fandhe start npm-${failed} failed" 1
  pending="$(seq 1 "${COUNT}")"
  while [ -n "${pending}" ]; do
    local next=""
    for i in ${pending}; do
      left=$((t0[i] + dl_ns - $(now_ns)))
      if [ "${left}" -le 0 ]; then t1[i]=-; continue; fi
      # 照会の待ちを残り時間（切り上げ）で切り、期限の後に見えた完了は stalled にする
      wait_s=$(((left + 999999999) / 1000000000))
      [ "${wait_s}" -le "${CLI_TIMEOUT}" ] || wait_s="${CLI_TIMEOUT}"
      rc=0
      state="$(lim "${wait_s}" "${cli}" --root "${root}" state "npm-${i}")" || rc=$?
      if [ "${rc}" = 124 ] || [ "${rc}" = 137 ]; then
        [ $(($(now_ns) - t0[i])) -ge "${dl_ns}" ] || die state_failed "fandhe state npm-${i} timed out" 1
        t1[i]=-
        continue
      fi
      [ "${rc}" = 0 ] || die state_failed "fandhe state npm-${i} exited with ${rc}" 1
      status="$(jq -r .status <<<"${state}")"
      if [ "${status}" = stopped ]; then
        t="$(now_ns)"
        if [ $((t - t0[i])) -lt "${dl_ns}" ]; then t1[i]="${t}"; else t1[i]=-; fi
      else
        next="${next} ${i}"
      fi
    done
    pending="${next# }"
    [ -z "${pending}" ] || sleep "${POLL}"
  done
  for i in $(seq 1 "${COUNT}"); do
    [ "${t1[i]}" != - ] || continue
    # 終了コードは state（OCI の形）に無く、inspect にある
    code="$(lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" inspect "npm-${i}" | jq -r .exitCode)"
    if [ "${code}" != 0 ]; then
      lim "${CLI_TIMEOUT}" "${cli}" --root "${root}" logs "npm-${i}" >&2 || true
      die npm_ci_failed "npm ci in fandhe container npm-${i} exited with ${code}" 1
    fi
  done
  for i in $(seq 1 "${COUNT}"); do
    if [ "${t1[i]}" = - ]; then echo "stalled ${t0[i]} -"; else echo "ok ${t0[i]} ${t1[i]}"; fi
  done >"${work}/fandhe.res"
}

if [ "${1:-}" = --fandhe-all ]; then
  [ "$#" -eq 2 ] || die usage "--fandhe-all <work-dir>" 2
  work="$2" cli="$2/bin/fandhe-container" root="$2/state"
  # 後始末の間は INT・TERM を無視し、回収と確認を打ち切らせない
  trap 'trap "" INT TERM; f=0; for i in $(seq 1 "${COUNT}"); do fandhe_reclaim "${i}" || f=1; done; [ "${f}" = 0 ] || exit 4' EXIT
  trap 'exit 143' INT TERM
  fandhe_all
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
for c in node npm jq docker ldd timeout systemd-run systemctl python3; do
  command -v "${c}" >/dev/null 2>&1 || die precondition "${c} is required" 3
done
# rootless の範囲写像・委譲スコープ・Landlock の前提（fio_bind_compare.sh と同じ判定）
user="$(id -un)"
for f in "${SBIN}/newuidmap" "${SBIN}/newgidmap"; do
  [ -u "${f}" ] || die precondition "setuid ${f}" 3
done
for f in "${ETC}/subuid" "${ETC}/subgid"; do
  grep -q "^${user}:" "${f}" || die precondition "${f} entry" 3
done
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
  local rc=$? failed=0 i
  trap - EXIT
  trap '' INT TERM
  for i in $(seq 1 "${COUNT}"); do
    docker_reclaim "${i}" || failed=1
    fandhe_reclaim "${i}" || failed=1
  done
  if [ "${imported}" = 1 ] && ! lim "${CLI_TIMEOUT}" docker rmi "${image}" >/dev/null 2>&1; then
    err_code cleanup_failed "docker image ${image} may remain"
    failed=1
  fi
  if [ "${failed}" = 1 ]; then
    err_code cleanup_failed "kept ${work} (state root, cidfiles, markers) for manual cleanup"
    exit 4
  fi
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

# Docker: 10 件を create してから、10 件の start -a を同時に投げる。結果は ${work}/docker.res
cmd=()
while IFS= read -r a; do cmd+=("${a}"); done < <(jq -r '.[]' <<<"${NPM_ARGS}")
for i in $(seq 1 "${COUNT}"); do
  lim "${CLI_TIMEOUT}" docker create --cidfile "${work}/docker-${i}.cid" --name "fandhe-npm-bench-${run_id}-${i}" \
    --network host --user "$(id -u):$(id -g)" -e HOME=/app -w /app "${image}" "${cmd[@]}" >/dev/null ||
    die npm_ci_failed "docker create failed (${i})" 1
done
for i in $(seq 1 "${COUNT}"); do
  (
    ts="$(now_ns)" rc=0
    lim "${DEADLINE}" docker start -a "$(cat "${work}/docker-${i}.cid")" >"${work}/docker-${i}.log" 2>&1 || rc=$?
    echo "${rc} ${ts} $(now_ns)" >"${work}/docker-${i}.rc"
  ) &
done
wait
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
done >"${work}/docker.res"
# 期限で切れたのは docker start -a の待ちだけで、コンテナは動き続ける。fandhe を測る前に止めて消す
for i in $(seq 1 "${COUNT}"); do
  docker_reclaim "${i}" || exit 4
done

# fandhe（委譲スコープの中で CLI を動かす）
"${SCRIPTS}/run-in-user-scope.sh" --name npm_ci_compare --deadline $((DEADLINE + 20 * CLI_TIMEOUT)) \
  --log "${work}/fandhe.log" -- "${SELF}" --fandhe-all "${work}" ||
  { cat "${work}/fandhe.log" >&2; die npm_ci_failed "fandhe npm ci run failed" 1; }

# side <name> <res>: 「outcome t0 t1」の行を集計した JSON。10 件で outcome が ok / stalled でなければ失敗
side() {
  jq -R -s -e --arg name "$1" --argjson count "${COUNT}" --argjson deadline "${DEADLINE}" '
    def med: if length == 0 then null else (.[(length - 1) / 2 | floor] + .[length / 2 | floor]) / 2 end;
    [split("\n")[] | select(length > 0) | split(" ")
      | {outcome: .[0], t0: (.[1] | tonumber), t1: (if .[2] == "-" then null else .[2] | tonumber end)}] as $c
    | if ($c | length) != $count or any($c[]; .outcome != "ok" and .outcome != "stalled") then error("incomplete")
      else . end
    | [$c[] | select(.outcome == "ok") | (.t1 - .t0) / 1e9] | sort as $s
    | ([$c[] | select(.outcome == "stalled")] | length) as $stalled
    | {runtime: $name, count: $count, deadline_seconds: $deadline, stalled: $stalled,
       total_seconds: (if $stalled == 0 then ([$c[].t1] | max) - ([$c[].t0] | min) | . / 1e9 else null end),
       per_container_seconds: {min: $s[0], median: ($s | med), max: $s[-1]},
       containers: [$c[] | {outcome, seconds: (if .t1 then (.t1 - .t0) / 1e9 else null end)}]}' "$2" ||
    die npm_ci_failed "$1: results are incomplete" 1
}
docker_json="$(side docker "${work}/docker.res")"
fandhe_json="$(side fandhe "${work}/fandhe.res")"
jq -n --argjson docker "${docker_json}" --argjson fandhe "${fandhe_json}" \
  --arg node "$(node --version)" --arg npm "$(npm --version)" '{
    node: $node, npm: $npm, docker: $docker, fandhe: $fandhe,
    total_ratio_fandhe_to_docker: (if $docker.total_seconds and $fandhe.total_seconds
      then $fandhe.total_seconds / $docker.total_seconds else null end)}' >"${out}/result.json"

jq -r 'def r: if . == null then "-" else . * 100 | round / 100 end;
  def p: .per_container_seconds | "\(.min | r) / \(.median | r) / \(.max | r)";
  "## npm ci in \(.docker.count) containers at once: fandhe vs Docker", "",
  "Reference values on a CI virtual machine (GitHub-hosted ubuntu runner). One run each; no pass/fail.",
  "Docker ran first, then fandhe. node \(.node), npm \(.npm); express 4.21.2 (68 packages, lockfile),",
  "`npm ci --ignore-scripts` with a per-container cache. fandhe completion is polled every 0.5 s.", "",
  "| | Docker | fandhe | fandhe / Docker |", "| ---- | ---- | ---- | ---- |",
  "| All containers done (s) | \(.docker.total_seconds | r) | \(.fandhe.total_seconds | r) | " +
    "\(.total_ratio_fandhe_to_docker | if . == null then "-" else . * 1000 | round / 1000 end) |",
  "| Per container min / median / max (s) | \(.docker | p) | \(.fandhe | p) | |",
  "| Stalled (over \(.docker.deadline_seconds) s) | \(.docker.stalled) | \(.fandhe.stalled) | |"
  ' "${out}/result.json" >"${out}/summary.md"
cat "${out}/summary.md"
if [ "$(jq '.docker.stalled + .fandhe.stalled' "${out}/result.json")" != 0 ]; then
  die stalled "some containers did not finish within ${DEADLINE}s" 1
fi
