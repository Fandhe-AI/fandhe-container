#!/usr/bin/env bash
# scripts/bench/startup_vs_docker_kiri.sh と kiri_fixed.sh の自己テスト（#5985・REPAIR-12）。
# 実の Docker・Kiri・systemd・cc・CLI を使わず、PATH のスタブで次を照合する。
# - Kiri: 正常時の呼び出しの順・ハッシュの不一致で dpkg を呼ばない・起動しなければログを出して 1・版の不一致で 1
# - 比較: 4 側の件数・巡の順・表。途中の失敗・終了コードの違い・片付け残しで表も値も出さずに 1
# 前提: Linux（bash 5・timeout・jq・tar）・非 root でも root でもよい。呼び出し元は Makefile と ci.yml の `bench-regression`
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib.sh
source "${script_dir}/../lib.sh"
[ "$#" -eq 0 ] || { echo "usage: startup_vs_docker_kiri_selftest.sh (no arguments)" >&2; exit 2; }
for c in timeout jq; do command -v "${c}" >/dev/null 2>&1 || { err_code precondition "${c} is required"; exit 3; }; done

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
  mk "${stub}/systemd-run" 'while [ "$1" != -- ]; do shift; done; shift; exec "$@"'
  mk "${stub}/cc" 'cat >/dev/null; while [ "$1" != -o ]; do shift; done; printf 12345 >"$2"'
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
    exit 42 ;;
  ps) [ "${kind}" != "${STUB_LEFT:-}" ] || echo 0123456789ab ;;
esac'
  mk "${cli}/fandhe-container" 'shift 2; id="${!#}"
case "$1" in
  create) case "$*" in *--rootfs-overlay*) k=overlay ;; *) k=copy; [ -e "$5/rootfs/exit42" ] || exit 1 ;; esac
    echo "${k} create ${id}" >>"${SELFTEST_LOG}" ;;
  inspect) f="${SELFTEST_LOG}.${id}"
    if [ -e "${f}" ]; then printf "{\"id\":\"%s\",\"status\":\"stopped\",\"exitCode\":%s}\n" "${id}" "${STUB_CODE:-42}"
    else : >"${f}"; echo "{\"id\":\"${id}\",\"status\":\"running\",\"exitCode\":null}"; fi ;;
  *) echo "$1 ${id}" >>"${SELFTEST_LOG}" ;;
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
