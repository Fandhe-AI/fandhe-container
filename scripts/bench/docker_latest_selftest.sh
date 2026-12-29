#!/usr/bin/env bash
# scripts/bench/docker_latest.sh の install の自己テスト（#5529・REPAIR-12）。
# 実の apt・gpg・curl・systemd・Docker と /etc を使わず、PATH のスタブと一時ディレクトリの /etc で次を具体値で照合する。
# - 正常時の呼び出しの順・apt のソースの中身・鍵の置き場所・runner が置いた docker.list だけを外すこと
# - 既存の docker のソースが無くても進むこと・sources.list.d が読めないときは 1
# - 起動の回数の上限に当たった状態からも再起動まで進むこと・再起動の失敗は 1（#6021）
# - 鍵の指紋・update の失敗・候補の配布元・入った版・動いている Engine の版の不一致で、入れ替えの手前で 1
# 前提: Linux（timeout）。呼び出し元は Makefile の `docker-latest-selftest` と ci.yml の `bench-regression`。
set -euo pipefail
umask 022

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib.sh
source "${script_dir}/../lib.sh"
target="${script_dir}/docker_latest.sh"

[ "$#" -eq 0 ] || { echo "usage: docker_latest_selftest.sh (no arguments)" >&2; exit 2; }
command -v timeout >/dev/null 2>&1 || { err_code precondition "timeout is required"; exit 3; }

failures=0
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
fail() { echo "FAIL: $1" >&2; failures=$((failures + 1)); }

REPO=https://download.docker.com/linux/ubuntu
FPR=9DC858229FC7DD38854AE2D88D81803C0EBFCD88
V_CE='5:29.10.2-1~ubuntu.24.04~noble' V_CTD=2.4.3-1
export V_CE V_CTD

stub="${tmp}/stub"
mkdir -p "${stub}"
mk() { printf '#!/usr/bin/env bash\n%s\n' "$2" >"${stub}/$1"; chmod +x "${stub}/$1"; }
# shellcheck disable=SC2016 # スタブの本文はスタブの中で展開する
{
  mk id '[ "$1" = -u ] && echo "${STUB_UID:-0}"'
  mk curl 'echo "curl $6" >>"${SELFTEST_LOG}"; printf KEY >"$8"'
  # 主鍵の指紋の後に副鍵の指紋を置き、主鍵の行だけを読むことも確かめる
  mk gpg 'echo gpg >>"${SELFTEST_LOG}"
printf "pub:-:4096:1:8D81803C0EBFCD88:1487788586:::-:::scESC:\nfpr:::::::::%s:\n" "${STUB_FPR}"
printf "sub:-:4096:1:7EA0A9C3F273FCD8:1487792064:::-:::s:\nfpr:::::::::D3306A018370199E527AE7997EA0A9C3F273FCD8:\n"'
  mk dpkg 'echo "dpkg $*" >>"${SELFTEST_LOG}"; echo amd64'
  mk apt-get 'echo "apt-get $*" >>"${SELFTEST_LOG}"; [ "$1" != update ] || exit "${STUB_UPDATE_RC:-0}"'
  mk apt-mark 'echo "apt-mark $*" >>"${SELFTEST_LOG}"'
  # STUB_START_LIMIT=1: reset-failed が先に無い restart は失敗する（起動の回数の上限の模擬）
  mk systemctl 'echo "systemctl $*" >>"${SELFTEST_LOG}"
case "$1" in
  reset-failed) exit "${STUB_RESET_RC:-0}" ;;
  restart) [ "${STUB_START_LIMIT:-0}" = 0 ] || grep -qx "systemctl reset-failed docker.service" "${SELFTEST_LOG}" || exit 1
    exit "${STUB_RESTART_RC:-0}" ;;
esac'
  # madison は実物と同じく版の列を右詰めにし、配布元の古い版の行も混ぜる
  mk apt-cache 'echo "apt-cache $*" >>"${SELFTEST_LOG}"
case "$2" in containerd.io) v="${V_CTD}" ;; *) v="${V_CE}" ;; esac
case "$1" in
  policy) printf "%s:\n  Installed: (none)\n  Candidate: %s\n" "$2" "${v}" ;;
  madison) printf "%14s | %32s | %s noble/stable amd64 Packages\n" "$2" "${v}" "${STUB_ORIGIN}" "$2" 1.0-old \
    https://download.docker.com/linux/ubuntu ;;
esac'
  mk dpkg-query 'echo "dpkg-query $*" >>"${SELFTEST_LOG}"
case "$4" in "${STUB_DPKG_OLD:-}") echo 1.0-old ;; containerd.io) echo "${V_CTD}" ;; *) echo "${V_CE}" ;; esac'
  mk docker 'echo "docker $*" >>"${SELFTEST_LOG}"; echo "${STUB_ENGINE:-29.10.2}"'
}

# ケースの一時 /etc を作る。runner と同じく別の鍵を指す docker.list と、残すべき ubuntu.sources を置く
prepare() {
  dir="${tmp}/$1" etc="${tmp}/$1/etc"
  mkdir -p "${etc}/apt/sources.list.d"
  printf 'VERSION_CODENAME=noble\nUBUNTU_CODENAME=noble\n' >"${etc}/os-release"
  echo "deb [signed-by=/usr/share/keyrings/docker.gpg] ${REPO} noble stable" >"${etc}/apt/sources.list.d/docker.list"
  echo "URIs: http://archive.ubuntu.com/ubuntu" >"${etc}/apt/sources.list.d/ubuntu.sources"
  : >"${dir}/calls"
}
# 引数は STUB_* の代入。終了コードを rc に入れる
invoke() {
  rc=0
  env STUB_FPR="${FPR}" STUB_ORIGIN="${REPO}" "$@" PATH="${stub}:${PATH}" DOCKER_LATEST_ETC_DIR="${etc}" \
    SELFTEST_LOG="${dir}/calls" "${target}" install >"${dir}/out" 2>"${dir}/err" || rc=$?
}
# $1 ケース名・$2 終了コード・$3 stderr の 1 行（完全一致）・$4 呼ばれてはいけない呼び出しの接頭辞
expect_stop() {
  local f0="${failures}"
  [ "${rc}" = "$2" ] || fail "$1: rc ${rc}, want $2"
  grep -qxF -- "$3" "${dir}/err" || fail "$1: stderr lacks '$3': $(cat "${dir}/err")"
  [ -z "${4:-}" ] || ! grep -q "^$4" "${dir}/calls" || fail "$1: '$4' was called"
  [ "${failures}" != "${f0}" ] || echo "PASS: $1"
}

calls_ok="curl ${REPO}/gpg
gpg
dpkg --print-architecture
apt-get update -qq -o APT::Update::Error-Mode=any
apt-cache policy docker-ce
apt-cache madison docker-ce
apt-cache policy docker-ce-cli
apt-cache madison docker-ce-cli
apt-cache policy containerd.io
apt-cache madison containerd.io
apt-mark unhold docker-ce docker-ce-cli containerd.io
apt-get install -y -qq --no-install-recommends -o Dpkg::Options::=--force-confold docker-ce=${V_CE} docker-ce-cli=${V_CE} containerd.io=${V_CTD}
systemctl reset-failed docker.service
systemctl restart docker
dpkg-query -W -f \${Version} docker-ce
dpkg-query -W -f \${Version} docker-ce-cli
dpkg-query -W -f \${Version} containerd.io
docker version --format {{.Server.Version}}"

# 正常: 順序・ソース・鍵・docker.list の除去と ubuntu.sources の維持
prepare ok
invoke
f0="${failures}"
[ "${rc}" = 0 ] || fail "ok: rc ${rc}: $(cat "${dir}/err")"
[ "$(cat "${dir}/calls")" = "${calls_ok}" ] || fail "ok: calls differ: $(diff <(echo "${calls_ok}") "${dir}/calls")"
want_src="Types: deb
URIs: ${REPO}
Suites: noble
Components: stable
Architectures: amd64
Signed-By: ${etc}/apt/keyrings/docker-bench.asc"
[ "$(cat "${etc}/apt/sources.list.d/docker-bench.sources" 2>/dev/null)" = "${want_src}" ] || fail "ok: sources differ"
[ "$(cat "${etc}/apt/keyrings/docker-bench.asc" 2>/dev/null)" = KEY ] || fail "ok: key is not installed"
[ "$(stat -c %a "${etc}/apt/keyrings/docker-bench.asc" 2>/dev/null)" = 644 ] || fail "ok: key mode is not 644"
[ ! -e "${etc}/apt/sources.list.d/docker.list" ] || fail "ok: docker.list remains"
[ -f "${etc}/apt/sources.list.d/ubuntu.sources" ] || fail "ok: ubuntu.sources was removed"
[ "${failures}" != "${f0}" ] || echo "PASS: ok"

# 既存の docker のソースが無い（grep の一致なし）でも進む
prepare no-docker-list
rm "${etc}/apt/sources.list.d/docker.list"
invoke
if [ "${rc}" = 0 ] && [ "$(cat "${dir}/calls")" = "${calls_ok}" ]; then echo "PASS: no-docker-list"
else fail "no-docker-list: rc ${rc}: $(cat "${dir}/err")"; fi

# 起動の回数の上限に当たっていても、数えを戻せなくても（restart が通れば）最後まで進む
for v in STUB_START_LIMIT STUB_RESET_RC; do
  prepare "${v}"
  invoke "${v}=1"
  if [ "${rc}" = 0 ] && [ "$(cat "${dir}/calls")" = "${calls_ok}" ]; then echo "PASS: ${v}"
  else fail "${v}: rc ${rc}: $(cat "${dir}/err")"; fi
done

prepare restart
invoke STUB_RESTART_RC=1
expect_stop restart 1 "error: code=install message=docker restart failed" "dpkg-query"

prepare unreadable
rm -r "${etc}/apt/sources.list.d"
invoke
expect_stop unreadable 1 "error: code=install message=cannot inspect ${etc}/apt/sources.list.d" "dpkg"

prepare key
invoke STUB_FPR=D3306A018370199E527AE7997EA0A9C3F273FCD8
expect_stop key 1 "error: code=install message=unexpected signing key: D3306A018370199E527AE7997EA0A9C3F273FCD8" "apt-get"
[ ! -e "${etc}/apt/keyrings/docker-bench.asc" ] || fail "key: the rejected key was installed"
[ -e "${etc}/apt/sources.list.d/docker.list" ] || fail "key: docker.list was removed before the key check"

prepare update
invoke STUB_UPDATE_RC=100
expect_stop update 1 "error: code=install message=apt-get update failed" "apt-cache"

prepare origin
invoke STUB_ORIGIN=http://archive.ubuntu.com/ubuntu
expect_stop origin 1 "error: code=install message=docker-ce ${V_CE} is not from ${REPO}" "apt-get install"

prepare installed
invoke STUB_DPKG_OLD=containerd.io
expect_stop installed 1 "error: code=install message=containerd.io is 1.0-old, want ${V_CTD}" "docker"

prepare engine
invoke STUB_ENGINE=28.0.4
expect_stop engine 1 "error: code=install message=running engine is 28.0.4, want 29.10.2"

prepare not-root
invoke STUB_UID=1000
expect_stop not-root 3 "error: code=precondition message=must run as root" "curl"

prepare usage
rc=0
"${target}" >/dev/null 2>"${dir}/err" || rc=$?
expect_stop usage 2 "error: code=usage message=docker_latest.sh install|versions"

[ "${failures}" = 0 ] || { echo "docker_latest_selftest: ${failures} failure(s)" >&2; exit 1; }
echo "docker_latest_selftest: all passed"
