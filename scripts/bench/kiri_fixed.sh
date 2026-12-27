#!/usr/bin/env bash
# Docker と比べるベンチの前に、Kiri（libracoder/kiri。Apache-2.0）の固定した版を入れて起動し、版を出す（#5985）。
# .github/workflows/bench-fio-docker.yml（dispatch のみ）が呼ぶ。使い捨ての ubuntu runner（amd64）が前提で、
# 計測のときだけ使う。製品・リポの依存には入れない。
# 使い方:
#   kiri_fixed.sh install   root で実行。Docker の導入の後に呼ぶ（docker CLI と docker group を使う）。配布物の
#     SHA-256 が下の値（配布元の SHA256SUMS の値）と違えば入れずに 1。30 秒で API が応えなければログを出して 1
#   kiri_fixed.sh versions  動いている Kiri の版と storage driver を 1 行の JSON で出す。固定した版と違えば 1
# 信頼境界: リリースに署名は無い。固定した SHA-256 と一致する配布物だけを root で入れる
# 終了コード: 0 成功 / 1 失敗 / 2 使い方の誤り / 3 前提の欠如
# 自己テスト: scripts/bench/startup_vs_docker_kiri_selftest.sh
set -euo pipefail
# shellcheck source=../lib.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib.sh"

die() { err_code "$1" "$2"; exit "$3"; }

VERSION=0.3.4
SHA256=f0fa753df65a348c59eee21121c4ca5844a915e56b1891a2a877fe8efb84bcbb
URL="https://github.com/libracoder/kiri/releases/download/v${VERSION}/kiri-lite_${VERSION}_amd64.deb"
# unit の drop-in を置く /etc。自己テストが一時ディレクトリへ差し替える
ETC="${KIRI_FIXED_ETC_DIR:-/etc}"
kiri() { timeout --foreground --kill-after=5 "$1" docker -H unix:///run/kiri/docker.sock "${@:2}"; }

versions() {
  local server driver
  server="$(kiri 60 version --format '{{json .Server}}')" || die kiri "kiri version failed" 1
  driver="$(kiri 60 info --format '{{.Driver}}')" || die kiri "kiri info failed" 1
  jq -c -e --arg want "${VERSION}" --arg driver "${driver}" '
    {kiri: ((.Components // []) | map(select(.Name == "Kiri") | .Version) | first), storage_driver: $driver}
    | select(.kiri == $want and .storage_driver != "")' <<<"${server}" ||
    die kiri "running engine is not kiri ${VERSION}" 1
}

install_fixed() {
  [ "$(id -u)" = 0 ] || die precondition "must run as root" 3
  local tmp got
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '${tmp}'" EXIT
  curl -fsSL --proto '=https' --max-time 120 "${URL}" -o "${tmp}/kiri.deb" || die install "download failed" 1
  got="$(sha256sum "${tmp}/kiri.deb")" got="${got%% *}"
  [ "${got}" = "${SHA256}" ] || die install "unexpected sha256: ${got}" 1
  dpkg -i "${tmp}/kiri.deb" >&2 || die install "dpkg failed" 1
  # runner の user が sudo なしで Docker と同じ CLI から呼べるよう、API の socket を docker group に渡す
  mkdir -p "${ETC}/systemd/system/kiri.service.d"
  printf '[Service]\nEnvironment=KIRI_SOCKET_GROUP=docker\n' >"${ETC}/systemd/system/kiri.service.d/bench.conf"
  systemctl daemon-reload || die install "daemon-reload failed" 1
  # 導入の時点で起動済みでも drop-in を反映させるため、start でなく restart にする
  if systemctl restart kiri; then
    for _ in $(seq 1 30); do
      ! kiri 5 version >/dev/null 2>&1 || return 0
      sleep "${KIRI_FIXED_POLL:-1}"
    done
  fi
  journalctl -u kiri --no-pager -n 100 >&2 || true
  die install "kiri did not become ready" 1
}

case "${1:-} $#" in
  "install 1") install_fixed ;;
  "versions 1") versions ;;
  *) die usage "kiri_fixed.sh install|versions" 2 ;;
esac
