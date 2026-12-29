#!/usr/bin/env bash
# Docker と比べるベンチの前に、Docker Engine を公式の apt リポジトリの最新の安定版へ入れ替え、使う版を出す（#5529）。
# .github/workflows/bench-fio-docker.yml（dispatch のみ）と npm_ci_compare.sh が呼ぶ。使い捨ての ubuntu runner が前提。
# 版を固定しないのは、比べる相手を「その日の最新の Docker」にするため。実際に動いた版は versions で結果に残す。
# 使い方:
#   docker_latest.sh install   root で実行。配布元の署名鍵の指紋を確かめてリポジトリを入れ替え（apt がその鍵で
#     索引の署名を検証する）、docker-ce・docker-ce-cli・containerd.io の候補を入れて dockerd を再起動する。
#     候補がそのリポジトリのものでない・入った版や動いている Engine が候補と違うときは 1（古い版のまま測らない）
#   docker_latest.sh versions  動いている daemon の Engine・containerd・runc の版と storage driver を 1 行の JSON で出す
# 終了コード: 0 成功 / 1 失敗 / 2 使い方の誤り / 3 前提の欠如
# 自己テスト: scripts/bench/docker_latest_selftest.sh（install の経路。`make docker-latest-selftest`）
set -euo pipefail
# shellcheck source=../lib.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib.sh"

die() { err_code "$1" "$2"; exit "$3"; }
lim() { timeout --foreground --kill-after=5 60 "$@"; }

REPO=https://download.docker.com/linux/ubuntu
# docs.docker.com の手順の鍵（Docker Release (CE deb)）の主鍵の指紋
FPR=9DC858229FC7DD38854AE2D88D81803C0EBFCD88
PKGS=(docker-ce docker-ce-cli containerd.io)
# 鍵・apt のソース・os-release を置く /etc。自己テストが一時ディレクトリへ差し替える
ETC="${DOCKER_LATEST_ETC_DIR:-/etc}"

versions() {
  local server driver
  server="$(lim docker version --format '{{json .Server}}')" || die docker "docker version failed" 1
  driver="$(lim docker info --format '{{.Driver}}')" || die docker "docker info failed" 1
  jq -c -e --arg driver "${driver}" '(.Components // []) as $c
    | def ver($n): $c | map(select(.Name == $n) | .Version) | first;
    {engine: ver("Engine"), containerd: ver("containerd"), runc: ver("runc"), storage_driver: $driver}
    | select(all(.[]; type == "string" and . != ""))' <<<"${server}" ||
    die docker "engine, containerd, runc or storage driver version is missing" 1
}

install_latest() {
  [ "$(id -u)" = 0 ] || die precondition "must run as root" 3
  local tmp key="${ETC}/apt/keyrings/docker-bench.asc" codename arch p c got want
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '${tmp}'" EXIT
  curl -fsSL --proto '=https' --max-time 60 "${REPO}/gpg" -o "${tmp}/key.asc" || die install "key download failed" 1
  got="$(GNUPGHOME="${tmp}" gpg --batch --show-keys --with-colons "${tmp}/key.asc" |
    awk -F: 'prev == "pub" && $1 == "fpr" { print $10 } { prev = $1 }')"
  [ "${got}" = "${FPR}" ] || die install "unexpected signing key: ${got}" 1
  install -D -m 0644 "${tmp}/key.asc" "${key}"
  # runner が入れた同じリポジトリの定義（別の鍵の指定）は Signed-By の衝突になるため外す
  # 一致なし（1）は進め、読めない（2 以上）ときだけ止まる
  { grep -lrs --null download.docker.com "${ETC}/apt/sources.list.d" || [ "$?" = 1 ]; } | xargs -0 -r rm -f ||
    die install "cannot inspect ${ETC}/apt/sources.list.d" 1
  # shellcheck disable=SC1091
  codename="$(. "${ETC}/os-release" && echo "${UBUNTU_CODENAME:-${VERSION_CODENAME}}")"
  arch="$(dpkg --print-architecture)"
  printf 'Types: deb\nURIs: %s\nSuites: %s\nComponents: stable\nArchitectures: %s\nSigned-By: %s\n' \
    "${REPO}" "${codename}" "${arch}" "${key}" >"${ETC}/apt/sources.list.d/docker-bench.sources"
  export DEBIAN_FRONTEND=noninteractive
  # 索引の取得に失敗しても古い索引のまま 0 で終わらないよう、取得の失敗を誤りにする
  apt-get update -qq -o APT::Update::Error-Mode=any || die install "apt-get update failed" 1
  local spec=()
  for p in "${PKGS[@]}"; do
    c="$(apt-cache policy "${p}" | awk '$1 == "Candidate:" { print $2 }')"
    # 候補が配布元の索引にあること（取得に失敗して手元の版が候補になったまま進まない）
    # madison は版の列を右詰めにするため、列の前後の空白を取ってから比べる
    apt-cache madison "${p}" | awk -F'|' -v v="${c}" -v r="${REPO}" '{ gsub(/^[ \t]+|[ \t]+$/, "", $2)
      gsub(/^[ \t]+/, "", $3) } $2 == v && index($3, r " ") == 1 { f = 1 } END { exit !f }' || die install "${p} ${c} is not from ${REPO}" 1
    spec+=("${p}=${c}")
  done
  apt-mark unhold "${PKGS[@]}" >/dev/null
  apt-get install -y -qq --no-install-recommends -o Dpkg::Options::=--force-confold "${spec[@]}" ||
    die install "apt-get install failed" 1
  # 導入の中の起動と重なって起動の回数の上限に当たらないよう、数えを戻す。戻せなくても、起動の可否は次の restart で決まる
  systemctl reset-failed docker.service || true
  systemctl restart docker || die install "docker restart failed" 1
  for p in "${spec[@]}"; do
    got="$(dpkg-query -W -f '${Version}' "${p%%=*}")"
    [ "${got}" = "${p#*=}" ] || die install "${p%%=*} is ${got}, want ${p#*=}" 1
  done
  want="${spec[0]#*=}" want="${want#*:}" want="${want%%-*}"
  got="$(lim docker version --format '{{.Server.Version}}')" || die install "docker version failed" 1
  [ "${got}" = "${want}" ] || die install "running engine is ${got}, want ${want}" 1
}

case "${1:-} $#" in
  "install 1") install_latest ;;
  "versions 1") versions ;;
  *) die usage "docker_latest.sh install|versions" 2 ;;
esac
