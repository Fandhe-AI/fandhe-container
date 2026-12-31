#!/usr/bin/env bash
# ロックの取得箇所を許可リストと突き合わせる（make check-lock-sites。NET-1・REPAIR-5・#6126）。
# 順序と理由は docs/design/network-wiring.md の D10。取得箇所を増やす・消す・移すときは、D10 の表とここを一緒に直す。
#
# - 見る範囲: crates/*/src の *.rs。crates/net の内部と試験領域を除く
# - 突き合わせの単位: 「パス 囲む関数 識別子」の件数（関数の外は `-`）。関数の定義そのものは数えない
# - 落ちる条件: リストに無い箇所がある / リストの箇所が無い / ファイルを読めない・分類できない / symlink がある
# - 見逃すもの: 別名（`BundleLock as X`）、識別子の包みをさらに包んだ関数の呼び出し元、開いたストアを受け取って呼ぶ
#   `create`・`list` など（中で net 全体のロックを取る。名前では見分けられないので、ストアを開く所を数える）
#
# 使い方: check-lock-sites.sh [--root <dir>] | --list（許可リストを出す）
# 終了コード: 0 合格 / 1 違反または fail-closed / 2 usage。bash 3.2・BSD / Git Bash でも動く書き方にする。
# 自己テスト: scripts/check-lock-sites-selftest.sh
set -euo pipefail
export LC_ALL=C

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
self="${here}/check-lock-sites.sh"

allowlist() {
  grep -v '^#' <<'EOT'
# net 全体のロック（排他・共有）と、ネットワーク単位のロック
crates/cli/src/commands/create_network.rs - check_pasta_definition
crates/cli/src/commands/create_network.rs - check_pasta_definition_locked
crates/cli/src/commands/create_network.rs require_named_definition_at check_pasta_definition
crates/cli/src/commands/create_network.rs with_named_definition_held check_pasta_definition_locked
crates/cli/src/commands/create_network.rs with_named_definition_held lock_global_shared
crates/cli/src/commands/network.rs remove_definition lock_global_exclusive
crates/plugin-net/src/recorded.rs with_prepared lock_global_exclusive
crates/plugin-net/src/recorded.rs with_prepared lock_network
crates/supervisor/src/container_options/network_definition.rs check_pasta_definition read_definition
crates/supervisor/src/start_entry.rs bridge_network read_named_definition
crates/supervisor/src/start_entry.rs options_with_verified_pasta read_named_definition
crates/supervisor/src/start_entry.rs read_named_definition read_definition
# net のストアを開く所。開いた先の `create`・`create_bridge`・`list`・`get`・`remove` は、中で net 全体のロックを取る
crates/cli/src/commands/create_network.rs with_named_definition_held NetworkStore::open_existing
crates/cli/src/commands/create_network.rs with_named_definition_held NetworkStore::open_existing_with_recorder
crates/cli/src/commands/network.rs open_net_store NetworkStore::open_with_recorder
crates/plugin-net/src/recorded.rs with_prepared NetworkStore::open_existing_with_recorder
crates/supervisor/src/container_options/network_definition.rs read_definition NetworkStore::open_existing
crates/supervisor/src/container_options/network_definition.rs read_definition NetworkStore::open_existing_with_recorder
# FCOPT1 の ID ロック
crates/cli/src/commands/stop_delete.rs remove_etc_files_locked acquire_lock
crates/cli/src/commands/stop_delete.rs remove_pasta_leftovers_locked acquire_lock
crates/supervisor/src/container_options/store.rs - acquire_lock
crates/supervisor/src/container_options/store.rs prepare_create acquire_lock
crates/supervisor/src/container_options/store.rs remove_stale_bounded acquire_lock
crates/supervisor/src/pasta_attach.rs lock acquire_lock
# BundleLock（待たない）。create は net 全体のロックを握ったまま来るので、待つ取り方に変えない
crates/core/src/oci_runtime/create.rs create_inner lock_for_create
crates/core/src/oci_runtime/create.rs create_with_image_inner lock_for_create
crates/core/src/oci_runtime/create.rs create_with_image_inner lock_for_create
crates/core/src/oci_runtime/create.rs lock_for_create BundleLock::acquire_resolved
crates/core/src/oci_runtime/delete.rs delete_inner BundleLock::acquire_resolved
crates/core/src/oci_runtime/image_rootfs.rs reap_published_orphan BundleLock::acquire_resolved
crates/core/src/oci_runtime/launch.rs acquire Self::acquire_dir
crates/core/src/oci_runtime/launch.rs acquire_resolved Self::acquire
crates/core/src/oci_runtime/launch.rs acquire_resolved Self::acquire
crates/core/src/oci_runtime/launch.rs acquire_resolved Self::acquire
crates/core/src/oci_runtime/rootfs_overlay_pin.rs lock_bundle BundleLock::acquire_dir
crates/core/src/oci_runtime/start.rs lock_owner BundleLock::acquire
# BundleLock を待って取る。net 全体のロックを握った所から呼ばない
crates/cli/src/commands/up/bundle.rs - lock_bundle_for_write
crates/cli/src/commands/up/bundle.rs lock_bundle lock_bundle_for_write
crates/cli/src/commands/up/launcher.rs - lock_bundle
crates/cli/src/commands/up/launcher.rs launch lock_bundle
crates/core/src/oci_runtime.rs - lock_bundle_for_write
crates/core/src/oci_runtime/launch.rs lock_bundle_for_write BundleLock::acquire
crates/core/src/oci_runtime/launch.rs lock_bundle_for_write acquire_waiting
crates/core/src/oci_runtime/launch.rs lock_for_relaunch acquire_waiting
crates/core/src/oci_runtime/launch.rs lock_for_relaunch lock_bundle
crates/supervisor/src/restart.rs relaunch lock_for_relaunch
EOT
}

# BundleLock の `Self::acquire*` は定義元の launch.rs にだけある。
idents='(BundleLock|Self)::acquire[a-z_]*|lock_global_shared|lock_global_exclusive|lock_network(_shared)?'
idents="${idents}|check_pasta_definition(_locked)?|read_named_definition|read_definition|acquire_lock"
idents="${idents}|acquire_waiting|lock_bundle_for_write|lock_for_relaunch|lock_bundle|lock_for_create|NetworkStore::open[a-z_]*"

usage() {
  echo "usage: check-lock-sites.sh [--root <dir>] | --list" >&2
  exit 2
}

root="$(cd "${here}/.." && pwd)"
case "$#:${1:-}" in
  0:) ;;
  1:--list)
    allowlist
    exit 0
    ;;
  2:--root) root="$2" ;;
  *) usage ;;
esac

fail() {
  echo "NG: $*" >&2
  exit 1
}

[ -d "${root}/crates" ] || fail "crates directory not found under ${root}"
cd "${root}"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

# 試験領域の外のコード（「行番号:コード」）から「パス 関数 識別子<TAB>行番号」を出す。
# 字下げした `#[cfg(test)] mod x {` は、rustfmt の整形を前提に、同じ字下げの `}` までを試験領域とする。
# shellcheck disable=SC2016
sites_awk='
{
  no = $0; sub(/:.*/, "", no)
  line = $0; sub(/^[0-9]+:/, "", line)
  ind = line; sub(/[^ ].*/, "", ind)
  if (skipping) { if (line == close_line) skipping = 0; next }
  if (attr && line ~ /^ +(pub(\([a-z]+\))? )?mod [a-z0-9_]+ \{ *$/) { skipping = 1; close_line = ind "}"; attr = 0; next }
  attr = (line ~ /^ +#\[cfg\(test\)\] *$/)
  if (line ~ /^}/) fname = "-"
  if (match(line, /(^|[^A-Za-z0-9_])fn [A-Za-z0-9_]+/)) {
    fname = substr(line, RSTART, RLENGTH); sub(/.*fn /, "", fname)
    line = substr(line, 1, RSTART - 1) " " substr(line, RSTART + RLENGTH)
  }
  line = " " line " "
  while (match(line, "[^A-Za-z0-9_](" idents ")[^A-Za-z0-9_]")) {
    id = substr(line, RSTART + 1, RLENGTH - 2)
    before = substr(line, 1, RSTART)
    line = substr(line, RSTART + RLENGTH - 1)
    if (id == "acquire_lock" && other_lock && before !~ /store::$/) continue
    print path " " fname " " id "\t" no
  }
}
BEGIN { fname = "-" }
END { exit skipping }
'

# `tests.rs` は、親が `#[cfg(test)]` の直後の `mod tests;` で読み込むときだけ試験領域とみなす。
is_test_file() {
  local parent
  case "$1" in */tests.rs) parent="${1%/tests.rs}" ;; *) return 1 ;; esac
  [ -f "${parent}.rs" ] || parent="${parent}/mod"
  [ -f "${parent}.rs" ] || return 1
  awk '{ sub(/\r$/, "") } p && $0 == "mod tests;" { f = 1 } { p = ($0 == "#[cfg(test)]") } END { exit !f }' "${parent}.rs"
}

# find は symlink の先を見ないので、あれば走査漏れになる。
links="$(find crates -path crates/net -prune -o -type l -print)" || fail "failed to enumerate crates"
[ -z "${links}" ] || fail "${links%%$'\n'*}: symlink is not scanned"
find crates -path crates/net -prune -o -type f -name '*.rs' -path 'crates/*/src/*' -print >"${work}/all" ||
  fail "failed to enumerate crates"
[ -s "${work}/all" ] || fail "no Rust source found under ${root}/crates"
# grep の終了コードは、当たり無しの 1 と読めないときの 2 を分ける。
rc=0
tr '\n' '\0' <"${work}/all" | xargs -0 grep -lE "${idents}" >"${work}/files" 2>"${work}/err" || rc=$?
[ ! -s "${work}/err" ] || fail "failed to read sources: $(head -n 1 "${work}/err") (rc=${rc})"

: >"${work}/sites"
while IFS= read -r file; do
  if is_test_file "${file}"; then continue; fi
  # 同名の別のロック（UDS の bind・shim の起動・ログの回転）を自分で定義するファイル。D10 の対象は `store::acquire_lock`。
  other_lock=0
  case "${file}" in
    crates/plugin/src/uds_security.rs | crates/cri/src/shim_v2/bootstrap.rs | crates/supervisor/src/logs/rotating.rs)
      other_lock=1
      ;;
  esac
  "${here}/check-plugin-launch-target-construction.sh" --print-production "${file}" >"${work}/code" ||
    fail "${file}: could not be classified"
  awk -v path="${file}" -v idents="${idents}" -v other_lock="${other_lock}" "${sites_awk}" "${work}/code" \
    >>"${work}/sites" || fail "${file}: unterminated test module"
done <"${work}/files"

allowlist >"${work}/allow"
awk -F '\t' '
  NR == FNR { want[$1]++; next }
  { got[$1]++; lines[$1] = lines[$1] " " $2 }
  END {
    for (k in got) if (got[k] != want[k] + 0) {
      split(k, p, " "); split(lines[k], l, " ")
      for (i = 1; i <= got[k]; i++)
        print "NG: " p[1] ":" l[i] ": " p[3] " in " p[2] " (found " got[k] ", allowlisted " want[k] + 0 ")"
    }
    for (k in want) if (!(k in got)) print "NG: allowlisted lock site is gone: " k
  }
' "${work}/allow" "${work}/sites" | sort >"${work}/ng"
if [ -s "${work}/ng" ]; then
  cat "${work}/ng" >&2
  echo "update docs/design/network-wiring.md D10 and the allowlist in ${self##*/} together" >&2
  exit 1
fi
echo "check-lock-sites: OK ($(grep -c '' "${work}/sites") sites)"
