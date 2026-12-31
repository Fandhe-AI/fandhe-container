#!/usr/bin/env bash
# scripts/check-lock-sites.sh の自己テスト（make check-lock-sites-selftest。NET-1・REPAIR-5・REPAIR-12・#6126）。
#
# 許可リスト（`--list`）どおりの fixture を一時ディレクトリに作り、1 か所だけ変えたケースごとに終了コードと
# 出力を照合する。実リポジトリ・ネットワーク・root は使わない。1 件でも失敗すれば非 0 で終わる。
set -euo pipefail
export LC_ALL=C

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
checker="${here}/check-lock-sites.sh"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
failures=0

CREATE=crates/core/src/oci_runtime/create.rs
NEW=crates/cli/src/new.rs

mkdir "${work}/base"
"${checker}" --list >"${work}/list"
while read -r path fn ident; do
  mkdir -p "${work}/base/$(dirname "${path}")"
  if [ "${fn}" = "-" ]; then
    echo "use x::${ident};"
  else
    printf 'fn %s() {\n    %s();\n}\n' "${fn}" "${ident}"
  fi >>"${work}/base/${path}"
done <"${work}/list"

# run_case <名前> <期待する終了コード> <出力に含まれるべき文字列> <fixture のルートで動かす変更>
run_case() {
  local tree="${work}/tree" rc=0
  rm -rf "${tree}"
  cp -R "${work}/base" "${tree}"
  (cd "${tree}" && eval "$4")
  "${checker}" --root "${tree}" >"${work}/out" 2>&1 || rc=$?
  if [ "${rc}" -eq "$2" ] && grep -qF -- "$3" "${work}/out"; then
    echo "ok: $1"
  else
    echo "FAIL: $1 (rc=${rc}, want $2 and: $3)" >&2
    cat "${work}/out" >&2
    failures=$((failures + 1))
  fi
}

# replace <ファイル> <sed の式>（BSD と GNU で -i の形が違うため、書き直して置き換える）
replace() {
  sed "$2" "$1" >"$1.new"
  mv "$1.new" "$1"
}

run_case "allowlisted sites pass" 0 "check-lock-sites: OK" ":"
run_case "added site fails with its line" 1 "NG: ${NEW}:2: lock_global_shared in f (found 1, allowlisted 0)" \
  "printf 'fn f() {\n    s.lock_global_shared();\n}\n' >${NEW}"
run_case "added shared per-network lock fails" 1 "NG: ${NEW}:2: lock_network_shared in f (found 1, allowlisted 0)" \
  "printf 'fn f() {\n    g.lock_network_shared(&n);\n}\n' >${NEW}"
run_case "added place that opens the net store fails" 1 "NG: ${NEW}:2: NetworkStore::open_existing in f (found 1" \
  "printf 'fn f() {\n    NetworkStore::open_existing(r)?.list();\n}\n' >${NEW}"
run_case "second site in an allowlisted function fails" 1 \
  "crates/cli/src/commands/network.rs:3: lock_global_exclusive in remove_definition (found 2, allowlisted 1)" \
  "replace crates/cli/src/commands/network.rs '2{p;}'"
run_case "removed site fails" 1 \
  "NG: allowlisted lock site is gone: crates/core/src/oci_runtime/start.rs lock_owner BundleLock::acquire" \
  "rm crates/core/src/oci_runtime/start.rs"
run_case "added acquire_waiting caller fails" 1 "NG: ${NEW}:2: acquire_waiting in g (found 1, allowlisted 0)" \
  "printf 'fn g() {\n    acquire_waiting(limit, || lock());\n}\n' >${NEW}"
run_case "added caller of a waiting entry fails" 1 "lock_bundle_for_write in g (found 1, allowlisted 0)" \
  "printf 'fn g() {\n    lock_bundle_for_write(b)?;\n}\n' >${NEW}"
run_case "lock_for_create turned into a waiting one fails" 1 "lock_bundle_for_write in lock_for_create" \
  "replace ${CREATE} 's/BundleLock::acquire_resolved/lock_bundle_for_write/'"
run_case "comments, strings and definitions are ignored" 0 "check-lock-sites: OK" \
  "printf '// lock_network()\nfn lock_network() {\n    log(\"lock_network()\");\n}\n' >${NEW}"
run_case "test regions are ignored" 0 "check-lock-sites: OK" \
  "printf '#[cfg(test)]\nmod t {\n    fn f() { lock_network(); }\n}\nmod m {\n    #[cfg(test)]\n    mod t {\n        fn f() { lock_network(); }\n    }\n}\n' >${NEW}"
run_case "code after a nested test module is scanned" 1 "NG: ${NEW}:6: lock_network in f" \
  "printf 'mod m {\n    #[cfg(test)]\n    mod t {\n        fn a() {}\n    }\n    fn f() { lock_network(); }\n}\n' >${NEW}"
run_case "tests.rs loaded under cfg(test) is ignored" 0 "check-lock-sites: OK" \
  "mkdir crates/cli/src/new; printf '#[cfg(test)]\nmod tests;\n' >${NEW}; echo 'fn f() { lock_network(); }' >crates/cli/src/new/tests.rs"
run_case "tests.rs loaded without cfg(test) is scanned" 1 "crates/cli/src/new/tests.rs:1: lock_network in f" \
  "mkdir crates/cli/src/new; echo 'mod tests;' >${NEW}; echo 'fn f() { lock_network(); }' >crates/cli/src/new/tests.rs"
run_case "same-named lock of its own file is ignored" 0 "check-lock-sites: OK" \
  "mkdir -p crates/plugin/src; echo 'fn f() { acquire_lock(); }' >crates/plugin/src/uds_security.rs"
run_case "options lock in that file is counted" 1 "uds_security.rs:1: acquire_lock in f" \
  "mkdir -p crates/plugin/src; echo 'fn f() { store::acquire_lock(); }' >crates/plugin/src/uds_security.rs"
run_case "crates/net is out of scope" 0 "check-lock-sites: OK" \
  "mkdir -p crates/net/src; echo 'fn f() { lock_network(); }' >crates/net/src/lib.rs"
run_case "unterminated comment fails" 1 "NG: ${NEW}: could not be classified" "echo '/* lock_network' >${NEW}"
run_case "missing crates fails" 1 "NG: crates directory not found" "rm -r crates"
run_case "no source fails" 1 "NG: no Rust source found" "rm -r crates; mkdir crates"

# symlink を作れない環境（Git Bash で複製になる等）では note を出して先へ進む。
mkdir "${work}/probe"
if ln -s probe "${work}/link" 2>/dev/null && [ -L "${work}/link" ]; then
  run_case "symlinked source fails" 1 "NG: ${NEW}: symlink is not scanned" \
    "echo 'fn f() { lock_network(); }' >outside.rs; ln -s ../../../outside.rs ${NEW}"
  run_case "symlinked directory fails" 1 "NG: crates/cli/src/new: symlink is not scanned" \
    "mkdir outside; echo 'fn f() { lock_network(); }' >outside/a.rs; ln -s ../../../outside crates/cli/src/new"
else
  echo "note: symlink cases not applicable on this host"
fi

rc=0
"${checker}" --bogus >/dev/null 2>&1 || rc=$?
if [ "${rc}" -eq 2 ]; then echo "ok: unknown argument is a usage error"; else
  echo "FAIL: unknown argument returned ${rc}" >&2
  failures=$((failures + 1))
fi

if [ "${failures}" -ne 0 ]; then
  echo "check-lock-sites-selftest: ${failures} failure(s)" >&2
  exit 1
fi
echo "check-lock-sites-selftest: OK"
