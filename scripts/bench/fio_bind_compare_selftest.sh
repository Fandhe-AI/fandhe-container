#!/usr/bin/env bash
# scripts/bench/fio_bind_compare.sh の自己テスト（#5056・IO-8・REPAIR-12）。
#
# 役割: 実の fio・Docker・fandhe CLI・systemd を使わず、PATH のスタブ（docker・systemd-run・systemctl・
# python3・fio・ldd）と cli-dir のスタブ CLI で、正常時の表の値・終了コードの読み取り（inspect）・
# 異常時の回収（fandhe は delete --force、Docker は cidfile の ID だけ）・前提の欠如（3）・使い方の誤り（2）を
# 具体値で照合する。実測は .github/workflows/bench-fio-docker.yml（dispatch）で行う。
# 前提: Linux（timeout・run-in-user-scope.sh の run_limited を使うため）・jq・python3。
# 呼び出し元は Makefile の `fio-bind-compare-selftest` と ci.yml の `bench-regression`。fail-closed。

set -euo pipefail
umask 022

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
target="${script_dir}/fio_bind_compare.sh"
fixture="${script_dir}/../testdata/fio-bench/fio-3-ok.json"

[ "$(uname -s)" = Linux ] || { echo "error: code=precondition message=Linux is required" >&2; exit 3; }
for c in jq python3 timeout; do
  command -v "${c}" >/dev/null 2>&1 || { echo "error: code=precondition message=${c} is required" >&2; exit 3; }
done
real_python="$(command -v python3)"

failures=0
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
fail() { echo "FAIL: $1" >&2; failures=$((failures + 1)); }
# pass <名前>: その項目の照合で fail が無かったときだけ PASS を出す（f0 は項目の開始時の件数）
pass() { if [ "${failures}" = "${f0}" ]; then echo "PASS: $1"; fi; }

stub="${tmp}/stub" cli="${tmp}/cli" sbin="${tmp}/sbin" etc="${tmp}/etc" xdg="${tmp}/xdg"
mkdir -p "${stub}" "${cli}" "${sbin}" "${etc}" "${xdg}/systemd"
chmod 0700 "${xdg}"
"${real_python}" -c 'import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "${xdg}/systemd/private"
for f in newuidmap newgidmap; do : >"${sbin}/${f}"; chmod 4755 "${sbin}/${f}"; done
for f in subuid subgid; do echo "$(id -un):100000:65536" >"${etc}/${f}"; done
: >"${tmp}/libstub.so"

# fio の JSON（fixture の direct と iops だけ差し替える）を $1 へ書く
cat >"${stub}/write-fio-json" <<EOF
#!/usr/bin/env bash
jq --arg d "\$2" --argjson iops "\$3" '.jobs[0]."job options".direct = \$d | .jobs[0].write.iops = \$iops' \\
  "${fixture}" >"\$1"
EOF

cat >"${stub}/fio" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat >"${stub}/ldd" <<EOF
#!/usr/bin/env bash
printf '\tlibstub.so => %s (0x0)\n' "${tmp}/libstub.so"
EOF
cat >"${stub}/python3" <<EOF
#!/usr/bin/env bash
case "\$*" in *syscall\(444*) echo "\${STUB_LANDLOCK_ABI:-6}" ;; *) exec "${real_python}" "\$@" ;; esac
EOF
cat >"${stub}/systemctl" <<'EOF'
#!/usr/bin/env bash
case "$*" in *is-system-running*) echo running ;; *) exit 1 ;; esac
EOF
cat >"${stub}/systemd-run" <<'EOF'
#!/usr/bin/env bash
while [ "$#" -gt 0 ] && [ "$1" != -- ]; do shift; done
shift
exec "$@"
EOF
cat >"${stub}/docker" <<'EOF'
#!/usr/bin/env bash
echo "docker $*" >>"${STUB_LOG}"
case "$1" in
  info) exit "${STUB_DOCKER_INFO_RC:-0}" ;;
  import) cat >/dev/null ;;
  run)
    cidfile="" data="" direct=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --cidfile) cidfile="$2"; shift ;;
        -v) data="${2%%:*}"; shift ;;
        --direct=*) direct="${1#--direct=}" ;;
      esac
      shift
    done
    echo "cid-d${direct}" >"${cidfile}"
    [ "${STUB_DOCKER_RUN_FAIL:-0}" = 0 ] || exit 1
    write-fio-json "${data}/fio.json" "${direct}" 1000
    ;;
esac
EOF
cat >"${cli}/fandhe-container" <<'EOF'
#!/usr/bin/env bash
echo "fandhe $*" >>"${STUB_LOG}"
root="$2"; shift 2
case "$1" in
  create) echo "$3" >"${root}/$4.bundle" ;;
  start)
    cfg="$(cat "${root}/$2.bundle")/config.json"
    data="$(jq -r '.mounts[0].source' "${cfg}")"
    direct="$(jq -r '.process.args[] | select(startswith("--direct=")) | ltrimstr("--direct=")' "${cfg}")"
    write-fio-json "${data}/fio.json" "${direct}" 900
    ;;
  state) echo '{"ociVersion":"1.2.0","status":"stopped"}' ;;
  inspect) echo "{\"exitCode\":${STUB_FANDHE_EXIT:-0}}" ;;
  logs) echo "stub fio log" ;;
esac
EOF
: >"${cli}/fandhe-container-supervisor"
chmod +x "${stub}"/* "${cli}"/*

n=0
# run <名前> [env...]: スタブの環境で対象を実行し、rc・stdout・stderr・log・work・out を残す
run() {
  f0="${failures}"
  n=$((n + 1))
  case_dir="${tmp}/case${n}"
  mkdir "${case_dir}"
  work="${case_dir}/work" out="${case_dir}/out" log="${case_dir}/stub.log"
  : >"${log}"
  rc=0
  env PATH="${stub}:${PATH}" XDG_RUNTIME_DIR="${xdg}" STUB_LOG="${log}" USER="$(id -un)" \
    FIO_BIND_COMPARE_SBIN_DIR="${sbin}" FIO_BIND_COMPARE_ETC_DIR="${etc}" "$@" \
    bash "${target}" "${cli}" "${work}" "${out}" >"${case_dir}/stdout" 2>"${case_dir}/stderr" || rc=$?
}
expect_rc() {
  [ "${rc}" = "$1" ] || { fail "$2: rc=${rc} want $1"; sed 's/^/  /' "${case_dir}/stderr" >&2; return 1; }
}
has() { grep -qF -- "$2" "$1"; }

# 1. 正常: 表の値（Docker 1000・fandhe 900・比 0.9）・後始末（rmi・work の削除・rm -f なし）
run
if expect_rc 0 ok; then
  for row in "| 1 | 1000 | 900 | 0.9 | 1 |" "| 0 | 1000 | 900 | 0.9 | 1 |"; do
    has "${out}/summary.md" "${row}" || fail "ok: summary row ${row}"
  done
  has "${out}/summary.md" "CI の仮想機での参考値" || fail "ok: reference-value note"
  [ "$(grep -c '^docker run .*--cidfile' "${log}")" = 2 ] || fail "ok: docker run with --cidfile x2"
  has "${log}" "docker rmi fandhe-fio-bench:" || fail "ok: image removed"
  ! has "${log}" "docker rm " || fail "ok: no docker rm on success"
  for d in 1 0; do has "${log}" "delete fio-d${d}" || fail "ok: fandhe delete fio-d${d}"; done
  ! has "${log}" "delete --force" || fail "ok: no forced delete on success"
  [ ! -e "${work}" ] || fail "ok: work-dir removed"
  for f in docker-d1 docker-d0 fandhe-d1 fandhe-d0 ratio-d1 ratio-d0; do
    [ -s "${out}/${f}.json" ] || fail "ok: ${f}.json"
  done
  pass "ok"
fi

# 2. fandhe の fio が非 0: inspect の exitCode で失敗し、delete --force で回収する
run STUB_FANDHE_EXIT=1
if expect_rc 1 fandhe-exit; then
  has "${case_dir}/stderr" "code=fio_failed" || fail "fandhe-exit: code"
  has "${log}" "logs fio-d1" || fail "fandhe-exit: logs shown"
  has "${log}" "delete --force fio-d1" || fail "fandhe-exit: forced delete"
  has "${log}" "docker rmi fandhe-fio-bench:" || fail "fandhe-exit: image removed"
  [ ! -e "${work}" ] || fail "fandhe-exit: work-dir removed"
  pass "fandhe-exit"
fi

# 3. Docker の fio が失敗: cidfile の ID だけを消し、固定名・他のコンテナには触れない
run STUB_DOCKER_RUN_FAIL=1
if expect_rc 1 docker-fail; then
  has "${case_dir}/stderr" "code=fio_failed" || fail "docker-fail: code"
  [ "$(grep '^docker rm ' "${log}")" = "docker rm -f cid-d1" ] || fail "docker-fail: rm only cid-d1"
  has "${log}" "docker rmi fandhe-fio-bench:" || fail "docker-fail: image removed"
  ! has "${log}" "fandhe " || fail "docker-fail: fandhe not started"
  pass "docker-fail"
fi

# 4. 前提の欠如は 3（Docker の daemon・Landlock ABI）
run STUB_DOCKER_INFO_RC=1
expect_rc 3 no-docker && has "${case_dir}/stderr" "code=precondition" && pass "no-docker"
run STUB_LANDLOCK_ABI=5
expect_rc 3 landlock && has "${case_dir}/stderr" "Landlock ABI >= 6 (got 5)" && pass "landlock"

# 5. 使い方の誤り（相対の work-dir）は 2
f0="${failures}" rc=0
bash "${target}" "${cli}" relative "${tmp}/o" >/dev/null 2>&1 || rc=$?
if [ "${rc}" = 2 ]; then pass "usage"; else fail "usage: rc=${rc} want 2"; fi

if [ "${failures}" -ne 0 ]; then
  echo "fio_bind_compare selftest: ${failures} failure(s)" >&2
  exit 1
fi
echo "fio_bind_compare selftest: all passed"
