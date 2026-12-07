#!/usr/bin/env bash
# guest/subid/build.sh の自己テスト（#4660・SEC-5・REPAIR-12）。
#
# 役割: スタブの tar.xz（configure 入り）・スタブの make・cc・curl だけで build.sh の契約を具体値で照合する
# （静的リンクの指定・ハッシュ不一致・既存出力の非上書き・引数とロック・アーカイブの検査・期限切れ・
# ビルド失敗・musl 以外の拒否・差し替え口の拒否・Linux 以外の拒否）。取得も実ビルドもしない。
# Makefile の `guest-subid-build-selftest` と CI から呼ばれる。
#
# 前提ツール: bash・tar（xz 対応）・xz・sha256sum または shasum・mktemp・sleep・kill
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
build="$here/build.sh"

sandbox="$(mktemp -d)" || { echo "cannot create a temporary directory" >&2; exit 2; }
trap 'rm -rf "$sandbox"' EXIT
trap 'exit 143' INT TERM
: >"$sandbox/.guest-subid-selftest"

pass=0
fail=0
ok() { pass=$((pass + 1)); }
ng() { fail=$((fail + 1)); printf 'FAIL: %s\n' "$1" >&2; }
expect_eq() { # 名前 期待 実測
    if [ "$2" = "$3" ]; then ok; else ng "$1 (expected '$2', got '$3')"; fi
}
sha_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi
}

ver="9.9.9"
prefix="shadow-$ver"
url_ok="https://github.com/shadow-maint/shadow/releases/download/$ver/$prefix.tar.xz"

# --- スタブ一式 ---
stubs="$sandbox/stubs"
mkdir -p "$stubs"
# スタブの configure: 受け取った引数を 1 行 1 つで記録する。
base="$sandbox/base"
mkdir -p "$base/$prefix/lib" "$base/$prefix/src"
cat >"$base/$prefix/configure" <<EOF
#!/bin/sh
for a in "\$@"; do printf '%s\n' "\$a"; done >"$sandbox/configure.args"
EOF
chmod +x "$base/$prefix/configure"
good_tar="$sandbox/good.tar.xz"
tar -cJf "$good_tar" -C "$base" "$prefix"
good_sha="$(sha_of "$good_tar")"

# スタブの make: -C の先で引数を記録し、newuidmap・newgidmap が対象なら既知の内容を書く。
cat >"$stubs/make" <<EOF
#!/bin/sh
dir=""
[ "\$1" = "-C" ] && dir="\$2"
printf '%s\n' "\$*" >>"$sandbox/make.args"
for a in "\$@"; do
    case "\$a" in newuidmap | newgidmap) printf 'STUB-%s\n' "\$a" >"\$dir/\$a" ;; esac
done
EOF
printf '#!/bin/sh\nexit 7\n' >"$stubs/make-fail"
cat >"$stubs/make-sleep" <<EOF
#!/bin/sh
sleep 300 &
echo \$! > "$sandbox/child.pid"
sleep 300
EOF
cat >"$stubs/cc-musl" <<'EOF'
#!/bin/sh
case "$1" in -dumpmachine) echo aarch64-linux-musl ;; --version) echo "stub-cc 1.0" ;; esac
EOF
printf '#!/bin/sh\necho x86_64-linux-gnu\n' >"$stubs/cc-glibc"
cat >"$stubs/cc-hang" <<EOF
#!/bin/sh
sleep 300 &
echo \$! > "$sandbox/cc-child.pid"
sleep 300
EOF
cat >"$stubs/cc-version-hang" <<'EOF'
#!/bin/sh
case "$1" in -dumpmachine) echo aarch64-linux-musl ;; *) exec sleep 300 ;; esac
EOF
cat >"$stubs/curl-ok" <<EOF
#!/bin/sh
out=""
while [ \$# -gt 0 ]; do
    if [ "\$1" = "-o" ]; then out="\$2"; shift; fi
    shift
done
cp "$good_tar" "\$out"
EOF
chmod +x "$stubs"/*

write_lock() { # 出力先 版 URL sha
    printf 'SHADOW_VERSION=%s\nSHADOW_URL=%s\nSHADOW_SHA256=%s\n' "$2" "$3" "$4" >"$1"
}
lock_good="$sandbox/lock.good"
write_lock "$lock_good" "$ver" "$url_ok" "$good_sha"

# run_build <環境変数...> -- <引数...>。stdout/stderr/rc を $sandbox/out.* へ。
run_build() {
    local envs=() args=() seen=0 rc=0
    for a in "$@"; do
        if [ "$a" = "--" ] && [ "$seen" -eq 0 ]; then seen=1; continue; fi
        if [ "$seen" -eq 0 ]; then envs+=("$a"); else args+=("$a"); fi
    done
    env "GUEST_SUBID_TEST_SANDBOX=$sandbox" "${envs[@]+"${envs[@]}"}" bash "$build" "${args[@]+"${args[@]}"}" \
        >"$sandbox/out.stdout" 2>"$sandbox/out.stderr" </dev/null || rc=$?
    echo "$rc" >"$sandbox/out.rc"
}
rc_of() { cat "$sandbox/out.rc"; }
has_err() { grep -q "^error: code=$1 " "$sandbox/out.stderr"; }
expect_err() { # 名前 終了コード コード
    expect_eq "$1: exit code" "$2" "$(rc_of)"
    if has_err "$3"; then ok; else ng "$1: expected error code $3, stderr=$(cat "$sandbox/out.stderr")"; fi
}

std_env=("GUEST_SUBID_LOCK=$lock_good" "GUEST_SUBID_UNAME_S=Linux" "GUEST_SUBID_MAKE=$stubs/make")
cc="$stubs/cc-musl"

# 1. 成功（取得経路）: 出力・build-info・configure と make の引数（静的リンクの指定）
out1="$sandbox/out1"
run_build "${std_env[@]}" "GUEST_SUBID_CURL=$stubs/curl-ok" -- --output-dir "$out1" --cc "$cc" --jobs 2
expect_eq "success: exit code" "0" "$(rc_of)"
expect_eq "success: stdout" "$out1" "$(cat "$sandbox/out.stdout")"
expect_eq "success: newuidmap" "STUB-newuidmap" "$(cat "$out1/newuidmap" 2>/dev/null)"
expect_eq "success: newgidmap" "STUB-newgidmap" "$(cat "$out1/newgidmap" 2>/dev/null)"
expect_eq "success: build-info" "shadow_version=$ver
shadow_url=$url_ok
shadow_sha256=$good_sha
toolchain=stub-cc 1.0
target=aarch64-linux-musl
newuidmap_sha256=$(printf 'STUB-newuidmap\n' >"$sandbox/u" && sha_of "$sandbox/u")
newgidmap_sha256=$(printf 'STUB-newgidmap\n' >"$sandbox/g" && sha_of "$sandbox/g")" "$(cat "$out1/build-info.txt" 2>/dev/null)"
grep -qx -- '--host=aarch64-linux-musl' "$sandbox/configure.args" && ok || ng "configure: --host missing"
grep -qx -- "CC=$cc" "$sandbox/configure.args" && ok || ng "configure: CC missing"
grep -qx -- '--disable-shared' "$sandbox/configure.args" && ok || ng "configure: --disable-shared missing"
expect_eq "make: link flags" "1" \
    "$(grep -c -- '/src -j2 newuidmap newgidmap LDFLAGS=-all-static -no-pie -Wl,-s$' "$sandbox/make.args")"
expect_eq "success: no leftover tmp files" "" "$(find "$out1" -name '.*' -type f | head -n 1)"
[ ! -e "$out1.lock" ] && ok || ng "success: lock left behind"

# 2. 取得済みの tarball の経路
run_build "${std_env[@]}" -- --output-dir "$sandbox/out2" --cc "$cc" --tarball "$good_tar"
expect_eq "tarball path: exit code" "0" "$(rc_of)"

# 3. ハッシュ不一致: 4・ビルドしない・出力を作らない
case "$good_sha" in 0*) bad_sha="1${good_sha#?}" ;; *) bad_sha="0${good_sha#?}" ;; esac
write_lock "$sandbox/lock.badsha" "$ver" "$url_ok" "$bad_sha"
rm -f "$sandbox/make.args"
run_build "GUEST_SUBID_LOCK=$sandbox/lock.badsha" "GUEST_SUBID_UNAME_S=Linux" "GUEST_SUBID_MAKE=$stubs/make" -- \
    --output-dir "$sandbox/out3" --cc "$cc" --tarball "$good_tar"
expect_err "checksum mismatch" 4 checksum-mismatch
[ ! -e "$sandbox/make.args" ] && ok || ng "checksum mismatch: make was invoked"
[ ! -e "$sandbox/out3" ] && ok || ng "checksum mismatch: output dir was created"

# 4. 既存の出力を上書きしない
mkdir -p "$sandbox/out4"
printf 'KEEP-ME' >"$sandbox/out4/newuidmap"
run_build "${std_env[@]}" -- --output-dir "$sandbox/out4" --cc "$cc" --tarball "$good_tar"
expect_err "output exists" 2 output-exists
expect_eq "output exists: bytes unchanged" "KEEP-ME" "$(cat "$sandbox/out4/newuidmap")"

# 5. 引数の誤り: 2
for c in "--bogus" "--jobs 0" "--build-timeout x" "--cc"; do
    # shellcheck disable=SC2086 # 意図して単語に分ける
    run_build "${std_env[@]}" -- --output-dir "$sandbox/out5" $c
    expect_err "bad args '$c'" 2 bad-argument
done
run_build "${std_env[@]}" -- --output-dir "$sandbox/out5" --cc "cc -static"
expect_err "cc with a space" 2 bad-argument

# 6. musl の aarch64 以外のコンパイラ: 2・toolchain-required
run_build "${std_env[@]}" -- --output-dir "$sandbox/out6" --cc "$stubs/cc-glibc" --tarball "$good_tar"
expect_err "glibc compiler" 2 toolchain-required

# 7. ロックファイルの誤り: 2・bad-lock
v="SHADOW_VERSION=$ver"
u="SHADOW_URL=$url_ok"
s="SHADOW_SHA256=$good_sha"
lock_case() { # 名前 内容
    printf '%s\n' "$2" >"$sandbox/lock.case"
    run_build "GUEST_SUBID_LOCK=$sandbox/lock.case" "GUEST_SUBID_UNAME_S=Linux" -- --output-dir "$sandbox/out7" --cc "$cc"
    expect_err "lock: $1" 2 bad-lock
}
lock_case "short sha" "$(printf '%s\n%s\nSHADOW_SHA256=abc123' "$v" "$u")"
lock_case "unknown key" "$(printf '%s\n%s\n%s\nEXTRA=1' "$v" "$u" "$s")"
lock_case "duplicate key" "$(printf '%s\n%s\n%s\n%s' "$v" "$v" "$u" "$s")"
lock_case "missing key" "$(printf '%s\n%s' "$v" "$u")"
lock_case "foreign url" "$(printf '%s\nSHADOW_URL=https://example.com/%s.tar.xz\n%s' "$v" "$prefix" "$s")"
lock_case "version mismatch in url" "$(printf 'SHADOW_VERSION=1.0\n%s\n%s' "$u" "$s")"

# 8. 危険なアーカイブ（sha256 は一致させる）: 2・unsafe-archive-entry
evil_case() { # 名前 tar を作るコマンド（$d で作業）
    local d="$sandbox/evil.$1"
    mkdir -p "$d/a/b" "$d/other-dir"
    printf 'x\n' >"$d/a/evil"
    printf 'x\n' >"$d/other-dir/f"
    eval "$2" 2>/dev/null
    write_lock "$d/lock" "$ver" "$url_ok" "$(sha_of "$d/evil.tar.xz")"
    run_build "GUEST_SUBID_LOCK=$d/lock" "GUEST_SUBID_UNAME_S=Linux" -- --output-dir "$d/out" --cc "$cc" --tarball "$d/evil.tar.xz"
    expect_err "archive $1" 2 unsafe-archive-entry
    [ ! -e "$d/out" ] && ok || ng "archive $1: output created"
}
# shellcheck disable=SC2016 # $d は evil_case の中で展開する
evil_case dotdot '( cd "$d/a/b" && tar -cJf "$d/evil.tar.xz" ../evil )'
# shellcheck disable=SC2016
evil_case absolute '( cd "$d" && tar -cJf "$d/evil.tar.xz" -P "$d/a/evil" )'
# shellcheck disable=SC2016
evil_case prefix '( cd "$d" && tar -cJf "$d/evil.tar.xz" other-dir )'

# 9. 期限切れ: 3・子プロセスもグループごと消える・出力を作らない
rm -f "$sandbox/child.pid"
run_build "GUEST_SUBID_LOCK=$lock_good" "GUEST_SUBID_UNAME_S=Linux" "GUEST_SUBID_MAKE=$stubs/make-sleep" -- \
    --output-dir "$sandbox/out9" --cc "$cc" --tarball "$good_tar" --build-timeout 1
expect_err "build timeout" 3 build-timeout
pid="$(cat "$sandbox/child.pid" 2>/dev/null || true)"
if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then ok; else ng "build timeout: child $pid still alive or pid missing"; fi
[ -z "$pid" ] || kill -KILL "$pid" 2>/dev/null || true
[ ! -e "$sandbox/out9" ] && ok || ng "build timeout: output created"

# 9b. コンパイラが応答しない: 3・子プロセスもグループごと消える・出力を作らない
rm -f "$sandbox/cc-child.pid"
run_build "${std_env[@]}" "GUEST_SUBID_PROBE_TIMEOUT=1" -- \
    --output-dir "$sandbox/out9b" --cc "$stubs/cc-hang" --tarball "$good_tar"
expect_err "compiler probe timeout" 3 toolchain-timeout
pid="$(cat "$sandbox/cc-child.pid" 2>/dev/null || true)"
if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then ok; else ng "compiler probe timeout: child $pid still alive or pid missing"; fi
[ -z "$pid" ] || kill -KILL "$pid" 2>/dev/null || true
[ ! -e "$sandbox/out9b" ] && ok || ng "compiler probe timeout: output created"

# 9d. --version だけ応答しない: 3・出力を作らない
run_build "${std_env[@]}" "GUEST_SUBID_PROBE_TIMEOUT=1" -- \
    --output-dir "$sandbox/out9d" --cc "$stubs/cc-version-hang" --tarball "$good_tar"
expect_err "compiler version timeout" 3 toolchain-timeout
[ ! -e "$sandbox/out9d" ] && ok || ng "compiler version timeout: output created"

# 9c. 相対パスの --cc は呼び出し元の cwd で絶対パスにして configure へ渡す
rm -f "$sandbox/configure.args"
(cd "$sandbox" && run_build "${std_env[@]}" -- --output-dir "$sandbox/out9c" --cc ./stubs/cc-musl --tarball "$good_tar")
expect_eq "relative cc: exit code" "0" "$(rc_of)"
grep -qx -- "CC=$sandbox/./stubs/cc-musl" "$sandbox/configure.args" && ok || ng "relative cc: CC not absolute: $(grep '^CC=' "$sandbox/configure.args" 2>/dev/null)"

# 9e. 空白を含む cwd からの相対の --cc は、絶対パスにすると空白を含むのでビルド前に断る
mkdir -p "$sandbox/with space"
cp "$stubs/cc-musl" "$sandbox/with space/cc-musl"
rm -f "$sandbox/configure.args"
(cd "$sandbox/with space" && run_build "${std_env[@]}" -- --output-dir "$sandbox/out9e" --cc ./cc-musl --tarball "$good_tar")
expect_err "relative cc under a spaced cwd" 2 bad-argument
[ ! -e "$sandbox/out9e" ] && ok || ng "relative cc under a spaced cwd: output created"
[ ! -e "$sandbox/configure.args" ] && ok || ng "relative cc under a spaced cwd: configure ran"

# 10. ビルド失敗: 1・出力を作らない
run_build "GUEST_SUBID_LOCK=$lock_good" "GUEST_SUBID_UNAME_S=Linux" "GUEST_SUBID_MAKE=$stubs/make-fail" -- \
    --output-dir "$sandbox/out10" --cc "$cc" --tarball "$good_tar"
expect_err "build failure" 1 build-failed
[ ! -e "$sandbox/out10" ] && ok || ng "build failure: output created"

# 11. 差し替え口はサンドボックスの外では拒否する
rc=0
GUEST_SUBID_UNAME_S=Linux GUEST_SUBID_TEST_SANDBOX="" bash "$build" >/dev/null 2>"$sandbox/seam.err" </dev/null || rc=$?
expect_eq "seam outside sandbox: exit code" "2" "$rc"
grep -q '^error: code=test-seam-refused ' "$sandbox/seam.err" && ok || ng "seam outside sandbox: not refused"
run_build "GUEST_SUBID_LOCK=/etc/hosts" -- --cc "$cc"
expect_err "seam path outside sandbox" 2 test-seam-refused

# 12. Linux 以外のホスト: 2・unsupported-os
run_build "${std_env[@]}" "GUEST_SUBID_UNAME_S=Darwin" -- --output-dir "$sandbox/out12" --cc "$cc"
expect_err "non-Linux host" 2 unsupported-os

# 13. 実リポのロックファイルは build.sh の検証に通る（スタブの tarball とは sha256 が違う）
expect_eq "source.lock line count" "3" "$(wc -l <"$here/source.lock" | tr -d ' ')"
run_build "GUEST_SUBID_UNAME_S=Linux" "GUEST_SUBID_MAKE=$stubs/make" -- --output-dir "$sandbox/out13" --cc "$cc" --tarball "$good_tar"
expect_err "real source.lock sha differs from stub tarball" 4 checksum-mismatch

printf 'guest-subid build selftest: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
