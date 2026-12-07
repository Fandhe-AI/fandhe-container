#!/usr/bin/env bash
# ゲスト initrd に入れる shadow の newuidmap・newgidmap を静的にビルドする（#4660・SEC-5・CORE-6・MAC-4）。
#
# 役割: source.lock の tarball を sha256 で照合して展開し、aarch64 musl のコンパイラで
# `-all-static -no-pie`（ET_EXEC・PT_INTERP なし）の 2 本だけを作る。出力は scripts/build-guest-initrd.sh の
# `--newuidmap`・`--newgidmap` へ渡す。CI と `make ci` では実行しない。手順と帰属は guest/subid/README.md。
#
# 使い方: build.sh [--output-dir <dir>] [--tarball <path>] [--cc <compiler>] [--jobs N] [--build-timeout S]
#   Linux ホストのみ。--cc は `-dumpmachine` が aarch64-*musl*（既定 CC か cc）。出力先は空か未作成に限る
#   （既定 <repo>/target/guest-subid/<版>/aarch64）。
# 安全性: root・make install を使わない。lock は source せず行ごとに検証し、アーカイブのメンバを検査してから
# 展開する。各段は期限つきで、超えたらプロセスグループごと止める（REPAIR-5）。
#
# 終了コード: 0 成功（stdout に出力先）/ 1 ビルド失敗 / 2 引数・環境・ロック・アーカイブ・出力先 / 3 期限切れ /
#   4 checksum-mismatch。エラーは stderr に `error: code=<code> message=<英語>` の 1 行。
set -euo pipefail

usage() {
    echo "usage: build.sh [--output-dir <dir>] [--tarball <path>] [--cc <compiler>] [--jobs N] [--build-timeout S]" >&2
}

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$script_dir/../.." && pwd)"
# lib.sh は source 時に cwd をリポジトリルートへ移すので、利用者の相対パスのために元の cwd へ戻す。
caller_pwd="$PWD"
# shellcheck source=../../scripts/lib.sh
source "$root/scripts/lib.sh"
cd -- "$caller_pwd" || { err_code bad-environment "cannot return to the working directory"; exit 2; }

output_dir="${GUEST_SUBID_OUTPUT_DIR:-}"
tarball_arg="${GUEST_SUBID_TARBALL:-}"
cc="${CC:-cc}"
jobs=""
fetch_timeout=300
extract_timeout=300
build_timeout=1800
probe_timeout=60

need_value() {
    [ "$1" -ge 2 ] || { err_code bad-argument "$2 requires a value"; usage; exit 2; }
}
check_int() { # $1=名前 $2=値 $3=最小 $4=最大
    int_in_range "$2" "$3" "$4" || { err_code bad-argument "$1 must be an integer between $3 and $4"; usage; exit 2; }
}

while [ $# -gt 0 ]; do
    case "$1" in
        --output-dir) need_value $# "$1"; output_dir="$2"; shift 2 ;;
        --tarball) need_value $# "$1"; tarball_arg="$2"; shift 2 ;;
        --cc) need_value $# "$1"; cc="$2"; shift 2 ;;
        --jobs) need_value $# "$1"; check_int "$1" "$2" 1 256; jobs="$2"; shift 2 ;;
        --build-timeout) need_value $# "$1"; check_int "$1" "$2" 1 21600; build_timeout="$2"; shift 2 ;;
        *) err_code bad-argument "unknown argument: $1"; usage; exit 2 ;;
    esac
done
# configure は展開先へ cd して CC を使うため、相対パスは呼び出し元の cwd で絶対パスにする。
case "$cc" in
    /*) ;;
    */*) cc="$PWD/$cc" ;;
esac
# configure と make の変数へそのまま渡すため、絶対パスにした後の値に空白やシェルの記号があれば受けない。
if ! [[ "$cc" =~ ^[A-Za-z0-9._/+-]+$ ]]; then
    err_code bad-argument "--cc (as an absolute path) contains characters outside [A-Za-z0-9._/+-]"
    exit 2
fi
case "$output_dir$tarball_arg" in
    *[[:cntrl:]]*) err_code bad-argument "paths must not contain control characters"; exit 2 ;;
esac

# --- テスト用の差し替え口（自己テスト専用。サンドボックスの外では拒否する） ---
curl_cmd="curl"
make_cmd="make"
lock_file="$script_dir/source.lock"
host_os=""
sandbox="${GUEST_SUBID_TEST_SANDBOX:-}"
if [ -n "${GUEST_SUBID_CURL:-}${GUEST_SUBID_MAKE:-}${GUEST_SUBID_LOCK:-}${GUEST_SUBID_UNAME_S:-}${GUEST_SUBID_PROBE_TIMEOUT:-}" ]; then
    if [ -z "$sandbox" ] || [ ! -f "$sandbox/.guest-subid-selftest" ]; then
        err_code test-seam-refused "test seams are only allowed inside the selftest sandbox"
        exit 2
    fi
    for v in GUEST_SUBID_CURL GUEST_SUBID_MAKE GUEST_SUBID_LOCK; do
        case "${!v:-}" in
            "" | "$sandbox"/*) ;;
            *) err_code test-seam-refused "$v must be inside the selftest sandbox"; exit 2 ;;
        esac
    done
    curl_cmd="${GUEST_SUBID_CURL:-$curl_cmd}"
    make_cmd="${GUEST_SUBID_MAKE:-$make_cmd}"
    lock_file="${GUEST_SUBID_LOCK:-$lock_file}"
    host_os="${GUEST_SUBID_UNAME_S:-}"
    if [ -n "${GUEST_SUBID_PROBE_TIMEOUT:-}" ]; then
        check_int GUEST_SUBID_PROBE_TIMEOUT "$GUEST_SUBID_PROBE_TIMEOUT" 1 60
        probe_timeout="$GUEST_SUBID_PROBE_TIMEOUT"
    fi
fi
[ -n "$host_os" ] || host_os="$(uname -s)"
# musl の libc とカーネルのヘッダが要るため Linux（コンテナ可）に限る。
if [ "$host_os" != "Linux" ]; then
    err_code unsupported-os "building the subid helpers requires a Linux host (see guest/subid/README.md)"
    exit 2
fi

# --- ロックファイルの検証（source しない） ---
lock_ver=""
lock_url=""
lock_sha=""
[ -f "$lock_file" ] || { err_code bad-lock "lock file not found"; exit 2; }
while IFS= read -r line || [ -n "$line" ]; do
    key="${line%%=*}"
    val="${line#*=}"
    case "$key" in
        SHADOW_VERSION | SHADOW_URL | SHADOW_SHA256) ;;
        *) err_code bad-lock "unknown or malformed line in lock file"; exit 2 ;;
    esac
    case "$key" in
        SHADOW_VERSION) [ -z "$lock_ver" ] || { err_code bad-lock "duplicate key $key"; exit 2; }; lock_ver="$val" ;;
        SHADOW_URL) [ -z "$lock_url" ] || { err_code bad-lock "duplicate key $key"; exit 2; }; lock_url="$val" ;;
        SHADOW_SHA256) [ -z "$lock_sha" ] || { err_code bad-lock "duplicate key $key"; exit 2; }; lock_sha="$val" ;;
    esac
done <"$lock_file"
[[ "$lock_ver" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || { err_code bad-lock "invalid SHADOW_VERSION"; exit 2; }
[[ "$lock_sha" =~ ^[0-9a-f]{64}$ ]] || { err_code bad-lock "invalid SHADOW_SHA256"; exit 2; }
if [ "$lock_url" != "https://github.com/shadow-maint/shadow/releases/download/$lock_ver/shadow-$lock_ver.tar.xz" ]; then
    err_code bad-lock "SHADOW_URL must be the shadow-maint release tarball of SHADOW_VERSION"
    exit 2
fi

# --- ツールとコンパイラ ---
sha_cmd=""
if command -v sha256sum >/dev/null 2>&1; then
    sha_cmd="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
    sha_cmd="shasum -a 256"
else
    err_code tool-missing "sha256sum or shasum is required"
    exit 2
fi

# --- 一時領域と後始末（ツールの検査も期限つきで行うため先に用意する） ---
work_dir=""
out_created=0
publishing=0
published=""
cleanup() {
    local rc=$?
    run_limited_abort
    [ -z "$work_dir" ] || rm -rf "$work_dir"
    if [ "$rc" -ne 0 ] && [ "$publishing" -eq 1 ]; then
        rm -f "$output_dir"/.*.tmp
        for f in $published; do rm -f "$output_dir/$f"; done
        [ "$out_created" -eq 0 ] || rmdir "$output_dir" 2>/dev/null || true
    fi
    release_output_lock
}
trap cleanup EXIT
trap 'exit 143' INT TERM
work_dir="$(mktemp -d)" || { work_dir=""; err_code bad-environment "cannot create a temporary directory"; exit 2; }
RUN_LIMITED_DIR="$work_dir"
for t in tar xz "$make_cmd" "$cc"; do
    command -v "$t" >/dev/null 2>&1 || { err_code tool-missing "$t is required"; exit 2; }
done
if [ -z "$tarball_arg" ]; then
    command -v "$curl_cmd" >/dev/null 2>&1 || { err_code tool-missing "curl is required"; exit 2; }
elif [ ! -f "$tarball_arg" ]; then
    err_code bad-argument "--tarball file not found"
    exit 2
fi
# 応答しないコンパイラで止まらないよう期限をつける（REPAIR-5）。
probe_rc=0
run_limited "$probe_timeout" "$cc" -dumpmachine >"$work_dir/dumpmachine" 2>/dev/null || probe_rc=$?
[ "$probe_rc" -ne 124 ] || { err_code toolchain-timeout "$cc -dumpmachine exceeded ${probe_timeout}s"; exit 3; }
# 版は記録用で取れなくても続けるが、期限切れは成果物を出す前に止める。
probe_rc=0
run_limited "$probe_timeout" "$cc" --version >"$work_dir/cc-version" 2>/dev/null || probe_rc=$?
[ "$probe_rc" -ne 124 ] || { err_code toolchain-timeout "$cc --version exceeded ${probe_timeout}s"; exit 3; }
cc_line="$(head -n 1 "$work_dir/cc-version")"
triple="$(head -n 1 "$work_dir/dumpmachine")"
# glibc の静的リンクは NSS（getpwuid）が動かないため musl に限る。
case "$triple" in
    aarch64-*musl*) ;;
    *) err_code toolchain-required "--cc must target aarch64 musl (-dumpmachine: ${triple:-unknown})"; exit 2 ;;
esac
if [ -z "$jobs" ]; then
    jobs="$( (nproc 2>/dev/null || echo 2) | head -n 1)"
    int_in_range "$jobs" 1 256 || jobs=2
fi

# --- 出力先（空または未存在のみ。上書きしない） ---
[ -n "$output_dir" ] || output_dir="$root/target/guest-subid/$lock_ver/aarch64"
while [ "${#output_dir}" -gt 1 ] && [ "${output_dir%/}" != "$output_dir" ]; do
    output_dir="${output_dir%/}"
done
check_output_empty() {
    if [ -L "$output_dir" ] || { [ -e "$output_dir" ] && [ ! -d "$output_dir" ]; }; then
        err_code output-exists "output path exists and is not a plain directory"
        exit 2
    fi
    if [ -d "$output_dir" ]; then
        local listing
        listing="$(ls -A "$output_dir" 2>/dev/null)" || { err_code bad-output "cannot list the output directory"; exit 2; }
        [ -z "$listing" ] || { err_code output-exists "output directory is not empty; refusing to overwrite"; exit 2; }
    fi
}
check_output_empty

# --- 出力先のロック ---
acquire_output_lock "$output_dir"
check_output_empty

# limited <期限> <段の名前> <timeout の code> <失敗の code> <失敗の終了コード> -- <コマンド...>
limited() {
    local limit="$1" what="$2" tcode="$3" fcode="$4" fexit="$5" rc=0
    shift 6
    run_limited "$limit" "$@" || rc=$?
    if [ "$rc" -eq 124 ]; then
        err_code "$tcode" "$what exceeded ${limit}s"
        exit 3
    elif [ "$rc" -ne 0 ]; then
        err_code "$fcode" "$what failed with exit code $rc"
        exit "$fexit"
    fi
}

# --- 取得。指定の tarball は private な work_dir へ複製し、以降は複製だけを使う（照合後の差し替え対策） ---
tarball="$work_dir/shadow-$lock_ver.tar.xz"
if [ -z "$tarball_arg" ]; then
    info_msg "fetching $lock_url"
    limited "$fetch_timeout" "fetching the shadow tarball" fetch-timeout fetch-failed 2 -- \
        "$curl_cmd" --proto '=https' --tlsv1.2 -fsSL --max-filesize 50000000 -o "$tarball" "$lock_url"
else
    cp -- "$tarball_arg" "$tarball" 2>/dev/null || { err_code bad-argument "cannot read the tarball"; exit 2; }
fi

# --- 完全性の照合（不一致なら展開もビルドもしない） ---
actual_sha="$($sha_cmd "$tarball" | awk '{print $1}')"
if [ "$actual_sha" != "$lock_sha" ]; then
    err_code checksum-mismatch "sha256 of the tarball does not match source.lock (expected $lock_sha, got $actual_sha)"
    exit 4
fi

# --- メンバの検査と展開（新しい空のディレクトリへ。所有者は再現しない） ---
prefix="shadow-$lock_ver"
limited "$extract_timeout" "listing the archive" extract-timeout bad-archive 2 -- \
    sh -c 'tar -tJf "$1" >"$2"' sh "$tarball" "$work_dir/members.txt"
while IFS= read -r member || [ -n "$member" ]; do
    case "$member" in
        /* | ".." | "../"* | *"/../"* | *"/..") bad=1 ;;
        "$prefix" | "$prefix/"*) bad=0 ;;
        *) bad=1 ;;
    esac
    if [ "$bad" -eq 1 ]; then
        err_code unsafe-archive-entry "archive member is outside $prefix/ or uses an absolute or .. path"
        exit 2
    fi
done <"$work_dir/members.txt"
mkdir "$work_dir/src"
limited "$extract_timeout" "extracting the archive" extract-timeout bad-archive 2 -- \
    tar -xJf "$tarball" -C "$work_dir/src" --no-same-owner
src="$work_dir/src/$prefix"
[ -x "$src/configure" ] || { err_code bad-archive "$prefix/configure not found after extraction"; exit 2; }

# --- 設定とビルド（newuidmap・newgidmap に要らない機能はすべて外す） ---
info_msg "configuring shadow $lock_ver (cc=$cc)"
limited "$build_timeout" "configure" build-timeout build-failed 1 -- \
    sh -c 'cd "$1" && shift && ./configure "$@"' sh "$src" \
    --host=aarch64-linux-musl "CC=$cc" CFLAGS=-O2 \
    --disable-shared --enable-static --disable-nls --disable-logind --enable-subordinate-ids \
    --without-libpam --without-audit --without-selinux --without-acl --without-btrfs --without-tcb \
    --without-libbsd --without-sssd --without-nscd --without-su >&2
info_msg "building newuidmap and newgidmap (jobs=$jobs)"
limited "$build_timeout" "make lib" build-timeout build-failed 1 -- "$make_cmd" -C "$src/lib" "-j$jobs" >&2
# libtool は -static を「libtool のライブラリだけ静的」と解釈するため -all-static で libc まで静的にする。
limited "$build_timeout" "make src" build-timeout build-failed 1 -- \
    "$make_cmd" -C "$src/src" "-j$jobs" newuidmap newgidmap "LDFLAGS=-all-static -no-pie -Wl,-s" >&2
for b in newuidmap newgidmap; do
    [ -s "$src/src/$b" ] || { err_code build-failed "$b was not produced"; exit 1; }
done

# --- 出力（一時名へコピーし、ln で確定する。既存のファイルは上書きしない） ---
publishing=1
if [ ! -d "$output_dir" ]; then
    mkdir "$output_dir" 2>/dev/null || { err_code bad-output "cannot create the output directory"; exit 2; }
    out_created=1
fi
if ! {
    {
        printf 'shadow_version=%s\n' "$lock_ver"
        printf 'shadow_url=%s\n' "$lock_url"
        printf 'shadow_sha256=%s\n' "$lock_sha"
        printf 'toolchain=%s\n' "${cc_line:-unknown}"
        printf 'target=%s\n' "$triple"
        for b in newuidmap newgidmap; do
            printf '%s_sha256=%s\n' "$b" "$($sha_cmd "$src/src/$b" | awk '{print $1}')"
        done
    } >"$output_dir/.build-info.txt.tmp" \
        && cp "$src/src/newuidmap" "$output_dir/.newuidmap.tmp" \
        && cp "$src/src/newgidmap" "$output_dir/.newgidmap.tmp" \
        && chmod 0755 "$output_dir/.newuidmap.tmp" "$output_dir/.newgidmap.tmp"
} 2>/dev/null; then
    err_code output-failed "cannot write the build outputs (disk full or permission?)"
    exit 2
fi
for f in build-info.txt newuidmap newgidmap; do
    if ! ln -- "$output_dir/.$f.tmp" "$output_dir/$f" 2>/dev/null; then
        err_code output-exists "cannot publish $f: it already exists or the link failed; refusing to overwrite"
        exit 2
    fi
    published="$published $f"
    rm -f -- "$output_dir/.$f.tmp"
done
publishing=0
printf '%s\n' "$output_dir"
