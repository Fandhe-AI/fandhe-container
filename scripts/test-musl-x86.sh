#!/usr/bin/env bash
# x86_64 musl（静的リンク）で core・supervisor の試験と、起動時の cgroup 参加の実機シナリオを実行する
# （CORE-3・SEC-1・REPAIR-7。#6031）。musl は PID 1 を「作ってから cgroup へ参加させる」経路を通り、glibc の試験では通らない。
#
# 呼び出し元: ci.yml の platform-ci の部分 real-machine（main への push だけ）。
# 前提: x86_64 Linux・非 root・rustup・systemd の user manager・uidmap と subuid / subgid・
#       非特権 user namespace（AppArmor の緩和済み）。リンカは Rust 同梱の rust-lld で、追加の導入は無い。
# 引数: 無し。終了コード: 0 合格 / 1 前提の不足 / 2 引数の誤り / ほかは cargo の終了コード。
set -euo pipefail

[ "$#" -eq 0 ] || { echo "usage: test-musl-x86.sh" >&2; exit 2; }
# shellcheck source=./lib.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

root="${PWD}"
target=x86_64-unknown-linux-musl
host="$(uname -s)-$(uname -m)"
[ "${host}" = Linux-x86_64 ] || { err_code unsupported-host "${host} (requires Linux-x86_64)"; exit 1; }
logs="$(mktemp -d)"
trap 'rm -rf "${logs}"' EXIT

rustup target add "${target}"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld

# 既定の試験。`.cargo/config.toml` の期限つき runner は gnu だけなので、同じものを渡す。
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUNNER="${root}/scripts/test-bin-watchdog.sh" \
  cargo test --target "${target}" --no-fail-fast \
  -p fandhe-container-core -p fandhe-container-supervisor

# cli は x86_64 musl では起動時に拒否する（`crates/cli/src/sys.rs` の `imp`。fail-closed）。その拒否を具体値で照合する。
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUNNER="${root}/scripts/test-bin-watchdog.sh" \
  cargo test --target "${target}" -p fandhe-container-cli --test x86_64_musl_refused

# 実機シナリオ。期限つきの包みを runner にし、包みの中では試験バイナリだけを動かす（委譲スコープに cargo を入れない）。
# 引数: <crate の短縮名> <試験名> <包み> <成功時に必ず出る行の一部>
real() {
  local log="${logs}/$2.log"
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUNNER="${root}/scripts/$3 --name $2 --deadline 540 --log ${log} --" \
    FANDHE_CONTAINER_TEST_ID_HELPER=1 USER="$(id -un)" \
    cargo test --target "${target}" -p "fandhe-container-$1" --test "$2" -- --ignored
  grep -qF -- "$4" "${log}" || { err_code missing-success-line "$2: $4"; exit 1; }
}
real core production_launcher run-in-user-scope.sh 'cgroup join verified'
real core cgroup_pre_evacuated_real run-in-user-scope.sh 'ok pre-evacuated prepare kept self and enabled pids'
real supervisor supervisor_bin_real run-with-deadline.sh 'start reported OK, NSpid ends with 1'
