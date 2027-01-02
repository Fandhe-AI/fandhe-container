# 自前 FFI 宣言と libc の機械照合（#1838・#1837・#1318）

各 crate の `sys` モジュールは syscall・ioctl・FFI の宣言（定数・`#[repr(C)]` 構造体・`extern "C"` 関数）を自前で持つ。
宣言の誤りは分離・特権の欠陥になり得る（CORE-5・SEC-1）ため、`libc` との機械照合をコンパイル時に行う
（MVM-4・REPAIR-7・REPAIR-12）。本書は #1837 の子 issue（#1838・#1840〜#1849）が従う方式を定める。

## 決定の出所

- #1318（オーナー判断 2026-10-12）: `sys` の本体は `libc` へ切り替えず自前宣言のままにし、`libc` は dev-dependencies のみで照合に使う。`nix` は使わない
- #3290（オーナー判断 2026-11-13）: crates/gpu・crates/guest-init（事後承認）・crates/microvm・crates/cri・crates/plugin-cri の dev-dependencies への `libc` を承認した（同日のコメントで crates/plugin-microvm も同じ条件で承認）
- #3216（オーナー判断 2026-11-13・判断事項 1）: crates/platform-windows の dev-dependencies への `libc` を、照合の用途に限って承認した（実装は #4666）
- #4937（オーナー判断 2026-11-24）: 用途を「自前 FFI 宣言の機械照合」から「自前 FFI 宣言の機械照合と、試験での呼び出し」へ広げた（dev-dependencies のみは変えない）。対象の crate は #3290 の承認と同じ範囲で、承認の本文は承認時点の 2 か所（crates/guest-init の `libc::raise`〔`src/sys.rs` の試験〕と crates/io の `libc::listen`〔`src/sys/uds.rs` の試験〕）を範囲に入れている
- 承認済みの版: `libc` `=0.2.189`（#86・#1318）。crates.io には 0.2.190（2026-10-02 公開）があるが、決定どおり `=0.2.189` に固定する

## 依存の扱い

- ルート `Cargo.toml` の `[workspace.dependencies]` に `libc = { version = "=0.2.189", default-features = false }` を置く。照合に使うのは定数・型・関数宣言で、試験での呼び出し（#4937）も含め `std` feature は要らない
- 各 crate は `[target.'cfg(unix)'.dev-dependencies]` から `libc.workspace = true` で参照する（Linux 限定の `sys` は `cfg(target_os = "linux")` でもよい）。`[dependencies]`・`[build-dependencies]` には入れない。`cargo tree -e normal,build -p <crate>` に `libc` が直接依存として現れないことで確かめる
- `Cargo.lock` に `libc` は既にあり、`[[package]]` は増えない（crate の `dependencies` に 1 行増えるだけ）

## 置き場所

`sys`（`src/sys.rs` または `src/sys/` 配下）の中の `#[cfg(test)]` のモジュールに置く（宣言が非公開のため）。
対象の宣言と同じ cfg（`target_os`・`target_arch`・`target_env`）の下に置き、ターゲットごとに違う値はその cfg の下で対応する `libc` の値と照合する。期待値に他ターゲットの値やリテラルを使わない。
crates/cli では `layout_libc_abi`（転送対象のシグナル番号と `layout` 用）、`imp` の子 `libc_abi`（`imp` の非公開宣言用）と、`tests` の子 `libc_abi_fixtures`（試験側の非公開定数用）。macOS の op ログの open（`sys/op_log_macos.rs`。#4996）は同ファイルの `libc_abi`。同ファイルの拡張 ACL の関数・定数（`acl_get_fd_np` ほか）は `libc` に宣言が無いため照合の対象外で、値は SDK の `sys/acl.h` を写し、`chmod +a` の拒否を単体試験で確かめる（SDK との一致は「一次情報との照合」の節。#4784）。Windows の op ログの宣言（`sys/windows.rs`。#4996）は `libc` に対応物が無く（`libc` の Windows ターゲットは Win32 API を宣言しない）、cli の `libc` の dev-dependency も unix 限定のため、構造体の大きさと位置を同ファイルの試験で具体値に固定する。

## 照合の 3 種と標準形

照合はすべて `const _: () = assert!(…);` または型付きの `const _` で、コンパイル時に評価される。関数は呼ばず、新しい `unsafe` は足さない。

1. 定数: `const _: () = assert!(自前 == libc::X);`。型が違うときに `as` で合わせて切り詰めを隠さない
2. `#[repr(C)]` 構造体: `size_of`・`align_of` の一致に加え、フィールドのオフセットまで照合する（`flags` と `restorer` の入れ替えのようなサイズの変わらない誤りを検出するため）。`libc` のフィールドが pub なら `offset_of!` で比べ、フィールド型のサイズは型名を明記して比べる（例: `size_of::<[u64; 16]>() == size_of::<libc::sigset_t>()`）。フィールドが非公開（`sigset_t` の中身など）ならサイズ・アラインメントだけを照合し、その旨をコメントに書く。自前と `libc` でフィールド型が違う場合（`usize` と `Option<extern "C" fn()>` など）はサイズ・オフセットで照合し、理由を書く
3. `extern "C"` 関数: 期待する型を `libc` のスカラー型の別名（`c_int`・`pid_t`・`size_t`）で書いた関数ポインタ型の `const _` に、自前の宣言と `libc` の関数をそれぞれ代入する
   - 例: `const _: unsafe extern "C" fn(libc::pid_t, libc::c_int) -> libc::c_int = kill;` と同じ型への `libc::kill`
   - 自前の構造体へのポインタを含む場合は、自前側を `*const layout::SigAction`、`libc` 側を `*const libc::sigaction` で別々に書く（構造体の同一性は 2. が保証する）
   - `-> !`（`_exit`）はそのまま関数ポインタ型に書く
   - 可変長引数: 自前の宣言は `libc` が可変長のときに限り可変長にし、同じ可変長の関数ポインタ型へ代入する。`libc` が可変長で自前が固定引数なら aarch64-apple-darwin で ABI が不一致になるため、注記で済ませず食い違いとして報告する
   - `link_name` の違い（macOS の `$UNIX2003`、glibc の `__xpg_*` など）は型を照合し、シンボル名の違いをコメントに書く
   - 型付きのハンドラ型が `libc` に無い（`sighandler_t` は `size_t`）コールバックは、引数の型だけを `extern "C" fn(libc::c_int)` への代入で照合し、理由を書く

## 対象外の書き方

`libc` に対応物が無いもの（カーネル ABI の構造体、raw syscall 専用の定数など）、名前が違うもの、FFI でないもの、照合に関数の呼び出しが要るものは、黙って省かず、理由と一次情報（ヘッダ名・バージョン）を照合モジュールのコメントに書く。
crates/cli の対象外: `REAP_LIMIT`（`Duration`。FFI ではない）、`mask_of` のビット規則（照合に `sigaddset` の呼び出しが要る。読み戻し試験が 0x204003 で検証している）。
試験関数内のローカル定数（`SIGPROF`・26）は項目として参照できないため、`libc` 側の値を assert して該当する試験名をコメントに書く。

## 食い違いが見つかったとき

照合の側を宣言に合わせて通さない。実装を止めて報告し、宣言の修正は別 issue で行う。

## CI のどこで評価されるか（#1837 の受け入れ条件）

| ターゲット | 評価するジョブ | 内容 |
| ---------- | -------------- | ---- |
| x86_64-unknown-linux-gnu | `rust-ci`（clippy・test の `--all-features`）・`platform-ci`（ubuntu の `make lint`・`make test`） | コンパイル時検査（試験の実行を含む） |
| aarch64-unknown-linux-gnu | `cross-target-check`（`cargo check`・`cargo clippy` の `--all-targets --all-features`） | 型検査（const の評価は行われる。試験は実行しない） |
| aarch64-unknown-linux-musl（製品のゲストのターゲット。guest-init と core・supervisor・cli・net） | `cross-target-check` の `cargo check` / `cargo clippy -p fandhe-container-guest-init --all-targets` と、core・supervisor・cli・net の `--all-targets --all-features` の check / clippy・core・supervisor・cli の `--lib --bins` の単独 clippy（MAC-4・#2274・#4827） | 型検査（`cfg(test)` の const の評価は行われる。試験は実行しない） |
| x86_64-unknown-linux-musl | なし（対象外。決定は「musl の扱い（#3103）」・#3216 の判断 3） | 配布物が無いため評価しない（core・supervisor の試験の実行だけは main への push の `platform-ci` にある。#6031） |
| aarch64-apple-darwin | `cross-target-check`（既定 feature の clippy を含む）・main の `platform-ci`（macos。ネイティブ） | PR では型検査、main ではネイティブ |
| x86_64-apple-darwin | なし（対象外。2026-12-10 の利用者の判断・#2656） | macOS の対応範囲は Apple シリコンだけのため評価しない。CI の負荷を上げないため型検査も足さない |
| Windows | 対象外 | `sys` は `cfg(unix)`。Windows API の自前宣言は #1837 の範囲外 |

## musl の扱い（#3103）

決定（#4772・2026-11-13 のオーナー承認。MVM-4・REPAIR-7・REPAIR-12）: gnu に限っていた照合に `aarch64-unknown-linux-musl` の節を足す。ゲスト向けの cli・supervisor（#2275・MAC-4）が musl の静的リンクで core・net をリンクし、自前の宣言を musl の libc に渡すため。core は #4824、supervisor・cli は #4825、net は #4827 で足した。#3216 の判断 3 は net の musl の `--all-targets` を対象外としていたが、net をリンクする musl の配布物が加わったため改めた。

- `x86_64-unknown-linux-musl` は対象外。再検討の条件は、x86_64 musl の配布物が加わったとき
  - 照合・配布は対象外のまま、試験だけを `scripts/test-musl-x86.sh` で実行する（main への push の `platform-ci` の部分 `real-machine`。CORE-3・SEC-1・#6031）。musl だけが通る「PID 1 を作ってから cgroup へ参加させる」経路を x86_64 の実機で確かめるため
  - 確かめた結果: core・supervisor の試験と、起動時の cgroup 参加の実機シナリオは通る。cli は `src/sys.rs` の `imp` が `Unsupported` を返し起動時に終わる（fail-closed）ため、このスクリプトの対象は core・supervisor とし、cli は拒否の終了コードとエラーを `crates/cli/tests/x86_64_musl_refused.rs` で照合する
- musl の節は `cfg(all(target_env = "musl", target_arch = "aarch64"))` に限る
- 評価は `cross-target-check` の型検査で行う（新しいジョブ・check-run は足さない）。`compile_error!` 等で musl のビルドを禁じることはしない
- supervisor の `time_t` の照合は musl でも残し、非推奨警告は `cfg_attr` で許す
- net の製品コードに `target_env` の分岐は無い。照合側で gnu に限るのは `sys/dial.rs` の `libc::ioctl` の関数型だけ

分類ごとの照合の形:

- 定数: musl の型に合わせて値を比べる。musl の `Ioctl` は `c_int` で `_IOR` の値（`TIOCGPTN` など）が負になるため、符号なし 32 bit を経て `u64` へ広げる
- 構造体: 大きさ・境界・公開フィールドの位置を比べる。非公開のパディングは比べない
- 関数の型: 原型が glibc と違うものは照合しない。LP64 の呼び出し規約で受け渡しが一致する理由をコメントに書く

core の aarch64 musl の照合（gnu 限定だった項目の分）:

| 場所 | 照合 | 対象外と理由 |
| ---- | ---- | ------------ |
| `sys.rs` の `libc_consts_checks!` | 定数 28 件（`NS_GET_*` 4・`SIOC*` 2・`TIOC*` 5・`PTRACE_CONT`・`RLIMIT_*` 16） | `BINDERFS_SUPER_MAGIC`（musl の `libc` に無い） |
| `sys/seccomp_notify.rs` | 定数 3 件（`SECCOMP_IOCTL_NOTIF_*`）、構造体 2 種（`MsgHdr`・`CmsgHdr`） | `CmsgHdr` の境界の完全一致（musl は `cmsg_len` が 32 bit で 4、自前はカーネルの `size_t` に合わせた 8。自前が musl 以上であることを比べる） |
| `sys.rs` の `libc_abi` | `StatFs.f_flags` の位置（musl では公開フィールド。#2274） | 関数型 2 件（`ioctl`・`prlimit`。理由は `gnu_fns` のコメント） |
| `seccomp.rs` の試験 | なし | io_uring の番号 3 件（実行時の試験で、型検査の段では評価されない） |

supervisor・cli の aarch64 musl の照合（#4825。gnu 限定だった項目の分）:

| 場所 | 照合 | 対象外と理由 |
| ---- | ---- | ------------ |
| supervisor `sys/linux.rs` の `control_ffi` の `libc_abi` | 構造体 2 種（`Msghdr`・`Cmsghdr`） | `Cmsghdr` の境界の完全一致（core の `CmsgHdr` と同じ理由で、自前が musl 以上であることを比べる） |
| cli `sys.rs` の `layout_libc_abi` | 定数 11 件（`FORWARDED_SIGNALS` の 3・`HANDLER_MASK` の 4・`SA_*` 3・`SIGCHLD`）、構造体 1 種（`SigAction`） | なし |
| cli `sys.rs` の `imp` の `libc_abi` と `tests` の `libc_abi_fixtures` | 全部（gnu と同じ。#5071） | なし |

cli の aarch64 musl の製品は、gnu と同じ `layout` と `imp` を使う（#5071）。x86_64 musl は `Unsupported` を返す `imp` のまま。

net の aarch64 musl の照合（#4827。gnu 限定だった項目の分）:

| 場所 | 照合 | 対象外と理由 |
| ---- | ---- | ------------ |
| `sys/holder.rs` の `libc_abi` | 構造体 1 種（`MsgHdr`） | なし |
| `sys/dial.rs` の `libc_abi` | 定数 1 件（`SIOCGSKNS`。musl の `libc` でも `c_ulong` のため gnu と同じ式で比べる） | 関数型 1 件（`ioctl`。原型が glibc と違う） |

net のほかの照合は `target_env` で分けておらず、aarch64 musl でもそのまま評価される。

## 手元での評価の確認（#1838）

値をわざとずらして `cargo check -p fandhe-container-cli --all-targets --target <target>` が失敗することを確かめた（ずらした変更はコミットしていない）。

| ずらした宣言 | aarch64-unknown-linux-gnu | aarch64-apple-darwin |
| ------------ | ------------------------- | -------------------- |
| `SA_RESTART` の値 | exit 101・E0080（`assertion failed`） | exit 101・E0080 |
| `SigAction` のフィールド順（サイズは不変） | exit 101・E0080（`flags` のオフセット） | exit 101・E0080（`mask` のオフセット） |
| `raise` の引数型 `i32` → `i64` | exit 101・E0308 | exit 101・E0308 |

## 適用状況

crates/cli（#1838）・crates/oci（#2590。#1837 の範囲に入れる。2026-10-23 のオーナー判断）・crates/net（#1841）・crates/gpu（#2989）・crates/io（#1842）・crates/plugin（#1843）・crates/supervisor（#1840）・crates/platform-macos（#1844）・crates/plugin-macos（#1845）・crates/microvm（#3664。下の段落）・crates/plugin-microvm（#4726。下の段落）・crates/cri（#3669）・crates/plugin-cri（#3301。下の段落）・crates/guest-init（#2076。下の段落。dev-dependency は `cfg(target_os = "linux")` で、#3290 で事後承認。試験での `libc::raise` の呼び出しは #4937 で承認）・crates/platform-windows（#4666。下の段落）は適用済み。crates/core（syscall 番号〔#1847〕・番号以外の定数〔#1848〕・構造体と関数の型〔#1849〕）も適用済み。#1837 の子 #1840〜#1849 はすべて完了している。dev-dependencies に `libc` を持たない crate には機械照合が無い。`sys` に新しい宣言を足す PR は同じ PR で照合も足す（`.claude/rules/coding-rust.md`）。関連: `.claude/rules/ci.md`「クロス型検査」。

crates/microvm（#3664・MVM-4・REPAIR-12。dev-dependencies の `libc` は #3290 で承認）: Linux の `sys.rs` と macOS aarch64 の `sys/hvf.rs` に試験専用の `libc_abi` を置き、`const` 評価で照合する（関数は呼ばず新しい `unsafe` も足さない）。dev-dependency は `[target.'cfg(unix)'.dev-dependencies]`（`hvf.rs` が macOS で `libc` を参照するため `cfg(target_os = "linux")` にしない）。Linux 側は gnu の LP64 の x86_64・aarch64 に限る（`consts::SUPPORTED` と同じ。musl は `ioctl` の `request` が `c_int` で一致しない）。照合するもの: `mmap`・`munmap`・`madvise`・`sysconf`・`ioctl`（可変長のまま型のみ）・`sigaction`・`pthread_sigmask`・`pthread_self`・`pthread_kill`・`eventfd`・`poll` の型、`SigSet`・`SigAction`・`PollFd` のサイズ・アラインメント・オフセット、`PROT_*`・`MAP_*`・`MADV_*`・`EFD_*`・`POLL*`・`SC_PAGESIZE`（`_SC_PAGESIZE`）・`SIG_VCPU_KICK`（`SIGUSR2`）・`SIG_DFL`・`SIG_*`・`EBUSY`、`sys` 内の errno リテラル（EINVAL・EINTR・EBADF・ENOMEM・E2BIG）と試験内ローカル定数。`kick_handler` は `libc` に型付きのハンドラ型が無く引数の型のみ。macOS 側は `mmap`・`munmap`・`sysconf`・`dlsym`・`sysctlbyname` の型と定数で、`RTLD_DEFAULT` は生ポインタで `const` 評価できないため macOS 限定の `#[test]`（`mvm4_hvf_rtld_default_matches_libc`）で値を照合する（PR の `cross-target-check` では型検査のみで、値の照合は main の `platform-ci (macos-latest)`）。対象外: KVM uapi（`KVM_*` の ioctl 番号・`KVM_CAP_*`・`KVM_MEM_*`・`kvm_run` ほかの構造体。`libc` 0.2.189 に KVM の定義が無い。出典は `linux/kvm.h`・`asm/kvm.h`。aarch64 の `kvm_vcpu_init`〔サイズ 32・アライン 4〕や `KVM_ARM_VCPU_INIT` の番号は定義の横の const assert で固定済みで、aarch64 の宣言は Linux v6.12 のヘッダと照合した〔「一次情報との照合」の節。#4784〕）、`hv_*`（Hypervisor.framework）、`os_release`、上限・方針値、FFI でない安全なラッパー。評価されるターゲット: x86_64 Linux のネイティブ、`cross-target-check` の `aarch64-unknown-linux-gnu` と `aarch64-apple-darwin`。ずらし確認（ローカル）: `MAP_NORESERVE` の値を 1 ずらすと E0080、`sysconf` の引数型を `i64` にすると E0308 で落ちることを確かめた。

crates/oci の対象外（理由は照合モジュールのコメント）: FFI でない安全なラッパー群、`openat2` に渡す大きさ（`OpenHow` のサイズ照合に含まれる）、`struct linux_dirent64`（カーネルの構造体で `libc` に無い。ヘッダ部のオフセットが一致する `libc::dirent64` で `for_each_dirent` の `NAME_OFFSET` と `d_reclen` の位置を代わりに照合）。oci の `O_*` は `open_how.flags` に合わせて `u64` のため、`libc` の `c_int` を負でないことを確かめて広げて比べる。

crates/io（#1842）: `sys.rs`（`libc_abi`・`beneath::libc_abi`・`tests::libc_abi_fixtures`）と `sys/vsock.rs`（`libc_abi`）・`sys/uds.rs`（`libc_abi`。`SockaddrUn` の OS 別レイアウト・errno・`socket` の型。#3165）で、`Ucred`・`SockaddrVm`・`PollFd` のサイズ・アラインメント・フィールドオフセット、`O_*`・`AT_*`・errno・`SOL_SOCKET` 等の定数、`beneath::raw` ほか全 FFI 関数の型を照合する。`libc` 0.2.189 の `sockaddr_vm` は旧ヘッダ形（`svm_zero: [u8; 4]`）で `svm_flags` を持たないため、自前の `svm_flags`＋`svm_zero[3]` は末尾 4 バイトの位置・サイズで照合する。DIR・`dirent`・`sockaddr` はポインタ先の型が自前と `libc` で別書き（不透明ポインタ・先頭バイト・`SockaddrVm`）のため、関数は別々の型で書き、`dirent` の `d_ino`・`d_name` のオフセットは `offset_of!` で照合する。`connect` の宣言は vsock と UDS で別の引数型にすると `clashing_extern_declarations` が出るため、`sys.rs` の `sock_raw` に `*const c_void` 版を 1 か所だけ置いて両方が使う（照合は `sys/vsock.rs`・`sys/uds.rs` の `libc_abi` で `*const c_void` のまま行う）。`vsock.rs` の `map_errno` の数値リテラルは `libc` の errno と値を照合する。対象外（理由は各モジュールのコメント）: `UCRED_SIZE`・`UCRED_LEN`・`SOCKADDR_VM_LEN`（サイズ照合に含まれる）、`MAX_FULL_FSYNC_EINTR_RETRIES`・`consts::SUPPORTED`（FFI でない）、`LINKAT_FLAGS`（`libc` に無い方針値。`AT_SYMLINK_FOLLOW` を含まないことだけ照合）、対応外 arch 用 `consts`、`windows.rs`。

crates/plugin-macos（#1845）は適用済み。照合は `sys.rs` の `imp::libc_abi`（`SIGTERM` の 3 腕・`SIG_ERR`・`signal` の型・`on_sigterm` の引数型）と `libc_abi`（`NOFOLLOW_NONBLOCK_FLAGS` の 3 腕・`ELOOP` の 2 腕）。対象外は `None` の腕・Windows の `ELOOP` 腕・FFI でない安全なラッパーで、構造体は無い。評価対象外のターゲット（Linux mips / mips64 / sparc64、illumos 等）では `ELOOP` の宣言が `libc` と食い違う可能性があり、別 issue で扱う。

crates/plugin-microvm（#4726）は適用済み。dev-dependencies の `libc` は #3290 のコメント（2026-11-13 のオーナー承認）に基づき `[target.'cfg(unix)'.dev-dependencies]` に置く（照合対象の `imp`・`nofollow` が Linux と macOS の両方で有効になるため。製品の依存木には現れない）。照合は `sys.rs` の `imp::libc_abi`（`SIGTERM` の 3 腕・`SIG_ERR`・`signal` の型・`on_sigterm` の引数型）と `nofollow::libc_abi`（`O_DIRECTORY`・`O_NOFOLLOW` の arch 別、`O_CLOEXEC`・`O_NONBLOCK`・`O_NOCTTY`・`AT_FDCWD`・`ELOOP`・Linux の `O_PATH`、macOS の各定数、`ENOTDIR`、可変長の `openat` の型）。試験内の `EXP_ENOENT`・`EXP_ENOTDIR`・`EXP_ELOOP` と `sec1_3841_is_not_real_entry_by_errno` の errno リテラルも `libc` の値と `const` で照合する。対象外は macOS の `O_PATH = 0`（macOS に `O_PATH` が無く、本 crate で決めた値）、`DIR_FLAGS`・`LEAF_FLAGS`（方針の組み合わせ。具体値の試験が見る）、FFI でない安全なラッパー、構造体が無いこと。`target_env` では分けない。評価されるのは x86_64 Linux のネイティブと、cross-target-check の `aarch64-unknown-linux-gnu`・`aarch64-apple-darwin`。ずらし確認（ローカル）: `O_NOFOLLOW` の値を aarch64 の値へ替えると E0080、`signal` の `signum` を `i64` にすると E0308 で落ちた。

crates/plugin-cri（#3301）は適用済み。dev-dependencies の `libc` は #3290 のオーナー判断（2026-11-13）に基づき `[target.'cfg(unix)'.dev-dependencies]` に置く（`imp`・`poll_imp` が macOS でも有効なため）。照合は `sys.rs` の `imp::libc_abi`（`SIGINT`・`SIGTERM` の 3 腕・`SIG_ERR`・`signal` の型・`on_signal` の引数型）、`poll_imp::libc_abi`（`POLL*`・`PollFd` のサイズ・アラインメント・オフセット・`poll` の型。`NfdsT` と `nfds_t` の一致を含む）、`waitid_abi::libc_abi`（`P_PID`・`WEXITED`・`WNOHANG`・`WNOWAIT`・`SigInfoBuf` と `siginfo_t` のサイズ・アラインメント・`waitid` の型）、`libc_abi`（`O_NONBLOCK`）、`hardening::imp::libc_abi`（`PR_GET_DUMPABLE`・`PR_SET_DUMPABLE`・`SYS_CLOSE_RANGE`・可変長の `prctl`・`syscall` の型）と、`sys/fd_passing.rs` の `imp::libc_abi`（`SOL_SOCKET`・`SCM_RIGHTS`・`MSG_*`・`cmsghdr` の大きさ・`IoVec`・`MsgHdr` のサイズ・アラインメント・オフセット・`sendmsg`・`recvmsg` の型）。`MsgHdr` はフィールドの型ではなくレイアウトで比べる（musl の `msghdr` は一部のフィールドの型が違う）。対象外は `si_pid` の位置（`libc::siginfo_t` で非公開の共用体の中にあり `offset_of!` で取れない。`abi_values` の具体値が見る）、`MAX_FDS`・`CONTROL_CAP`・`Control`（方針値）、FFI でない安全なラッパー。評価されるのは x86_64 Linux のネイティブと、cross-target-check の `aarch64-unknown-linux-gnu`・`aarch64-apple-darwin`。`aarch64-unknown-linux-musl` は CI の照合の対象外（cross-target-check の musl の型検査は plugin-cri を含まない）。ずらし確認（ローカル）: aarch64 の腕の `SIGTERM` を 16 にすると aarch64 Linux だけ E0080、`POLLHUP` を 1 ずらすと Linux と macOS で E0080、`MsgHdr` の `controllen` と `flags` を入れ替えると E0080、`waitid` の `idtype` を `i64` にすると E0308 で落ちた。

crates/plugin-windows は #1846 で適用したが、#4672 で `sys`（SIGTERM の `signal(3)`）ごと FFI の宣言が無くなり、照合と dev-dependency の `libc` も外した。

crates/platform-windows（#4666）は適用済み。dev-dependencies の `libc` は #3216 のオーナー判断（2026-11-13・判断事項 1）に基づき `[target.'cfg(unix)'.dev-dependencies]` に置く。照合は `sys.rs` の unix 側だけで、Linux（x86_64・aarch64）の `imp::libc_abi`（`ENODATA`・`EOPNOTSUPP`・`fgetxattr` の型）と `set_test_acl` の中（試験専用の `setxattr` の型。宣言が関数の中にあるため）、macOS の `imp::libc_abi`（`ENOENT`）。対象外は macOS の `acl_get_fd`・`acl_free`（`libc` 0.2.189 に拡張 ACL の宣言が無い。出典は SDK の `sys/acl.h` で、`chmod +a` したファイルの検出を単体試験で確かめる）、`windows-sys` の宣言を使う Windows 側、構造体が無いこと。ずらし確認（ローカル）: aarch64 Linux で `ENODATA` を 62、macOS で `ENOENT` を 3 にすると E0080、aarch64 Linux で `fgetxattr` の `size` を `u32`、`setxattr` の `flags` を `i64` にすると E0308 で落ちた。

crates/net の対象外（理由は照合モジュール `libc_abi` のコメント）: 対応外アーキテクチャの `consts`（カーネルへ渡さないプレースホルダ）・`SUPPORTED`・FFI でない項目、`SockaddrNl::nl_pad` のオフセット（`libc::sockaddr_nl` で非公開のため自前側のオフセットと `nl_family`・`nl_pid` の一致で代替）。`sockaddr` を取る 4 関数は自前が `SockaddrNl` を指すため、ポインタ型を別々に書いて照合する。照合は `sys.rs` と `sys/` 配下の 5 ファイルの `libc_abi` で行う（`sys/dial.rs` は `SIOCGSKNS` の値と `ioctl` の関数型。関数型は第 2 引数が gnu では `c_ulong`・musl では `c_int` のため gnu に限る。#4478。`sys/holder.rs` は `SO_DOMAIN`・`SO_PROTOCOL` を足した）（数え方: 定数は `consts::X == libc::X` の比較 1 件、構造体は `size_of`・`align_of`・`offset_of!` で照合する `#[repr(C)]` の型 1 件、関数は自前と `libc` の対 1 件。`sa_family_t`・`SUN_PATH_LEN`・`id_t`・`idtype_t` 等の型の幅だけの確認は件数に入れない）。

| ファイル | 定数 | 構造体 | 関数 | 補足 |
| -------- | ---- | ------ | ---- | ---- |
| `sys.rs`（#1841・#3045） | 45（`AF_NETLINK` は `u16` に範囲検査） | 2（`sockaddr_nl`・`pollfd`） | 12 | 上記の対象外のとおり |
| `sys/holder.rs`（#3249・#4478） | 22 | 3（`iovec`・`ucred`・`msghdr`） | 7 | `CapUserHeader`・`CapUserData` は `libc` に無く対象外。`sendmsg`・`recvmsg` の `msghdr` 引数は型を別々に書く |
| `sys/pasta.rs`（#3319） | 3 | 0 | 1（`kill`） | なし |
| `sys/process.rs`（#3320） | 9 | 0 | 3（`syscall`・`waitid`・`setsid_raw` と `setsid`） | `waitid` の `infop` と idtype の型は別々に書く |
| `sys/dial.rs`（#4478） | 1（`SIOCGSKNS`） | 0 | 1（`ioctl`。gnu のみ） | musl では `libc::ioctl` の関数型を照合しない |
| `sys/unix_socket.rs`（#3517・#3071） | 4（`AF_UNIX` は `u16` に範囲検査） | 1（`sockaddr_un`） | 2（`socket`・`connect`） | `connect` の `sockaddr` 引数は型を別々に書く |
| 合計 | 84 | 6 | 26 | |

crates/net の uapi 定数（`sys.rs` の外にある netlink・rtnetlink・nfnetlink・nf_tables の定数。#3102・NET-1・MVM-4・REPAIR-12）は、宣言の隣の `libc_abi`（`#[cfg(all(test, target_os = "linux"))]`。uapi の値はアーキに依らないため arch の cfg は付けない）で照合する。`cfg(test)` だけにすると macOS・Windows の `cross-target-check` で `libc::` が解決できず落ちるため、Linux 限定にする。対象は `netlink.rs`・`netlink_route/link.rs`・`netlink_route/addr_route.rs`・`nftables_batch.rs`・`nftables_batch/table_chain.rs`・`nftables_batch/ack.rs`・`nftables_rules/{rule,nat,masq,payload,cmp,data,immediate,meta}.rs`（`nftables_rules/bitwise.rs` の `NFTA_BITWISE_*`・`NFT_BITWISE_*` は libc 0.2.189 に対応物が無く照合なし。#3060）・`network/publish.rs`。マクロ `libc_const_eq!` は `lib.rs` の `pub mod` 列より前に置く（core の同名マクロの複製。`macro_rules` はテキスト順にしか見えないため）。

- 照合: `libc_const_eq!` の呼び出し 141 件（マクロの定義の中の 1 件は数えず、`const _` に直接書いた `ALIGN_TO`・`RTN_LOCAL` の 2 件は数える。`const fn`・newtype 経由の評価 31 件を含む。`NftFamily::nfproto`・`NfInetHook::value`・`NftCmpOp::wire_value`・`NftMetaKey::wire_value`・`NatType` / `NatFamily` の `wire_value`・`NftRegister`）。構造体のサイズ 6 件（`nlmsghdr`・`nlattr`〔`rtattr` も同値〕・`ifinfomsg`・`ifaddrmsg`。`BATCH_MARKER_LEN` は `nlmsghdr` + `NFGENMSG_LEN`）。`NftCmpOp::from_wire` は `libc` の値から復元する `#[test]` を 1 件足した
- 名前が違う対応: `ALIGN_TO` ↔ `NLA_ALIGNTO`（`libc` に `NLMSG_ALIGNTO` が無い）、`NFT_NAME_MAXLEN` ↔ `NFT_TABLE_MAXNAMELEN` と `NFT_CHAIN_MAXNAMELEN`、`NFT_REG_AREA_BYTES` ↔ `(NFT_REG32_15 - NFT_REG32_00 + 1) * NFT_REG32_SIZE`（派生値）
- `NLA_TYPE_MASK`: C のヘッダーが int の補数で定義するため `libc` の値は負数（-49153）になる。`nla_type` は `__u16` なので 16 bit 幅に丸めて比べる（宣言は直さない）
- `libc` に無いもの（出典を定義の横に書いた。書式は「出典: `include/uapi/<ヘッダー>`。Linux 7.0.14 の uapi〔linux-libc-dev 7.0.0-38.38〕で値を確認。libc 0.2.189 に無い」）: `NLMSGERR_ATTR_*`・`VETH_INFO_PEER`・`IFALIAS_MAX_LEN`（`IFALIASZ` = 256）・`RTMSG_LEN`・`NFGENMSG_LEN`・`NFTA_*` 全般・`NAT_RANGE_*` / `NF_NAT_RANGE_*`（nat と masq の重複定義は crate 内の一致で固定）・`is_dump_request` 内のローカル定数 `RTM_BASE`（その場のコメント）。出典の値は C の小さなプログラムで uapi ヘッダーから実際に出力して突き合わせた
- 対象外（理由は各 `libc_abi` のコメント）: 方針値・上限（`MAX_*`・受信バッファ長・`MAX_ATTR_PAYLOAD_LEN`）、uapi に名前が無い値（`NFT_RULE_MAXEXPRS` はカーネル内部の上限、`NFT_PAYLOAD_MAX_FIELD` はカーネルの検査から導いた値、`NFT_EXPR_NAME_MAXLEN`）、expr 名の文字列、DNS ヘルパー・記録形式の定数、`dns_helper::is_msgsize` の `EMSGSIZE`（`sys.rs` の `consts::EMSGSIZE` が照合済み）
- 確認: 値をわざとずらして `const` 評価が `E0080` で止まることを 4 例で確かめて戻した（素の `u16` の `IFLA_IFALIAS`、`u8` を広げて比べる `NFT_MSG_NEWRULE`、丸めて比べる `NLA_TYPE_MASK`、`const fn` 経由の `NfInetHook::Forward.value()`）
- 新しい `unsafe`・関数呼び出し・依存の変更は無い。`sys` の外に uapi 定数を足す PR の義務（照合か出典）は、全 crate に向けた規則として `.claude/rules/coding-rust.md`「unsafe・FFI・syscall」に置く（#4667）

crates/plugin（#1843）は `sys.rs` の末尾の `libc_abi`（cfg ごとの子モジュール）と、`tests` の子 `libc_abi_fixtures` で照合する。`MIT OR Apache-2.0` の境界ライブラリだが、dev-dependency のため製品の依存グラフは変わらない。対象外と扱いは次のとおり。

- `waitid` の `idtype`: 自前は `i32`、`libc` は `idtype_t`（`c_uint`）。C の列挙型で列挙子がすべて負でないため `libc` は符号なしを選ぶ。幅・アラインメントは同じで、32 bit 整数引数の渡し方は符号で変わらず ABI は一致する。型の綴りの違いとして、関数は引数の型を別々に書いて照合し、`P_PID` は負でないことを確かめて比べた。自前の宣言を `u32` に揃えるかはオーナー判断（`sys` の本体は変えていない）
- 関数本体・試験関数の中のローカル項目（`O_PATH`・`SOL_LOCAL`・`LOCAL_PEERPID`・`PROC_PIDTASKINFO`・`ProcTaskInfo`・`proc_pidinfo`・`peer_pid` の `getsockopt`・`WNOHANG`・`EPROTO`）は項目として参照できない。上の「試験関数内のローカル定数」の規則を構造体と関数へ広げ、`libc` 側の値・サイズ・オフセットを自前と同じ値で assert し、関数は自前の宣言と同じ並びで書いた型へ `libc` の関数を代入する
- `statx` / `statx_timestamp` は `libc` が gnu でだけ定義するため `target_env = "gnu"` の下で照合する。時刻は自前が配列、`libc` が個別フィールドなので、名前の対応をつけてオフセットで比べる。`pad0` は `libc` 側が非公開
- Linux の `siginfo_t` の `si_pid` は `libc` がアクセサの裏に隠し `offset_of!` で取れない。本体の assert が担う
- macOS の `link_name`（`$INODE64`）は型の照合で検査できない
- FFI でない値（`PROBE_EINTR_RETRIES`・`CREATED_LOCK_WAIT_*`・`UCRED_SIZE`・`MTIME_INDEX` など）は対象外

crates/core の syscall 番号（#1847）の対象外（理由は照合モジュール `libc_abi` のコメント）: 対応外アーキテクチャの `consts` と `seccomp_notify` の対応外側（`ArchSysNo::UNSUPPORTED` で番号を持たない）、x32・ILP32（`target_pointer_width = "64"` の cfg で対応外）。照合は x86_64 と aarch64 の `consts` の 33 件ずつと `SYS_SECCOMP`（`sys/seccomp_notify.rs`）の各 1 件で、値は既存の `ArchSysNo::get` と試験専用の `SyscallNumber::raw` を通す `const fn` で読み、`sysno` の型の保証は変えない。

crates/core の番号以外の定数（#1848）: 照合は `const` 評価で、試験専用の `libc_const_eq!`（両辺の型を引数で明記し `as i128` で比べる。64 bit 以下の整数では値を切り詰めず、`libc` の型が変われば E0308 で表に出る）を使う。x86_64 と aarch64 の `consts` は名前が同じ 197 件ずつ（`SYS_*`・`SUPPORTED` を除く）で、一覧 `libc_consts_checks!` を各 arch の `consts::libc_abi` から展開して 177 件ずつ照合し、20 件は `libc` の値と照合できず対象外（`CLONE_INTO_CGROUP`〔#6022〕・fs magic 6 件・`ST_VALID`・bpf 6 件・`KCMP_VM`・`KEXEC_SEGMENT_MAX`・Landlock 3 件・`LINUX_CAPABILITY_VERSION_3`。一次情報は `libc_consts_checks!` のコメント）。177 件のうち 29 件（`SIOCGIFFLAGS`・`SIOCSIFFLAGS`、`Ioctl` 型の `NS_GET_*`・`TIOCGPTN`・`TIOCSPTLCK`・`TIOCSCTTY`・`TIOCGWINSZ`・`TIOCSWINSZ`〔後者 3 件は #3758〕、`RLIMIT_*`、`PTRACE_CONT`、`BINDERFS_SUPER_MAGIC`）は `libc` の型が環境で変わる、または gnu にしか無いため、gnu の節（29 件）と aarch64 musl の節（28 件）に分ける（「musl の扱い（#3103）」参照）。名前が違う対応は `OPEN_TREE_AT_*`・`MOUNT_SETATTR_AT_*`（`libc` は `AT_EMPTY_PATH`・`AT_RECURSIVE`）、`PROC_MAGIC`（`PROC_SUPER_MAGIC`）、`DEVPTS_MAGIC`（`DEVPTS_SUPER_MAGIC`）、`ENOENT_ERRNO`・`EPERM_ERRNO`。`consts` の外は `sys.rs` 最上位の `libc_abi` で 9 件（`AT_FDCWD`・`TMPFS_MAGIC`・`PROC_MAGIC`・`DEVPTS_MAGIC`・`SIG_DFL`・`SIG_ERR`・`SIG_IGN`・`PIDFD_SIGNAL_PROCESS_GROUP`・`renameat2` 内の `RENAME_NOREPLACE`）、`sys/seccomp_notify.rs` で 18 件（ioctl の 3 件は gnu と aarch64 musl で節を分ける）、`sys/macos.rs` の定数（最上位 4 件・`plugin_fs` 20 件・`audit_fs` 3 件・`process` 14 件。一覧は下の「`sys/macos.rs` の照合範囲」）〔#3096 で `AT_SYMLINK_NOFOLLOW`・`S_IFMT`・`S_IFREG`・`S_IFDIR`・`S_IFLNK` の 5 件を追加〕を照合する（`sys/bpf.rs` に照合できる定数は無い。内部の上限と方針値のみ）。対象外の方針値・試験の固定値は `sys.rs` 最上位の `libc_abi` のコメントに列挙した。macOS の `ACL_TYPE_EXTENDED`・`ACL_FIRST_ENTRY` は `libc` の apple に定義が無く未照合のまま残る（Apple SDK の `sys/acl.h` との照合は #2369 から未了）。`libc` の dev-dependency は macOS の照合のため `cfg(target_os = "linux")` から `cfg(unix)` に広げた（版・`Cargo.lock` は不変）。値をわざとずらして評価が失敗することを、そのまま比べる `O_NOFOLLOW`（aarch64）、広げて比べる `MOUNT_ATTR_NODEV`、gnu の ioctl `TIOCGPTN`、名前が違う `MOUNT_SETATTR_AT_RECURSIVE`、`consts` の外の `PROC_MAGIC`、`seccomp_notify` の `SO_PASSCRED`、macOS の `plugin_fs::F_GETPATH` で確認した（いずれも E0080）。

crates/core の `mount`・`syscall`・`ioctl`・`prctl`・`sendfile`・`poll` の extern 宣言は LP64 の x86_64・aarch64 だけで宣言し、それ以外は `unsupported_ffi`（`-1` / `ENOSYS` 相当を返すスタブ）に倒す（#3202・MVM-4・SUP-6）。照合の cfg は宣言の cfg と一致させる。

crates/core の構造体と関数の型（#1849）: 照合は `sys.rs` 最上位の `libc_abi`（構造体 8 種〔`RLimit64`・`SockaddrNl`・`PollFd`・`StatFs`・`MountAttr`・`SockFprog`・`WinSize`〔#3758〕・`CloneArgs`〔#6022〕〕と `SyscallNumber`・`BpfInstruction` のサイズ、関数 32 件・`sendfile` の型〔`off_t *`・`size_t`・`ssize_t`。#2759〕）、`sys/seccomp_notify.rs` の `libc_abi`（構造体 7 種〔`SeccompData`・`SeccompNotif`・`SeccompNotifResp`・`IoVec`・`Ucred`・`MsgHdr`・`CmsgHdr`〕、関数 5 件）、`sys/macos.rs`（関数 5 件〔`geteuid`・`fsync`、`plugin_fs` の可変長 `openat`・`fcntl` と `fstatat`〕と `plugin_fs` の構造体 `Stat`〔64 bit inode 版の `libc::stat` とサイズ・配置を照合。x86_64 の `fstatat$INODE64` の `link_name` は型で検査できない。#3096〕。`process` と `audit_fs` を含む全体は「`sys/macos.rs` の照合範囲」）で、いずれも `const` 評価。構造体は `size_of`・`align_of` とフィールドのオフセット、関数は同じ関数ポインタ型への自前と `libc` の代入で照合する。対象外と扱い（理由は `libc_abi` の doc）は次のとおり。

- 対象外（`libc` 0.2.189 に対応物が無い）: `CapUserHeader`・`CapUserData`（capability.h）、`LandlockRulesetAttr`・`LandlockPathBeneathAttr`（landlock.h。サイズとオフセットは実行時の試験が照合）、`sys/bpf.rs` の `BpfProgLoadAttr`・`BpfProgAttachAttr`・`BpfProgQueryAttr`（`union bpf_attr`。bpf.h）、`ControlBuf`・`SendControlBuf`（バイトの入れ物。`cmsghdr` への整列だけ確認）。macOS の `acl_*` 6 件は `libc` の apple に宣言が無く `libc` とは照合しない（SDK の `sys/acl.h` とは一致。「一次情報との照合」の節。#4784）
- 型の綴りの違いで ABI は同じ: `prlimit` の `resource`（自前 `i32`・`libc` は `c_uint`。自前を `u32` に揃えるかはオーナー判断で `sys` の本体は変えていない）、`syscall` の第 1 引数（`SyscallNumber` は `repr(transparent)` の `i64`。`size_of`・`align_of` で `c_long` と照合）、`SockFprog.filter` の `*const`（`libc` は `*mut`）、自前の構造体を指すポインタ（`fstatfs`・`sendto`・`recvfrom`・`poll`・`prlimit`・`sendmsg`・`recvmsg`。ポインタ先の型を別々に書き、構造体の同一性は構造体の照合が保証する）
- `libc` の値を使わない定数: `CLONE_INTO_CGROUP`（#6022）。gnu の `libc` は `c_int` で宣言していて 2^33 が入らないため、`include/uapi/linux/sched.h` の値を固定値の試験 `core3_6022_clone3_abi_is_exact` で確かめる
- 一部だけの照合: `StatFs.f_flags` は gnu の `libc::statfs` で非公開の `f_spare` の先頭にあるため `f_frsize` のオフセット + 1 語（80）で、musl では公開フィールドの位置で照合。`BpfInstruction` は `seccomp` の非公開フィールドのため `libc::sock_filter` とサイズ・アラインメントだけ。`SockaddrNl.nl_pad` は `nl_family` の直後で代替
- gnu に限る（「musl の扱い（#3103）」参照）: `ioctl`・`prlimit` の関数型
- 値をわざとずらして評価が失敗することを、`MountAttr` のフィールド順の入れ替え（x86_64 で E0080）と `kill` の期待型の変更（aarch64 で E0308）で確認した（ずらした変更はコミットしていない）

`sys/macos.rs` の照合範囲（#4048・#2429・#3630・#3096。件数は実ファイルの各 `libc_abi` を正とする）:

| サブモジュール | 定数 | 構造体 | 関数 | 対象外・補足 |
| -------------- | ---- | ------ | ---- | ------------ |
| 最上位 | 4（`O_NONBLOCK`・`O_NOFOLLOW`・`EINVAL`・`ENOTSUP`）と `FULLFSYNC_FALLBACK_ERRNOS` の要素 2 | なし | 2（`geteuid`・`fsync`） | `acl_get_link_np`・`acl_get_entry`・`acl_free`、`ACL_TYPE_EXTENDED`・`ACL_FIRST_ENTRY`（`libc` に無い。SDK とは一致。#4784） |
| `plugin_fs` | 20 | 1（`Stat`） | 3（`openat`・`fcntl`・`fstatat`） | `acl_*` 3 件、`ACL_*` 2 件（SDK とは一致。#4784）、`SUPPORTED_ARCH`、x86_64 の `fstatat$INODE64` の `link_name` |
| `audit_fs`（#2429） | 3（`O_RDWR`・`O_APPEND`・`O_CREAT`） | なし | なし | `CREATE_MODE`（方針値） |
| `process`（#2429・#3630） | 14（`EINTR`・`ECHILD`・`EMFILE`・`EBADF`・`F_DUPFD_CLOEXEC`・`WNOHANG`・`SIGKILL`・`SIGCHLD`・`SIG_DFL`・`SIG_IGN`・`SA_NOCLDWAIT`・`POLLIN`・`PROC_PIDTASKINFO`・`PROC_PIDLISTFDS`） | 4（`PollFd`・`SigAction`・`ProcTaskInfo`・`ProcFdInfo`） | 12（`fork`・`_exit`・`getpid`・`waitpid`・`kill`・`poll`・`fcntl`・`close`・`sigaction`・`signal`・`__error`・`proc_pidinfo`） | `SIG_ERR`（`libc` に無い）・`MAX_FD_ENTRIES`・`SUPPORTED_ARCH`。`ProcTaskInfo` は `pti_threadnum`・`pti_priority` のオフセットだけの一部照合 |

型の綴りの違い（ABI は同じ）: `i32` と `pid_t`、`c_uint` と `nfds_t`、`usize` と `sighandler_t`。`poll`・`sigaction` は自前の構造体へのポインタのため型を別々に書いて照合し、構造体の同一性は `offset_of!` が保証する。

crates/platform-macos の対象外（理由は照合モジュールのコメント）: FFI でない安全なラッパー群、`MFSTYPENAMELEN`（`libc` に無い。`libc::statfs` の `f_fstypename` と `f_mntonname` のオフセット差で間接照合）、`statfs` の `link_name`（自前は `x86_64`、`libc` は `not(aarch64)` と書き方が違うが、親の `compile_error!` で 2 アーキに限るため同じシンボルになる）。`geteuid` は macOS と Linux の両方でコンパイルされるため、PR の ubuntu CI でもネイティブに評価される。

crates/supervisor（#1840）は `src/sys/linux.rs` の `libc_abi`（最上位と `control_ffi` の子）で、LP64 の x86_64・aarch64 に限って照合する。宣言 `syscall` と利用経路（capget / capset / execveat / close_range / renameat2。renameat2 は musl に libc のラッパーが無いため番号で発行する。#4774）に加え、`prctl` の宣言・`PR_*` 定数と各ラッパー（#3202）も同じ cfg に限り（非 LP64 は `Unsupported`、`close_fds_from` は `/proc/self/fd` のみ。#3100・SUP-6）、照合の cfg と宣言の cfg を揃える。`libc` は `cfg(target_os = "linux")` の dev-dependencies。対象外（`libc` に対応物が無い）: `LINUX_CAPABILITY_VERSION_3`・`CapUserHeader`・`CapUserData`・`XATTR_NAME_CAPS`・`FILE_CAPS_BUF_LEN`、FFI でない上限（`MAX_EXEC_VECTOR`・`CAP_NUMBER_LIMIT`）、非 LP64 の `arch`（値が `None`）。`PR_CAP_AMBIENT_RAISE` 等は `u64`、`AT_EMPTY_PATH` は `i64` のため、`libc` の `c_int` を広げて比べる。関数内の `listen` やリテラルの errno（`SIGKILL`・`EINVAL`・`ENOSYS`・`EBADF`）は項目として参照できないため、型の代入と `libc` の値の固定で照合する。`connect` の第 2 引数は自前が `c_void`、`libc` が `sockaddr` を指すポインタで ABI は同じ（`SockaddrUn` のレイアウトは別に照合）。

crates/gpu（#2989。#2979・#2980 で新設した `sys`）は `src/sys.rs` の試験専用モジュール `libc_abi` で照合する（`libc` は `cfg(target_os = "linux")` の dev-dependencies。`=0.2.189` は #3290 で crate ごとに承認済み。`Cargo.lock` は gpu の `dependencies` に `libc` が 1 行増えるだけ）。照合したのは定数 13 件（`O_DIRECTORY`・`O_NOFOLLOW`・`O_CLOEXEC`・`O_PATH`・`AT_FDCWD`・`AT_REMOVEDIR`・`S_IFCHR`・`S_IFBLK`・`S_IFIFO`・`F_GETFL`・`F_SETFL`・`O_NONBLOCK`・`O_NOCTTY`。x86_64・aarch64 の各 cfg の下で評価し、型は `c_int` / `mode_t`）、関数 7 対（`openat`・`mkdirat`・`mknodat`・`unlinkat`・`fcntl`・`geteuid`〔自前名 `c_geteuid`。`link_name` のため型で照合〕・試験専用の `unshare`）、リテラルの固定 11 件（`sys` 内の `EINVAL`・`CLONE_NEWNS`・`EEXIST`・`ELOOP`・`ENOTDIR` と、`cdi_apply` 側の `ENOENT`・`ETIMEDOUT`・`EIO`・`EXDEV`・`ENOTEMPTY`）。`openat`・`fcntl` は `libc` も可変長で、同じ可変長の関数ポインタ型へ代入する。対象外は `SUPPORTED`・対応外 arch の `consts`・安全なラッパー群（構造体の FFI は無い）。libc 0.2.189 では gnu と musl で同一のため `target_env` では分けず、評価は x86_64 のネイティブと `cross-target-check` の aarch64 型検査。値のずらし（x86_64 の `O_NOFOLLOW` を aarch64 の値に。E0080）と型のずらし（`mknodat` の期待型の `dev_t` を `c_uint` に。E0308）でビルドが落ちることを確認した（ずらした変更はコミットしていない）。

なお rustdoc は dev-dependencies を解決しないため、`#[cfg(test)]` の外のドキュメントコメントから `libc::…` へ intra-doc リンクを張らない（バッククォートのみ。#1300）。

crates/guest-init（#2076）は `src/sys.rs` の試験専用モジュール `libc_abi` で照合する（`libc` は `cfg(target_os = "linux")` の dev-dependencies。`Cargo.lock` は guest-init の `dependencies` に `libc` が 1 行増えるだけで `[[package]]` は増えない。製品の静的バイナリの依存は不変）。照合したのは定数 6 件（`MS_RDONLY`・`MS_NOSUID`・`MS_NODEV`・`MS_NOEXEC`・`O_NOCTTY`・`ENOSYS`）、`cstring` 内のリテラル EINVAL（22）の値の固定 1 件、`mount` の型（自前と `libc` を同じ関数ポインタ型へ代入）1 件。libc 0.2.189 では値も宣言も x86_64・aarch64 の gnu と musl で同一なので `target_env` では分けず、`SUPPORTED` と同じ LP64（x86_64・aarch64）に限る。`O_NOCTTY` の値も x86_64・aarch64 の cfg に閉じる（対象外 arch は 0。#3202）。musl は aarch64 のみ `cross-target-check` で評価され（x86_64 musl は CI に無いが値は同一）、対象外は `SUPPORTED`・`PSEUDO_STRICT`・`DEVTMPFS_FLAGS`・`virtiofs_flags`（方針値。組み合わせは固定値テストが見る）・安全なラッパー群。値のずらし（`MS_NODEV` を 5 に。x86_64 gnu と aarch64 musl で E0080）と型のずらし（期待型を `c_uint` に。E0308）で評価が失敗することを確認した（ずらした変更はコミットしていない）。

Issue #2268 で fd 起点の mount 先の固定のため `openat`・`mkdirat` と定数 `O_PATH`・`O_DIRECTORY`・`O_NOFOLLOW`・`O_CLOEXEC`・`AT_FDCWD`・`EINVAL`（名前つき定数化）を足し、同じ `libc_abi` で照合した（定数は `libc` と const 評価、`openat`〔可変長〕・`mkdirat` は自前と `libc` を同じ関数ポインタ型へ代入）。`O_DIRECTORY`・`O_NOFOLLOW` は x86_64 と aarch64 で値が違うため cfg で分け、固定値テストもアーキごとに持つ。

Issue #2269 で子の回収のため `waitpid` と定数 `WNOHANG`・`ECHILD`・`EINTR` を足し、試験専用（`cfg(test)`）の `prctl` と `PR_SET_CHILD_SUBREAPER`・`PR_GET_CHILD_SUBREAPER` とあわせて同じ `libc_abi` で照合した（定数 5 件は `libc` と const 評価、`waitpid`・`prctl`〔可変長〕は自前と `libc` を同じ関数ポインタ型へ代入。計 2 関数）。`waitpid` のラッパー `wait_any_child` は pid を -1 固定・flags を 0 か `WNOHANG` に限る。

## 一次情報との照合（`libc` に無い宣言。#4784）

`libc` に対応物が無く上の機械照合に載らない宣言のうち、aarch64 の KVM と macOS の拡張 ACL を、ヘッダの一次情報と照合した記録（2026-12-02）。
照合は手元の clang で `_Static_assert` を並べた C ファイルを型検査して行い、ファイルとヘッダはリポに入れていない。
Rust 側の期待値は各宣言の値と定義の横の const assert の値を写した。
期待値を 1 つずらすと型検査が失敗することも確かめた。

### aarch64 の KVM（crates/microvm。MVM-1・MVM-4）

- 出典: torvalds/linux.git のタグ `v6.12`（commit `adc218676eef25575469234709c2d87185ca223a`）の
  `arch/arm64/include/uapi/asm/kvm.h`・`include/uapi/linux/kvm.h`・`arch/arm64/include/uapi/asm/ptrace.h`。
  stable の `v6.12` も同じ内容だった
- 方法: uapi の木を組み、Apple clang 21.0.0 の `--target=aarch64-linux-gnu -nostdinc -fsyntax-only` で型検査した。
  arm64 の `asm/types.h`・`asm/ioctl.h` は Kbuild の generic-y のため `asm-generic` を include するだけの写しを置き、
  headers_install が除く `linux/compiler.h`・`linux/compiler_types.h` は空にし、`__user` は空に定義した
- 結果: 127 件すべて一致。不一致・未確認は無い

| 出典 | 照合した宣言 | 件数 |
| ---- | ------------ | ---- |
| `asm/kvm.h` | `kvm_vcpu_init`（サイズ 32・アライン 4、`target`・`features` のオフセットと大きさ） | 6 |
| `asm/kvm.h` | `KVM_ARM_VCPU_POWER_OFF`・`KVM_ARM_VCPU_PSCI_0_2`、`KVM_VGIC_V3_ADDR_TYPE_DIST`・`_REDIST`、`KVM_DEV_ARM_VGIC_GRP_ADDR`・`_GRP_DIST_REGS`・`_GRP_CTRL`・`KVM_DEV_ARM_VGIC_CTRL_INIT` | 8 |
| `asm/kvm.h` | `KVM_REG_ARM_CORE`、`KVM_REG_ARM_CORE_REG` の `regs[0]`・`regs[30]`・`pc`・`pstate`（0・60・64・66）、`ARM64_REG_PC`・`ARM64_REG_PSTATE` の id | 7 |
| `asm/kvm.h` | `KVM_REG_ARM64_SYSREG`、op0・op1・CRn・CRm・op2 の shift と mask、`ARM64_SYS_REG(3,0,0,0,5)`（`MPIDR_EL1`） | 12 |
| `asm/kvm.h` | `KVM_ARM_IRQ_TYPE_SHIFT`・`KVM_ARM_IRQ_TYPE_SPI`・`KVM_ARM_IRQ_NUM_SHIFT`・`KVM_ARM_IRQ_NUM_MASK`、`arm64_spi_irq_field(33)` | 5 |
| `linux/kvm.h` | ioctl 番号 18（`KVM_GET_API_VERSION`・`KVM_CREATE_VM`・`KVM_CHECK_EXTENSION`・`KVM_GET_VCPU_MMAP_SIZE`・`KVM_CREATE_VCPU`・`KVM_RUN`・`KVM_SET_USER_MEMORY_REGION`・`KVM_GET_DIRTY_LOG`・`KVM_ARM_VCPU_INIT`・`KVM_ARM_PREFERRED_TARGET`・`KVM_CREATE_DEVICE`・`KVM_SET_DEVICE_ATTR`・`KVM_GET_DEVICE_ATTR`・`KVM_GET_ONE_REG`・`KVM_SET_ONE_REG`・`KVM_IRQ_LINE`・`KVM_IRQFD`・`KVM_IOEVENTFD`）と `KVM_API_VERSION` | 19 |
| `linux/kvm.h` | `KVM_CAP_*` 8（`IRQCHIP`・`NR_MEMSLOTS`・`IRQFD`・`IOEVENTFD`・`READONLY_MEM`・`DEVICE_CTRL`・`ARM_PSCI_0_2`・`ARM_VM_IPA_SIZE`）、`KVM_MEM_*` 2、`KVM_IRQFD_FLAG_DEASSIGN`、`KVM_IOEVENTFD_FLAG_*` 3、`KVM_DEV_TYPE_ARM_VGIC_V3`、`KVM_REG_ARM64`・`KVM_REG_SIZE_U64`・`KVM_REG_SIZE_MASK` | 18 |
| `linux/kvm.h` | 構造体 `kvm_create_device`・`kvm_device_attr`・`kvm_one_reg`・`kvm_userspace_memory_region`・`kvm_dirty_log`・`kvm_irq_level`・`kvm_irqfd`・`kvm_ioeventfd` のサイズ・アライン・Rust が使うフィールドのオフセット | 31 |
| `linux/kvm.h` | `kvm_run` の `immediate_exit`（1）・`exit_reason`（8）・union（32）・`system_event` の `type`・`ndata`・`data`（32・36・40、要素 16）・全体（2352） | 8 |
| `linux/kvm.h` | `KVM_EXIT_*` 7（`IO`・`HLT`・`MMIO`・`SHUTDOWN`・`FAIL_ENTRY`・`INTERNAL_ERROR`・`SYSTEM_EVENT`）、`KVM_EXIT_IO_IN`、`KVM_SYSTEM_EVENT_*` 5 | 13 |

x86_64 だけの宣言（`kvm_regs`・`kvm_sregs`・`kvm_cpuid2` ほか）は本節の対象外で、従来どおり linux-libc-dev 7.0.0 の x86 側のヘッダで確かめたままである。

### macOS の拡張 ACL（crates/core・crates/cri・crates/cli。MAC-1・PLUG-11・OCI-7）

- 出典: Xcode 27.1（27A9275）の MacOSX SDK 27.0（build 26A425）の `usr/include/sys/acl.h`（sha256 の先頭 `9511f84f0abe1e10`。ホストは macOS 26.6.2）
- 方法: SDK を `-isysroot` に渡し、`-arch arm64` と `-arch x86_64` の両方で `-fsyntax-only -Werror -Wincompatible-function-pointer-types` の型検査をした。
  定数は値、関数は Rust の型を写した関数ポインタ型への代入で照合した
- `acl_type_t`・`acl_tag_t` は負の値の無い enum のため、基底型は `unsigned int`（4 バイト）である。
  `(acl_type_t)-1 > 0` で確かめた。`acl_entry_id_t` は `int`、`acl_permset_mask_t` は `u_int64_t`
- 結果: 28 件すべて一致。不一致・未確認は無い。
  cli の 2 件は符号の綴りだけが違い（`c_int` と `unsigned int`）、大きさが同じ 32 bit の整数で ABI は同じ

| crate・場所 | 宣言 | 結果 |
| ----------- | ---- | ---- |
| core `sys/macos.rs` 最上位 | `acl_get_link_np(*const c_char, u32) -> *mut c_void`・`acl_get_entry(*mut c_void, c_int, *mut *mut c_void) -> c_int`・`acl_free(*mut c_void) -> c_int` | 一致 |
| core `sys/macos.rs` 最上位 | `ACL_TYPE_EXTENDED: u32 = 0x100`・`ACL_FIRST_ENTRY: c_int = 0` | 一致 |
| core `plugin_fs` | `acl_get_fd_np(c_int, u32) -> *mut c_void`・`acl_get_entry`・`acl_free`（型は最上位と同じ） | 一致 |
| core `plugin_fs` | `ACL_TYPE_EXTENDED: u32 = 0x100`・`ACL_FIRST_ENTRY: c_int = 0` | 一致 |
| cri `sys.rs` | `acl_get_link_np(*const c_char, u32)`・`acl_get_entry(*mut c_void, i32, *mut *mut c_void) -> i32`・`acl_free(*mut c_void) -> i32`、試験専用の `acl_from_text(*const c_char) -> *mut c_void`・`acl_set_file(*const c_char, u32, *mut c_void) -> i32` | 一致 |
| cri `sys.rs` | `ACL_TYPE_EXTENDED: u32 = 0x100`・`ACL_FIRST_ENTRY: i32 = 0` | 一致 |
| cli `sys/op_log_macos.rs` | `acl_get_entry`・`acl_get_permset_mask_np(*mut c_void, *mut u64) -> c_int`・`acl_free` | 一致 |
| cli `sys/op_log_macos.rs` | `acl_get_fd_np(c_int, c_int)`・`acl_get_tag_type(*mut c_void, *mut c_int) -> c_int` | 一致（`acl_type_t`・`acl_tag_t` を `c_int` で書く。ABI は同じ） |
| cli `sys/op_log_macos.rs` | `ACL_TYPE_EXTENDED = 0x100`・`ACL_FIRST_ENTRY = 0`・`ACL_NEXT_ENTRY = -1`・`ACL_EXTENDED_ALLOW = 1`・`ACL_MAX_ENTRIES = 128`・`ACL_DIR_MODIFY_MASK`（`ACL_WRITE_DATA`・`ACL_DELETE`・`ACL_APPEND_DATA`・`ACL_DELETE_CHILD`・`ACL_WRITE_SECURITY`・`ACL_CHANGE_OWNER` の和） | 一致 |

件数は core 10（関数 6・定数 4）、cri 7（関数 5・定数 2）、cli 11（関数 5・定数 6）。
SDK の版が上がって値や型が変わったときは、本節の方法で照合し直して記録を直す。
