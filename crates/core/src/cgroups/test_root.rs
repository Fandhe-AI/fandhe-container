//! cgroup v2 ルートの試験用の差し替え口（CORE-3・OCI-6・REPAIR-12）。
//!
//! feature `cgroup-root-test-support` のビルドでだけ環境変数を読む。既定のビルドでは常に `None` を返し、
//! 本番は `/sys/fs/cgroup` と `/proc/self/cgroup` のまま変わらない（リリースビルドでは lib.rs の
//! `compile_error!` で feature 自体を止める）。
//!
//! - [`ROOT_ENV`]: cgroup ルートとして開く絶対パス。設定中は cgroup2 の確認（`fstatfs`）を飛ばす
//! - [`SELF_ENV`]: 自プロセスの cgroup パス（`/proc/self/cgroup` の `0::` の後ろに当たる値）
//!
//! 偽ツリーは普通のディレクトリのため、cgroupfs の書き込みの副作用（所属の移動・controller の有効化）は起きない。

/// 偽の cgroup ルートを指す環境変数。
const ROOT_ENV: &str = "FANDHE_CONTAINER_TEST_CGROUP_ROOT";
/// 偽の自プロセスの cgroup パスを指す環境変数。
const SELF_ENV: &str = "FANDHE_CONTAINER_TEST_CGROUP_SELF";

/// 偽のルートのパス。feature が無い・未設定・空なら `None`。
pub(super) fn fake_root() -> Option<std::ffi::OsString> {
    read(ROOT_ENV)
}

/// 偽の自プロセスの cgroup の行（`0::<値>\n`）。feature が無い・未設定・空なら `None`。
pub(super) fn fake_self_cgroup() -> Option<String> {
    read(SELF_ENV).map(|v| format!("0::{}\n", v.to_string_lossy()))
}

#[cfg(feature = "cgroup-root-test-support")]
fn read(name: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(name).filter(|v| !v.is_empty())
}

#[cfg(not(feature = "cgroup-root-test-support"))]
fn read(_name: &str) -> Option<std::ffi::OsString> {
    None
}
