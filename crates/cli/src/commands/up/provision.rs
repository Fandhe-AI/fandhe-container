//! `up` の本番 `NetworkProvisioner`: ネットワーク定義の存在確認と作成。`down` の削除も置く
//! （STACK-8・NET-6・NET-9・SEC-1・REPAIR-5・TASK-155・#4638・#5908）。
//!
//! # 役割と呼び出し元
//! stack の `up()` が、参照されるネットワークを名前の昇順に [`ProductionNetworkProvisioner::ensure`] で用意する
//! （失敗は起動ゼロ）。実装は `network ls` / `network create` と **同じ関数**（`network::run_network_with`）を同じプロセス内で
//! 呼ぶだけで、名前の検証（予約名 `none` / `host`・文字種・長さ）・権限モデルの判定・定義ストアの排他と期限（REPAIR-5）・
//! op ログは既存の経路をそのまま使う。ロジックの複製は無い。rootful だけは、`up` がコンテナを bridge へつなげない間、定義を
//! 残さないよう作る前に `UNIMPLEMENTED` で断る（REPAIR-3・#5847）。
//!
//! # 契約
//! - `external = true`: 存在の確認だけを行い、無ければ `NOT_FOUND`。作らない。
//! - `external = false`: 無ければ作る（`Created`）。あれば rootless の pasta 定義であることを確かめて `Reused`。別の定義
//!   （bridge 等）なら `FAILED_PRECONDITION`（黙って流用しない）。
//! - 確認と作成の間に別プロセスが同名を作った場合（`ALREADY_EXISTS`）は、再確認して `Reused` にする。
//! - 返すのは今回の呼び出しで行ったことだけ。エラーは固定文言と `code` だけで、ネットワーク名などの値を含めない。

use std::collections::BTreeMap;

use fandhe_container_core::traits::{ErrorCode, TraitError};
use fandhe_container_net::network_store::DEFAULT_LOCK_TIMEOUT;
use fandhe_container_stack::cli::up::{
    NetworkProvisionError, NetworkProvisioner, NetworkRequest, ProvisionOutcome, ProvisionedNetwork,
};

use super::super::CliExit;
use super::super::args::{GlobalArgs, NetworkArgs};
use super::super::create_network::{MSG_NOT_FOUND as MSG_RM_NOT_FOUND, MSG_ROOTFUL};
use super::super::install_privilege::InstallPrivilege;
use super::super::network::{
    MSG_RM_IN_USE, MSG_RM_NOT_PASTA, remove_definition, run_network_with, validate_name,
    with_op_log,
};

/// 権限モデルの解決（本番は `install_privilege::resolve_install_privilege`。試験は差し替える）。
pub(in crate::commands) type ResolvePrivilege = fn() -> Result<InstallPrivilege, TraitError>;

/// 本番の [`NetworkProvisioner`]。
pub(in crate::commands) struct ProductionNetworkProvisioner<'a> {
    global: &'a GlobalArgs,
    resolve: ResolvePrivilege,
}

impl<'a> ProductionNetworkProvisioner<'a> {
    pub(in crate::commands) fn new(global: &'a GlobalArgs, resolve: ResolvePrivilege) -> Self {
        Self { global, resolve }
    }

    /// `network ls` の出力から `(名前, モード)` の組を読む。
    fn list(&self) -> Result<Vec<(String, String)>, NetworkProvisionError> {
        let (exit, buf) = self.run_bounded(NetworkArgs::Ls, MSG_LIST)?;
        match exit {
            CliExit::Success => {}
            CliExit::Error(e) => return Err(NetworkProvisionError::new(e.code_str(), MSG_LIST)),
            _ => return Err(NetworkProvisionError::new("INTERNAL", MSG_LIST)),
        }
        let text =
            String::from_utf8(buf).map_err(|_| NetworkProvisionError::new("INTERNAL", MSG_LIST))?;
        Ok(text
            .lines()
            .skip(1)
            .filter_map(|l| {
                let mut cols = l.split('\t');
                Some((cols.next()?.to_owned(), cols.next()?.to_owned()))
            })
            .collect())
    }
}

/// ネットワーク定義ストアの 1 操作に許す時間（応答しない FS で止まらない。REPAIR-5・STACK-8）。
const NETWORK_OP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

impl ProductionNetworkProvisioner<'_> {
    /// `run_network_with` を期限つきの作業スレッドで実行し、終了と出力を返す。期限切れは `TIMEOUT`。
    /// 期限切れの作業が残る間は `bounded_io` がプロジェクトのロックを手放さない。
    fn run_bounded(
        &self,
        args: NetworkArgs,
        msg: &'static str,
    ) -> Result<(CliExit, Vec<u8>), NetworkProvisionError> {
        let global = self.global.clone();
        let resolve = self.resolve;
        super::bundle::bounded_io(NETWORK_OP_TIMEOUT, move || {
            let mut buf = Vec::new();
            let exit = run_network_with(&global, &args, &mut buf, || match resolve() {
                Ok(InstallPrivilege::Rootful) => {
                    Err(TraitError::new(ErrorCode::Unimplemented, MSG_ROOTFUL))
                }
                other => other,
            });
            Ok((exit, buf))
        })
        .map_err(|e| NetworkProvisionError::new(e.code_str(), msg))
    }

    /// `down` の後始末。`targets`（名前 → `external = true` か）を名前の昇順に消し、表の `RESULT` か失敗の `code` を返す
    /// （NET-6・#5908）。
    ///
    /// - `external`: 定義が `external = true` か、`up` が使わない bridge の定義。消さない
    /// - `in-use`: コンテナが参照している（使用中かは `network rm` が全プロジェクトの記録から判定する）。残して成功
    /// - 失敗: 参照を確かめられない・ストアの状態が合わない・期限切れなど。1 件の失敗で残りを止めない
    pub(in crate::commands) fn remove_all(
        &self,
        targets: &BTreeMap<String, bool>,
    ) -> Vec<(String, Result<&'static str, ErrorCode>)> {
        let code = |e: &NetworkProvisionError| {
            ErrorCode::from_name(e.code()).unwrap_or(ErrorCode::Internal)
        };
        let listed = if targets.values().all(|external| *external) {
            Ok(Vec::new())
        } else {
            self.list().map_err(|e| code(&e))
        };
        let remove = |name: &str, external: bool| {
            if external {
                return Ok("external");
            }
            let defs = listed.as_ref().map_err(|c| *c)?;
            if !defs.iter().any(|(n, _)| n == name) {
                return Ok("absent");
            }
            // 一覧の後に同名の bridge へ作り直されうるので、種別は一覧でなく削除の排他の中で判定させる。
            let (global, owned) = (self.global.clone(), name.to_owned());
            let exit = super::bundle::bounded_io(NETWORK_OP_TIMEOUT, move || {
                Ok(with_op_log("network_rm", |rec| {
                    match validate_name(&owned) {
                        Ok(n) => remove_definition(&global, &n, true, rec, DEFAULT_LOCK_TIMEOUT),
                        Err(e) => e,
                    }
                }))
            })
            .map_err(|e| e.code())?;
            match exit {
                CliExit::Success => Ok("removed"),
                // 同じ code に参照を確かめられない失敗も混ざるので、残して成功にするものだけを文言で見分ける。
                CliExit::Error(e) if e.message() == MSG_RM_NOT_PASTA => Ok("external"),
                CliExit::Error(e) if e.message() == MSG_RM_IN_USE => Ok("in-use"),
                CliExit::Error(e) if e.message() == MSG_RM_NOT_FOUND => Ok("absent"),
                CliExit::Error(e) => Err(e.code()),
                _ => Err(ErrorCode::Internal),
            }
        };
        targets
            .iter()
            .map(|(name, external)| (name.clone(), remove(name, *external)))
            .collect()
    }
}

const MSG_LIST: &str = "failed to list network definitions";
const MSG_CREATE: &str = "failed to create the network definition";
const MSG_NOT_FOUND: &str = "network definition was not found";
const MSG_INCOMPATIBLE: &str = "network exists with an incompatible definition";

impl NetworkProvisioner for ProductionNetworkProvisioner<'_> {
    fn ensure(
        &mut self,
        request: &NetworkRequest<'_>,
    ) -> Result<ProvisionedNetwork, NetworkProvisionError> {
        let name = request.name;
        let find = |defs: &[(String, String)]| {
            defs.iter()
                .find(|(n, _)| n == name)
                .map(|(_, mode)| mode.clone())
        };
        let check_mode = |mode: &str| -> Result<(), NetworkProvisionError> {
            if mode == "pasta" {
                Ok(())
            } else {
                Err(NetworkProvisionError::new(
                    ErrorCode::FailedPrecondition.as_str(),
                    MSG_INCOMPATIBLE,
                ))
            }
        };
        if let Some(mode) = find(&self.list()?) {
            check_mode(&mode)?;
            let outcome = if request.external {
                ProvisionOutcome::External
            } else {
                ProvisionOutcome::Reused
            };
            return Ok(ProvisionedNetwork::new(name, outcome));
        }
        if request.external {
            return Err(NetworkProvisionError::new(
                ErrorCode::NotFound.as_str(),
                MSG_NOT_FOUND,
            ));
        }
        let (created, _sink) =
            self.run_bounded(NetworkArgs::Create(name.to_owned()), MSG_CREATE)?;
        match created {
            CliExit::Success => Ok(ProvisionedNetwork::new(name, ProvisionOutcome::Created)),
            CliExit::Error(e) if e.code() == ErrorCode::AlreadyExists => {
                // 確認と作成の間に別プロセスが作った。再確認して互換なら流用する。
                let mode = find(&self.list()?).ok_or_else(|| {
                    NetworkProvisionError::new(ErrorCode::Internal.as_str(), MSG_CREATE)
                })?;
                check_mode(&mode)?;
                Ok(ProvisionedNetwork::new(name, ProvisionOutcome::Reused))
            }
            CliExit::Error(e) => Err(NetworkProvisionError::new(e.code_str(), MSG_CREATE)),
            _ => Err(NetworkProvisionError::new(
                ErrorCode::Internal.as_str(),
                MSG_CREATE,
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_container_stack::cli::up::NetworkDriver;
    use std::path::PathBuf;

    struct Scratch(PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Self {
            use std::os::unix::fs::PermissionsExt as _;
            use std::sync::atomic::{AtomicU32, Ordering};
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "fc-up-prov-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&p).expect("mkdir");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).expect("chmod");
            Self(p)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn rootless() -> Result<InstallPrivilege, TraitError> {
        Ok(InstallPrivilege::Rootless)
    }
    fn rootful() -> Result<InstallPrivilege, TraitError> {
        Ok(InstallPrivilege::Rootful)
    }

    fn global(s: &Scratch) -> GlobalArgs {
        GlobalArgs {
            root: Some(s.0.join("state")),
            ..GlobalArgs::default()
        }
    }

    fn req(name: &str, external: bool) -> NetworkRequest<'_> {
        NetworkRequest {
            name,
            driver: NetworkDriver::Bridge,
            external,
        }
    }

    /// NET-6・STACK-8・#4638: 無ければ作り（Created）、2 回目は流用（Reused）。external は作らず存在確認だけ
    /// （無ければ NOT_FOUND、あれば External）。
    #[test]
    fn net6_4638_ensure_creates_reuses_and_checks_external() {
        let s = Scratch::new("ensure");
        let g = global(&s);
        let mut p = ProductionNetworkProvisioner::new(&g, rootless);
        let e = p
            .ensure(&req("backend", true))
            .expect_err("missing external");
        assert_eq!(e.code(), "NOT_FOUND");
        let r = p.ensure(&req("backend", false)).expect("create");
        assert_eq!(
            (r.name(), r.outcome()),
            ("backend", ProvisionOutcome::Created)
        );
        let r = p.ensure(&req("backend", false)).expect("reuse");
        assert_eq!(r.outcome(), ProvisionOutcome::Reused);
        let r = p.ensure(&req("backend", true)).expect("external");
        assert_eq!(r.outcome(), ProvisionOutcome::External);
    }

    /// SEC-1・NET-6・#4638: 予約名は作れず（INVALID_ARGUMENT）、rootful は UNIMPLEMENTED で fail-closed。
    #[test]
    fn net6_4638_reserved_names_and_rootful_are_rejected() {
        let s = Scratch::new("reject");
        let g = global(&s);
        let mut p = ProductionNetworkProvisioner::new(&g, rootless);
        for reserved in ["none", "host"] {
            let e = p.ensure(&req(reserved, false)).expect_err(reserved);
            assert_eq!(e.code(), "INVALID_ARGUMENT", "{reserved}");
        }
        let s2 = Scratch::new("rootful");
        let g2 = global(&s2);
        let mut p2 = ProductionNetworkProvisioner::new(&g2, rootful);
        let e = p2.ensure(&req("backend", false)).expect_err("rootful");
        assert_eq!(e.code(), "UNIMPLEMENTED");
        assert_eq!(p2.list().expect("list"), []);
    }
}
