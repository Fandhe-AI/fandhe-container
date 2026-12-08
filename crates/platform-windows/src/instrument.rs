//! platform-windows の操作の計装連携点（REPAIR-4・TASK-67.2・WIN-2）。
//!
//! 計装する操作は `WinOpKind` の 8 種（`.wslconfig` の読み込み・virtiofs の opt-in 書き込み・共有マウントの
//! 準備・解除・ゲストへの中継・WSL2 の検出・ゲストの版の照合・共有の所有者ロックの取得）。各操作の `*_with_recorder` 版が、結果（成功 / 失敗）と所要時間を記録先へ渡す境界になる。
//! 集計と構造化ログは core の `OpRecorder` が担うが、本 crate は core に依存しないため、本 crate の型だけで
//! 完結するトレイトを定義する（`fandhe-container-net`・`fandhe-container-io` の `instrument` と同形）。
//!
//! 接続: core の記録器へは、`docs/architecture.md` の「計装アダプタの配置」に従い、本番でこれらの操作を呼び
//! `OpRecorder` を持つ crate が接続する（本 crate はアダプタを提供せず、現状は未接続）。接続時は
//! `sample.kind().as_str()` を `OpName::new` へ、`sample.outcome()` / `sample.latency()` を `OpRecorder::record` へ写す。
//! 機能上の依存辺が入る issue で一緒に置き、計装だけのために辺は足さない。
//! 記録先は起動役 `fandhe-container-plugin-windows` の `StderrJsonRecorder`（stderr の JSON 行）。
//! 起動役からの呼び出しの結線は #4679 で行う（REPAIR-3）。
//!
//! 未実装範囲（REPAIR-3）:
//! - `.wslconfig` の 2 操作（`wslconfig::load_with_recorder`・`wslconfig::enable_virtiofs_at_with_recorder`）と
//!   `wsl2::release_container_mounts_with_recorder` には、本番の呼び出し元がまだ無い
//! - 9P フォールバック警告（[`WinWarning`]）の構造化ログ行（`level: warn`）への書き出しは呼び出し元の担当。
//!   本 crate は JSON を組まず、[`WinOpRecorder::record_win_warning`] でデータとして渡すだけ。TASK-67.5・WIN-2
//!
//! 機微情報の扱いは [`WinOpSample`] の doc（種別・結果・レイテンシのみを持つ）。

use std::time::{Duration, Instant};

/// 計装対象の操作の種別（REPAIR-4）。
///
/// [`WinOpKind::as_str`] は core の `OpName` 規則（`[A-Za-z0-9._-]`・64 バイト以下）に収まる固定文字列を
/// 返す契約を持つ。本 crate は core の定数を import できないため規則を重複して持ち、テストで固定する。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WinOpKind {
    /// `.wslconfig` の読み込み 1 回（検証・読み込み・解析。ファイルなしは成功）。
    WslconfigLoad,
    /// `virtiofs=true` の opt-in 1 回（読み込みから作成・置換・親ディレクトリ同期まで。書き込み不要の
    /// `AlreadyEnabled` も成功として 1 件）。内側の読み込みは別サンプルとして記録しない。
    WslconfigEnableVirtiofs,
    /// 共有マウントの準備 1 回（事前判定・マウント・fstype 確認。virtiofs または 9P フォールバック。TASK-67.4・67.5）。
    Wsl2MountShared,
    /// 共有マウントの解除 1 回（停止時の解除・起動ステップ失敗時のロールバック。1 件でも解除できな
    /// ければ失敗。TASK-67.4）。
    Wsl2UnmountShared,
    /// ゲスト内 CLI への中継 1 回（引数の検証から `wsl.exe` の終了まで。ゲストの終了コードは問わない。WIN-1）。
    Wsl2GuestRelay,
    /// WSL2 の検出 1 回（`wsl.exe --version` と `-l -v`。distro の適否の判定は含まない。WIN-1）。
    Wsl2Detect,
    /// ゲスト内 CLI の版の照合 1 回（問い合わせから判定まで。不一致・形の崩れ・不明・期限切れは失敗。WIN-1）。
    Wsl2VersionCheck,
    /// 共有の所有者ロックの取得 1 回（置き場の準備から取得まで。期限切れ・準備の失敗は失敗。保持時間は
    /// 含まない。WIN-1・REPAIR-5）。
    Wsl2OwnerLock,
}

impl WinOpKind {
    /// core の `OpName` へ渡す安定した操作名。
    pub fn as_str(self) -> &'static str {
        match self {
            WinOpKind::WslconfigLoad => "wslconfig.load",
            WinOpKind::WslconfigEnableVirtiofs => "wslconfig.enable_virtiofs",
            WinOpKind::Wsl2MountShared => "wsl2.mount_shared",
            WinOpKind::Wsl2UnmountShared => "wsl2.unmount_shared",
            WinOpKind::Wsl2GuestRelay => "wsl2.guest_relay",
            WinOpKind::Wsl2Detect => "wsl2.detect",
            WinOpKind::Wsl2VersionCheck => "wsl2.version_check",
            WinOpKind::Wsl2OwnerLock => "wsl2.owner_lock",
        }
    }
}

/// 操作の結果区分（真偽値ではなく将来拡張できる型。REPAIR-4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WinOpOutcome {
    /// 成功。
    Success,
    /// 失敗（エラー・早期 return・panic を含む）。
    Failure,
}

impl WinOpOutcome {
    /// `Result` から結果区分を導く（中身は参照しない）。
    pub fn from_result<T, E>(result: &Result<T, E>) -> Self {
        match result {
            Ok(_) => WinOpOutcome::Success,
            Err(_) => WinOpOutcome::Failure,
        }
    }
}

/// 1 回の操作の計測結果（固定サイズの値型。ヒープ確保なし）。
///
/// 種別・結果・レイテンシのみを持ち、設定内容・ユーザーのパス・エラー文言は持たせない
/// （`.claude/rules/security.md`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct WinOpSample {
    kind: WinOpKind,
    outcome: WinOpOutcome,
    latency: Duration,
}

impl WinOpSample {
    /// サンプルを作る。
    pub fn new(kind: WinOpKind, outcome: WinOpOutcome, latency: Duration) -> Self {
        Self {
            kind,
            outcome,
            latency,
        }
    }

    /// 操作の種別。
    pub fn kind(&self) -> WinOpKind {
        self.kind
    }

    /// 操作の結果区分。
    pub fn outcome(&self) -> WinOpOutcome {
        self.outcome
    }

    /// 操作に要した時間。
    pub fn latency(&self) -> Duration {
        self.latency
    }
}

/// 警告の機械可読な分類（ERR-1。`WinErrorCode` と同じく大文字スネークの固定文字列）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WinWarningCode {
    /// `.wslconfig` で virtiofs が有効でなく、共有が 9P にフォールバックした（WIN-2）。
    VirtiofsNotEnabled,
    /// `.wslconfig` では有効だが稼働中の VM・カーネルに反映されず、共有が 9P にフォールバックした（WIN-2）。
    VirtiofsNotApplied,
}

impl WinWarningCode {
    /// 機械可読な `code` 文字列を返す。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VirtiofsNotEnabled => "VIRTIOFS_NOT_ENABLED",
            Self::VirtiofsNotApplied => "VIRTIOFS_NOT_APPLIED",
        }
    }
}

/// 起動を止めない警告 1 件（`code` と英語の固定 `message`。ERR-1・REPAIR-4）。
///
/// `message` は `'static` な固定文言で、ホストパス・ユーザー名・`.wslconfig` の内容・`wsl.exe` の生出力を
/// 含まない。ヒープ確保なしの値型。構造化ログ行（`level: warn`）への書き出しは上位 crate
/// （起動役 `fandhe-container-plugin-windows`）の記録先が担う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinWarning {
    code: WinWarningCode,
    message: &'static str,
}

impl WinWarning {
    /// 分類から固定文言つきの警告を作る。
    pub fn new(code: WinWarningCode) -> Self {
        let message = match code {
            WinWarningCode::VirtiofsNotEnabled => {
                "virtiofs is not enabled; falling back to 9P (slower). Set 'virtiofs=true' under [wsl2] in .wslconfig and run 'wsl --shutdown' to enable it"
            }
            WinWarningCode::VirtiofsNotApplied => {
                "virtiofs is enabled in .wslconfig but the shared mount is backed by 9P; falling back to 9P (slower). The setting may not be applied to the running VM or the WSL kernel may not support virtiofs; run 'wsl --shutdown' and retry"
            }
        };
        Self { code, message }
    }

    /// 機械可読な分類。
    pub fn code(&self) -> WinWarningCode {
        self.code
    }

    /// 英語の固定メッセージ。
    pub fn message(&self) -> &'static str {
        self.message
    }
}

/// 計測結果を受け取る記録先（REPAIR-4）。
///
/// 契約: 設定ファイル操作の経路から呼ばれるため、有界時間で戻ること（I/O・相手応答待ち・無期限のロック待ちを
/// しない。REPAIR-5）。panic しないこと。戻り値を `()` にしているのは、計測の失敗で本来の操作結果を変えない
/// ため。`dyn WinOpRecorder` として `Arc` 共有できる。
pub trait WinOpRecorder: Send + Sync {
    /// 1 件の計測結果を記録する。
    fn record_win_op(&self, sample: &WinOpSample);

    /// 起動を止めない警告（9P フォールバック等。TASK-67.5・WIN-2）を 1 件記録する。契約は
    /// [`record_win_op`](Self::record_win_op) と同じ。
    ///
    /// 既定実装を持たない必須メソッドにしている。既定で何もしないと、既存の記録先が警告を黙って捨てて
    /// 降格に気付けなくなる（WIN-2「暗黙に降格しない」違反）ため、実装側にコンパイル時に対応を強制する。
    /// 警告を扱わない場合も、空実装を明示的に書かせる。
    fn record_win_warning(&self, warning: &WinWarning);
}

/// 計測しない場合に明示的に渡す既定実装。
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopWinOpRecorder;

impl WinOpRecorder for NoopWinOpRecorder {
    fn record_win_op(&self, _sample: &WinOpSample) {}

    fn record_win_warning(&self, _warning: &WinWarning) {}
}

/// 計測中の操作を表すガード。
///
/// [`finish_with`](Self::finish_with) で結果を確定する。未確定のまま Drop された場合（早期 return・`?`・
/// panic の巻き戻し）は `Failure` として記録する（fail-closed）。
#[must_use = "drop without finishing records a failure"]
pub struct WinOpTimer<'a> {
    recorder: &'a dyn WinOpRecorder,
    kind: WinOpKind,
    started: Instant,
    done: bool,
}

impl<'a> WinOpTimer<'a> {
    /// 計測を開始する。
    pub fn start(recorder: &'a dyn WinOpRecorder, kind: WinOpKind) -> Self {
        Self {
            recorder,
            kind,
            started: Instant::now(),
            done: false,
        }
    }

    fn emit(&mut self, outcome: WinOpOutcome) {
        if self.done {
            return;
        }
        self.done = true;
        let sample = WinOpSample::new(self.kind, outcome, self.started.elapsed());
        self.recorder.record_win_op(&sample);
    }

    /// `Result` に応じて確定する。
    pub fn finish_with<T, E>(mut self, result: &Result<T, E>) {
        self.emit(WinOpOutcome::from_result(result));
    }
}

impl Drop for WinOpTimer<'_> {
    fn drop(&mut self) {
        self.emit(WinOpOutcome::Failure);
    }
}

/// クロージャを計測して結果をそのまま返すヘルパー（panic 時もガードが Failure を記録する）。
pub fn record_win_op<T, E>(
    recorder: &dyn WinOpRecorder,
    kind: WinOpKind,
    f: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let timer = WinOpTimer::start(recorder, kind);
    let result = f();
    timer.finish_with(&result);
    result
}

#[cfg(test)]
pub(crate) mod testing {
    //! 記録内容を照合するための試験用記録先。

    use super::*;
    use std::sync::Mutex;

    /// 受け取ったサンプルを順に保持する。
    #[derive(Default)]
    pub(crate) struct Collect(Mutex<Vec<WinOpSample>>, Mutex<Vec<WinWarning>>);

    impl WinOpRecorder for Collect {
        fn record_win_op(&self, s: &WinOpSample) {
            if let Ok(mut v) = self.0.lock() {
                v.push(*s);
            }
        }

        fn record_win_warning(&self, w: &WinWarning) {
            if let Ok(mut v) = self.1.lock() {
                v.push(*w);
            }
        }
    }

    impl Collect {
        /// これまでに記録されたサンプル。
        pub(crate) fn items(&self) -> Vec<WinOpSample> {
            self.0.lock().map(|v| v.clone()).unwrap_or_default()
        }

        /// これまでに記録された警告の code 列。
        pub(crate) fn warning_codes(&self) -> Vec<WinWarningCode> {
            self.1
                .lock()
                .map(|v| v.iter().map(WinWarning::code).collect())
                .unwrap_or_default()
        }

        /// (種別, 結果) の列。
        pub(crate) fn kinds(&self) -> Vec<(WinOpKind, WinOpOutcome)> {
            self.items()
                .iter()
                .map(|s| (s.kind(), s.outcome()))
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Collect;
    use super::*;
    use std::sync::Arc;

    const ALL_KINDS: [WinOpKind; 8] = [
        WinOpKind::WslconfigLoad,
        WinOpKind::WslconfigEnableVirtiofs,
        WinOpKind::Wsl2MountShared,
        WinOpKind::Wsl2UnmountShared,
        WinOpKind::Wsl2GuestRelay,
        WinOpKind::Wsl2Detect,
        WinOpKind::Wsl2VersionCheck,
        WinOpKind::Wsl2OwnerLock,
    ];

    /// REPAIR-4: 操作名は安定した固定文字列。
    #[test]
    fn repair4_win_op_kind_as_str_is_stable() {
        assert_eq!(WinOpKind::WslconfigLoad.as_str(), "wslconfig.load");
        assert_eq!(
            WinOpKind::WslconfigEnableVirtiofs.as_str(),
            "wslconfig.enable_virtiofs"
        );
        assert_eq!(WinOpKind::Wsl2MountShared.as_str(), "wsl2.mount_shared");
        assert_eq!(WinOpKind::Wsl2UnmountShared.as_str(), "wsl2.unmount_shared");
        assert_eq!(WinOpKind::Wsl2GuestRelay.as_str(), "wsl2.guest_relay");
        assert_eq!(WinOpKind::Wsl2Detect.as_str(), "wsl2.detect");
        assert_eq!(WinOpKind::Wsl2VersionCheck.as_str(), "wsl2.version_check");
        assert_eq!(WinOpKind::Wsl2OwnerLock.as_str(), "wsl2.owner_lock");
    }

    /// REPAIR-4: 操作名は core の `OpName::new` と同じ規則に収まる（本 crate は core に依存できないため
    /// 重複して固定する）。
    #[test]
    fn repair4_win_op_kind_names_fit_core_op_name_contract() {
        for kind in ALL_KINDS {
            let s = kind.as_str();
            assert!(!s.is_empty() && s.len() <= 64, "{s}");
            assert!(
                s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
                "{s}"
            );
        }
    }

    /// REPAIR-4: 成功・失敗がそれぞれ 1 件ずつ、結果を変えずに記録される。
    #[test]
    fn repair4_record_win_op_counts_success_and_failure() {
        let c = Collect::default();
        let ok: Result<u32, ()> = record_win_op(&c, WinOpKind::WslconfigLoad, || Ok(7));
        assert_eq!(ok, Ok(7));
        let err: Result<u32, &str> =
            record_win_op(&c, WinOpKind::WslconfigEnableVirtiofs, || Err("x"));
        assert_eq!(err, Err("x"));
        assert_eq!(
            c.kinds(),
            vec![
                (WinOpKind::WslconfigLoad, WinOpOutcome::Success),
                (WinOpKind::WslconfigEnableVirtiofs, WinOpOutcome::Failure),
            ]
        );
    }

    /// REPAIR-4: レイテンシは操作に要した実時間を含む。
    #[test]
    fn repair4_record_win_op_measures_latency() {
        let c = Collect::default();
        let _: Result<(), ()> = record_win_op(&c, WinOpKind::WslconfigLoad, || {
            std::thread::sleep(Duration::from_millis(20));
            Ok(())
        });
        let items = c.items();
        assert_eq!(items.len(), 1);
        let latency = items.first().map(WinOpSample::latency).expect("one sample");
        assert!(latency >= Duration::from_millis(20));
        assert!(latency < Duration::from_secs(5));
    }

    /// REPAIR-4: 未確定のまま Drop されたガードは Failure を 1 件記録する（fail-closed）。
    #[test]
    fn repair4_win_op_timer_drop_records_failure() {
        let c = Collect::default();
        {
            let _t = WinOpTimer::start(&c, WinOpKind::WslconfigLoad);
        }
        assert_eq!(
            c.kinds(),
            vec![(WinOpKind::WslconfigLoad, WinOpOutcome::Failure)]
        );
    }

    /// REPAIR-4: panic で巻き戻っても Failure が 1 件だけ記録される。
    #[test]
    fn repair4_record_win_op_records_failure_on_panic() {
        let c = Collect::default();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _: Result<(), ()> =
                record_win_op(&c, WinOpKind::WslconfigEnableVirtiofs, || panic!("boom"));
        }));
        assert!(r.is_err());
        assert_eq!(
            c.kinds(),
            vec![(WinOpKind::WslconfigEnableVirtiofs, WinOpOutcome::Failure)]
        );
    }

    /// REPAIR-4: 記録先は `Arc<dyn WinOpRecorder>` として共有でき、Send + Sync。
    #[test]
    fn repair4_win_op_recorder_is_object_safe_and_send_sync() {
        fn assert_send_sync<T: Send + Sync + ?Sized>() {}
        assert_send_sync::<NoopWinOpRecorder>();
        assert_send_sync::<dyn WinOpRecorder>();
        let r: Arc<dyn WinOpRecorder> = Arc::new(NoopWinOpRecorder);
        let sample = WinOpSample::new(
            WinOpKind::WslconfigLoad,
            WinOpOutcome::Success,
            Duration::from_millis(3),
        );
        r.record_win_op(&sample);
        assert_eq!(sample.kind(), WinOpKind::WslconfigLoad);
        assert_eq!(sample.outcome(), WinOpOutcome::Success);
        assert_eq!(sample.latency(), Duration::from_millis(3));
    }

    /// WIN-2・ERR-1: 警告 code 文字列は固定で、message はパス区切りを含まない英語の固定文言。
    #[test]
    fn win2_warning_code_strings_and_messages_are_fixed() {
        assert_eq!(
            WinWarningCode::VirtiofsNotEnabled.as_str(),
            "VIRTIOFS_NOT_ENABLED"
        );
        assert_eq!(
            WinWarningCode::VirtiofsNotApplied.as_str(),
            "VIRTIOFS_NOT_APPLIED"
        );
        for code in [
            WinWarningCode::VirtiofsNotEnabled,
            WinWarningCode::VirtiofsNotApplied,
        ] {
            let w = WinWarning::new(code);
            assert_eq!(w.code(), code);
            assert!(w.message().contains("9P"), "{code:?}");
            assert!(!w.message().contains('/') && !w.message().contains('\\'));
            assert!(w.message().is_ascii());
        }
    }

    /// WIN-2: `NoopWinOpRecorder` は警告を捨て、`Collect` は警告を保持する（必須メソッドで暗黙に落とせない）。
    #[test]
    fn win2_record_win_warning_is_required_and_noop_discards() {
        let w = WinWarning::new(WinWarningCode::VirtiofsNotEnabled);
        NoopWinOpRecorder.record_win_warning(&w);
        let c = Collect::default();
        c.record_win_warning(&w);
        assert_eq!(c.warning_codes(), vec![WinWarningCode::VirtiofsNotEnabled]);
        assert!(c.items().is_empty());
    }
}
