//! exec の拒否の message の段名が `IsolationStage::as_str` の snake_case であることの結合試験
//! （ERR-4・ERR-1・SUP-6・#4678）。
//!
//! 公開の入口 `exec::ExecRequest` の検証（fork の前に呼び出しプロセスで拒否する段 `validate`）が返す
//! `TraitError` の `code` と message のバイト列を具体値で照合する。旧い Debug の綴り（`exec stage Validate:`）へ
//! 戻すと落ちる。root・実コンテナ不要で、既定のテスト集合（Linux 限定。`exec` は Linux のみの公開モジュール）で動く。

#[cfg(target_os = "linux")]
mod linux {
    use fandhe_container_core::traits::ErrorCode;
    use fandhe_container_supervisor::exec::ExecRequest;

    /// ERR-4・SUP-6・#4678: 段 `validate` の拒否は `exec stage validate: <本文>` の形で返る。
    #[test]
    fn err4_sup6_4678_exec_request_rejection_names_stage_in_snake_case() {
        let relative = ExecRequest::new("bin/relative", ["x"]).unwrap_err();
        assert_eq!(relative.code(), ErrorCode::InvalidArgument);
        assert!(
            relative.message().starts_with("exec stage validate: "),
            "message: {:?}",
            relative.message()
        );
        let too_many = ExecRequest::new("/bin/true", std::iter::repeat("x")).unwrap_err();
        assert_eq!(too_many.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            too_many.message(),
            "exec stage validate: argv has too many elements"
        );
    }
}
