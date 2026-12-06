//! healthcheck の timeout 上限と、healthcheck・exec の argv[0] の形の受け入れ基準照合
//! （SUP-4・SUP-6・STACK-2・#4941。判断は `docs/design/healthcheck-argv-timeout.md`）。
//!
//! 公開 API だけを外部 crate 視点で使う。root・実コンテナ不要。名前が実コンテナの `PATH` で解決されることの
//! 実機での照合は `healthcheck_exec_real`。

use std::time::Duration;

use fandhe_container_core::traits::ErrorCode;
use fandhe_container_supervisor::healthcheck::{
    HealthcheckDefinition, MAX_TIMEOUT, RawHealthcheck,
};

fn with_timeout(timeout: &str) -> RawHealthcheck {
    RawHealthcheck {
        command: vec!["pg_isready".to_string(), "-q".to_string()],
        timeout: Some(timeout.to_string()),
        ..Default::default()
    }
}

/// SUP-4・STACK-2: stack・compose が渡す timeout は定義の検証で 60 秒までに限られる（上限は probe の実行側と同じ）。
#[test]
fn sup4_stack2_4941_timeout_over_60s_is_rejected_at_parse() {
    assert_eq!(MAX_TIMEOUT, Duration::from_secs(60));
    let ok = HealthcheckDefinition::parse(&with_timeout("60s")).expect("60s is accepted");
    assert_eq!(ok.timeout(), Duration::from_secs(60));
    for over in ["60001ms", "61s", "2m", "1h"] {
        let err = HealthcheckDefinition::parse(&with_timeout(over)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{over}");
        assert_eq!(
            err.message(),
            "timeout must be greater than zero and within the upper limit",
            "{over}"
        );
    }
}

/// SUP-4・STACK-2: 名前指定の argv[0]（compose の `["CMD","curl",...]` の変換結果）は定義として受ける。
#[test]
fn sup4_stack2_4941_named_argv0_is_kept_as_written() {
    let def = HealthcheckDefinition::parse(&RawHealthcheck {
        command: vec!["true".to_string()],
        ..Default::default()
    })
    .expect("a name is accepted");
    assert_eq!(def.command(), ["true".to_string()]);
}

#[cfg(target_os = "linux")]
mod linux {
    use fandhe_container_core::traits::ErrorCode;
    use fandhe_container_supervisor::exec::ExecRequest;

    /// SUP-6・SUP-4: exec（healthcheck も同じ入口）は名前を受け、`/` を含む相対パスは固定文言で拒否する。
    #[test]
    fn sup6_sup4_4941_exec_request_accepts_names_and_rejects_slash_relative() {
        let named = ExecRequest::new("true", ["true"]).expect("a name is accepted");
        assert_eq!(named.path(), std::path::Path::new("true"));
        let abs =
            ExecRequest::new("/bin/true", ["/bin/true"]).expect("an absolute path is accepted");
        assert_eq!(abs.path(), std::path::Path::new("/bin/true"));
        for bad in ["bin/true", "./true", "../true"] {
            let err = ExecRequest::new(bad, [bad]).unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{bad}");
            assert_eq!(
                err.message(),
                "exec stage validate: the exec path must be an absolute path or a name without '/'",
                "{bad}"
            );
        }
    }
}
