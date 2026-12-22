//! エラー表示の試験が使う悪意ある名前（SEC-1・ERR-1）。単体試験（`src/cli.rs`）と結合試験が `#[path]` で共有する。

/// 改行・ANSI エスケープ・bidi 制御・NUL 以外の制御文字の全部・4096 バイト超の名前。
pub fn evil_names() -> Vec<String> {
    let controls: String = ('\u{1}'..='\u{9f}').filter(|c| c.is_control()).collect();
    vec![
        "a\nb".to_owned(),
        "a\u{1b}[31mb".to_owned(),
        "a\u{202e}b".to_owned(),
        format!("a{controls}b"),
        "a".repeat(4097),
    ]
}
