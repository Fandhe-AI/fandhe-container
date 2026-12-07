// ビルド識別子の埋め込みは crates/cli と同じ処理を使う（ゲストとホストで同じ値にするため。WIN-1・CLI-1）。
include!("../cli/build.rs");
