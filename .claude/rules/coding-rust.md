---
paths:
  - "**/*.rs"
  - "**/Cargo.toml"
---

# Rust コーディング規約

## ツールチェーン

- `rust-toolchain.toml`（stable・rustfmt・clippy）を単一真実源とする
- `make fmt` で整形し、変更した crate の `cargo clippy -p <パッケージ名> --all-targets -- -D warnings`・`cargo test -p <パッケージ名>` を通してからコミットする（clippy 警告 0 件を維持。ワークスペース全体の検証は CI が担う。[ci](./ci.md)「ローカルゲート」）
- ビルド・テストは `docs/spec` 抜きで成立させる。コード・`build.rs`・テストから `docs/spec` 配下を参照しない

## crate 構成と境界

- workspace は `crates/<短縮名>`・crate 名前空間 `fandhe-container-*` で構成する（短縮名は [crate-naming.md](../../docs/design/crate-naming.md)〔TASK-1・REPAIR-1〕で確定済み）
- 1 回の改修が波及する crate・モジュールを最小に保つ（単一責務・疎結合。AI 自己補修の前提。REPAIR-1）
- 循環依存を作らない。複数 crate が共有する型は下位 crate へ置き、上位から下位への一方向依存を保つ
- 拡張機能は別プロセス＋UDS 境界の plugin として分離する。`ContainerRuntime`・`NetworkPlugin` の実装は plugin 側、`VolumeProvider`（データパス）はトレイト定義・実装とも core 側に置く（PLUG-1）。plugin の追加で core を変更しない（PLUG-4）
- `StateStore` はトレイト定義を core に置き、ファイルベースの既定実装も core に置く（TASK-31・OCI-5。常駐デーモンを持たない CORE-1 と整合）。別実装は plugin として差し替え可能にする（PLUG-1 の「実装は plugin 境界に出せる」）
- 中央の常駐デーモンを前提にした設計をしない（CORE-1・D-19。監視はコンテナごとの supervisor）

## 公開 API・型設計

- 戻り値は将来拡張できる構造を持つ型にする（真偽値・フラットな文字列で済ませない）
- ワイヤーフォーマット・フレームは「壊れた値を表現できない」型（固定長ヘッダの newtype・チェックサム等）で組み立て、生の `Vec<u8>` を手で組まない（REPAIR-2）
- 未実装・簡易実装の箇所は「実装済みを装わない」。ドキュメントコメントに将来仕様と対応するビヘイビア ID を明記する（REPAIR-3・[code-comment-style](./code-comment-style.md)）

## エラーハンドリング・可観測性

- ライブラリコードでは `Result` を返し、panic させない
- 外部入力（イメージ・CDI spec・TOML / compose・CRI / MCP リクエスト・plugin 入出力・カーネル応答）の経路では `unwrap` / `expect` / 添字アクセス（`[]`）を使わず、`get()`・`try_into()`・checked 演算で明示的に処理する
- 長さ・件数を上限検証してからアロケーションに使う（無制限確保による DoS を防ぐ）
- 相手の応答を待つ処理（ACK・plugin RPC・子プロセス）には必ずタイムアウトを設ける（REPAIR-5）
- エラーは非ゼロ終了コード・機械可読な `code` / `message` の構造化形式に揃える（ERR 系）。レイテンシ等は構造化ログ / メトリクスで出す（REPAIR-4）

## unsafe・FFI・syscall

- `unsafe` は原則禁止。syscall・ioctl・FFI 境界（objc2・Win32）で必要な場合のみ、`// SAFETY:` コメントで理由と維持すべき不変条件を明記する
- 事前承認の範囲（オーナー決定 2026-09-27〔[#4](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-5856057084)・[範囲限定](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-5856167174)〕）: 各 crate の `sys` モジュール（`src/sys.rs` または `src/sys/` 配下）に置いた syscall・ioctl・FFI（objc2・Win32 を含む）の薄いラッパーの新規 `unsafe` は、以下の条件をすべて満たせば個別承認なしで追加できる:
  - ラッパーは安全な API を上位へ公開し、`unsafe` を `sys` モジュールの外へ漏らさない（`unsafe fn` を `sys` の外へ公開しない）
  - 上記の `// SAFETY:` で理由と維持すべき不変条件を明記する
  - security-auditor 観点（分離・特権・メモリ安全）のレビューを通す
  - PR 本文に unsafe 箇所の一覧（ファイル・行）・security-auditor 観点のレビューの実施記録（確認した不変条件と指摘への対応）・上記承認コメントへのリンクを記載する
  - 条件不備はレビューで P0 として扱う
- `sys` モジュールの外の `unsafe`（境界処理であっても）・性能目的の `unsafe` など事前承認の範囲外のものは、従来どおり 1 件ずつユーザー承認を得る（未承認は P0）。承認の記録の置き場所（当該 `// SAFETY:` コメントに承認コメントへのリンク）は AGENTS.md「`unsafe`/FFI」の行が正本
- syscall 番号・構造体レイアウトのアーキテクチャ差（x86_64 / aarch64）は `cfg(target_arch = ...)` で扱い、定数を流用しない
- `libc` との機械照合（#1318 の判断。`libc` は dev-dependencies のみ）が入っている crate の `sys` に新しい宣言（定数・`#[repr(C)]` 構造体・`extern "C"` 関数）を足す PR では、同じ PR で照合も足す。`libc` に対応物が無い場合（カーネル ABI の構造体を直接使う箇所など）はその理由をコメントに書く。照合を導入済みの crate（各 crate の `Cargo.toml` の dev-dependencies の `libc` と `sys` の `libc_abi` で確かめられる）では本規則が効く。未導入の crate には、その crate へ照合を入れる issue（#1837 の子。例: crates/plugin-cri は #3301）が済んでから効く。適用済み crate の一覧の正は `docs/design/ffi-libc-check.md`「適用状況」
- `sys` の外に uapi 定数を足す PR でも、同じ PR で `libc` との照合を足す（#4667・2026-11-13 のオーナー判断〔#3216 の判断事項 2〕。形は crates/net の #3102）
  - 「`sys` の外」: その crate の `src/` のうち、`src/sys.rs`・`src/sys/` 配下以外のモジュール（例: crates/net の `netlink.rs`・`nftables_batch.rs`）
  - 「uapi 定数」: カーネルの uapi ヘッダ（`include/uapi/`）や C ライブラリのヘッダが定める値を写した定数（メッセージ型・属性型・フラグ・ioctl 番号・構造体の長さなど）。自前の方針値・上限（`MAX_*`・バッファ長）は含まない
  - 照合は宣言の隣の試験専用モジュール（`#[cfg(all(test, target_os = "linux"))]` など、`libc` が解決できるターゲットに限る cfg）に置く
  - `libc` に対応物が無い場合、または crate が `libc` を dev-dependencies に持たない場合は、定義の横に出典（ヘッダのパスとカーネル版。例: 「出典: `include/uapi/<ヘッダー>`。Linux <版> の uapi で値を確認。libc <版> に無い」）を書く。照合も出典も無い uapi 定数の追加は認めない

## クロスプラットフォーム（macOS・Windows・Linux の 3 OS 一級対応）

- パスは `PathBuf` / `Path::join` で組み立て、文字列連結・区切り文字のハードコードをしない
- 大文字小文字非区別・長パス（260 文字超）・Unicode 正規化の差を考慮する（IO-5）
- 内部データファイルの改行は LF 固定。OS 固有処理は `cfg(target_os = ...)` で担当 crate 内に局所化し、上位 crate へ OS 固有型を漏らさない（CLI-1）

## テスト

- 挙動は `docs/spec` のビヘイビア ID（例: `IO-2`）に対応づけてテストし、テスト名またはドキュメントコメントに ID を記す
- ユニットテストと結合テストを併置し、期待値は具体値で書く（真偽値のみの assert に頼らない）。受け入れ基準を機械照合するテストを置く（REPAIR-12）
- テストの skip・ignore・アサーション弱体化で CI を通さない。root・KVM・GPU 等の実機前提テストの扱いは [ci](./ci.md) に従う

## コメント

- [code-comment-style](./code-comment-style.md) に従う（`//!` / `///` のドキュメンテーションコメント）
