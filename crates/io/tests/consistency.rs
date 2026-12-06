//! バッチ write-back（[`fandhe_container_io::writeback::serve_connection`]）の整合性テストスイート入口
//! （TASK-14・IO-4・REPAIR-6）。
//!
//! IO-4（Must・確定）は、並行 write・rename・truncate を含む整合性テストスイートでデータ破損 0 件・close-to-open
//! 整合性違反 0 件を確認することを求める。REPAIR-6（Must・確定）は、その相当のテストが実際の I/O
//! 実装（[`fandhe_container_io::writeback`]）へ適用され、破損を検出できることを求める。
//! 本ファイルは兄弟モジュールと成果物パスを共有する入口の `mod` 宣言のみを持つ（並行する PR
//! 同士の衝突を最小にするため。REPAIR-1）。
//!
//! # 「グレースフルシャットダウン / close-to-open」の定義（TASK-14.3・#82 の範囲）
//!
//! ワイヤー形式・`serve_connection` の終了原因は D1・D4・D5 に従う。[`graceful_shutdown`] は、write の後に
//! `Flush` を送って残りが書き込まれ ACK された後に終わる経路（persist 対応環境では
//! FlushAck の後にクライアント切断で `Unavailable`、非対応環境では `Unimplemented`。FlushAck・syncfs の返却は
//! TASK-15.2.2）と、送った write の ACK をすべて受け取ってから切断する経路（`Unavailable`・
//! `discarded_pending_frames == 0`）をグレースフルシャットダウンと定義する（close / open の定義と詳細は
//! [`graceful_shutdown`] モジュール doc）。`serve_connection` は EOF 時点で未 ACK の保留分を破棄する（D5）ため、
//! 本スイートはこの実装を基準にする。クラッシュ耐性（fsync・電源断時の永続化。
//! IO-2・IO-3・TASK-15）は対象外。
//!
//! # 「並行 write」の定義（本ファイル・TASK-14.1）
//!
//! 単一 sink モード（v1 の `Write`）のワイヤー形式（[`fandhe_container_io::payload`]）はパスもオフセットも持たず
//! （v2 のファイル操作モードはパスを持つがオフセットは持たず、F1 の範囲外）、
//! サーバーは呼び出し側が開いた 1 つの [`std::fs::File`] へ body を到着順に追記するだけである（`writeback.rs` の
//! D1）。したがって「並行 write」は、**複数の接続（クライアント）が同時に write ストリームを流し、
//! 接続ごとに `serve_connection` がスレッド並行で書き込むこと**と定義する。同じオフセット領域への
//! 上書き競合はワイヤーで表現できないため対象外（ワイヤー形式の拡張〔IO-1 の I/O 契約の変更〕が前提。
//! 設計の入口は #1886）。
//!
//! # 「rename / truncate」の定義（TASK-14.2・#81 の範囲）
//!
//! ワイヤー形式にパスもオフセットも無い（上記 D1）ため、[`rename_truncate`] の
//! ケースは**[`fandhe_container_io::AppendFileSink`] が書き込む先のファイルに対して、呼び出し側（ホスト側）が
//! `std::fs::rename` / `File::set_len` を実行する操作**と定義する。操作は決定的な静止点でのみ行う
//! （静止点を作らない交錯は [`interleave`] が担う）。
//! セッション境界の操作（[`rename_truncate::run_session`](rename_truncate)）は `serve_connection` の join 後（内部の
//! [`fandhe_container_io::AppendFileSink`] が確実に閉じた後）、ライブセッション中の操作
//! （[`rename_truncate::LiveSession`]）は「`batch_size` の倍数件を送り、対応する ACK をすべて受け取った直後」で行う
//! （ACK はバッチ書き込みの後にしか返らず、この時点でファイル内容は確定している。D3）。`Flush`（persist
//! 非対応環境では `serve_connection` が `Unimplemented` で終了する。D4・IO-2・TASK-15.2.2）とクライアントの
//! drop はセッション終了にのみ使い、`sleep` によるタイミング同期は行わない。
//!
//! # 「書き込み・truncate と同時に読む読み手」の定義（[`concurrent_read`] の範囲）
//!
//! R を送信したレコード列の連結、スナップショットを「読み手がファイルを新しく開いて全体を
//! 読んだ結果」とする。
//!
//! - (a) 接頭辞: スナップショットは R の接頭辞である（順序入れ替え・他接続の body の混入・穴が無い）。
//!   共有ファイルでは完全なレコードに分解でき、クライアントごとの seq が 0 から連続する
//! - (b) ACK 床: 読み手が ACK 済み件数 A を先に読んでから開いた場合、
//!   先頭の A 件分は R と完全一致する（ACK はバッチ書き込み完了後に返る。永続化は主張しない。IO-2 の領分）
//! - (c) 書きかけ許容: 末尾にヘッダ未満・本体未満の書きかけが見えてよい。
//!   ACK 床より後ろは「期待値または 0x00」まで許容する（3 OS の一次資料で確認できる範囲に留める。
//!   根拠は [`concurrent_read`] モジュール doc）
//! - (d) 単調性: 書き込みのみの局面では、同じ読み手の長さと ACK 床は減らない
//! - (e) truncate: 書き込み側の静止点（`drain_acks` 後）で `set_len` する間、
//!   各スナップショットは旧内容の接頭辞で、truncate 完了後に開けば期待長になる。
//!   truncate 後に再開した書き込みは新 EOF に穴なしで着地する。
//!   静止点なしの rename / truncate・同じオフセットへの上書き競合は対象外

//! # 実行する OS の方針
//!
//! [`harness::DuplexEnd`]（`std::sync::mpsc` によるメモリ内の二方向トランスポート）を使うケースは 3 OS
//! すべてで動く（ci.md「OS 依存のファイルシステム挙動のテストは 3 OS すべてで実行する」）。
//! モジュールごとの前提:
//!
//! - [`concurrent_write`]（8 件）・[`graceful_shutdown`]（5 件。G1〜G5）: OS 差の前提は置かない
//! - [`concurrent_read`]（6 件 `io4_concurrent_read_*`・ヘルパー検証 3 件 `io4_helper_*`）: 3 OS で動く。
//!   開始同期は Barrier・ACK 進行・チャネルのみで行い（`sleep` 不使用）、
//!   待ちにはすべて期限を付ける（REPAIR-5）
//! - [`rename_truncate`]（11 件。R1〜R5・T1〜T6）: 開いているファイルへ**上書きで rename する**（置換）
//!   操作は Windows では失敗しうるため、置換のケース（R3）は移動先を閉じた状態でだけ実行し、
//!   置換後の最終内容の完全一致だけを確認する（開いたファイルを**移動元**とする rename は、Rust std の既定
//!   `share_mode` が `FILE_SHARE_DELETE` を含むため Windows でも成功する見込み。
//!   置換の原子性は OS の rename が担う性質で検証対象外）
//! - [`uds_concurrent`]（5 件。U1〜U5）: [`fandhe_container_io::UdsServer`] が Linux / macOS 限定のため Linux・macOS で補強する。
//!   Windows は `io4_uds_concurrent_bind_is_unimplemented_on_unsupported_os` の 1 件で未対応を明示する
//! - [`write_failure`]（5 件。W1〜W5）: 3 OS で動く。W3 の `/dev/full` ケースだけ Linux 限定で
//!   `cfg` によりコンパイル対象を分ける（skip ではない）
//! - [`interleave`]（8 件。I1〜I7。I7 は通常・追記の 2 テスト）: 3 OS で動く（静止点を作らない交錯。
//!   差し込めない位置と成り立つ条件の表は [`interleave`] のモジュール doc）
//! - [`uds_file_ops`]（8 件）: 本番の `UdsClientConnection` ＋ `PipelineClient` とファイル操作モードのサーバーを
//!   UDS の実経路で組む。Linux・macOS で動き、Windows は未対応を明示する 1 件。FLUSH を待つケースは永続化に
//!   未対応の環境で `Unimplemented` を assert する
//!
//! 合計は Linux 64 件・macOS 63 件・Windows 52 件。

// 残骸・PID 再利用との衝突を避ける一時ディレクトリの補助（REPAIR-12）。harness は作成前削除（A）、
// uds_concurrent は排他作成（B。UDS の短いパス）を使う。
#[cfg(unix)]
#[path = "../../net/tests/support/exclusive_dir.rs"]
mod exclusive_dir;
#[path = "../../oci/tests/support/test_root.rs"]
mod test_root;

#[path = "consistency/harness.rs"]
mod harness;

#[path = "consistency/concurrent_write.rs"]
mod concurrent_write;

#[path = "consistency/rename_truncate.rs"]
mod rename_truncate;

#[path = "consistency/graceful_shutdown.rs"]
mod graceful_shutdown;

#[path = "consistency/concurrent_read.rs"]
mod concurrent_read;

#[path = "consistency/write_failure.rs"]
mod write_failure;

#[path = "consistency/interleave.rs"]
mod interleave;

#[path = "consistency/uds_concurrent.rs"]
mod uds_concurrent;

#[path = "consistency/uds_file_ops.rs"]
mod uds_file_ops;
