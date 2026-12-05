# LogSink の未受理（受理しなかったが捕捉は続ける）

`LogSink` に「この呼び出しを受理しなかったが、以後も呼んでよい」を返す結果型を足した判断の記録
（SUP-7・CRI-2・REPAIR-4・TASK-164・[#4957](https://github.com/Fandhe-AI/fandhe-container/issues/4957)）。

## 困りごと

- `LogSink::append_part`・`flush` の `Err` は、「この行を受理しなかった」と「そのストリームでは以後呼ぶな」の 2 つを兼ねる。
  捕捉の `LineSplitter`（`crates/supervisor/src/logs.rs`）は `Err` を見ると以後 sink を呼ばない
- 開き直しで復旧できる出力先（CRI ログの `CriFileSink`・#4945）や、一時的な詰まりで捨てる列つきの出力先（`QueuedLogSink`・#4951）には、
  「受理しなかったが止めるな」が要る。型にその値が無いと、受理しなかった行を `Ok` で返すことになり、
  `StreamSummary::discarded_lines` と `error_code` に載らない

## 決めたこと

- 結果の列挙型 `SinkOutcome`（`Accepted` / `Unaccepted(ErrorCode)`）を足す
- `LogSink` に既定実装つきの結果版 `append_part_outcome`・`flush_outcome` を足す。既定は `Ok` を `Accepted` に写し、`Err` はそのまま返す。
  既存の sink は変えない（従来の挙動のまま）。結果版を上書きする sink は従来版と挙動を揃え、内側の sink を包む sink は内側の結果版を呼ぶ
- `LineSplitter` は結果版を呼ぶ
  - 断片の `Unaccepted`: コードを `error_code` に入れ（最初の 1 つ）、その行に未受理の印を付け、行の終端で `discarded_lines` に数える。
    以後も sink を呼ぶ
  - flush の `Unaccepted`: コードを `error_code` に入れるだけ。受理済みの行は数え直さない（flush の `Err` と同じく遡れないため）
  - `Err`: 従来どおり。以後 sink を呼ばない
- 取消し後の flush（`LogCapture::cancel`・期限切れの `drain`）は捕捉を続けないため、`Unaccepted` を同じコードの `Err` として返す

## オーナー判断（2026-12-05）

1. `TeeLogSink` で片方の出力先だけが受理しなかった行は `discarded_lines` に数えない。`discarded_lines` は「sink へ届かなかった行数」で、
   片方に届いていれば届いている。片方の失敗は出力先ごとの失敗通知が担う。Tee が `Unaccepted` を返すのは、どの出力先も受理しなかったときに限る
2. 行の途中の断片で未受理が出たら、どの断片でも、その行を終端で 1 回だけ数える（行の数え方を変えない）

## 利用先と範囲

- 本変更の時点の main には `Unaccepted` を返す sink は無い。利用先は #4945（`TeeLogSink` が両方の出力先の未受理を返す）と
  #4951（`QueuedLogSink` が満杯の待ちで捨てた行を返す）
- 挙動は試験用の sink（未受理を返した後に受理へ戻る）で固定する: `sup7_4957_unaccepted_lines_are_counted_and_capture_continues`・
  `sup7_4957_unaccepted_fragments_count_the_line_once`・`sup7_4957_unaccepted_flush_keeps_capture_running`・
  `sup7_4957_unaccepted_then_err_counts_the_line_once`・`sup7_4957_bounded_flush_maps_unaccepted_to_err`・
  `sup7_4957_default_outcome_maps_ok_and_err`
- 本変更は型と `LineSplitter` まで。`TeeLogSink`・`QueuedLogSink` の載せ替えはそれぞれ #4945・#4951 で行う
