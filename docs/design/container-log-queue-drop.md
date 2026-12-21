# コンテナログの列が満杯のとき（待たずに捨てる）

コンテナ出力の書き込みを出力先ごとの列と書き手スレッドへ分ける件（[#4946](https://github.com/Fandhe-AI/fandhe-container/issues/4946)）で、
列が満杯のときの動作と列の上限を決めた記録（SUP-7・CRI-2・SUP-1・SUP-2・CORE-9・REPAIR-4・REPAIR-5・TASK-164・MS-9）。

- 実装は `QueuedLogSink`・`WriterReport`・`writer_stalled`（`crates/supervisor/src/logs/queued.rs`）。捕捉の経路では主（`@container-logs`）と
  CRI ログの両方の出力先を列で包む（下の「今の形」）
- 満杯なら最大 2 秒待ってから捨てる案（PR [#4951](https://github.com/Fandhe-AI/fandhe-container/pull/4951)）は採らなかった。
  未解決の P0 1 件・P1 2 件が、どれも待つ仕組み（整理券・FIFO・期限・待ちの解除）から出ていたため

## 困りごと

- main の捕捉スレッド（`LineSplitter`）は、出力先（`@container-logs` の `RotatingFileSink` と CRI ログの `CriFileSink`）を
  `TeeLogSink` で順に、自分のスレッドで呼ぶ。CRI ログの FS が止まると、捕捉と `@container-logs` への書き込みが止まり、
  パイプが満杯になるとコンテナの `write` も止まる
- 列を挟んでも、満杯のときに待つと同じことが起きる。止まった出力先を待つ間は捕捉が止まり、もう一方の出力先にも新しい行が届かない
- 期限つきで待つ折衷（#4951）は、遅いだけの FS で失う行を減らす。しかし持続的に遅い FS では、結局捨てたうえに捕捉ともう一方の出力先も
  律速される（[#4958](https://github.com/Fandhe-AI/fandhe-container/issues/4958)）。仕組みが大きく、レビューの指摘の発生源になった

## オーナー判断（2026-12-05）

1. 出力先ごとの列が満杯なら、捕捉スレッドは待たずにその断片を捨てる
2. 捨てた行は必ず数えて知らせる
3. 列の上限は CORE-9 のメモリ目標と照らして決める
4. 待つ動作は今は入れない。必要になったら、後でコンテナごとの opt-in として別に足す

## 決めたこと

### D1. 満杯なら待たずに捨てる

- 捕捉スレッドは、出力先の列が満杯なら待たない（期限つきの待ちも置かない）。その断片を捨て、すぐ次の出力先・次の read へ進む
- 行の途中で捨てたら、その行の残りの断片も行の終端まで捨てる。CRI ログに `P` だけで終わる行を残さない（終端の書き方は PR-a）
- 捨てるのは不具合ではない（この方針どおりの動作）。捨てた行を数え漏らすのは不具合（D2）
- 列の書き手スレッドが FS の中で止まっても、捕捉・もう一方の出力先・コンテナの `write` は止まらない。代わりに、止まった出力先の行を失う

世間の既定との違い:

| 実装 | 満杯・FS の停止のとき | 一次情報 |
| ---- | ---- | ---- |
| Docker（既定 `mode=blocking`） | コンテナからログドライバーへ直接・同期で渡す。止まればコンテナも止まる | [Configure logging drivers](https://docs.docker.com/engine/logging/configure/) の「Configure the delivery mode」 |
| Docker（`mode=non-blocking`） | コンテナごとの中間バッファ（`max-buffer-size`。既定 1 MB）に積み、満杯なら新しいメッセージを積まない | 同上 |
| containerd の CRI ログ | 読んだ行を同じループで同期に書く（`redirectLogs`）。書き込みが戻らなければ読み取りも止まり、コンテナの `write` も止まる。捨てない | containerd v2.1.0 の `internal/cri/io/logger.go` |
| fandhe-container（本書） | 出力先ごとの列に積み、満杯なら待たずに捨てて数える | — |

- Docker の `mode=non-blocking` に相当する。containerd（kubelet が使う CRI ランタイムの代表）の既定とは違い、
  CRI ログの読み手（`kubectl logs` 等）からは、FS が止まった間の行が欠けて見える

### D2. 捨てた行は必ず数えて知らせる

- 出力先ごとに、捨てた行数 `WriterReport::dropped_lines` を数え、出力先で最初に捨てたときに構造化ログ `writer_stalled` を 1 行出す（REPAIR-4）。
  どちらか一方だけで済ませない
- 列つきの sink は、満杯で捨てた断片に結果版（`append_part_outcome`）で `SinkOutcome::Unaccepted(ErrorCode::ResourceExhausted)` を返す
  （列の上限に達したため。[log-sink-unaccepted](log-sink-unaccepted.md)）。`Accepted` にしない
- 従来版（`append`・`append_part`）は、満杯で捨てた断片に `Ok` を返す（オーナー判断 2026-11-25・#4951）。`Err` は恒久失敗だけで、
  `Err` を返すと呼び手（`TeeLogSink` の従来版 `append` など）がその出力先を以後呼ばなくなるため。捕捉は結果版を呼ぶので、
  捕捉の計上は結果版で行う
- `flush`（TASK-164.3）が書き出すのは受理した行だけで、捨てた行は `flush` の後も書き出されない
- 満杯以外の失敗（記録先の I/O エラー等）は `Ok` で隠さない。`Unaccepted` と固定の `Err` の使い分けは D5

`StreamSummary::discarded_lines` との整合（[log-sink-unaccepted](log-sink-unaccepted.md) のオーナー判断 2026-12-05 と同じ数え方）:

| 同じ行が | 出力先ごとの通知（`dropped_lines`・`writer_stalled`） | `TeeLogSink` の結果 | `discarded_lines` |
| ---- | ---- | ---- | ---- |
| 両方の出力先で受理された | なし | `Accepted` | 数えない |
| 片方の出力先だけで捨てられた | 捨てた出力先で数える | `Accepted`（他方に届いている） | 数えない |
| 両方の出力先で捨てられた | 両方で数える | `Unaccepted` | 行の終端で 1 行数える |

- 行の途中の断片で捨てても、`discarded_lines` はその行を終端で 1 回だけ数える。`dropped_lines` も出力先ごとに行単位で数える（断片の数ではない）
- 行頭を捨てたとき、書きかけの前の行は内容なしの終端 `PartEnd::Dropped` で閉じる。この終端は捨てたときに数えていない
  （`counted` が偽）ため、書き手の失敗で列ごと捨てても終端の書き込みが失敗しても、閉じる行を 1 回数える
  （#5128。試験 `sup7_5128_line_closed_by_dropped_head_is_counted_on_writer_failure`・`sup7_5128_line_closed_by_full_head_is_counted_on_sink_failure`）
- 片方の出力先が恒久失敗（`Err`）なら、その失敗は `TeeLogSink` の出力先の失敗通知（`tee_append` の `destination_failed`）が担う。
  残る出力先の結果がそのまま Tee の結果になる（main の `TeeLogSink::each` のまま）

### D3. 列の上限は出力先ごとに 256 KiB のまま

- 上限は #4951 の値を引き継ぐ。断片の長さ + 1 件 64 バイトの和で、出力先ごとに 256 KiB（`MAX_LINE_BYTES` × 4）
- 列の外に書き手が持つ分（書いている最中の 1 件と、ストリームごとの行の先頭断片。[#4954](https://github.com/Fandhe-AI/fandhe-container/issues/4954)）も
  最大で見積もる。割り当ての端数は含まない

| 項目 | 最大 |
| ---- | ---- |
| 列（出力先 1 つ） | 256 KiB |
| 列の外（書いている最中の 1 件 64 KiB + stdout・stderr の先頭断片 64 KiB × 2） | 192 KiB |
| 出力先 1 つ | 448 KiB |
| コンテナ 1 つ（出力先 2 つ。両方が詰まったとき） | 896 KiB（約 918 kB） |

目標との照合。基準の値は [supervisor-long-line-pss](measurements/supervisor-long-line-pss.md)（arm64 の開発機 VM の参考値）の
「長い行 × 2」の 50 本同時の 1 本あたり PSS 884 kB（CRI ログなし）と、これに CRI ログありの増分（1 本だけの `Pss_Anon` の差 1,010 − 836 = 174 kB）を
足した 1,058 kB。すべての列が同時に満杯（CRI ログの FS が止まり全コンテナが詰まる）を最悪として足す。

| 目標 | 上限 | 基準 | 列が全部満杯のとき | 結果 |
| ---- | ---- | ---- | ---- | ---- |
| SUP-2: supervisor 1 つの PSS（50 本の按分） | 2,048 kB | 884〜1,058 kB | 1,802〜1,976 kB | 収まる（余裕 72〜246 kB） |
| CORE-9・SUP-1: 50 本の集約 PSS が Docker の 80% 以下 | 320,954 kB（Docker n=50 の PSS 中央値 401,192 kB × 0.8） | 44,200〜52,900 kB | 90,100〜98,800 kB | 収まる（Docker の約 22〜25%） |

- 結論: 256 KiB × 出力先 2 つは両方の目標に収まる。CORE-9 には十分な余裕があり、SUP-2 は最も厳しい見積りで余裕が約 72 kB と薄い
- SUP-2 の単体の解釈（1 本だけの PSS）は、列と関係なく出力なしでも超える（[#5076](https://github.com/Fandhe-AI/fandhe-container/issues/5076)）
- 見直す条件: SUP-2 の実機の判定（[#485](https://github.com/Fandhe-AI/fandhe-container/issues/485)）・50 本の実測（TASK-50）で、
  上の最悪の増分（約 918 kB）を足すと目標を超えるとき、または `MAX_LINE_BYTES` を変えるとき。下げる場合の候補は出力先ごとに
  128 KiB（`MAX_LINE_BYTES` × 2。コンテナ 1 つの最大は 640 KiB・約 655 kB）

### D4. 待つ動作は入れない

- 満杯のときに待つ動作（期限つきを含む）は今は入れない。必要になったら、コンテナごとの opt-in（Docker の `mode=blocking` 相当）として
  別の判断と PR で足す。全体の既定を待つ動作に変えない
- 待たないため、持続的に遅い出力先が捕捉ともう一方の出力先を律速することは無くなる（#4958 の対象が無くなる）

### D5. 記録先の失敗は記録先の失敗状態に従う（オーナー判断 2026-12-05）

- 列つきの sink は記録先と別の失敗状態を持たない。二重に持つと、開き直しと書き手の突き合わせから数え漏れが出る（PR [#5130](https://github.com/Fandhe-AI/fandhe-container/pull/5130) のレビュー）
- 開き直しで回復しうる記録先（`owns_failure_state` が真。`CriFileSink`）の失敗中は、行ごとに `dropped_lines` へ数えて
  結果版で `Unaccepted`（記録先の失敗コード）を返す。捕捉は続け、開き直し後の最初の行頭から書き込みが戻る。
  `TeeLogSink` の副の失敗（[cri-reopen-container-log-decisions](cri-reopen-container-log-decisions.md) の D3）・
  [log-sink-unaccepted](log-sink-unaccepted.md) と同じ形
- 固定の `Err`（以後呼ばない）は、回復しない記録先（`RotatingFileSink` など）の失敗だけに使う
- 満杯と失敗で行を数える場所は 1 つにする（D2 の `dropped_lines`）。捨てた行・失敗中の行の数え漏れは従来どおり不具合
- これは数え漏れを許す変更ではなく、D3 の「未受理として返し、捕捉は続ける」と列つきの sink の契約を揃える変更

### D6. 書き終えた後の flush の失敗で失われうる行は数えない（[#4953](https://github.com/Fandhe-AI/fandhe-container/issues/4953)）

- 書き手は、追記（`append_part`）が `Ok` で済んだ行を、後に続く `flush` の失敗で失った行に数えない。
  `dropped_lines` にも別の欄にも出さない。失敗のコードは従来どおり `WriterReport::failed` と出力先の失敗の行で知らせる
- 記録先ごとの、flush の失敗で失われうる範囲（どちらも 8 KiB の `BufWriter` 越しに書く）:

  | 記録先 | flush の失敗の後のバッファ | 根拠 |
  | ---- | ---- | ---- |
  | `RotatingFileSink` | 書けなかった残りを捨てる（`fail_sink` の `into_parts`）。末尾のレコードが途中で切れることがある | `rotating.rs` の `flush`・`fail_sink` |
  | `CriFileSink` | 失敗状態へ移すと `BufWriter` の drop が残りを 1 回だけ書き直す。書けたか（全部・一部・無し）は返さない | `cri.rs` の `flush`・`enter_failed`。試験 `cri2_sup7_4953_flush_failure_rewrites_buffer_on_drop` |

- 数えない理由: 前回の flush の成功の後に書いた行の一部は、バッファが満ちた時点で記録先がもうファイルへ書いている
  （試験 `sup7_repair4_4953_full_buffer_writes_before_flush`）。flush の失敗の中でも一部が書けうる。
  記録先はどの行まで書けたかを返さないため、書き手が数えると書けていた行も失ったと報告する。上限としての「失われた可能性のある行数」も、
  その多くが書けている数を失ったように見せるため出さない
- 記録先がバッファの中のレコードの境目を持てば数えられるが、記録先の書き込みの経路を作り替える大きさに見合わない。
  必要になったら記録先が書けなかった行数を返す形で別に足す

## 今の形（#4946）

- 捕捉の経路（`start_entry`）は、主の `RotatingFileSink` と CRI ログの `CriFileSink` をそれぞれ `QueuedLogSink` で包み、
  出力先ごとに書き手スレッドを 1 本持つ。満杯なら即時に捨て、D2 のとおり数えて返す
- 捕捉時の時刻（`LinePart.at`）を記録先へ渡す。行の途中で捨てた行は終端（`PartEnd::Dropped`。CRI ログでは空の `F`）で閉じ、
  終端の来なかった行は次の行頭で閉じる
- 開き直し（`reopen`）・失敗状態（`owns_failure_state`・`failure_code`）は列を通さず記録先へ素通しする（D5）。
  書き手が記録先の失敗（追記・flush のどちらでも）を受けたら、両ストリームの書きかけの行を終端まで捨てて 1 回だけ数え、
  開き直しの後は行頭から書く
- restart は捕捉を畳んでから書き手を締め切り、launch の成否によらず受理を再開する

## 残る制約

- FS の中で止まった書き手スレッドは止められない（[#4947](https://github.com/Fandhe-AI/fandhe-container/issues/4947)）。止まっている間、その出力先の行は捨て続ける
- 遅いが進む FS でも、出力の速さが書き込みの速さを超え続ければ、列の上限を超えた分を捨てる。遅いだけの FS で失う行は、待つ案より増える
- 上の数字は arm64 の開発機 VM の参考値に基づく見積りで、SUP-2・CORE-9 の判定ではない
- 書き終えた後の flush の失敗で記録先のバッファから失われた行は、`dropped_lines` に現れない（D6）
