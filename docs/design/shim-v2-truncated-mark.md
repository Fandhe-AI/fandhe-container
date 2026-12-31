# shim v2 の応答と macOS の中継へ message の切り詰めの印を運ばない判断（ERR-4・ERR-1・REPAIR-2・CRI-5・MAC-4）

issue #5784 の設計記録。macOS の VM 保持役の中継は末尾の節、ほかの節は shim v2 を扱う。#4767 で、切り詰めた `message` の印は CLI のエラー行と plugin-cri の gRPC 応答のメタデータまで届くようになった。shim v2 の ttrpc 応答へも運ぶかを決める。

## 判断

運ばない。応答の `Status` は `code` と `message` だけを持つ。

**shim の応答に印が無いことは「切り詰めなし」を意味しない**（切り詰めの有無は不明）。印の無いことを「切り詰めなし」と読めるのは、印を運ぶ経路（`FCSUP1 ERR`・CLI のエラー行・plugin-cri の gRPC 応答）だけである。

## 運べる欄

ttrpc の `Response` は `status`（`google.rpc.Status`）と `payload` だけを持ち、gRPC のトレーラーに当たる欄が無い。残る候補は `Status.details` だけである。

## containerd の読み方（2026-12-23 に確認）

| containerd | 読む関数 | `details` の扱い |
| ---- | ---- | ---- |
| 1.7.29 | `runtime/v2/shim.go` の `errdefs.FromGRPC` | 捨てる（コードと文言だけを読む） |
| 2.0.0・2.2.0（errdefs/pkg v0.3.0） | `core/runtime/v2/shim.go` の `errgrpc.ToNative` | 1 件ずつエラーに変えて `errors.Join` でつなぐ |

ttrpc の Go クライアント（v1.2.10 の `client.go`）は `details` を残したまま返す。

errdefs/pkg v0.3.0 の `ToNative` に、`code` 14・`message` が `launch failed` の `Status` を渡した実測。

| `details` の中身 | `Error()` の文言 |
| ---- | ---- |
| なし | `launch failed` |
| 独自の型 | `launch failed\nproto: not found` |
| `google.rpc.ErrorInfo` | `launch failed\nnon-error detail: reason:"MESSAGE_TRUNCATED" domain:"fandhe"` |
| `google.protobuf.BoolValue` | `launch failed\nnon-error detail: value:true` |
| 同じコードの `google.rpc.Status` | `launch failed\nmessage truncated` |
| errdefs の `stack+json`（型が未登録） | `launch failed\nerror of type ... with failure to unmarshal: ... not found` |

`stack+json` は型が登録されていれば文言を変えないが、containerd 2.0.0・2.2.0 は登録するパッケージ（errdefs の `pkg/stack`）を取り込んでいない。変わった文言は、`errgrpc.ToGRPC` を通すとそのまま gRPC の `message` になる。

## 採らない理由

- 2.x では、試したどの型でも `message` の見え方が変わる。`message` に印の文字を足さない #4767 の判断と合わない
- 1.7 では捨てられ、届かない
- 代案（同じコードの `Status` を `details` に 1 件載せる）は、利用者に `message truncated` の行が見えるが、`message` に文字を足すのと同じ結果になるため採らない

## 試験

`crates/cri/tests/shim_v2_create_start.rs` の `err4_5784_start_failure_does_not_carry_the_truncated_mark` が、実 UDS 越しの `Start` の失敗で、印ありと印なしの応答の生バイト列が同じ固定値（`details` なし）になることを照合する。

「印の無い応答を切り詰めなしと読む」ことの試験は、この経路には置かない。読み手は containerd で本リポに無く、印を落とす以上その読み方は誤りになるため。

## 再評価条件

- containerd が、エラー文言を変えずに `details` を渡すようになったとき
- ttrpc の `Response` に、メタデータの欄が足されたとき

## macOS の VM 保持役の中継（MAC-4）

保持役が起動役（CLI）へ返す中継の失敗（`crates/supervisor/src/vm_keeper/protocol.rs` の `encode_relay_reply`）にも、印を運ばない。応答に印が無いことは、ここでも「切り詰めなし」を意味しない。

### 運ばない理由

- 中継の本体は plugin 境界の `ControlMessage` の JSON で、復号（`crates/plugin/src/message.rs`）は知らない欄を拒否する
- `PluginError` に印の欄を足すと、欄を知らない起動役は応答を丸ごと断る。plugin が答えた `NOT_FOUND` は、実行の有無が分からない `INTERNAL`（`vm keeper relay reply is malformed`）に化ける
- 保持役は常駐するので、起動役と版が違う組は起こりうる。印を切り詰めたときだけ付けても、その応答は同じく壊れる
- 項目を足すには `PROTOCOL_VERSION` を上げる決まりで、plugin 境界の契約の破壊的変更になる

### いまは実害が無い根拠

中継に載る失敗の文言は、次の短い固定文言だけで、上限の 4096 バイトに届かない。

| 失敗の出どころ | 文言 |
| ---- | ---- |
| 保持役が plugin へ渡さずに断る | `NotRelayed::error`（一覧は `NOT_RELAYED`） |
| plugin の失敗・plugin との往復の失敗 | core の `trait_error_from_plugin` が作る `plugin backend call failed with <CODE>`。plugin の `message` は捨てる |
| 送る前の検査・セッションの異常 | core の `ContainerId::new`・`session_unusable` の固定文言 |
| 応答を符号化できない | `relay_reply_malformed` の固定文言 |

同じファイルの試験 `err4_5784_relay_failures_carry_only_short_fixed_messages` が、上の 2 行について、plugin の長い `message` が中継の応答に出ないことを照合する。

### 見直す条件

- 可変長の文言（plugin・ゲスト・外部入力に由来する文字列）をこの中継に載せるとき
- 別の用で `PROTOCOL_VERSION` を上げるとき
