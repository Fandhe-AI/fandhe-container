# shim v2 の応答へ message の切り詰めの印を運ばない判断（ERR-4・ERR-1・REPAIR-2・CRI-5）

issue #5784 のやることの 1 の設計記録。#4767 で、切り詰めた `message` の印は CLI のエラー行と plugin-cri の gRPC 応答のメタデータまで届くようになった。shim v2 の ttrpc 応答へも運ぶかを決める。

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
