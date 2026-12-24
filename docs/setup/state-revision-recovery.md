# `revision high-water mark is missing` の見分け方と状態ルートの作り直し

`create` が `INTERNAL`（`revision high-water mark is missing`）で失敗し続けるときの、見分け方と手で直す手順。OCI-5・PLUG-12・#5850。

`@revision` は、状態の記録に振る番号（revision）の続きを持つファイル。失われたまま番号を振り直すと、使用済みの番号を別のコンテナへ再発行しうるため、自動では直さない。**手で直してよいのは、一度もコンテナを作れていない状態ルートだけ**である。

## 起き方

core が起動する plugin の socket を `@sock/` へ移す前の版（#5851 より前）で、状態ストアを初めて開く前に、同じディレクトリに plugin の socket（`oneshot-<pid>-<連番>.sock` など）があった場合に起きる。新規のルートとみなされず `@revision` が作られない。socket が消えた後も `@lock` が残るため、新しい版に上げても直らない。

## 症状

```text
{"level":"error","event":"oci_runtime_error","op":"create","code":"INTERNAL","message":"revision high-water mark is missing"}
```

- `create` は何度実行しても同じ文言・終了コード 1 で失敗する
- `list` は空の一覧で成功する。socket が直下に残っている間は `PERMISSION_DENIED` で失敗する（socket の扱いは [plugin-socket-recovery.md](plugin-socket-recovery.md)）

## 見分け方

以下は状態ルートの所有者で実行する。`--root` を使っているなら、`system state-root` にも同じ値を付ける（`fandhe-container --root <dir> system state-root`）。

```bash
R="$(fandhe-container system state-root)"
echo "$R"
find "$R" -mindepth 1 -exec ls -ld {} +
ps -eo pid,args | grep '[f]andhe-container'
```

次の 4 つを**すべて**満たすときだけ、下の手順で直す。

1. `@revision` が無い。
2. 中にあるのが次の表の項目だけである。
3. この状態ルートで `create` が成功したことが一度も無いと言い切れる。
4. fandhe-container のプロセス（CLI・supervisor・plugin・plugin-cri）が 1 つも動いていない。

| 項目 | 由来 |
| ---- | ---- |
| `@lock` | ストアの排他用。空のファイル |
| 空の `<id>/` | 失敗した `create` が残したもの。`state.json` を含め、中に何も無いこと |
| `@container-options/` と、その下の空の `@locks/` | 失敗した `create` が残したもの。ほかに何も無いこと |
| `@revision.init-*` | 初期化の途中で残った一時ファイル |
| `oneshot-*.sock`・`resident-*.sock` と、それぞれの `.lock` | 古い版の plugin の socket |
| `@sock/` | 新しい版の plugin の socket の置き場 |

## 手で直さない場合

次のどれかに当たれば、番号の履歴が要る（または要らないと確かめられない）ため、`@revision` を作る・`@lock` を消す・ルートを移すといった操作をしない。中身をそのまま残し、`find` の出力を添えて issue で相談する。

- `<id>/state.json` がある（コンテナの記録がある）
- `@audit.log` がある（監査ログがある）
- 表に無い項目がある（`@container-logs/`・`@supervisor-logs/`・`@networks/`・`.cri/` など）
- `create` が成功したことがある、または分からない。使った後に全部のコンテナを消し、`@revision` も失われたルートは、上の表の項目だけになり、中身では見分けられない

## 直す手順

項目を選んで消すのではなく、ルートごと別名へ移す。`@lock` だけを消しても、空の `<id>/` や `@container-options/` が残っていれば新規とみなされず直らない。

1. 見分け方の 4 つを満たすことを確かめ、同じシェルで別名へ移す。

   ```bash
   mv "$R" "$R.broken"
   ```

2. 失敗していた `create` をもう一度実行する。状態ルートは 0700 で作り直される。
3. `create` が成功し、`@revision` ができたことを確かめる。

   ```bash
   ls -l "$R/@revision"
   ```

4. 移したルートの中身が表の項目だけであることをもう一度見てから消す。

   ```bash
   find "$R.broken" -mindepth 1 -exec ls -ld {} +
   rm -r "$R.broken"
   ```

手順 2 が別の理由で失敗したときは、移したルートを消さずに残す。

## 確かめた範囲

- Linux（aarch64・非 root・既定の状態ルート）のコンテナで、直下に socket を置いて症状を再現し、上の手順で `create` が成功することを確かめた。socket は手で作ったもので、古い版の plugin は動かしていない
- macOS では手順を確かめていない
