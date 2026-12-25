# `down` の本番配線（cli 側アダプタ）

STACK-8・SUP-9・CLI-1・ERR-1・ERR-2・REPAIR-5・#5901。実装は `crates/cli/src/commands/down.rs`、止める順と部分失敗の扱いは `crates/stack/src/cli/down.rs`。

## 使い方

```text
fandhe-container [--root <dir>] down --file <toml> [--project-name <name>]
```

- 対象は定義の全サービス。コンテナ ID の導出（`<project>.<service>`）とプロジェクト名の決め方（flag ＞ `[project].name` ＞ ディレクトリ名）は `up` と同じ関数を使う。ほかのプロジェクトのコンテナには触れない
- 成功（0）: stdout にタブ区切りの表（`SERVICE`・`CONTAINER`・`RESULT`）を止めた順に出す。`RESULT` は `stopped` か `already-stopped`
- 失敗: stdout は空で、stderr の最後の行が `down` の構造化エラー（ERR-1）
- Linux で動く。Windows はゲストの cli へ中継し（`plugin-windows` の期限表は `up` と同じ行）、macOS は `UNIMPLEMENTED`

## 1 件の停止

本番の `ServiceStopper` は、CLI 自身（`current_exe()`。`PATH` を探さない）の `stop -- <id>` を子プロセスで期限つきに呼ぶ。

| 判断 | 内容 | 理由 |
| ---- | ---- | ---- |
| `--signal`・`--timeout` を渡さない | 停止シグナルと猶予は `stop` が create の記録（`up` が写した `stop_signal`・`stop_timeout`）から決める | サービスごとの値を `down` で解釈し直さない（SUP-9） |
| 子の待ちの期限 | 記録の猶予（無ければ 10 秒）+ 120 秒。過ぎたら子を kill して `TIMEOUT` | `stop` は猶予の後に SIGKILL の反映を待つ。余裕は `plugin-windows` の中継の表の `stop` の行と同じ値（REPAIR-5） |
| 記録が無い | 子を呼ばず `already-stopped` | `up` していない・`delete` 済みのサービスを失敗にしない |
| `stop` が `FAILED_PRECONDITION`（5）か `NOT_FOUND`（3） | 記録を読み直し、無い・`Stopped`・未起動の `Created` なら `already-stopped`。動いていれば失敗のまま | 止まっているものへの断りと、止められなかった断りを分ける |

前提: `up` は `restart` を写さない（`UNIMPLEMENTED` で断る）ので、`up` が作ったコンテナの `Stopped` の記録に保留中の再起動は無い。`restart` を写すようにするときは、「`Stopped` なら止まっている」の判定を見直す。

## 失敗と排他

- 事前検査の失敗: 状態ルートに触れる前に断り、何も止めない。検査は次の順で、code と文言は `up` と同じ
  - サービス数が上限（`MAX_PS_SERVICES`）を超える: `RESOURCE_EXHAUSTED`（10）
  - コンテナ ID にできないサービス名がある（全サービスを見る）: `INVALID_ARGUMENT`（2）
  - 計画の失敗（循環・未定義の依存先）: `INVALID_ARGUMENT`（2）
- 停止の失敗: 残りのサービスも止める。`code` と終了コードは、最初に失敗したサービスの子の終了コードを ERR-2 の表で戻した値。`message` は `failed to stop <n> service(s): <名前>; stopped <m> service(s)`（名前は無害化して先頭 8 件）
- 子の stderr は継承する。子の `stop` の構造化エラーの行は `down` の行より前に出る。`already-stopped` と判定したときの断りの行も出る
- 排他: `up` と同じプロジェクトの lock（`<状態ルート>/.stack/up-<project>.lock`）を待たずに取る。取れなければ `FAILED_PRECONDITION`（並行する `up` が起動している途中で止め始めない）

## 停止までで、削除はしない

compose の `down` はコンテナとネットワークも削除するが、この `down` は止めるだけで記録とネットワークを残す（削除は #5908）。`up` は同じ ID の記録があると `ALREADY_EXISTS` で断るので、もう一度 `up` する前に `delete` を挟む。

```sh
fandhe-container down --file stack.toml
fandhe-container delete <project>.<service>   # サービスごとに
fandhe-container network rm <name>            # ネットワークも消すときだけ（up は同名の定義を使い回す）
fandhe-container up --file stack.toml
```

## 残余と後続

コンテナとネットワークの削除（#5908）、`up` が途中で失敗したときの部分集合の停止（`UpFailure::launched`）、`ps`・プロジェクト単位 `logs` の結線。
