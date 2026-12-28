# `down` の本番配線（cli 側アダプタ）

STACK-8・SUP-9・CLI-1・CRI-7・SEC-1・ERR-1・ERR-2・NET-6・REPAIR-5・#5901・#5908・#5921。実装は `crates/cli/src/commands/down.rs`、止める順と部分失敗の扱いは `crates/stack/src/cli/down.rs`。

## 使い方

```text
fandhe-container [--root <dir>] down --file <toml> [--project-name <name>] [--volumes]
```

- 全サービスを止め、止まったコンテナと、使われなくなったネットワークを**削除する**（戻せない。下の「コンテナの削除」「ネットワークの削除」）
- `--volumes`（値を取らない・1 回）を付けると、サービスが使う named volume も**中身ごと削除する**（戻せない。下の「ボリュームの削除」）。付けなければボリュームは残る
- 対象は定義の全サービス。コンテナ ID の導出（`<project>.<service>`）とプロジェクト名の決め方（flag ＞ `[project].name` ＞ ディレクトリ名）は `up` と同じ関数を使う。ほかのプロジェクトのコンテナには触れない
- 成功（0）: stdout にタブ区切りの表（`SERVICE`・`CONTAINER`・`RESULT`）を止めた順に出す。`RESULT` は `removed`（コンテナを削除した）か `absent`（記録が無かった）。サービスが参照するネットワークがあれば、空行の後に `NETWORK`・`RESULT` の表が名前の昇順で続く。`--volumes` で消す対象があれば、さらに空行の後に `VOLUME`・`RESULT` の表が続く
- 失敗: stdout は空で、stderr の最後の行が `down` の構造化エラー（ERR-1）
- Linux で動く。Windows はゲストの cli へ中継し（`plugin-windows` の期限表は `up` と同じ行）、macOS は `UNIMPLEMENTED`

## 1 件の停止

本番の `ServiceStopper` は、CLI 自身（`current_exe()`。`PATH` を探さない）の `stop -- <id>` を子プロセスで期限つきに呼ぶ。

| 判断 | 内容 | 理由 |
| ---- | ---- | ---- |
| `--signal`・`--timeout` を渡さない | 停止シグナルと猶予は `stop` が create の記録（`up` が写した `stop_signal`・`stop_timeout`）から決める | サービスごとの値を `down` で解釈し直さない（SUP-9） |
| 子の待ちの期限 | 記録の猶予（無ければ 10 秒）+ 120 秒。過ぎたら子を kill して `TIMEOUT` | `stop` は猶予の後に SIGKILL の反映を待つ。余裕は `plugin-windows` の中継の表の `stop` の行と同じ値（REPAIR-5） |
| 記録が無い | 子を呼ばず、止まっている扱い | `up` していない・`delete` 済みのサービスを失敗にしない |
| `stop` が `FAILED_PRECONDITION`（5）か `NOT_FOUND`（3） | 記録を読み直し、無い・`Stopped`・未起動の `Created` なら止まっている扱い。動いていれば失敗のまま | 止まっているものへの断りと、止められなかった断りを分ける |

前提: `up` は `restart` を写さない（`UNIMPLEMENTED` で断る）ので、`up` が作ったコンテナの `Stopped` の記録に保留中の再起動は無い。`restart` を写すようにするときは、「`Stopped` なら止まっている」の判定を見直す。

## 失敗と排他

- 事前検査の失敗: 状態ルートに触れる前に断り、何も止めない。検査は次の順で、code と文言は `up` と同じ
  - サービス数が上限（`MAX_PS_SERVICES`）を超える: `RESOURCE_EXHAUSTED`（10）
  - コンテナ ID にできないサービス名がある（全サービスを見る）: `INVALID_ARGUMENT`（2）
  - 計画の失敗（循環・未定義の依存先）: `INVALID_ARGUMENT`（2）
  - `--volumes` を付けたときだけ、`up` と同じボリュームの計画の失敗（`up` と同じ code。例: `external = true` は `UNIMPLEMENTED`〔8〕）
- 停止・削除の失敗: 残りのサービスも止めて削除し、ネットワークの削除（`--volumes` ならボリュームの削除）まで進む。`code` と終了コードは、停止 → コンテナの削除 → ネットワークの削除 → ボリュームの削除の順で最初の失敗のもの（子の失敗は終了コードを ERR-2 の表で戻した値）
- `message` は `failed to stop <n> service(s): <名前>; stopped <m> service(s); failed to remove <k> container(s): <名前>; failed to remove <l> network(s): <名前>; failed to remove <v> volume(s): <名前>`。失敗の無い段の `failed to ...` は出ない。名前は無害化して先頭 8 件
- 子の stderr は継承する。子の `stop`・`delete`・`volume rm` の構造化エラーの行は `down` の行より前に出る。止まっている扱いにしたとき（`stop` の断り）の行も出る
- 排他: `up` と同じプロジェクトの lock（`<状態ルート>/.stack/up-<project>.lock`）を待たずに取る。取れなければ `FAILED_PRECONDITION`（並行する `up` が起動している途中で止め始めない）

## コンテナの削除（#5908）

**既定で削除し、戻せない。** 止まったコンテナの記録・ログ・起動オプション・rootfs（コンテナの中で書いたもの）が消える。止めるだけの指定は無い。止めるだけにするときは `stop <project>.<service>` をサービスごとに呼ぶ。

全サービスの停止を試みた後に、止まったものを同じ順（依存元が先）で 1 件ずつ、CLI 自身の `delete -- <id>` を子プロセスで呼んで削除する。`up` は同じ ID の記録を断るので、この削除で `up` → `down` → `up` が間に `delete` を挟まずに通る。

| 判断 | 内容 | 理由 |
| ---- | ---- | ---- |
| 止められなかったサービス | 削除しない | まだ動いているかもしれない。もう一度 `down` すれば続きから進む |
| 記録が無い | `absent`（成功）。`delete` が `NOT_FOUND`（3）で断ったときは記録を読み直し、無ければ `absent`、残っていれば失敗 | `up` していない・ほかで `delete` 済みのサービスを失敗にしない。`delete` は記録の image root が無いときも `NOT_FOUND` で断り、そのとき記録と rootfs は残る |
| `env/`（[寿命](stack-up-wiring.md)） | lock を取った後、停止の前に、`down` が定義の全サービスの分を自分で消す。記録が無い・止められないサービスの分も消える | 子の `delete` は `down` が持つプロジェクトの lock を取れず、`env/` を残す（SEC-1）。`down` は lock の保持者なので、使用中の `env/` を消すことは無い |
| 別の ID の記録が使う bundle の `env/`（#5949） | 消さずに残し、結果を変えず、警告 `up_env_removal_failed`（`code` は `ALREADY_EXISTS`）を stderr に出す。`env/` が残るサービスがあるときだけ全記録を 1 回見る（判定は `up` の「共有の検査」と同じ） | 手の `create --bundle` で使う bundle の `env/` は利用者のもの。続く子の `delete` も同じ警告を出しうる |
| 使われているか確かめられない（一覧の失敗・ページ数の上限・相手の bundle を stat できない・期限切れ） | `env/` を消す | `up` が残した資格情報を残さない（SEC-1）。`up` は逆に断る側へ倒す |
| `env/` を消せない | 結果を変えず、警告 `up_env_removal_failed` を stderr に出す | `up`・`delete` と同じ扱い |
| 子の待ちの期限 | 10 分 30 秒。過ぎたら子を kill して `TIMEOUT` | 大半は rootfs の木の削除。同じ木を展開する `up` の `create` の期限に合わせる（REPAIR-5） |
| named volume（CRI-7・#4950） | コンテナが消えた後に attach の記録だけを外し、ボリュームは中身ごと残す（消すのは `--volumes` を付けたときだけ）。外せないときは、`volumes` を書いたサービスなら失敗に数え、書いていなければ `down` を止めない | データは `down` をまたいで残す。コンテナがあるうちに外すと、使用中のボリュームを消せてしまう |
| 別のホストで付けたか、確かめられない attach の記録（SEC-1・#5966） | 1 件も外さず、警告 `volume_detach_failed`（`code` は `FAILED_PRECONDITION`）を stderr に 1 行出す。失敗に数えるかは上の行と同じ。判定は [stack-up-wiring.md](stack-up-wiring.md) の「ホストの見分け方」 | 記録が残るので、`--volumes` も中身を消さずに断る |
| 定義から消したサービス | コンテナは削除しない | 対象は定義にあるサービスだけ。`--remove-orphans` は無い |
| 定義から消したサービスの attach の記録（CRI-7・SEC-1・#5932） | `<project>.<名前>` のうち、状態の記録も bundle の `rootfs/`・`.fandhe-overlay/` も無く、記録の識別子が今の状態ルートの `@store-id` と一致し、別のホストのものでもない ID の分だけを、ボリュームを消す前に外す。`@store-id` は `up` が attach のときに作る乱数で、`down` は作らない。無い・壊れている・symlink なら、どの記録とも一致しない扱い。確かめられない・外せない分は残し、結果を変えず、警告 `volume_detach_failed` を stderr に 1 行出す。置き場はあるのに記録の一覧を読めないとき（権限が緩い・lock の期限切れなど）も同じ警告を出す。置き場が無ければ黙って何もしない。この状態ルートで記録を持つコンテナが（ほかのプロジェクトも含めて）1024 件を超えるときも同じ警告を出し、1 件も外さない。一覧か記録を外す操作が期限切れになったら、続く `--volumes` の削除も試さずに `TIMEOUT` の失敗に数える（応答しない置き場を件数分だけ待たない。REPAIR-5）。残骸がある分は、サービスを定義に戻して `up` するか、[stack-up-wiring.md](stack-up-wiring.md) の「bundle」の手順で回収してから `down` すると外れる | 残すと `volume rm` がいつまでも使用中と断る。コンテナがあるかもしれない分を外すと、使用中のボリュームを消せてしまう。状態ルートのパスはホームを共有する別のホストとも同じになるので、パスの一致だけでは外さない |

- 対象は ID（`<project>.<service>`）だけで決め、`up` が作ったものかは見ない。同じ状態ルートに手で `create` した同じ ID のコンテナや、同じプロジェクト名の別の定義から `up` したコンテナも消える。分けるときは `--project-name` を変える
- `delete` と同じ前提が要る。cgroup の配置を記録したコンテナは、委譲されたスコープの中で `down` を実行しないと消せない
- rootfs を消せなかったとき、`delete` は警告 `image_rootfs_removal_failed` を出して 0 で終わる。`down` は記録の削除の後に bundle の `rootfs/` と共有の層（`.fandhe-overlay/`。#5999）を見て、残っていれば `FAILED_PRECONDITION`（5）でそのサービスの失敗に数える（消し切れていないのに成功と言わない）。初めから記録が無いサービス（中断された `create` の残り）でも同じ。もう一度 `down` しても消えない。複製の木は、次の `up --unpack` が孤児と確かめられたときだけ回収して作り直す（確かめられない木と共有の層の手の回収は [stack-up-wiring.md](stack-up-wiring.md) の「bundle」。#5911）
- `plugin-windows` の期限表の `down` の行は表の最大（24 時間）で、削除を足しても変えない

## ネットワークの削除（#5908）

コンテナの削除を試みた後に、`[networks]` に定義があり、どれかのサービスが参照する名前を、名前の昇順に 1 件ずつ消す。`network ls`・`network rm` と同じ本体（1 回 30 秒の期限つき）を同じプロセスの中で呼ぶ。定義の種別（pasta か bridge か）は、一覧ではなく、消すのと同じ排他の中で読んだ定義で決める。一覧の後に同名の bridge へ作り直されても消さない。

| `RESULT` | 意味 | 結果 |
| ---- | ---- | ---- |
| `removed` | 定義を消した | 成功 |
| `in-use` | どれかのコンテナ（ほかのプロジェクト・手で作ったものを含む）の記録が参照している。残した | 成功 |
| `external` | `external = true` か、同名の定義が bridge（`up` は使わず、作りもしない）。触れない | 成功 |
| `absent` | 定義が無かった | 成功 |
| （表に出ず `message` に出る） | 参照を確かめられない（壊れた記録がある）・定義に余分な項目がある・一覧を読めない・期限切れ | 失敗。定義は残る |

- 使用中の判定は `network rm` のもの（全プロジェクトの記録の走査。NET-6・NET-9）で、`down` は数え直さない。`in-use` と「確かめられない」は同じ `FAILED_PRECONDITION` なので、`network rm` の文言の定数で見分ける
- 削除に失敗したコンテナの記録が残っていれば、そのネットワークは `in-use` で残る。もう一度 `down` すれば続きから進む
- 一覧を読めないとき（壊れた定義が 1 件でもある）は、`external = true` でない全件を失敗に数える
- 参照するサービスの無い定義と、定義から消した名前は消さない
- ネットワークの名前はプロジェクトで分けていない（`up` は同名の定義を使い回す）。**利用者が先に `network create` した pasta の定義も、使用中でなければ消える。** 残すときは `external = true` と書く
- 別のプロジェクトの `up` が、定義の存在を確かめてから `create` するまでの間に消すと、その `up` は `NOT_FOUND` で失敗する（手で打つ `network rm` にもある窓。`create` は記録と定義の確認を同じ区間で行うので、消えた定義を参照するコンテナは残らない）。もう一度 `up` すれば作り直す

## ボリュームの削除（`--volumes`・#5921）

`--volumes` を付けたときだけ、ネットワークの削除を試みた後に、named volume を名前の昇順に 1 件ずつ**中身ごと消す（戻せない）**。1 件の削除は、CLI 自身の `volume rm -- <名前>` の子プロセス（本体と制限は [stack-up-wiring.md](stack-up-wiring.md) の「named volume」）。

- 対象は、`up` が作るのと同じ名前（`<project>.<名前>`）。`[volumes]` に定義があり、どれかのサービスの `volumes` が参照するものを、`up` と同じ計画（stack の `plan_volumes`）で決める。参照するサービスの無い定義・定義から消した名前・ほかのプロジェクトのボリュームには触れない
- `up` が断る定義（`external = true`・`local` 以外の driver・宣言の無い名前など）では、何も止めずに `up` と同じ code で断る。`--volumes` を外せば、ボリュームの定義を読まずに止められる
- 置き場に無いボリュームは、子を呼ばずに `absent`（置き場が無ければ作らない）

| `RESULT` | 意味 | 結果 |
| ---- | ---- | ---- |
| `removed` | 子の `volume rm` が 0 で終わった | 成功 |
| `absent` | 置き場に無かった。または、見た後に消えていた（子が `NOT_FOUND`） | 成功 |
| （表に出ず `message` に出る） | 子が断った・失敗した・期限を過ぎた | 失敗。code は子の終了コードを ERR-2 の表で戻した値 |

- 使用中の判定は `volume rm`（core の attach の記録）のもので、`down` は数え直さない。attach の記録が残るボリュームは `FAILED_PRECONDITION`（5）で中身ごと残る。記録が残るのは、止められなかった・消せなかったサービスのコンテナと、定義の外のコンテナ（ほかのプロジェクトのもの・定義から消したサービスで、もう無いと確かめられないもの）
- ネットワークと違い、使用中で残したときも失敗にする（消すと明示した指定を、黙って成功にしない）
- 子の待ちの期限は 185 秒（`volume rm` のロックの待ち 5 秒 + 中身の削除 120 秒に、子の起動と状態ストアを開く待ちの 60 秒を足す）。過ぎたら子を kill して `TIMEOUT` にし、残りのボリュームは待たずに同じ `TIMEOUT` に数える（REPAIR-5）
- 子が名前から外した後で中身を消し切れなかったとき（`TIMEOUT`・`INTERNAL`）、そのボリュームは置き場の `@trash-<番号>` に残る。次の `down --volumes` では `absent` と出るが、その中で走る `volume rm`（ほかのボリュームの分）か、手で打つ `volume rm` が続きから消す

## 残余と後続

`up` が途中で失敗したときの部分集合の停止（`UpFailure::launched`）、`ps`・プロジェクト単位 `logs` の結線。
