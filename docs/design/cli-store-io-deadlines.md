# CLI のストア I/O の期限と前提（REPAIR-5・CLI-1・ERR-1）

状態ルート（`--root`）とイメージルート（`--image-root`）への同期のファイル I/O について、どこに期限があり、どこをローカルの
ファイルシステム（以下 FS）の前提に頼るかの判断記録である（#4785・TASK-79）。対象は CLI の Linux の経路。
supervisor・plugin-cri の中の I/O は対象外とする。

利用者向けの前提と、止まったときの対処は [linux.md](../setup/linux.md)「状態ルートとイメージルートの置き場所」にある。

## 結論

| 段 | 扱い |
| ---- | ---- |
| ストアを開く | 期限を付け、超えたら `TIMEOUT`（終了コード 7）で終わる（10 秒。`store_open.rs` の `open_bounded`） |
| 開いた後の読み書き | 期限を付けない。ローカル FS に置くことを前提にし、残余として本書に残す |

- 開く段はルートの `stat` とディレクトリの open を必ず通る。応答しない FS は多くの場合ここで止まるため、期限はここに置く
- 受け入れ条件は、開く段を「期限切れがコマンドごとに `TIMEOUT` になること」で、開いた後を「前提の文書化」で満たすと読む

## 前提: 詰まり方

| 原因 | 止まるか | 守り |
| ---- | ---- | ---- |
| ルート配下のファイルが FIFO に差し替わる | 止まらない | 状態・イメージ・ネットワークの各ストアと bundle の `config.json` は `O_NONBLOCK` で開き、通常ファイルかを確かめる |
| 別プロセスがロックを持ち続ける | 止まらない | ストアのロック待ちは期限つき（状態・イメージ・ネットワークとも既定 5 秒） |
| FS が応答しない（デーモンが止まった FUSE、切れたネットワーク FS） | **止まる** | `open`・`stat`・`read`・`fsync`・`rename` は `O_NONBLOCK` でも戻らない。本書の対象 |

## 開いた後を期限つきにしない理由

すべての I/O を作業スレッドで包む案は採らない。

1. **期限切れの後に書き込みが完了しうる**: 作業スレッドは止められない。`TIMEOUT` を返した後に `create` や `delete` が完了すると、
   利用者が見た結果と記録が食い違う。開く段の副作用は状態ルートの作成（0700）と `@revision` の初期化などの準備だけで、
   遅れて完了しても次の実行の結果を変えない
2. **監査の書き出しと両立しない**: 監査の `FileAuditSink` は、単一スレッドの状態で fork することを前提にする（SEC-4）。
   残ったスレッドがあるまま core の操作へ進むと、この経路を使えない
3. **包んでもプロセスは終われないことがある**: 下の節のとおり、FUSE の待ちは `SIGKILL` でも抜けない場合がある

開く段の期限は、この 1 と 2 を崩さない。成功したときは作業スレッドを join してから先へ進み、期限切れのときは
`TIMEOUT` を返して終わり、監査の fork や core の書き込みへ進まない。例外は `image rm`・`image prune` の参照の照合で、
状態ストアを開けなければ参照を残す側に倒して続ける（監査の fork も core も呼ばない）。

プロセス数の上限（`RLIMIT_NPROC`）で作業スレッドを作れないときは、期限なしで開く。ここで失敗させると、上限に達した
ホストで `stop`・`delete` ができず、プロセスを減らせなくなるためである。

### FUSE の待ちと SIGKILL

Linux v6.12 の `fs/fuse/dev.c`（`request_wait_answer`）では、デーモンが要求を読み取る前なら `SIGKILL` で待ちを抜けるが、
読み取った後は応答が来るまで割り込めない待ちに入る。この状態のスレッドが残ると、`TIMEOUT` の行を出して終了に入っても
プロセスは回収されない見込みである（コードの読み取りによる。実測はしていない）。期限が保証するのは「エラーの行が出ること」
までで、「プロセスが消えること」ではない。`up` の期限つきの I/O も同じ制約を持つ。

## 一覧

ファイルは `crates/cli/src/commands/` からの相対。「ロックのみ」は、ロックの待ちにだけ期限があることを示す。

### ストアを開く段

| 対象 | 入口 | コマンド | 期限 |
| ---- | ---- | ---- | ---- |
| 状態ストア | `create_start.rs` `open_store` | `create`・`start`・`stop`・`kill`・`delete`・`list`・`logs`・`exec`・`inspect`・`state`・`network`・`image rm`・`image prune`・`volume rm` | 10 秒 |
| イメージストア | `image.rs` `open_image_store_for_lifecycle`・`open_image_store` | `create`・`delete`・`image`・`system df` | 10 秒 |
| ネットワークストア | `network.rs` `open_net_store`、`create_network.rs` | `network`・`create` | 10 秒 |

### 開いた後（前提に頼る所）

| 対象 | コマンド | 期限 |
| ---- | ---- | ---- |
| 状態の記録の読み取り（get・list） | `start`・`stop`・`delete`・`list`・`logs`・`exec`・`inspect`・`state` | ロックのみ |
| 状態の記録の書き込み（core） | `create`・`start`・`stop`・`kill`・`delete` | ロックのみ |
| イメージの在庫・参照の読み書き（oci） | `create`・`delete`・`image`・`system df` | ロックのみ |
| ネットワーク定義の読み書き（net） | `network`・`create` | ロックのみ |
| bundle の `config.json` | `create` | 無し |
| コンテナログの読み取り | `logs` | 無し（`--follow` は全体の期限だけ） |
| イメージの展開 | `create --unpack` | 10 分（`UNPACK_DEADLINE`）。エントリの間で見るため、1 回の I/O が止まると効かない |

### 期限がある所

| 対象 | コマンド | 期限 | 超えたとき |
| ---- | ---- | ---- | ---- |
| 起動オプション文書・`--env-file` | `create` | 各 10 秒 | `TIMEOUT` |
| `--env-file` | `exec` | 10 秒（`--timeout` が短ければその値） | `TIMEOUT`（コマンドは実行しない） |
| 前のコンテナログの回収 | `create` | 5 秒 | `TIMEOUT`（core に進まない） |
| 参照の走査 | `network rm` | 10 秒 | `TIMEOUT` |
| ボリュームのロック待ち・中身の削除（core の `volume_store`） | `volume rm` | 5 秒・120 秒 | `TIMEOUT`（削除の途中なら、残りは次の `volume rm` が消す） |
| 後始末（ログ・起動オプション文書・`/etc` の生成物・pasta・`up` の env） | `delete` | 各 5〜10 秒 | 警告だけ（`delete` の結果は変えない） |
| 定義ファイル・`env_file` の読み取り | `up` | 各 10 秒 | `TIMEOUT` |
| 事前検査・状態ストアを開く・プロジェクトのロック | `up` | 各 60 秒 | `TIMEOUT` |
| bundle の書き込み・ネットワークの操作 | `up` | 各 30 秒 | `TIMEOUT` |
| 状態の観測 | `up` | 15 秒 | `TIMEOUT` |
| 子の `create`・`start` | `up` | `create` は展開の期限 + 30 秒、`start` は supervisor の受信期限 + 10 秒 | 子を kill して `TIMEOUT` |

`exec` の `--env-file` の期限は、親の CLI の読み取りのもの。親は読み終えてから委譲スコープの中の CLI を起動し、中の CLI が
同じパスをもう一度読む（`exec.rs` の `read_env_files_inline`）。この読み直しには自前の期限が無い。中の CLI は `setns` のため
単一スレッドでなければならず、作業スレッドを使えないため。止まったときは、親の全体の期限と SIGKILL で終わる（`TIMEOUT`）。

`up` が個別に期限を持つのは、期限切れの作業が残る間はプロジェクトのロックを放さない役目があるためで（`up/bundle.rs` の
`bounded_io`）、開く段の期限とは統合しない。`up` の親は二重に包まず、期限なしの本体（`open_store_unbounded` など）を呼ぶ。

## 残余

- 作業スレッドを作れないときは、開く段にも期限が無い
- 開いた後に FS が止まると、その I/O が戻るまでコマンドも戻らない
- 属性のキャッシュで開く段だけが通り、次の読み書きで止まることがある
- macOS の VM 保持役の経路（`keeper_relay.rs` の状態ストアの open、`keeper_bundle.rs` の bundle の複製）にも期限が無い

## 見直す条件

- ネットワーク FS や FUSE の上に状態ルート・イメージルートを置く構成を対応に加えるとき
- 監査の書き出しが単一スレッドの前提を外したとき（上の理由 2 が消える）
