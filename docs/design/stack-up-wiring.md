# `up` の本番配線（cli 側アダプタ）

STACK-8・STACK-2・STACK-10・SEC-1・TASK-155・#4638（判断の出典は #4630）。実装は `crates/cli/src/commands/up*`、純ロジックは `crates/stack`。

## 構成

- 依存の辺は `cli -> stack` のみ（`stack -> core` は張らない）。`make check-stack-deps` が `cargo metadata` で機械判定する。
- stack の 4 ポートの本番アダプタは cli に置く。

| ポート | 実装 |
| ------ | ---- |
| `ServiceLauncher` | `up/launcher.rs`。bundle を用意し、CLI 自身（`current_exe()`）の `create` → `start` を子プロセスで期限つきに呼ぶ |
| `DependencyObserver` / `HealthSource` | `up/observe.rs`。台帳（今回 create したサービス名 → ID）にあるものだけ状態ストアを読む |
| `NetworkProvisioner` | `up/provision.rs`。`network ls` / `network create` と同じ関数を同一プロセスで呼ぶ |

## bundle

`<状態ルート>/.stack/bundles/<コンテナ ID>/`（0700、fd 起点の oci `ExtractRoot` で操作）に `config.json` と `env/<n>.env`（0600）を置く。
`config.json` は手組みして core の `parse_config_bytes` で検証してから書く。rootfs は `create` が用意する。

### rootfs の方式（#5999）

既定は共有（`create --rootfs-overlay`）。同じイメージのサービスは展開済みの木を 1 つだけ持ち、コンテナごとの書き込みは bundle の `.fandhe-overlay/` に置く（[shared-rootfs-overlay.md](shared-rootfs-overlay.md)）。`up --unpack` はサービスごとに `rootfs/` へ複製する（以前の既定）。TOML に指定は無く、方式は `up` 1 回の全サービスに効く。

- 共有が使えない環境では、黙って複製へ戻さず失敗する（SEC-1）。戻し方は `down` の後に `up --unpack`。
  - 状態ルートが、overlay の上位層を置けないファイルシステム（overlayfs の上など）にある: `create` は通り、`start` が `prepare_rootfs` の段で失敗する。`up` は `start` の子の失敗の文言で `--unpack` を案内する。失敗の段は子の構造化エラーの行に出る（`up` は子の stderr を読まないので、案内は段を問わず出し、条件を文に書く）。
  - 範囲写像の user namespace に入れないホスト（AppArmor の制限など）: `create` が `FAILED_PRECONDITION` で断る。複製でも `start` が落ちるので、`--unpack` は案内しない。
- 複製との差は下位層のディレクトリの rename（`EXDEV`）・層をまたぐハードリンクなど（shared-rootfs-overlay.md）。これに頼るイメージは `--unpack` を使う。

### 再利用と共有の検査

- 同じ ID の状態記録がある: `ALREADY_EXISTS`（事前検査で全サービス分を先に見る。再利用は未実装）。
- 記録は無いが `rootfs/` が残っている（`delete` が消し切れなかった・`create` が公開の後に止まった）: 下の「共有の検査」を通れば `up` は進み、子の `create` は、`up --unpack` なら core が孤児と確かめたときだけ回収して展開し直す（条件は [image-rootfs-lifetime.md](image-rootfs-lifetime.md) の決定 A。cli は削除のコードを持たない。#5911）。
  - 共有の `create` は回収しない。`rootfs/` か `.fandhe-overlay/` が残っていれば `ALREADY_EXISTS`（4）で失敗する。直し方は、記録が無いことを確かめたうえで該当 bundle ディレクトリを手動で削除する（複製の `rootfs/` だけが残るなら `up --unpack` でもよい）。
  - 確かめられない木（展開の印が無い・別の状態ルートのもの・中身を消せない）は残り、その `create` が `ALREADY_EXISTS`（4）で失敗する。回収は、記録が無いことを確かめたうえで該当 bundle ディレクトリを手動で削除する。
  - この失敗は事前検査では分からない。先のサービスとネットワークが作られた後に落ちる（`up` は巻き戻さない。`down` で片付ける）。
- 共有の検査（#5915・#5949）: サービスの bundle を、手の `create --bundle` などで作った別の ID の記録が指していれば、`up` は `ALREADY_EXISTS`（4）で断る。`rootfs/` の有無は問わない。lock を取った後・副作用の前に、全記録を 1 回見る（bundle の文字列の一致。bundle のディレクトリがあれば (dev, ino) の一致も）。
  - 理由: 進むと `config.json` と `env/` を作り直し、別の ID のコンテナの中身を失わせる。created のままなら、次の `start` は書き直された `config.json` で起動する。
  - 使われていないと確かめられないとき（一覧の失敗・ページ数の上限・相手の bundle を stat できない）は、`rootfs/`・`.fandhe-overlay/` の有無で分ける。
    - どちらかが残る: 4 で断る。同じ条件で core も回収せず `create` は必ず失敗するので、断って新しく困る構成は無い。
    - どちらも無い: 進む。無関係な記録 1 件が読めないだけで、初めての `up` まで止めないため。別の ID が別名の経路で使っていて、それを見られないときは作り直してしまう。
  - 相手の bundle のディレクトリがもう無ければ、経路の文字列が同じときだけ使われているとみなす。期限切れは `TIMEOUT`（7）。応答しない FS の上に bundle を持つ記録があると、`rootfs/` が無い `up` も期限切れになる。
  - 直し方: 文言に出る ID を `delete` で消すか、別の bundle で作り直す。
  - 書く直前の再検査（#5949）: 最初の検査の後にできた記録を見つけるため、サービスごとに、bundle のディレクトリの用意 → bundle の所有ロック（core の create・start・delete と同じ flock。1 秒まで待つ）→ そのサービスだけ同じ規則で検査 → `config.json` と `env/` の書き込み → ロックを放す → 子の `create` の順に進む。ロックの間は、手の `create` が同じ bundle の記録を作れない。
    - 使われている・確かめられないときは `ALREADY_EXISTS`（4）、ロックを取れないときは `FAILED_PRECONDITION`（5）。どちらもその bundle には書かない。先のサービスは作られた後なので、`down` で片付ける。
    - 文言は `failed to prepare the service bundle` で、相手の ID は出ない。`down` の後にもう一度 `up` すると、4 のときは最初の検査が ID を出す。
  - 残り: ロックを放してから子の `create` が記録を作るまでの間に、手の `create` が先に記録を作ることはありうる。このときも書き換えで失うものは無いが、手の `create` は `up` が書いた `config.json` を使う（次の項目と同じ形）。
  - 残り（手の `create --unpack` の側）: 展開の後の再検証は root の経路の一致しか見ないので、`up` が書いた `config.json` のまま別の ID の記録ができうる。直すなら core の側。
- 途中で終わった `create` の残り: 下の「中断と回収」。

### `env/` の寿命（SEC-1・#4787）

`env/` には `env_files` の複製（`<n>.env`）と `env` から作った `inline.env` があり、資格情報を含みうる。使うのは `create` の `--env-file` だけで、`start` は読まない。

- `create` の子が終わった時点（成功・失敗・期限切れ）と、bundle の書き込みが失敗した時点で、`up` が `env/` を木ごと消す。消せないときは `up` の結果を変えず、警告 `up_env_removal_failed` を stderr に 1 行出す。
- `up` 自身が SIGKILL などで止まるか、上の削除に失敗すると残る。次のどれかが消す。
  - 同じプロジェクトの `down`: 定義の全サービスの分を、lock を持ったまま消す。別の ID の記録が使う bundle の分は残す（下。[stack-down-wiring.md](stack-down-wiring.md)）。
  - 状態記録がある: `delete <ID>`。成功後に、同じプロジェクトの `up` のロックが取れたときだけ消す。別の ID の記録が使う bundle の分は残す（下）。取れない・残した・消せないときは `delete` は成功のまま、警告 `up_env_removal_failed` を stderr に 1 行出す。作業スレッドを作れないときも同じ（`code` は `TIMEOUT`）。ただし警告の書き出しもスレッドを使うので、作れない状態が続くと警告は出ない。
  - 状態記録が無い: 同じサービスの次の `up`。bundle の用意で作り直す前に消す（`rootfs/` が残っていても同じ。「共有の検査」で断ったときは触れず、残る）。
- 別の ID の記録が使う bundle（#5949・#5956）: 手で置いた `env/` かもしれないので、`down` と `delete <ID>` は消さず警告（`code` は `ALREADY_EXISTS`）を出す。
  - 走査の期限は `env/` の削除（5 秒）と別に 60 秒。期限切れを含め、使われていると確かめられなければ、資格情報を残さないよう消す。`delete` が走査するのは、`env/` が残り、プロジェクトのロックを取れたときだけ。
  - 直し方: `up` が SIGKILL などで `env/` を残した後に別の ID の記録がその bundle を指すと、`down` と `delete` は残し `up` も断るので、資格情報を含みうる `env/` を誰も消さない。別の ID を `delete` してから `down` をやり直すと消える。
  - 残り: 状態ストアの一覧が失敗する間（壊れた記録が 1 件でもあるときなど）は確かめられず、`down` も `delete` も消す。
  - 残り: `down` も `delete` も bundle のロックを持たないので、走査と削除の間に手の `create` が記録を作ると、その `env/` を消す（失うのは手で置いた `env/` だけ）。
- 記録が無く `rootfs/` か `.fandhe-overlay/` が残っているとき、`down` は `env/` だけ消し、`FAILED_PRECONDITION` で失敗する。回収は上の「再利用と共有の検査」。
- 削除は状態ルートの fd から symlink を辿らずに行う。`env/` が symlink に差し替えられていれば、リンクだけを消す。
- env の値は起動オプションの文書（[container-options-delivery](container-options-delivery.md)）にも写り、そちらは `delete` まで残る。

### 中断と回収

`up` の子の `create` / `start` は、`up` の終了に追従して SIGKILL で止まる（前提は `crates/cli/src/sys.rs` の `bind_child_to_parent_lifetime`）。
`create` が途中で止まったときの残りは次のとおり。

| 残り | 回収 |
| ---- | ---- |
| 起動オプションの文書（状態記録なし） | 同じ ID の次の `create` が、書く前に消す |
| 展開途中の木（bundle 直下の `.fandhe-unpack-*`） | 同じ bundle の次の `create` が、持ち主のいないことを確かめて消す（確かめられない木は残す） |
| 共有の層 `.fandhe-overlay/` と空の `rootfs/`（状態記録なし） | 自動では回収しない。次の `create` は `ALREADY_EXISTS`、`down` は `FAILED_PRECONDITION`。bundle ディレクトリを手動で削除する |
| 展開が終わった `rootfs/`（状態記録なし） | 同じ bundle の次の `create --unpack` が、孤児と確かめたときだけ消す（確かめられない木は残し、`ALREADY_EXISTS`。上の「再利用と共有の検査」） |

`up` の `create` は netns も bridge も作らない。ネットワークの用意は `network create` と同じ定義の作成だけで、netns と pasta は `start` の supervisor が作る。
bridge・veth の回収待ちの記録（請求書。NET-1・[network-reclaim-persistence](network-reclaim-persistence.md)）は plugin-cri のもので、`up` の中断は受け持たない。

## 検査の順序（副作用の前に拒否）

引数 → TOML（4 MiB 上限）→ プロジェクト名（`--project-name` > `[project].name` > ディレクトリ名。正規化しない）→ プロファイル → 依存閉包 → pasta 整合 → ストアを開く → 各サービスの事前検査（`create_argv` 空実行・`env_files`・イメージ解決・config 合成・User）→ 起動順とネットワークの計画（`check_up`。循環・`completed`・未定義や使えないネットワーク）→ `ports` → named volume のマウント先 → プロジェクトの lock → 共有の検査（上の「bundle」）→ ボリュームの作成と attach → `up()`（サービスごとに、書く直前の再検査）。

`env_files` は project_dir 起点で `RESOLVE_IN_ROOT | NO_SYMLINKS`（oci `read_rootfs_file_if`）で読み、bundle の `env/` に複製して子へ渡す（TOCTOU を閉じる）。所有者が実効 uid か root で、group・other が書けないものだけを受ける（`create --env-file` と同じ判定。#4639）。絶対パスと、`..` でプロジェクトの外へ出る指定は、読む前に拒否する。`openat2` が使えないカーネルは `FAILED_PRECONDITION`。新しい `unsafe` は無い。

`FANDHE_CONTAINER_OP_LOG` があれば、事前検査が終わった時点（成功・失敗・期限切れ）で、親が開いたイメージストアの操作（`oci.store.lock`）を 1 組書く（REPAIR-4・#5776）。子の `create` / `start` の組はその後に続く。記録しないものと理由は `crates/cli/src/commands/oci_recorder.rs` の doc。

## フィールドの判断

| フィールド | 判断 |
| ---------- | ---- |
| `image` / `command` / `entrypoint` / `working_dir` | 写す（`command` 等は `config.json`。compose の意味論） |
| `env` / `env_files` / `labels` / `cap_drop` / `cap_add` / `ulimits` / `shm_size` / `tmpfs` / `ports` / `networks` | 既存の `create` フラグで写す |
| `cap_add` の名前 | `compose-convert` は調べずに写し、`up` の事前検査が `create --cap-add` と同じ core の部品で調べる。OCI 既定 14 個の外と `ALL` は `PERMISSION_DENIED`、未知名と `cap_drop` との同名は `INVALID_ARGUMENT`（SEC-1・#3611） |
| `stop_signal` / `stop_timeout` | `create --stop-signal`・`--stop-timeout`（秒の整数）へ写す。不正なシグナルと 86280 秒超えは、`up` の事前検査が `create` と同じ判定で `INVALID_ARGUMENT` にする。イメージの `StopSignal` も、読み済みの config から `create` と同じ判定で調べる（`stop_signal` があるときも）。`compose-convert` は `stop_grace_period` を秒へ直し（単位 `h`・`m`・`s`・`ms`・`us` の順と繰り返しは問わない）、秒の整数で表せない値は丸めず `value_drops` に数える（SUP-9・#5899） |
| `security_opt` | `no-new-privileges` のみ |
| `container_name` | 拒否（ID 規則 `<project>.<service>` を down / ps / logs と共有するため） |
| `volumes` | 宣言した named volume だけを bind mount で写す（下の「named volume」）。ホストのパス・匿名・`ro` / `rw` 以外のオプション・`external`・`local` 以外の driver は `UNIMPLEMENTED` |
| `healthcheck` / `deploy` / `restart` / `stdin_open` / `tty` / `secrets` / `configs` / `devices` | 拒否（`UNIMPLEMENTED`）。`healthcheck` が写らない間、`depends_on: healthy` は期限切れになる |

## named volume

STACK-8・CRI-7・SEC-1・SEC-5・#4950。形は `名前:/先[:ro|:rw]`。実装は `crates/cli/src/commands/up/volumes.rs`、置き場と操作は core の `volume_store`。

| 判断 | 内容 | 理由 |
| ---- | ---- | ---- |
| 実体の名前と置き場 | `<project>.<名前>`。`$XDG_DATA_HOME/fandhe-container/volumes`（無ければ `~/.local/share` の下）に、実行ユーザーの所有で作る | プロジェクトどうしで重ならない。状態ルート（`--root`）を変えても同じボリュームを使う |
| 検査の時期 | 形・名前・宣言の有無と、定義だけで決まる `start` の条件（予約先・重複・入れ子・状態ルートや tmpfs との重なり）を、副作用の前に見る | ボリュームやネットワークを作った後に落とさない。定義だけで決まらない条件は下の「制限」 |
| 作成と attach | 同じ ID の記録が無いと確かめた後、プロジェクトの lock の中で行う。既にあるボリュームはそのまま使う | 前回の残りの attach の記録を、使用中のものと取り違えずに付け直せる |
| 別のホストの記録（#5966） | 状態ルートのパスとホームが同じ別のホストで付けた記録と、確かめられない記録は、`up` も `down` も外さず `FAILED_PRECONDITION`（5）で断る。判定は下の「ホストの見分け方」 | 向こうで動いているコンテナはこちらの状態ルートに見えない。外すと `down --volumes` が使用中の中身を消す |
| `up` の失敗 | ボリュームも attach の記録も残す | 作成済みのコンテナが残る。記録を外すと、使用中のボリュームを消せてしまう |
| `down` | attach の記録だけを外し、ボリュームは残す（[stack-down-wiring.md](stack-down-wiring.md)） | データを `down` をまたいで残す |

制限:

- 容量の上限は無い。コンテナはホストのディスクを使い切れる
- イメージにあるマウント先の中身は、空のボリュームへ写さない。実体は root（コンテナの uid 0）の 0755 なので、`USER` が root でないイメージは書けない
- rootful は `UNIMPLEMENTED`
- 次は `start` で初めて落ちる（ボリュームは空のまま残る）: 置き場の FS が `noexec`、置き場の祖先の symlink が状態ルートの中を指す、イメージの中のマウント先が symlink か通常ファイル
- コンテナの uid 0 以外が書いたファイルは subuid の所有になり、ホストの `rm` では消せない。消すのは下の `volume rm`
- `down` を使わずに `delete` でコンテナを消すと、attach の記録は次の `up` か `down` まで残る。先に定義からサービスを消した場合も、今の状態ルートで付けた記録なら次の `down` が外す（[stack-down-wiring.md](stack-down-wiring.md)。#5932）
- 定義から消したサービスの記録のうち、次のものは `down` が外さず、ボリュームは使用中のまま残る。使うコンテナが無いと分かっているなら、サービスを定義に戻して `down` すると外れる
  - 再起動やログアウトで状態ルート（既定は `$XDG_RUNTIME_DIR` の下）が消える前に付けた記録。状態ルートの識別子 `@store-id` も作り直され、別の状態ルートの記録と見分けられない
  - 識別子を記録する前の版で付けた記録、ホームを共有する別のホストで付けた記録
- 次の場合は、外してよいかの判定が実際とずれうる
  - 手で `<project>.<名前>` の ID のコンテナを `create` している間（`down` の確認と記録を外す間に記録ができる）。手の `create` は attach の記録を作らないので、ボリュームの中を手で bind したときだけ関係する
  - 状態の記録だけを手で消して（壊れた記録の回収など）、コンテナのプロセスが残っている。状態の記録が無いので、コンテナも無いと見なす
  - 定義にあるサービスで、状態ルートごと消えてプロセスだけが残っている。同じホストの再起動の後と見分けられず、`up` と `down` は記録を外す
  - ホームを共有するホストを見分けられない（下の「ホストの見分け方」）

### ホストの見分け方

SEC-1・CRI-7・#5966。実装は core の `volume_store`（`host_id.rs`・`attachments.rs` の `Current`）。

attach の記録に、`/etc/machine-id` を固定の用途名と合わせた SHA-256 の先頭 32 桁を `host_id` として書く（生の値は書かない）。再起動しても変わらないので、起動ごとに変わる `@store-id` と違い、再起動の後も同じホストと分かる。

| 記録の値 | 今のホストの値 | `up`・`down` |
| ---- | ---- | ---- |
| あり | あり | 同じなら外す。違えば、`@store-id` が一致していても断る（状態ルートごと複製したホスト） |
| 無し | 無し | 外す（見分ける手段が無い。断ると、再起動のたびに外せなくなる） |
| 片方だけにあり（値を書く前の版の記録を含む） | 同左 | 記録の識別子が今の `@store-id` と一致すれば外す。違えば断る |
| 読めない記録（空・壊れた・64 KiB 超・版が違う） | どちらでも | 断る |

- 1 件でも断る記録があれば、そのコンテナの記録は 1 件も外さない
- 使っているコンテナが無いと分かっている記録は、手で外す（手順は `docs/setup/volume-attachment-recovery.md`）

同じホストで付けた記録でも、次の場合は断る。

- 値を書く前の版で付けた記録が、再起動やログアウト（`@store-id` の作り直し）の後に残っている。`@store-id` も書いていない、さらに前の版（#5932 より前）の記録は、再起動していなくても断る
- `/home` を残して OS を入れ直した、または machine-id を作り直した・足した・消した
- 記録の書きかけで止まり、空か途中までのファイルが残った
- machine-id が起動ごとに変わる構成で再起動した

次のホストどうしは見分けられず、相手の使用中の記録を外す。ホームを共有するなら、ホストごとに違う machine-id を用意する。

- どちらも machine-id が無い（空・`uninitialized` を含む。コンテナの中など）
- 片方にだけ machine-id があり、`--root` を共有ホームに置いて `@store-id` まで共有している
- 同じ machine-id を持つ。machine-id を焼き込んだイメージから作った VM・コンテナと、ホストの `/etc/machine-id` を bind したコンテナ

### ボリュームの削除（`volume rm`）

CRI-7・SEC-5・SEC-1・CLI-1・#5921。`volume rm <実体の名前>`（例: `volume rm shop.db`）。実装は `crates/cli/src/commands/volume.rs`。

- 判定の順: 名前の検査（`INVALID_ARGUMENT`・2）→ rootful は `UNIMPLEMENTED`（8）→ 置き場が無ければ何も作らず `NOT_FOUND`（3）→ 状態ストアを開く → core の `remove`
- attach の記録が 1 件でもあれば、消さずに `FAILED_PRECONDITION`（5）。先に `down` で記録を外す（定義から消したサービスの分も外れる）。使用中でも消す指定は無い
- 中身は `start` と同じ解決で決めた権限で消す。subuid・subgid の範囲があれば user namespace の中（subuid の所有のファイルも消せる）、無ければ実行ユーザーのまま
- 使う権限は、呼び出し元の uid とその subuid・subgid の範囲だけ（前提: CLI を setuid などで導入しない）
- 名前から外した後に消し切れないと `TIMEOUT`（7。中身の削除は 120 秒まで）か `INTERNAL`（1）で終わる。ボリュームはもう無く（再試行は `NOT_FOUND`）、残りは置き場の直下の `@trash-<番号>` にある
  - 次の `volume rm`（無い名前でもよい）が、結果によらず続きから消す。1 回で消すのは 100 万件までで、超える木は繰り返して消す
  - それでも残るのは、深さ 256 を超える木と、subuid・subgid の範囲があるのに `newuidmap`・`newgidmap` を使えないホストの木。後者は名前から外した後に失敗する（事前には確かめない）
  - 残った木は、ほかの `volume rm` が動いていないことを確かめたうえで、`<置き場>/@trash-<番号>` を手で消す（subuid の所有のファイルを含むなら root 権限が要る）
- Linux 以外は `UNIMPLEMENTED`（#5922）。一覧を出すサブコマンドは無い

## 残余と後続

`ps`・プロジェクト単位 `logs` の結線（`down` は [stack-down-wiring.md](stack-down-wiring.md)）、拒否中フィールドの写像、既存コンテナの再利用、イメージ User の名前解決、`up_real`（実機前提の通し試験）と CI 組み込み、既定の TOML ファイル名（spec に定め無し。現状 `--file` 必須）。
