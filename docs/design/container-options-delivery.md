# 起動オプション（ulimit・env・label ほか）の CLI から supervisor への受け渡し

SUP-12・CLI-1・CLI-4・SEC-1・REPAIR-2・REPAIR-3・REPAIR-5（#2713。#2625・#2707 の続き）の判断記録。

## 背景

`ContainerOptions::launch_options` は本番 launcher へ結線済み（#2625）だが、CLI・stack から supervisor へ
`ContainerOptions` を渡す経路が無く、`run_main` は常に既定値で動いていた。ulimit・env も launcher まで届いておらず
（`LaunchOptions` が持つのは tmpfs・注入ファイル・IPC だけ）、label を `CreateStateRequest::with_annotations` へ渡す
経路も無かった。

## 決定: 状態ルート配下の 0600 の文書ファイル

置き場所は `<state_root>/@container-options/<id>`（ディレクトリ 0700・ファイル 0600）。`--root` と `<id>` だけから
導くため、supervisor の起動契約（argv）・特権ランチャー・`start_client`（plugin-cri と共有）は変えない。

| 役割 | 担当 |
| ---- | ---- |
| 書く | CLI の `create`（core の create より前。失敗したら inode を照合して巻き戻す）。入口は supervisor の `store::bind_generation`（世代の付与）・`store::prepare_create`（ロック・記録の不在の確認・残骸の掃除・書き込み）・`PreparedOptions::rollback`（巻き戻し）で、期限つきの作業スレッドで包むのは呼び出し側（#2774） |
| 読む | supervisor の `start`（`start_entry` の手順 2c。期限つきの作業スレッド） |
| 消す | CLI の `delete`（成功の後。同じ ID が再作成されていなければ。失敗は警告 1 行のみ。CDI の hook の作業ディレクトリも同じ掃除で消し、どちらが残ったかは `message` で示す）。plugin-cri の `create`（core の create の前。状態の記録が無い ID の残骸）と `delete`（core の delete の成功の後。記録が無くなった ID の文書。#2760） |

文書が無ければ既定値で動く（plugin-cri・従来のコンテナは書かない）。文書があって壊れている・権限が不正なら
手順 4 で cgroup にも launch にも触れずに止める（fail-closed）。手順 3 の中断起動の回復（CORE-2）は従来どおり先に走る。

### 却下した案

| 案 | 却下理由 |
| ---- | ---- |
| 制御チャネルで渡す | 作られるのが launch の後（手順 10）で、オプションを使う手順 4・7 に間に合わない |
| 継承 fd で渡す | 入口と特権ランチャーが fd 3 以降を閉じる（`start_contract`） |
| argv / env で渡す | env の値が `/proc/<pid>/cmdline`・`environ` に出る。`MAX_ARGS`（8）も超える |
| core の `StateRecord` へ同梱する | StateStore の型とスキーマ（plugin 境界の型）の変更が大きい。`state`・`inspect` に env が出る危険もある |
| supervisor に serde / toml を足す | 依存の追加（ユーザー承認制）。独自の長さ接頭辞形式で足りる |

## 文書の形式（`FCOPT1`）

符号化と復号を同じ型（`ContainerOptionsDocument`）に置く（REPAIR-2）。

```text
FCOPT1\n
<kind> <len>\n<len バイトの UTF-8>\n     （繰り返し）
```

- `kind` は閉じた語彙 `ulimit`・`env`・`ipc`・`shm-size`・`tmpfs`・`cap-drop`・`cap-add`・`read-only`・`init`・`network`・`add-host`・`dns`・`pasta`・`publish`・`health-cmd`・`health-interval`・`health-timeout`・`health-start-period`・`health-retries`・`cdi-device`・`cdi-env`(+ 作成世代の `gen`)。`len` は 10 進（先頭 0 と `+` は不可、7 桁まで）
- 値の改行を許すため行区切りではなく長さ接頭辞にする
- 中身は Docker 構文の生の文字列で、復号のたびに既存のパーサ（`Ulimit::parse` 等）へ通し直す（未信頼の入力として検証）
- 上限は確保の前に検証する: 全体 `ENV_MAX_TOTAL_BYTES + 256 KiB`、件数（ulimit 16・env `ENV_MAX_ENTRIES`・tmpfs
  `TMPFS_MAX_MOUNTS`）、kind ごとの 1 レコード長
- エラーは固定の英語文言で、値・パスを含めない。`Debug` は env の値を伏せる

## 各オプションの経路

| オプション | 経路 |
| ---------- | ---- |
| `--ulimit` | 文書 → `LaunchOptions::with_rlimits` → launcher が 16 種へ補完して `Rlimits` 段へ渡し、同じ集合を Running の状態記録（`state.json` の `rlimits`）にも書く。exec の再適用が launch と同じ制限を載せる |
| `--env` / `--env-file` | CLI が `--env-file` を利用者の権限で読み（検査は下記「`--env-file` の検査」）、`-e` が後勝ちで統合した `KEY=VALUE` を文書へ → `LaunchOptions::with_env` → `process.env` へ位置を保って重ねる（新しいキーは末尾）。PATH 解決もマージ後の env で行う |
| `--ipc` / `--shm-size` / `--tmpfs` | 文書 → 既存の `ContainerOptions::launch_options`（#2625） |
| `--cap-drop` | 文書の `cap-drop` kind（名前の生の文字列。1 件 32 バイト・最大 `MAX_DROP_NAMES` 件）→ 復号のたびに core の `parse_drop_list` で再検証（CRI の `drop_capabilities` と同じ正規化）→ `LaunchOptions::with_capability_drop` → launcher が config.json 由来の許可集合から除き、**狭めた同じ値**を launch の段と分離の記録（`launchIsolation.capabilities`。exec の再適用・inspect が見る）へ渡す。狭める方向のみ（SEC-1・#2775） |
| `--cap-add` | 文書の `cap-add` kind（`cap-drop` と同じ上限）→ 復号のたびに `cap-drop` と組で core の `resolve_add_drop` で再検証（既定外・`ALL` は `PERMISSION_DENIED`、同名・未知名は `INVALID_ARGUMENT`。CRI の `add_capabilities` と同じ規則）→ `LaunchOptions::with_capability_add` → launcher が drop の後に config.json 由来の許可集合の中でだけ戻し、その同じ値を launch の段と分離の記録へ渡す。config.json の集合を超える add は start が `PERMISSION_DENIED` で拒否する（許可集合を config.json より広げない。CLI-1・SEC-1・#4794） |
| `--label` | 文書を通さず、create 時に `CreateRequest::with_annotations` → `CreateStateRequest::with_annotations` で `state.json` の `annotations` へ |
| `--read-only` | 文書の `read-only` kind（本体は固定値 `true` だけ。`false`・空・重複は固定文言で拒否）→ `LaunchOptions::with_root_readonly(true)` → launcher が config の `root.readonly` と **OR** で実効値を 1 回だけ計算し、pivot 後の mount の `MOUNT_ATTR_RDONLY`・Landlock の root 規則・分離の記録（`launchIsolation.root_readonly`。inspect の `rootReadonly`）へ**同じ値**を渡す。指定が無ければ外部 bundle の値に従う。狭める方向のみで、`readonly:true` の bundle を書き込み可能に戻す経路は無い（`--read-only=false` は使い方エラー）。CLI は外部 bundle の `config.json` を書き換えない（CLI-1・SUP-12・CORE-5・SEC-1・#2828） |
| `--init` | 文書の `init` kind（本体は固定値 `true` だけ。`false`・空・重複は固定文言で拒否）→ `LaunchOptions::with_init(true)` → launcher が全段の後に PID 1 を自前の最小 init にし、子がエントリポイントを exec する。init は孤児を回収し、主の子の終了コード（シグナル死は `128 + n`）で終わる（`init-mechanism.md`）。指定が無ければ PID 1 はエントリポイントのまま。シグナルの転送は #512（SUP-8・CLI-1・#511） |
| `-p` / `--publish` | 文書の `publish` kind（1 件 64 バイト以下・`MAX_PORT_PUBLISHES` 件以下。`[<ipv4>:]<host>:<container>[/tcp\|udp]` の生の文字列）→ 復号のたびに net の `PastaPortForwards::parse_all` で再検証。ユーザー定義名の `network` と組でない文書は拒否する。検証済みの型で保持するだけで、pasta への反映は #1940 で実装済み（`pasta_attach` が引数へ連結）。CLI が文書へ書く処理は #3329 で実装済み（NET-9・NET-3・SUP-12・#3200） |
| `--network` / `--add-host` / `--dns` | 文書の `network`（1 レコード・64 バイト以下）・`add-host`（256 件以下・1 件 299 バイト以下）・`dns`（32 件以下・1 件 45 バイト以下）kind → 復号のたびに net のパーサ（`NetworkName::new`・`parse_add_hosts`・`parse_ip_addr`・`ResolvConfPlan::for_mode`）で再検証 → `network` は core の `LaunchNetworkMode`（`none` は `Loopback`、`host` は `Host`、`network` kind が無ければ `FromConfig`）へ写して `LaunchOptions::with_network` に渡す。`network` が無いのに `add-host` / `dns` がある文書は拒否する。`container:` は `Unimplemented`。ユーザー定義名は rootless の pasta 構成が #1940 で結線済み（rootful の参加指定は #3069・#3074）で、start の手順 2c が定義ストアの定義の存在と pasta 構成を照合し直す（#3329）。`add-host` / `dns` は start の手順 4b で hosts / resolv.conf へ書き（D9）、`launch_options` が `with_etc_files` で bind 対象にする（#1873）。Linux の CLI の `create` は `--network` を省略しても必ず `network none` を文書へ書く（既定の `none`。D4。したがって Linux の create は常に文書と作成世代の注釈を残し、`state` の `annotations` に世代が出る）。非 Linux は network 系の指定を `UNIMPLEMENTED` で拒否して書かない（NET-6・NET-12・SUP-12・network-wiring.md D4・D5・#3065） |
| healthcheck の定義（`--health-cmd` 等。**CLI の書き手は未実装**） | 文書の `health-cmd`（argv を 1 要素ずつ。`MAX_COMMAND_ARGS` 件以下・合計 `MAX_COMMAND_BYTES` 以下）・`health-interval`・`health-timeout`・`health-start-period`（64 バイト以下の時間文字列）・`health-retries`（20 バイト以下の整数文字列）kind（各 1 件まで。`health-cmd` が無く他だけの文書は拒否）→ 復号のたびに `HealthcheckDefinition::parse` と `HealthcheckSchedule::from_definition`（timeout 60 秒以下）で再検証 → `ContainerOptions::healthcheck` → start の入口が `HealthWiring`（Linux の本番は `ExecHealthProbeFactory`）を組み、monitor が世代ごとに周期実行する。定義が無ければ何も起動せず `health` も書かない。見出し行の上限は 32 バイトに上げた（`health-start-period` + 7 桁が 27 バイトのため）（SUP-4・TASK-161・healthcheck-exec-helper.md 12 章・#2953） |
| CDI のデバイス（書き手は plugin-cri の create〔CRI の `cdi_devices`〕。CLI の `--device` は未実装） | 文書の `cdi-device`（完全修飾名 `vendor/class=name`。128 件以下・1 件 256 バイト以下・重複は拒否）・`cdi-env`（create の時点で解決した env。256 件以下・合計 64 KiB 以下・`cdi-device` が無い文書は拒否）kind → `ContainerOptions::cdi_devices`・`cdi_env` → start が cgroup を作る前に名前を解決し直し、env が記録と違えば `FAILED_PRECONDITION` → cgroup の計画と起動オプションへ載せる（GPU-2・GPU-4・SUP-12・cri-devices-cdi.md） |
| `--pasta-path <絶対パス>` / `--pasta-path-search`（グローバル） | 文書の `pasta`（1 レコード・4096 バイト以下・重複は拒否）。作成時に net の `verify_pasta_binary` / `search_pasta_in_path` で解決・検証した実体の正規パス・識別（dev・ino・size・mtime・ctime・uid・mode）・版の日付を net の `PastaRecord` の本文で書く → 復号は本文の形だけを検証し（副作用なし）、起動の直前に `reverify_recorded_pasta` がバイナリを辿り直して記録と照合する（不一致は `FailedPrecondition`）。`network` がユーザー定義名のときだけ置ける（違えば `InvalidArgument`）。CLI が書く処理は rootless のユーザー定義名の解除（#3329）で有効、start 経路への結線は #1940、SEC-4 の監査の記録は #3330（NET-9・CLI-1・PLUG-11・SUP-12・rootless-network.md 12.4・#3199） |

`cap-drop`・`cap-add`・`read-only`・`init`・`network`・`add-host`・`dns`・`publish`・`pasta`・`health-*`・`cdi-*` の追加では版（`FCOPT1`）を上げない。CLI と supervisor は同じディレクトリから配布され、未知の kind は旧 supervisor が拒否する（fail-closed）ため、版を上げる利点が無い（#2775）。

core は supervisor の検証を信用せず `LaunchOptions::with_env` で件数・長さ・形式を再検証する。

## セキュリティ上の判断

- 特権の supervisor（`CAP_DAC_OVERRIDE` を持ちうる）に利用者指定のホストのパスを読ませない（confused deputy）。
  `--env-file` は CLI が非特権のまま読む。secrets / configs（ホストのパスを指す）は今回扱わない（下記）
- 読み取りは `O_NOFOLLOW`・`O_NOCTTY`・`O_NONBLOCK`、fstat で通常ファイル・所有者が実効 uid・group / other のビットなし・
  サイズ上限を確認し、`take` で上限つきに読む
- `--ipc=host` は明示指定のときだけ。ulimit の hard を継承値より上げる指定は `prlimit` の EPERM で起動失敗になる
  （黙ってクランプしない）
- env はディスク上の 0600 の文書に残る（Docker の config と同等）。ログ・エラーには出さない

### `--env-file` の検査（SEC-1・CLI-1・#4639）

`create` と `exec` へ秘密を渡すときは `--env` でなく `--env-file` を使う。`--env` の値は argv に載り、`/proc/<pid>/cmdline` から
同じホストの他のプロセスに見える。ファイルなら argv に載るのはパスだけになる。権限は 0600 を勧める。

`create` と `exec` は同じ `EnvFile::read` で読み、次のどれかに当たれば `INVALID_ARGUMENT`（終了コード 2）で、状態を変える前・
コマンドを実行する前に拒否する。どちらも `--env-file` は指定順に重ね、同じキーは `--env` が常に勝つ。

| 検査 | 拒否するもの |
| ---- | ---- |
| 種類 | 末尾の要素が symlink・通常ファイルでないもの（FIFO など）。途中のディレクトリの symlink は辿る |
| 書き込みの権限 | group か other が書けるもの（`mode & 0o022`）。umask 0002 の環境で作った 0664 も当たるので `chmod g-w` か 0600 にする |
| 所有者（Linux だけ） | 実効 uid でも root でもないもの。`sudo` で動かし、一般の利用者が所有するファイルを渡したときも当たる |
| 大きさ・形式 | 1 MiB 超・UTF-8 でないもの・`KEY=VALUE` でない行（空行と `#` で始まる行は読み飛ばす） |

- 書き込みの権限と所有者は、開いた fd の `fstat` で見る（検査と読み取りの間の差し替えを受けない）。他人が中身を変えられると、
  コンテナへ任意の env を入れられるため拒否する。他人が**読める**だけのもの（0644）は拒否しない（既存の `.env` の多くが当たるため）
- 所有者を macOS で見ないのは、実効 uid を安全に得る関数が Linux にしか無いため（新しい `unsafe` は足さない）。macOS の `create` は
  形式の検査のために読むだけで、起動オプションは `UNIMPLEMENTED` で拒否する
- Linux で実効 uid を取れないとき（`/proc` が無いなど）は、検査を飛ばさず `FAILED_PRECONDITION` で拒否する
- `exec` は、親が期限つきで検査し、委譲スコープで再実行した内側が同じパスを読み直して使う。値は argv・環境変数・一時ファイルの
  どれにも載せない。親の検査の後にファイルが緩められても、内側が同じ検査で拒否する
- `up` の `env_files` にも、書き込みの権限と所有者の同じ判定（`check_env_file_meta`）を通す。`up` から子の `create` へは、bundle の
  `env/`（0700）に 0600 で複製して `--env-file` で渡し、`create` が終わったら消す（stack-up-wiring.md「`env/` の寿命」）

## 残余・後続（REPAIR-3）

- **secrets / configs の CLI フラグ**: 文書の kind も未定義。ホストのパスを特権の supervisor が読む方式は confused deputy に
  なりうるため、fd の所有者照合か、CLI が非特権のまま開いて渡す方式を別に設計する（core の `launch_options.rs` の
  「未設計」と同じ課題）
- **同じ ID の並行 create / delete**: ID 単位のロック（`@container-options/@lock-<id>`、期限つき）を create の間と delete の削除の間に保持して直列化する。文書の I/O（ロック取得・掃除・書き込み・fsync・巻き戻し・`--env-file` の読み取り）は作業スレッドで期限つきに待つ（REPAIR-5）。期限切れで残った文書は状態が無いので次の create / delete が掃除する。文書の書き込みは親ディレクトリも fsync してから成功を返す（OCI-5）
- **plugin-cri の create・delete は残骸を掃除する（#2760）**: plugin-cri は文書を書かないので、状態の記録が無い ID の文書はすべて前のコンテナの残骸である。`create` は core を呼ぶ前、`delete` は core の delete の成功の後に、ID 単位のロックの下で「状態ストアが `NotFound`」を確かめてから消す（`container_options::store::remove_stale_bounded`。CLI の delete 後の掃除と同じ関数）。記録がある ID（重複 create の `ALREADY_EXISTS`、作り直された新しいインスタンス）の文書は、世代が一致するものも含めて消さない（読み取りに失敗したら fail-closed で消さない）。文書が無ければロックも作らない。失敗・期限切れ（ロック 8 秒・全体 10 秒）は best effort で、create / delete の結果は変えず、記録器の op `container_options_remove` の Failure と、delete 側は構造化ログ 1 行（`event: container_delete_cleanup`・`target: container_options`）で知らせる。`DeleteResponse` / `CleanupTarget` には語彙を足さない（plugin 境界の型を変えない）。掃除に失敗しても、文書は作成世代（`gen` レコード）を持ち、CLI の create が同じ値を状態記録の annotations（`io.fandhe.container.options-generation`）へ書く。supervisor の `start` は両者が一致する文書だけを採用し（`select_document`）、一致しない残骸は適用しない（前の世代の env・ulimit・`--ipc=host` を次のコンテナへ適用しない。SEC-1）。記録が世代を持つのに文書が無ければ `FAILED_PRECONDITION` で拒否する
- **exec・healthcheck の env**: launch の env 上書きは `exec::run_command_with_pidfd_env` の `launch_env`（`store::launch_env_for` が世代を照合して返す）で `process.env` の上、exec 固有の指定の下に重ねる。`launch_env_for` は記録した `cdi-env` → `env` の順で返し、前から後勝ちで重ねて launch の `merged_env` と揃える（#2774）。呼び出し元の配線は healthcheck #2441・CLI の exec #2626（いずれも実装済み。CLI の exec は文書の欠落・世代不一致で exec しない）
- **stack**: `Service::create_option_args` が env・env_files・labels を create の引数列へ写すところまで。`up`
  からの結線は TASK-155、ulimit・tmpfs のスキーマは #586・#862
- **`--audit-policy` の CLI からの受け渡し**: CLI の `start --audit-policy <best-effort|strict>` が、指定時だけ supervisor の argv へ渡す（`start_client::StartOptions`。未指定は supervisor の既定 best-effort。plugin-cri は渡さない。SEC-4・#2761）
- **実機での観測**: `crates/cli/tests/start_stop_delete_real.rs` が、`--ulimit nofile=256:512`・`--env` を付けたコンテナ内の `/proc/self/limits`・environ の値を照合する（実機前提。CI の `platform-ci` ubuntu が成功行を照合。SUP-12・#2761）
