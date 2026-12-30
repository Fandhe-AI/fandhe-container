# バックエンド plugin の検証後の起動と RPC の配線の設計

執筆時、非 Linux（macOS）の CLI は plugin の発見・レジストリ・信頼性検証・許可済みハッシュ照合までで止まり、全段階を通っても `BackendFailure::NotInvokable` を返していた（#4705 で macOS は core の入口 `open_backend_runtime` を通り、peer 監査の中継を配線し、死活確認（ping）を 1 往復してから `DetachedLifecycleUnsupported` で止まる形に変わった。create などの操作の往復は 4.4 の段階 2 の後）。本書は、検証済みの plugin を起動し、`ContainerRuntime` の呼び出しを長さ接頭辞フレームの RPC として転送する「配線」の設計をまとめる。

> **位置づけ**: TASK-115・TASK-79 追補（#1869）の設計。2026-11-13 にオーナーが 5 章の 13 項目をすべて推奨どおり承認した（#2232。判断シート節 2）。実装 issue は 8 章（W1〜W10 は実装済み）。

- 対象ビヘイビア: PLUG-1・PLUG-2・PLUG-4・PLUG-7・PLUG-11・PLUG-12・SEC-4・REPAIR-3・REPAIR-4・REPAIR-5・CLI-1・MAC-1・CORE-1（関連: MAC-4・WIN-1・ERR-1・ERR-2・CRI-7）
- 対象タスク: TASK-115（#384）・TASK-79（#637。TASK-79.4〔#641〕の残り）追補。関連 TASK-110（#257）・TASK-122（#275）・TASK-114（#456）。MS-3・MS-5・MS-6、Phase 7（#58）
- 出典: spec の `04-behavior/plugin-system.md`・`api-cri.md`・`screen-cli.md`（ID のみ参照し、本文は写さない）
- 前提の決定済み issue: #1320（起動対象の型）・#1319（環境変数）・#1322（計装アダプタの配置）・#1415（Windows の実行構成）・#1539（macOS の信頼性検証）

## 1. 背景

doc は本配線を「TASK-114」と書いているが、TASK-114 の open issue（#456・#458〜#461・#849・#850）は CRI の gRPC 経路で、長さ接頭辞フレームのバックエンド plugin の起動と `HashVerifiedPluginFile` の受け渡しは扱っていない。#1539 のオーナー判断（2026-10-12）が「残っている別件」とした範囲が本 issue である。core / plugin 境界（PLUG-1）と拡張点トレイト `ContainerRuntime` に関わるため、実装の前に設計を決める。

## 2. 現状（main `8fe23c0d` 時点）

- `crates/cli/src/commands/plugin_backend.rs` の `backend_failure` は、発見 → `PluginRegistry::from_candidates` → `verify_candidate` → `PluginVerificationMethod::default().verify`（空の一覧で全件拒否）→ `NotInvokable` の順に進む。PATH 由来の候補もレジストリへ渡している（#4671 で変更: 登録前に除く。`DiscoveryReport::registry_without_path`）
- `plugin_discovery`・`plugin_trust` は `plugin` feature で区切られていない（`crates/core/src/lib.rs`。区切られているのは `plugin` の再エクスポートだけ）。cli は core を既定 feature（`plugin` 有効）で使う
- 起動 API（`crates/plugin/src/lifecycle.rs` の `call_once`・`ResidentPlugin`・`PluginSession`）に本番の呼び出し元は無い
- 起動 API の期限の定数: `ONE_SHOT_TIMEOUT_DEFAULT` / `_MAX` 10 秒・`PLUGIN_EXIT_TIMEOUT` 5 秒・`PLUGIN_REAP_TIMEOUT` 2 秒・`RESIDENT_START_TIMEOUT_DEFAULT` / `_MAX` 10 秒・`UDS_RPC_TIMEOUT_DEFAULT` / `_MAX` 10 秒（`RpcTimeout` は 10 秒を超える値を作れない）
- plugin-macos の期限: `LAUNCH_TOTAL_TIMEOUT` 7 秒・`LAUNCH_START_TIMEOUT` 3 秒・`LAUNCH_STOP_TIMEOUT` 2 秒・`CREATE_VALIDATION_TIMEOUT` 3 秒・`SHUTDOWN_BUDGET` 4 秒・`FRAME_DEADLINE` = `UDS_RPC_TIMEOUT_DEFAULT`
- plugin-macos の暫定ワイヤー契約は `Vec<String>`（先頭要素が操作名。#4691 で型つきの本体へ置き換えた）。VM の登録は plugin プロセスのメモリ上にあり、終了時に `stop_all` で停止する。platform-macos の `Vm` は `Drop` で停止を要求する。型なしの受信ループの再 export は #2281 で外した。操作ごとの扱い（create・start・stop・kill・state はゲスト内 CLI への中継、delete は中継の後の VM の停止）は [macos-shared-vm.md](macos-shared-vm.md) を正とする
- `ControlMessage<T>` のエンベロープは未知のフィールドと配列形を拒否する。「項目を足すときは `PROTOCOL_VERSION` を上げる」と doc にあり、設計時は `PROTOCOL_VERSION = 1`（#4662 で 2 に上げた）
- `ContainerRuntime` は同期・`&self`・`Send + Sync`・dyn 互換。要求型（`CreateRequest { id, bundle }` 等）は serde を derive していない。契約 4 は「core にはこのトレイトの実装を置かない」
- `ResidentPlugin::call` は `&mut self`。Linux では起動したスレッドが終わると plugin が SIGKILL される（`PR_SET_PDEATHSIG`）
- `crates/cli/src/main.rs` は終了時に `take_pending_child_cleanup_failures` をすでに呼ぶ
- supervisor の bin と起動経路は Linux 限定（`systemd-run --user`）。CLI 全体の期限を表す定数は無い
- 兄弟の設計（設計時は未マージ。いずれもマージ済み）: #2198（#1868。2026-11-13 に #2231 で承認）は「許可済みハッシュ一覧の読み込み API を `plugin_trust` に置き、#1869 の共通入口が呼ぶ。呼び出しごとに読み、キャッシュしない」「PATH 由来の候補を登録前に除く」。#2197（#1862。判断は #2230）は「Windows ホストでは plugin を発見も起動もしない」。#2195（#1856）は `PluginLaunchTarget::from_verified_file` を追加した

## 3. 前提と制約

- 決定済み: #1320・#1319・#1322・#1415・#1539、#280
- CORE-1: 中央の常駐デーモンを持たない。監視はコンテナごと
- 依存の向きは core → plugin。plugin crate は core に依存しない
- `make check-cli-backend-deps` を維持する（cli は `platform-*`・`plugin-macos`・`plugin-windows` へ依存しない）
- 依存の追加は前提にしない（serde は境界の crate にすでにある）

## 4. 決める項目

### 4.1 配線の置き場所（1 本の入口）

- 推奨: core に新モジュール `crates/core/src/plugin_backend.rs`（名前は仮。`#[cfg(feature = "plugin")]`）を置き、次を 1 つの公開入口（例: `open_backend_runtime(BackendKind, &BackendOpenOptions) -> Result<BackendRuntime, BackendOpenError>`）にまとめる: 発見 → PATH 由来の除外 → レジストリ → `verify_candidate_audited` → 許可済みハッシュ一覧の読み込み（#1868 の API）→ `verify_hash` → `PluginLaunchTarget` への変換 → `PluginSession::start` → 型つき proxy（`Box<dyn ContainerRuntime>`）
  - `BackendKind` は閉じた列挙（macOS だけ。将来 microvm）。外部入力から plugin 名を組み立てない
  - `BackendOpenError` は `kind()`（閉じた列挙）と固定文言だけを持ち、パス・plugin 名・plugin から来た文字列を含めない。詳細は監査の記録だけに載せる
- feature との関係: 入口全体が `plugin` feature の下にあるので、feature を切ると起動できる経路そのものが無くなる（検証だけが抜けて起動できる構成は作れない）。`plugin_discovery`・`plugin_trust` は feature で区切らないままにする（起動しないので fail-open にならず、Linux の検証の試験と #1868 の読み込みが feature に依らず使える）。cli は `cfg(feature)` を持たず core の既定 feature を使い続ける
- cli の責務: `plugin_backend.rs` は「`--root` の検証 → core の入口を呼ぶ → `BackendOpenError::kind()` を固定文言の表へ写す」だけにする
- 契約の修正: `container_runtime.rs` の契約 4 を「バックエンドの実装は置かない。plugin 境界へ転送する proxy だけは core に置く」に改める
- 採らない選択肢: cli に入口を置く（cli が起動 API と監査 sink の配線を持ち、CRI 経路〔TASK-114〕と共有できない）・plugin crate に置く（core の型を参照できず依存の向きが逆になる）

### 4.2 起動対象の受け渡し

- 推奨: #1320 のとおり、`HashVerifiedPluginFile` → `PluginLaunchTarget::from_verified_file`（#1856・PR #2195）の変換を 4.1 の入口の中の 1 か所でだけ行う（#1857 の機械判定の対象もこの 1 か所）。検証から起動まで保持した fd だけを使い、パスを開き直さない。`path()` / `resolved_path()` は表示と監査にだけ使う
- macOS は実体のパスで起動し、spawn の直前（再起動のたびも）に `lstat` の dev / ino を保持 fd と照合する（#1866 で実装済み）。残余は、確認から exec までの窓での同じ UID または root による差し替えで、PLUG-11 の脅威の外
- `PluginLaunchTarget` は入口の外へ出さない

### 4.3 型つき proxy

**ワイヤー DTO の置き場所**

- A（推奨）: `fandhe-container-plugin` に新モジュール（例: `runtime_rpc`）を作り、`RuntimeRequest`（`Create`・`Start`・`Kill`・`Stop`・`Delete`・`State`・`Ping`）と `RuntimeResponse`（`Status { id, state, pid, exit_code }`・`Deleted`・`Pong`）を serde（externally tagged・snake_case・`deny_unknown_fields`）で定義する。core の proxy が core の型と DTO を相互に変換する（向きは core → plugin のまま）。plugin-macos / plugin-windows は core に依存しないまま DTO を使え、外部の plugin 作者がリンクするのはこの crate だけで済む。新しい依存は要らない
- B: DTO を core に置き、plugin-macos → core の辺を確定させる（`docs/architecture.md` の「想定」を確定にする）。外部の plugin 作者が core（Apache-2.0 単独・重い）にリンクすることになる
- **判断事項（ライセンス）**: A では新しいコードが `MIT OR Apache-2.0`（`fandhe-container-plugin` のライセンス）で公開される。境界の契約のコードなので crate の目的には合うが、ライセンスの判断なのでユーザーへ確認する

**ID の検証**: proxy は `MessageId` をセッションごとに 1 から単調に増やす。応答の id が要求と違う、または `Request` が返った場合はプロトコル違反として、セッションを閉じ（子を kill・回収）、`DataLoss` を返す（fail-closed。再利用しない）。この検証は core の proxy に置く。

**エラーの写像**: `PluginErrorCode` → core の `ErrorCode` の対応表を proxy の中の関数 1 つに置く。同名のコードは 1 対 1、表に無いものは `Internal`。plugin が返した `message` は信頼できないので `TraitError` の message へ流さず固定文言（例: `plugin backend returned <CODE>`）にする。元の message を切り詰めて監査・`OpRecorder` に入れるかは実装 issue で決める（推奨は入れない）。

**フレームの形**: PLUG-2 の長さ接頭辞フレームとエンベロープは変えず（IO-1 とは別物）、本体の型だけを `Vec<String>` から DTO へ替える。旧い本体は復号できないので `PROTOCOL_VERSION` を 1 から 2 へ上げ、組み合わせが合わないときはヘッダ検証で失敗させる（推奨）。影響範囲: `crates/plugin` の `frame`・`message` の試験、plugin-macos と plugin-windows の `frame_loop`・`adapter`・e2e の試験、plugin-mcp の uds（フレームを使うかを実装 issue で確かめる）、`core::plugin` の再エクスポートの試験（`PROTOCOL_VERSION == 1` を確かめている）。

**並行性**: トレイトは `&self + Send + Sync`、`ResidentPlugin::call` は `&mut self`。proxy はセッションを `Mutex` で包み、1 往復ずつ直列に実行する。Linux の常駐 plugin はセッションより長く生きるスレッドから起動する（pdeathsig の規則）。CLI は main スレッドから起動する。

**未決の問題（解かずに書き出す）**: core の `CreateRequest` は `{ id, bundle }` だけだが、plugin-macos の create は kernel・initrd・cmdline・console_log・共有の組を要求する。

- (a) plugin が bundle の `config.json`（`mounts[]`）と、固定の導入先にあるゲストのカーネル・initrd から組み立てる（推奨。core の型と CRI-7 を変えずに済む）。この場合 bundle の検証を plugin 側でもう一度行う（`SharedDirectoryPath::try_new` を使い続ける）
- (b) `CreateRequest` に OS 固有の拡張フィールドを足す（CLI-1 の「上位 crate へ OS 固有型を漏らさない」に反する）
- (c) proxy が bundle から組み立てて DTO の create に載せる（core が macOS の VM 構成を知ることになる）

stop・kill・delete・state は plugin-macos がゲスト内 CLI へ中継する（#2281・MAC-4。扱いは [macos-shared-vm.md](macos-shared-vm.md) を正とする）。中継で守れない指定は副作用の前に `UNIMPLEMENTED` で断り、実装済みのふりをしない（REPAIR-3）。

**W7 の決定（2026-12-01・開発者の判断。#4691。(a) は #2232 のオーナー判断 2026-11-13 で承認済み）**

- 依存: plugin-macos は `serde`・`serde_json` を workspace の依存として使う。`Cargo.lock` に新しいパッケージは入らない
- カーネルと initrd の置き場所: 既存の決まりが無いため固定の `/usr/local/libexec/fandhe-container/guest/Image` と `.../guest/initrd.img`（`GUEST_KERNEL_PATH`・`GUEST_INITRD_PATH`）。環境変数での差し替えは設けない
- cmdline: 固定の定数 `console=hvc0`（`GUEST_CMDLINE`）。コンソールログは置かない
- `config.json` の `mounts[]` の扱い（`type` の値で分ける。`type` が無いものは知らない種類として扱う）:
  - `proc`・`sysfs`・`tmpfs`・`devpts`・`mqueue`・`cgroup`（`GUEST_PROVIDED_MOUNT_TYPES`）: ゲスト側が自分で用意する種類として、ホストからは共有せずに通す。普通の OCI bundle の既定の項目のため、断ると普通の bundle が全部失敗する。Linux 側の対応物は core の `oci_runtime/implicit_mounts.rs`（core の内部で destination ごとの分類のため、core に依存しない plugin-macos からは使わない）
  - `bind`（`type` によらず `options` に `bind`・`rbind` を持つものを含む）: 固定の文言 `bind mounts are not supported on macOS yet`（`UNIMPLEMENTED`）で断る。virtiofs で共有するだけでゲスト内にマウントしないと、create は成功するのにコンテナからは見えず別の場所に読み書きする（成功のふりになる）ため、黙って通さない
  - それ以外の種類（`type` なしを含む）: 固定の文言 `mount type is not supported`（`UNIMPLEMENTED`。OCI に正当にある種類でも本 plugin が扱えないため）で断る
  - `config.json` が読めない・4 MiB を超える・JSON として不正・`mounts` の件数が 1,024 件または 1 件の `options` が 64 件を超える場合は `INVALID_ARGUMENT` の固定の文言で断る。いずれも入力値（パス）を返さない
- bind の受け入れ（後続。#5006）: virtiofs で共有したうえでゲスト側が `/mnt/fandhe/<tag>` にマウントし（既存の決まり。`console=hvc0` とコンソールログでマウントの結果を確かめる）、`/mnt/fandhe/<destination>` からコンテナ内の destination へ写す。コンソールログはそのインスタンスの状態ディレクトリの中に置く。plugin-macos はインスタンスの状態ディレクトリを持たず新しい形が要るため、W7 には入れない
- stop: ゲスト内 CLI の `stop --signal 9` を中継する。`signal` 9（SIGKILL）・`grace_ms` 0 だけを受け、ほかは副作用の前に固定の文言 `only SIGKILL with no grace period is supported for stop on macOS yet`（`UNIMPLEMENTED`）で断る。中継するゲストの stop は待たずに返る形（`--guest-signal-only`）で、猶予を stop と kill の 2 回の中継で組むと途中の失敗の扱いが増えるため。core の stop は Kill と State の照会で組み、Stop RPC を使わない。扱いは [macos-shared-vm.md](macos-shared-vm.md) を正とする
- bundle は Windows で `/` 始まりの絶対パスを作れない（`RuntimeBundle` の検証）。状態管理の単体試験は、試験専用に bundle を一時ディレクトリ配下へ読み替えて全 OS で回す。symlink を使う検証だけ unix に限る
- proxy の create は `/` で始まらない bundle（Windows のホストのパス）を往復せずに `INVALID_ARGUMENT` の固定の文言 `bundle must be a guest absolute path; host paths are not mapped by the plugin backend` で断り、パスは載せない。NUL・長さの違反は従来の `request cannot be encoded for the plugin backend` のまま（扱いは 4.9 の Windows）

### 4.4 都度起動と常駐の選び方・常駐の寿命

- 事実: VM は plugin プロセスのメモリ上にあり、plugin が終了すると停止する。CLI の create・start・stop・delete は別プロセスなので、CLI が plugin を持つ形では、start で起動した VM がその CLI の終了とともに止まる
- A: CLI が都度起動・常駐のセッションを 1 コマンドのあいだだけ持つ。CORE-1 に合うが、コマンドをまたいで VM を保てない
- B: コンテナごとの保持役（CORE-1 に合う。Linux の supervisor と同じ考え方）が常駐 plugin を持ち、ほかの CLI コマンドは保持役と話す。supervisor は今 Linux 限定なので、macOS へ移すか macOS 専用の軽い保持役を作り、CLI と保持役の経路も新しく決める必要がある
- C: plugin-macos が自分でデタッチして待ち受け、CLI が再接続する。#395 の「plugin は connect 側だけ」と PLUG-12（接続後は socket を残さない）に反するので採らない
- 推奨:
  - 段階 1（本配線の範囲）: A。モードは `PluginMode` で操作ごとに決め、ping と create の検証は都度起動にする。start は「同じ CLI プロセス内で VM を保つ必要がある」ので、コマンドをまたいで保てないことを固定の `FailedPrecondition`（新しい `BackendFailure` の値）で正直に返す
  - 段階 2: B を正式な方式として別の設計 issue で決める。`macos-vm-strategy.md` の未決事項「VM を保持する主体と寿命」（#370）と同じ論点なのでそこで一緒に決める。本書では方向（コンテナごとの保持役・中央の常駐デーモンは持たない）だけを推奨する
  - 段階 2 の配線の状況: macOS の `start`・`kill`・`state` は保持役（`<--root>/@vm-keeper`）へ中継する（cli の `keeper_relay`。#2281・MAC-4）。それ以外のコマンドは段階 1 の `FailedPrecondition` のまま。分け方と記録は [macos-shared-vm.md](macos-shared-vm.md)「#2281 ③ の記録」
- 常駐の寿命は起動したプロセス（段階 1 では CLI）のセッションと同じ。`PluginSession::shutdown` または `Drop` で kill・回収する

### 4.5 期限（REPAIR-5）

既存の定数で入れ子にする。新しい数値は決めない。

| 段階 | 期限 | 根拠 |
| ---- | ---- | ---- |
| 都度起動（spawn → 応答） | `OneShotTimeout`（既定 = 上限 10 秒） | lifecycle |
| 常駐の起動（spawn → accept） | `ResidentStartTimeout`（既定 = 上限 10 秒） | resident |
| 1 往復 | `RpcTimeout`（上限 10 秒） | transport |
| 応答後の終了待ち / 回収 | `PLUGIN_EXIT_TIMEOUT` 5 秒 / `PLUGIN_REAP_TIMEOUT` 2 秒 | lifecycle |
| plugin 側の start | `LAUNCH_TOTAL_TIMEOUT` 7 秒（< 1 往復の 10 秒） | plugin-macos |
| plugin 側の終了 | `SHUTDOWN_BUDGET` 4 秒（< 終了待ち 5 秒） | plugin-macos |

- stop: `StopRequest::grace` は 10 秒を超え得るが `RpcTimeout` は超えられない。推奨は、proxy が stop を「SIGTERM の kill RPC → 期限つきの state RPC でポーリング → 猶予が過ぎたら SIGKILL の kill RPC」に分け、どの往復も 10 秒以内に収めること。代案は DTO の stop に猶予を載せ plugin 側で待つ方式で、`grace` が 10 秒 − 余裕を超える指定を `InvalidArgument` で拒否する。#2232 で推奨が承認された。plugin-macos の stop は SIGKILL・猶予 0 だけを受ける（4.3 の stop）
  - 実装（W9・#4692）: 推奨の形を採った。最初の kill は `StopRequest::signal`（既定 SIGTERM）、照会の間隔は `wait_exit` の既定（100 ミリ秒）を使い回す。猶予 0 は照会しない。kill が `FailedPrecondition` なら state を 1 回読み直し、stopped なら返す。SIGKILL の後の終了は待たない（待つ期限は本書に無いため）。猶予は最初の kill の応答から数え、猶予の切れ目で照会の往復が飛んでいれば、SIGKILL はその往復の期限と後片付けの分まで遅れうる（有界）。照会の間に state が返した `Timeout` は経過時間によらず猶予切れとみなさずそのまま返す（照会自身の期限切れとは別の値で区別する）。2 回の kill はどちらも停止の意図つき（kill の DTO の `stop_intent`。省略は偽で、素の kill のワイヤー形は変わらない）で送り、plugin-cri は stop と同じ意図つきの signaler へ回す（SUP-9。外からの kill と区別し再起動の方針の対象から外す）。停止の意図は init だけが受ける。`all_processes` との組は core の構築子（`KillRequest::with_stop_intent`）と、受け側の DTO → 要求の変換（`KillRequest::try_from(&KillBody)`）が副作用の前に `InvalidArgument` で断る（cgroup 全体の kill は signaler を通らず意図を残せないため。#5010）。意図つきの kill は `stop_intent` を知らない旧い plugin では未知フィールドとして拒否される（fail-closed）。plugin-macos は意図つきの kill をゲスト内 CLI の `stop --signal <n>` へ中継する（#2281・MAC-4）
- wait_exit（W9・#4692）: `WaitExitRequest::timeout`（最大 24 時間）も 1 往復に載せない。proxy は `wait_exit` をトレイトの既定と同じ照会の繰り返し（stop の照会と共有する `wait_exit_polling_with`）で上書きし、state RPC を `poll_interval`（既定 100 ミリ秒）ごとに送る。どの往復の期限もセッションの値（10 秒以内）のままで、新しい数値・往復ごとの期限は足さない。往復は始めたら止められないため、期限と取り消しは往復の合間に確かめ（照会の間の待ちは 10 ミリ秒刻み）、戻りは自分の state 1 往復分（往復の期限と後片付け）まで遅れうる。セッションのロックの取得待ちも期限・取り消しに含む（他スレッドの往復が握る間は 10 ミリ秒刻みで取り直し、期限か取り消しで往復を始めずに戻る。待ったうえで取れたら送る前にもう一度確かめる。stop の照会も猶予で打ち切る）。トレイトの契約の「有界の刻み」をこの 1 往復として読む。期限が短くても最初の 1 回は照会し（ロックを待たずに取れた場合）、期限を過ぎて届いた stopped は返す。state のエラー（`Timeout`・`NotFound` を含む）は再試行せずそのまま返す。plugin-macos は state をゲスト内 CLI へ中継する（#2281・MAC-4。扱いは macos-shared-vm.md を正とする）。Windows ホストは入口が `UnsupportedHost` で止まるため変わらない。限界: 期限切れと state の往復の `Timeout` は同じ code（区別は message だけ）で、cri の終了 watcher のように `Timeout` を「続行」と読む呼び出し側へ proxy を繋ぐ前に区別が要る。都度起動のモードでは照会 1 回ごとに plugin の起動と記録行 1 行が伴う（stop の猶予も同じ）。長い待ちで負荷が問題になったら、常駐のモードか終了の通知への切り替えを再評価する
- CLI 全体の期限: 「1 コマンドの期限 = 起動の期限 + 各往復の期限の和 + 終了待ち + 回収待ち」という関係だけを書く。CLI 全体の上限を新設するかは未決（7 章）

### 4.6 環境変数と起動引数

- #1319 の決定（既定は空で `FANDHE_CONTAINER_PLUGIN_SOCKET` だけを渡す。追加は呼び出し側が名前と値を明示し plugin crate が検証する。API は #1858）に従う
- plugin-macos: 推奨は「追加なし」から始めること。`HOME` / `TMPDIR` が要るかは**未確認**（#1628 の実機での実行で確かめる）。platform-macos・plugin-macos のコードは `HOME`・`TMPDIR` を `env::var` で読んでいないが、Virtualization.framework など OS の層が暗黙に使う可能性は確かめていない。要ると分かったら、値を検証（絶対パス・自 UID 所有・group / other 書き込み不可）して #1858 の API で渡す
- Windows のホスト用の変数は扱わない（#1415・#1319）
- 起動引数: core の入口は `BackendOpenOptions::launch_args`（`BackendLaunchArgs`。既定は空）を往復ごとの起動の argv にそのまま渡す。plugin-macos 用の `BackendLaunchArgs::macos` は `--share-root=<絶対パス>`・`--console-log-dir=<絶対パス>` を組み、形（UTF-8・NUL なし・絶対・`/` だけでない・`/` 区切りの `.` / `..` の要素なし）と合計の大きさ（`PLUGIN_ARGS_MAX_BYTES`。argv を組む前に借用のまま数え、超過では確保しない）だけを見る。`\` は macOS・Linux では名前の一部なので区切りとして扱わない（`Path::components` と同じ読み方。`\` を含む形の扱いは plugin 側の起動時検査に任せる）（実在・所有者・symlink は plugin 側の起動時検査。MAC-4・#2281）。段階 1 の CLI は空のまま渡す（都度起動では VM を保てないため）。常駐の保持役は `open_backend_resident`（plugin を常駐の子として起動し、`ping`・`shutdown` で死活確認と回収をする入口）で引数つきで起動する（[macos-shared-vm.md](macos-shared-vm.md) の「#2281 ② の記録」）

### 4.7 監査と計装

- peer 認証の拒否（当初案。実装は下の W5 の箇条書き）: core に `PeerAuthObserver` の実装 `AuditPeerAuthObserver` を置き、拒否 1 件につき 1 件記録する。フックはブロックする I/O をしない契約なので、拒否はメモリの有界バッファにため、呼び出しが戻った後に書く。socket のパスは監査の記録にだけ載せ、CLI の出力には出さない
- CRI の gRPC 経路の peer 拒否（#2484 で配線済み。本書の承認状態とは独立）: plugin-cri が受付側なので、plugin 境界をまたがず plugin-cri のプロセス内で core の `ControlAuditRelay` → `FileAuditSink`（同じ `@audit.log`）へ書く。層は `plugin_peer`（理由は `plugin_peer_uid_mismatch` 等の閉じた語彙。パスは socket、uid・pid の値は載せない）。フックは有界キューへ `try_send` するだけで I/O をせず、専用 thread が sink へ書く（文字列の `drain_lines` ではなく型つきの `AuditRecord` を渡す点が上の形との差）。あふれ・書き込み失敗は固定語彙の行で stderr に残す。記録経路を作れなければ（Linux）起動しない。非 Linux は #2430 の判断待ちで stderr のみ。長さ接頭辞フレームの経路（core が接続する側）は上のとおり W5
- 長さ接頭辞フレームの経路の peer 拒否（W5・#4689）: `BackendOpenOptions.peer_audit` は `PeerAuditTarget`（`Relay(Arc<ControlAuditRelay>)` か `Unavailable` の 2 値）で受け、`FileAuditSink` を直接渡せない。`FileAuditSink` は記録ごとに fork するため単一スレッドでしか書けず、多スレッドの呼び出し元からは書けないため。macOS・Linux の CLI は単一スレッドのうちに中継を作り、中継越しに `FileAuditSink`（`@audit.log`）へ書く（#4705 で配線済み。中継を作る関数は core の `open_peer_audit_relay` で、cli は入口の直前で呼ぶだけ。macOS では作った後の `probe` をしない。probe の書き込み確認が Linux の `O_TMPFILE` だけで macOS では常に失敗するため。書けない記録先は記録のときに失敗として数える）。信頼性検証の sink とは欄を分ける。フック `on_rejection` は件数上限（`UDS_ACCEPT_PEER_REJECTION_LIMIT` + 1 = 17 件）の箱に積むだけで、超えた分は欠落として数える。呼び出しが戻った後に `record_until` でまとめて送り、期限は `RECORD_WAIT_LIMIT` の 1 回分を全件で分け合う。届かなかった分・欠落は `OpRecorder` に数え、固定の 1 行（`PEER_AUDIT_UNDELIVERED_LINE`）を stderr に出す。stderr が書けるようになるのを最大 200 ms 待ち、書けなければその行は捨てる（#6076。判定は `poll` で、空きが少し残っていても捨てることがある）。残る穴: `poll` が書けると答えても、この書き込みは読み手が動くまで戻らないことがある。判定の直後に同じ pipe の別の書き手が空きを埋めたとき、macOS の名前付き FIFO で空きが行より小さいとき、macOS の `/dev/tty` で端末の出力が止まっているとき（#6088）。Ctrl-C などのシグナルで終わると、ためた拒否は書かれない（`Drop` での flush も走らない）。送受信の途中の期限切れは中継を壊し（helper を止める）、以後その中継への記録は（同じ中継を渡した信頼性検証の分も）失敗に数える
- plugin-net の応答の拒否（#3074）: supervisor の `NetPluginClient` が、壊れた応答と要求に合わない応答を同じ `AuditPeerAuthObserver` で記録する（理由は `plugin_peer_response_violation`。[network-wiring](network-wiring.md) D12）
- 信頼性検証の拒否: 入口は `verify_candidate`（記録なし）ではなく `verify_candidate_audited` を使い、同じ sink へ書く
- 起動 API の observer（`call_observed` の `PluginCallRecord` / `OneShotRecord` / `ResidentCallRecord`）: #1322 のとおり、proxy を配線する場所（4.1 の core のモジュール）で `OpRecorder` へ渡す。CLI は今の `production_runtime` が持つ `OpRecorder` を入口へ渡す
  - W6（#4690）で配線済み: `SessionExchange` が `BackendOpenOptions.recorder` を受け、往復 1 回につき操作名（都度起動は `plugin.call_once`）の成否と所要時間を 1 件入れる（成功・失敗・期限切れのどれでも 1 件。エラーコード別の名前は作らず、内訳は `plugin_backend_call_*` が持つ）。記録の失敗は往復の結果を変えない。stderr の JSON Lines は出さなくなった。CLI の macOS の経路は入口の記録器を op ログの出力へ渡す（#4705）。`production_runtime` の記録器と 1 つにするのは、段階 1 が入口の後に `DetachedLifecycleUnsupported` で止まり `production_runtime` へ届かないため、段階 2（#370）で行う
- `Drop` 時に延期された後始末の記録: CLI の `main.rs` が終了時に `take_pending_child_cleanup_failures` を呼ぶので追加配線は要らない。段階 2 の保持役（`crates/supervisor/src/vm_keeper.rs` の `run_main`）も終了時に取り出して回転ログへ出す
- sink の書き込み失敗: SEC-4 に従い黙って捨てず、`audit-delivery.md` の方針に合わせる

### 4.8 許可済みハッシュ一覧と PATH 由来の候補

- #1868（PR #2198。#2231 で承認）の決定に乗せる: 入口が `plugin_trust` の一覧の読み込み API を呼び、呼び出しごとに読み、キャッシュしない（CORE-1）。一覧が無いときは全件拒否、読めない・不正なときはエラーで止める
- PATH 由来の候補は #2231 の決定 (7)（登録前に除外し、警告は残す）に合わせる
- I5（cli へ一覧の読み込みを配線する。#4697）は本書の入口（W4・#4684）に依存させ、W8 とは別 issue にした（#2231 の決定 (11)）

### 4.9 対象の OS と plugin・TASK-114 との分担

- macOS（plugin-macos）: 主な対象
- Linux: plugin を介さず core を直接呼ぶ（今のまま）
- Windows: #1415 の決定と #1862（PR #2197・#2230）の設計により、ホストでは plugin を発見も起動もしない。ゲスト内の core は Linux の経路を使う。plugin-windows の doc は「proxy が spawn する」とは書かない
  - Windows のホストで proxy の create を通る経路は持たない（#4992。入口は発見の前に `UnsupportedHost`、CLI は `TrustNotPerformedOnHost` で止まる）。ホストのパスをゲストの位置へ写すのは起動役で（[windows-execution-layout.md](windows-execution-layout.md) 5 節）、proxy・plugin は写さない。試験などで proxy を直接作ってホストのパスを渡したときの拒否（4.3）は仕様とする
- plugin-mcp: MCP クライアントが起動する前面のサーバーで core が起動するものではないため、この入口には乗せない。結線とフレーミングは #3457 で追う
- plugin-microvm: 将来この入口（`BackendKind` に値を足す）に乗せる候補。本書の範囲外
- TASK-114（CRI の gRPC 経路）との分担: 共有するのは入口のうち「発見 → 検証 → 起動対象」の部分だけ（関数として切り出す）。gRPC の接続と `ContainerRuntime` の proxy は別（plugin-cri は gRPC サーバーで、本書の長さ接頭辞フレームの proxy は使わない）。その peer 拒否の監査は、受付側の plugin-cri が自プロセス内で core の監査ログへ書く形で #2484 に配線済み（4.7）

### 4.10 CLI の失敗の分類

- `BackendFailure::NotInvokable` をやめ、`BackendOpenError::kind()` に対応する固定文言の値へ置き換える。案: `LaunchFailed`（`Unavailable`。spawn・接続・peer 認証の失敗）・`TimedOut`（`Timeout`）・`ProtocolViolation`（`DataLoss`。ID の不一致・不正なフレーム）・`DetachedLifecycleUnsupported`（`FailedPrecondition`。4.4 の段階 1）（一覧の失敗は #2231 の決定 (10) で `AllowlistMissing`・`AllowlistUntrustedOrMalformed` の 2 値。I5・#4697）
- 方針は変えない: 文言は英語の定数だけ。パス・plugin 名・plugin 由来の文字列を出力へ出さない。`classify` で表との完全一致を確かめ、`ALL` が全値を走査する試験を残す。`PluginTrustError` を `?` で `TraitError` へ変えない
- #4705 の実装: `ProtocolViolation` の code は `Internal`（core の `ErrorCode` に `DataLoss` が無く、4.3 の写像と同じ）。`TimedOut`・`ProtocolViolation` は入口の後の死活確認（core の `probe_backend_runtime`。ping 1 往復・期限はセッションの既定）で出る。plugin の `Error` の応答は code だけが運ばれ、`Timeout`・`DataLoss` はそれぞれの種別、ほかは `LaunchFailed`
- 起動後の `ContainerRuntime` のエラー（4.3 の写像を通ったもの）は `OciRuntimeError` の今の経路（ERR-2 の終了コード）へそのまま流す

## 5. 決定事項の一覧

| 項目 | 決定 | 状態 |
| ---- | ---- | ---- |
| 4.1 入口の置き場所 | core の `plugin_backend`（`plugin` feature の下）に 1 本。cli は写像だけ。契約 4 の文言を直す | 承認済み（2026-11-13・#2232） |
| 4.2 起動対象 | 入口の 1 か所で `from_verified_file`。fd 保持・パスを開き直さない | 承認済み（2026-11-13・#2232） |
| 4.3 DTO の置き場所 | A: `fandhe-container-plugin` に置く（`MIT OR Apache-2.0` の確認が必要） | 承認済み（2026-11-13・#2232） |
| 4.3 ID 検証・エラー写像 | 不一致は `DataLoss` でセッションを閉じる。plugin の message は流さない | 承認済み（2026-11-13・#2232） |
| 4.3 `PROTOCOL_VERSION` | 1 から 2 へ上げる | 承認済み（2026-11-13・#2232） |
| 4.3 create の構成 | (a) plugin が bundle と固定の導入先から組み立てる | 決定（#2232。細目は 4.3「W7 の決定」） |
| 4.4 寿命 | 段階 1 は A（start は `FailedPrecondition`）、段階 2 は B を別 issue で | 承認済み（2026-11-13・#2232） |
| 4.5 期限・stop | 既存定数で入れ子。stop は kill / state の往復に分ける | 承認済み（2026-11-13・#2232） |
| 4.6 環境変数 | 追加なしから始める（`HOME` / `TMPDIR` は実機で確認） | 承認済み（2026-11-13・#2232） |
| 4.7 監査 | `verify_candidate_audited`・peer 拒否 observer・`OpRecorder` を入口で配線 | 承認済み（2026-11-13・#2232） |
| 4.8 一覧・PATH | #2198 の決定（#2231）に乗せる。I5 は本書の入口に依存 | 承認済み（2026-11-13・#2232） |
| 4.9 OS 分担 | macOS のみ。Windows は #2197（#2230）、mcp は対象外 | 承認済み（2026-11-13・#2232） |
| 4.10 失敗の分類 | `NotInvokable` を固定文言の値に分割 | 承認済み（2026-11-13・#2232） |

## 6. spec に入れる文言の案と担当 TASK の案

本リポからは spec を編集しない。spec リポ側の課題としてユーザーへ報告する。

- 暫定契約として spec 側で決めてほしいもの: `FANDHE_CONTAINER_PLUGIN_SOCKET`（PLUG-7。#1319 と合わせて）、要求・応答の本体の型（4.3 の DTO）、`PROTOCOL_VERSION` 2 への変更、ID の不一致を `DATA_LOSS` として扱うこと、`PluginErrorCode` → `ErrorCode` の写像、macOS でコマンドをまたいで VM を保つ主体（MAC-4。段階 2）
- 担当 TASK の案: (1) TASK-115 追補、(2) TASK-79 追補、(3) 新 TASK（G8 の「バックエンド plugin の proxy」。TASK-114 と並べる）。#2232 で (3) が承認された（spec 側の課題は spec#35）。core の入口と proxy は CLI と CRI の両方が使い、TASK-114 とも TASK-115 とも範囲が違うため

## 7. 未確認事項・再検証条件

- macOS の `HOME` / `TMPDIR` の要否（#1628 の実機での実行で確認）
- CLI 全体の期限の上限を新設するか
- 4.4 段階 2 の保持役（supervisor を移すか、macOS 専用の保持役を作るか）
- plugin-mcp の uds が長さ接頭辞フレームを使っているか（`PROTOCOL_VERSION` 変更の影響範囲）

## 8. 実装 issue

2026-11-13 に #2232 で起票した。1 件は実装 2h 以下・1 PR・1 関心事。W11・W12 は起票せず #1906 が吸収する。

| # | issue | タイトル | 依存 | 受け入れ条件の骨子 |
| - | ----- | -------- | ---- | ------------------ |
| W1 | #4662 | feat(plugin)!: ランタイムの要求・応答の DTO を追加し `PROTOCOL_VERSION` を 2 に上げる | 本書の承認（4.3 A・ライセンス確認） | serde の往復・未知フィールド拒否・上限の試験を具体値で。`core::plugin` 再エクスポートの試験を更新 |
| W2 | #4663 | feat(core): proxy の ID 検証と `PluginErrorCode` → `ErrorCode` の写像を追加 | W1 | 不一致は `DataLoss` でセッションを閉じる。全コードで写像を試験 |
| W3 | #4664 | feat(core): `ContainerRuntime` の proxy（`Mutex` で直列化。`PluginSession` の上）を追加し契約 4 の文言を直す | W2・#1856 | 偽の plugin で create・start・state 等を往復。plugin の message を反射しない |
| W4 | #4684 | feat(core): 発見 → 検証 → 起動の入口を `plugin` feature の下に追加 | W3・#1857・#1868 の I3 / I4 | `verify_candidate_audited` を使う。PATH 由来を除く。feature を切ると入口が無い |
| W5 | #4689 | feat(core): peer 認証の拒否を `AuditSink` へ書く observer を追加 | W4 | 拒否 1 件につき記録 1 件。書き込み失敗を黙って捨てない |
| W6 | #4690 | feat(core): 起動 API の observer を `OpRecorder` へ渡す | W4 | 操作ごとの記録の試験 |
| W7 | #4691 | feat(plugin-macos): 型つきの本体へ切り替え、create の構成を bundle と固定の導入先から組み立てる | W1・4.3 未決の決定 | `Vec<String>` の契約を消す。bundle の検証を plugin 側でも行う |
| W8 | #4705 | feat(cli): `plugin_backend` を core の入口へ置き換え、`NotInvokable` を固定文言の値へ分ける | W4・#2198 の I5 | `classify` の表の試験。パス・名前を出さない。`make check-cli-backend-deps` が通る |
| W9 | #4692 | feat(core): stop を kill・state の往復に分ける（または猶予の上限を設ける） | W3・4.5 の決定 | どの往復も 10 秒以内。具体値の試験 |
| W10 | #4706 | docs: 「TASK-114」と書かれた doc のうち本配線を指すものを本書・W1〜W9 へ書き換える | W8 | 8.1 の分類どおり。CRI の gRPC を指すものは変えない |
| W11 | 起票なし | docs(platform): `macos-vm-strategy.md` の未決事項に本書の 4.4 を参照として足す | 本書の承認 | 段階 1 と段階 2 の参照 |
| W12 | 起票なし | docs(core): macOS でコマンドをまたいで VM を保つ保持役の設計を決める（段階 2） | 本書の承認・#370 | CORE-1 との整合、CLI と保持役の経路、supervisor を移すか |
| W13 | #4707 | test: macOS 実機で CLI → plugin-macos の create・start を確かめる（人間担当） | W8・#1628 | 実機の結果を PR に記録。`HOME` / `TMPDIR` の要否も確認 |

### 8.1 「TASK-114」表記の掃除対象（W10 の入力）

`git grep -c 'TASK-114' -- crates benches scripts`（`8fe23c0d`）で 46 ファイルが見つかった。下は分類案で、W10 で各行を読んで確定する。1 ファイルに両方の意味が混ざる場合（`transport.rs`・`uds_security.rs`・`message.rs` 等）は行ごとに分ける。

| 分類 | ファイル |
| ---- | -------- |
| 本配線（書き換え候補） | `crates/cli/src/commands.rs`・`commands/create_start.rs`・`commands/plugin_backend.rs`・`commands/stop_delete.rs`・`setup.rs` |
| 本配線 | `crates/core/src/plugin_discovery.rs`・`traits.rs`・`traits/container_runtime.rs` |
| 本配線 | `crates/plugin/src/audit.rs`・`error.rs`・`lib.rs`・`lifecycle.rs`・`lifecycle/drop_report.rs`・`lifecycle/mode.rs`・`lifecycle/resident.rs`・`message.rs`・`transport.rs`・`uds_security.rs` |
| 本配線 | `crates/plugin-macos/src/adapter.rs`・`frame_loop.rs`・`lib.rs`・`main.rs`・`tests/e2e.rs`、`crates/platform-macos/src/config.rs`・`console_log.rs` |
| 本配線（Windows は #2197 の言い方に合わせる） | `crates/plugin-windows/src/adapter.rs`・`frame_loop.rs`・`lib.rs`・`main.rs`・`tests/e2e.rs` |
| plugin-mcp の結線を追う別 issue を指すよう直す | `crates/plugin-mcp/src/lib.rs`・`main.rs`・`uds.rs`・`tests/integration.rs` |
| 本配線 | `scripts/cli-parity-check.sh` |
| CRI の gRPC 経路（変えない） | `crates/cri/src/adapter.rs`・`image_pull.rs`・`lib.rs`・`runtime_service.rs`・`tests/image_pull.rs`・`tests/runtime_service_namespaces.rs`、`crates/plugin-cri/Cargo.toml`・`src/lib.rs`、`crates/plugin/src/grpc.rs` |
| 判断が要る | `crates/core/src/traits/network_plugin.rs`（`NetworkPlugin` の proxy。本書の範囲外で別に追う）・`crates/net/src/network/delete.rs` |

W10（#4706）の結果: `git grep -n 'TASK-114' -- crates benches scripts AGENTS.md CLAUDE.md docs ':!docs/spec'` は 106 行から 80 行になった。cli・plugin-macos・plugin-windows・plugin-mcp・platform-macos・`scripts/` の分は W4〜W9 の PR で先に消えていた。W10 で書き換えたのは core の `traits.rs`・`traits/container_runtime.rs`、plugin の `audit.rs`・`lib.rs`・`lifecycle*.rs`・`transport.rs`・`uds_security.rs`、`docs/` の `architecture.md`（plugin-mcp は #3457 へ）・`audit-delivery.md`・`macos-vm-strategy.md`・`real-machine-tests.md`。残した行は次のとおり。

- CRI の gRPC 経路: cri・plugin-cri・`crates/plugin/src/grpc.rs`・`crates/supervisor/src/logs/cri.rs`・`AGENTS.md`・`CLAUDE.md` と CRI 系の docs
- 判断が要る（上の表のまま）: `crates/core/src/traits/network_plugin.rs`・`crates/net/src/network/delete.rs`
- CRI の意味か本配線の意味かを行から決められない: `crates/supervisor/src/logs/reader.rs`（非 Linux の CLI の経路）・`docs/verification/cli-cross-platform-parity.md`・`docs/architecture.md` の `plugin-*` → `core` の想定の行（TASK-114〜118）

## 9. セキュリティ上の考慮

- ソフトウェアとデータの完全性: 起動するのはハッシュで照合した fd の実体だけで、検証から起動までパスを開き直さない（TOCTOU。macOS は dev / ino の確認と残る余地を書く）。一覧が無い・読めないときは全件拒否またはエラーで止める（fail-closed）。PATH 由来は登録しない
- アクセス制御: UDS は 0700 のディレクトリと peer credential の照合（PLUG-12）。拒否はすべて監査に記録する（SEC-4）。常駐の接続は accept 後に socket を消す
- インジェクション・情報漏えい: CLI の出力は固定文言だけで、パス・plugin 名・plugin 由来の文字列を反射しない。plugin の応答は untrusted 入力として、型つき DTO（未知フィールドを拒否）で復号する
- 不安全な設計: すべての待ちに期限がある（4.5）。フレームには長さの上限とチェックサムがある。ID が合わなければセッションを閉じる。子は必ず kill・回収する
- 環境変数: 既定は空で資格情報を継承させない（#1319）

## 10. 関連文書

- [`docs/architecture.md`](../architecture.md): `plugin-*` → `core` の「想定」の辺と、`core` → `plugin` の辺の行（本書では変更しない）
- [`plugin-hash-allowlist.md`](./plugin-hash-allowlist.md)（#2198・#2231）・[`windows-execution-layout.md`](./windows-execution-layout.md)（#2197・#2230）
- [`macos-vm-strategy.md`](./macos-vm-strategy.md)・[`privilege-separation.md`](./privilege-separation.md)・[`audit-delivery.md`](./audit-delivery.md)
