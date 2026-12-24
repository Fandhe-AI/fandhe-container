# macOS 既定方式（常駐 VM 共用）の未決事項の設計案

TASK-191 の着手前に確定が要る未決事項 4 点と計測対象を、設計案として文書化する（MAC-4）。

> **状態: 承認待ち（#1906）**。本書はすべて設計案で、承認されるまで確定扱いしない。コードは変更していない（設計のみ。REPAIR-3）。Apple Silicon の macOS 実機を要する事項は「未確認」と明記し、確認済みのようには書かない（[実機で未確認の事項](#実機で未確認の事項)）。

- 対象ビヘイビア: MAC-4（関連: MAC-1・MAC-2・MAC-3・MVM-1・MVM-3・MVM-5・PLUG-1・PLUG-6・PLUG-12・CORE-1・CORE-8・OCI-5・REPAIR-5）
- タスク: TASK-191（前提 TASK-64・65・66・115）。計測対象は TASK-70・TASK-49
- 関連 issue: #1905（本書）・#1906（設計の承認）・#2232（#1869 の承認）・#1869（`plugin-backend-wiring.md`）・#1862（`windows-execution-layout.md`）・#1823・#1875（guest-init）・#1879・#1880（計測）・#1628（実機）・#1877・#1374（symlink）
- 出典: `docs/spec/04-behavior/api-platform-macos.md` の `MAC-4`、`05-tasks.md` の TASK-191（submodule リビジョン `fe33bef`）
- 前提文書: [macos-vm-strategy.md](macos-vm-strategy.md)（2 方式の比較と現状）。#1869 の 4.4（保持役の段階 1 / 2）も承認待ち（#2232）であり、本書はそれを「承認待ちの推奨」として引用する。本設計は #1869 の W11・W12 の内容を吸収するので、#2232 の起票では W11・W12 を落としてよい

## 現状（要約）

- `Vm::launch` は 1 回で 1 VM を構成・起動する。virtiofs 共有は構成時に固定される（`MAX_VIRTIOFS_SHARES` = 8）
- plugin-macos は 1 コンテナ = 1 VM で、状態はメモリだけに持つ。create・start・stop・kill・delete・state はゲスト内 CLI へ中継する（#2281）。全プロセス宛ての kill は `UNIMPLEMENTED`。要求本体は型つきの `RuntimeRequest`（`Vec<String>` の暫定契約は #4691 で撤去済み。型なしの受信ループの再 export も #2281 で外した）
- macOS ホストから VZ vsock でゲストへ接続する口は実装済み（`Vm::connect_vsock`。期限 10 秒・完了待ち 8 件まで。#2272）。ゲスト側の中継（`crates/guest-init/src/relay.rs`。下の「中継の約束」）と受け口（vsock の待ち受け・CID の判定・同時接続の上限・停止中の拒否。#2273）は実装済みで、guest-init が mount 報告の前に待ち受ける（ホストは報告を受けてすぐ接続するため。#5315）。ホスト側の中継クライアント（plugin-macos の `relay_client`）は実装済みで、アダプタの create・start・stop・kill・delete・state へ配線した。ゲスト init は mount・報告・ready マーカー・子の回収（#2269）・協調停止（#2270。停止要求で全プロセスを止めて `sync` → `reboot(RB_POWER_OFF)`。ホスト側は `Vm::shutdown` が猶予後に強制停止へ切り替える。plugin-macos の終了時の `stop_all` が使う）を持ち、子は中継の CLI だけを作る。mount のパス由来の TOCTOU は #2268 で fd 起点の mount へ移行済み（#2080 の P2-4）
- 詳細は [macos-vm-strategy.md](macos-vm-strategy.md) の「現状の事実」を参照

## 設計上の制約

| ID | 制約 |
| -- | ---- |
| C1 | `VZVirtualMachine` は生成したプロセス（virtualization の entitlement で署名された plugin-macos）の中にしか存在しない。プロセスが終われば VM も止まる（`Vm` の `Drop` も停止を要求する）。「保持する主体」とは、常駐の plugin-macos を生かし続け、複数 CLI からの操作を直列化するプロセスである |
| C2 | plugin-macos 自身が bind して待ち受ける形（#1869 4.4 の C）は、「plugin は connect 側だけ」と PLUG-12 に反するので取らない |
| C3 | CORE-1・D-19 により、コンテナ 0 個のときは保持役も VM も残さない（アイドル時の資源 0） |
| C4 | macOS には pidfd と `PR_SET_PDEATHSIG` が無い。保持役の死の検出はシグナルに頼らず、ロックファイルの `flock`（プロセスが死ねばカーネルが解放する）で行う |

## 項目 1: 共用 VM を保持する主体と寿命

候補

- (a) plugin-macos の常駐モード（PLUG-6）を中央に 1 つ置く
- (b) **VM ごとの保持役**（推奨。仮称 VM keeper）
- (c) コンテナごとの保持役（#1869 4.4 の段階 2 の方向）
- (d) CLI が 1 コマンドのあいだだけ持つ（#1869 の段階 1）

採る案は (b)。

- 起動と寿命: 最初のコンテナの create が起動する。保持役は core 側の起動口（#1869 の W4）で plugin-macos を `ResidentPlugin` として起動する。socket は保持役が bind し、plugin が connect する（PLUG-12 のまま）。最後のコンテナが delete されて参照数が 0 になったら、固定の猶予（案: 30 秒。実測で見直す）の後に VM を協調停止し、plugin を回収して終了する
- 置き場所（crate 境界の判断事項）: 推奨は supervisor crate に macOS 用の bin（または macOS モード）を足すこと。役割が「コンテナのライフサイクルに従属する監視・保持」で supervisor に近く、core → plugin の依存の向きを守れる。cli に置く案は常駐の責務が入るため取らない。plugin-macos に置く案は C2 により取らない。保持役は platform-macos に依存しない（plugin 境界越しに使うだけ）
- CORE-1 との整合: 保持役が存在するのはコンテナが 1 個以上ある間（と猶予）だけで、中央集権の常駐デーモンではない。単一障害点の範囲は 1 VM に閉じる（D-19 の supervisor の読み替えと同じ理屈）
- 起動の競合（排他と期限）
  - ホストの状態ディレクトリに `vm/<vm 名>/keeper.lock` を置く。ディレクトリは `getpwuid` の home 配下の固定パスを環境変数に頼らず解決し、0700・自 UID 所有・symlink 不可を検証する（`HOME` / `TMPDIR` の要否は #1869 4.6 と合わせて実機確認項目）
  - 起動したい CLI は `flock(LOCK_EX|LOCK_NB)` を期限つき（`RESIDENT_START_TIMEOUT_DEFAULT` = 10 秒）でポーリングする
  - ロックを取れたら保持役を起動し、保持役がロックを継承して持ち続ける。取れなければ既存の保持役の UDS へ接続する（peer の UID を照合）
  - 期限を過ぎたら `Timeout`（fail-closed。二重起動はしない）
- 参照の数え方: 正は保持役のメモリ上の登録簿（コンテナ ID → 共有の登録）。ホストに書くのは、保持役のロックと、VM の世代 ID つきの所属記録（コンテナ ID の一覧。上限つき）だけ。状態ファイル本体は OCI-5 の (4) のとおりゲスト内の Linux パスに置く。保持役の起動時に所属記録の世代が自分と違えば、古い記録として扱う
- 保持役の異常終了: C1 により plugin-macos と VM も止まる。検出は「ロックが空いている」と「UDS に接続できない」の組で行い、回収は「古い socket・所属記録を検証つきで削除 → 新しい世代の起動」の順に行う。コンソールログは診断材料として残す。
  - 保持役の死と VM の停止完了を区別する: 保持役が SIGKILL されると `ResidentPlugin` の `Drop` は走らず、plugin は UDS の切断を検出してから自分で `stop_all`（VM の協調停止 → 電源断 → 強制停止）を行って終わる。そのため、ロックの解放と保持役の UDS の消失は、旧 VM の停止完了より先に起こり得る。この 2 条件だけで次の世代を起動すると旧 VM と重複する。異常終了時の回収契約として、「旧世代の plugin-macos プロセスの終了を確認するまで新しい世代を起動しない」を明記する。確認は、旧 plugin の pid（所属記録に世代 ID と併せて残す）の消滅、または plugin 側の終了通知で行い、期限（案: VM の協調停止の期限＋電源断・強制停止の期限＋余裕）内に終わらなければ新世代の起動を `Timeout` で失敗させて残存を報告する（黙って重複起動しない。REPAIR-5）
- VM 喪失時: 全コンテナが止まる（ゲストの `/run` は tmpfs で状態も消える。Windows の `/run` と同じ形）。所属記録にあるのに VM が無いコンテナへの state / kill / delete は決定的なエラーで返す。推奨は state を `UNAVAILABLE`（固定文言 `backend vm lost`）、delete は所属記録の削除だけで成功とする
- 上限: 1 VM あたりのコンテナ数（案 64。実機のメモリで見直す）、VM のメモリ・vCPU（VM 生成時に固定。既存 `VmConfigSpec` の上限）、所属記録の行数と長さ。超えた create は `RESOURCE_EXHAUSTED`（または表に従い `FAILED_PRECONDITION`）で拒否する
- 採らなかった案: (a) は中央の常駐で CORE-1 に反し、障害がホスト全体に及ぶ。(c) は共用方式では保持の単位が VM なので、コンテナごとに持つと VM の所有者が複数になる。(d) はコマンドをまたいで VM を保てない
- **#1869 との食い違い**: #1869 4.4 の段階 2 は「コンテナごとの保持役」を推奨するが、本案は「VM ごと」にする。理由は C1 と共用の性質。オプション方式（項目 4）では 1 VM = 1 コンテナなので両者は一致する。#1906 で確認する
- **実装の記録（#2278・MAC-4・CORE-1。骨格のみ）**: 保持役プロセスの骨格を supervisor crate に入れた（bin `fandhe-container-vm-keeper`、feature `vm-keeper`〔既定は無効〕。本体は `crates/supervisor/src/vm_keeper*`）。承認済みの文言からの差分と未配線の範囲は次のとおり。
  - ロックは**保持役自身が取る**（上の「保持役がロックを継承して持ち続ける」からの差分）。std の `Command` は fd を子に継承させず、継承には `pre_exec`（`sys` の外の unsafe。事前承認の範囲外）が要るため。また flock は open file description 単位なので、起動役が drop すると保持役のロックまで外れる。排他の正はロックの保持者だけである点は変わらない。起動役は「接続 → 無ければ起動 → 期限まで接続をポーリング」を行い、ロックを取れなかった保持役は `FAILED_PRECONDITION`（`vm keeper is already running`）で即終了する
  - 置き場所は明示の基底ディレクトリ（`--base <絶対パス>`）配下の `fandhe-container/vm-keeper-default.{lock,sock}`。`getpwuid` による home 配下の既定パスの解決は未実装（新しい unsafe と実機確認が要るため。追跡する issue は PR で起票を提案）。UDS は `fandhe-container-plugin` の `UdsListener` / `UdsStream`（配置ディレクトリの検証・stale socket の検証つき削除・peer UID 照合。PLUG-12）を使う
  - 猶予 30 秒・協調停止の期限 30 秒・上限 64 は承認値。VM の起動・死活確認・停止は trait `VmLifecycle` の背後にあり、本番の実装 `PluginVm` が plugin-macos を常駐の子として持つ（下の「#2281 ② の記録」）。上限超過の応答・所属記録・VM 喪失時の応答は下の #2279 の記録、オプション方式（容量 1）は #2283
  - 保持役の accept は 1 回 30 秒まで待つ。`UdsListener::accept` は期限後に接続を取り出さず、期限際に届いた接続は backlog に残って次の周回で受ける。クライアントは `Unavailable` のとき 1 回だけやり直す
  - macOS の実機での確認（CLI 終了後も保持役が生きる・flock の解放）は #2282（人間担当）。結合試験 `crates/supervisor/tests/vm_keeper.rs` は unix 共通実装を ubuntu でも回す
- **実装の記録（#2279・MAC-4・OCI-5。上限・所属記録・VM 喪失時の応答）**: 上の「参照の数え方」「VM 喪失時」「上限」を保持役に入れた（`crates/supervisor/src/vm_keeper/{members,registry,protocol,server}.rs`）。
  - 所属記録は基底ディレクトリ配下の `fandhe-container/vm-keeper-default.members`（0600）。行は `<世代 ID> <コンテナ ID>` で、世代 ID は保持役の起動ごとの 128 bit の乱数。登録・解除は記録へ書けたときだけ登録簿へ反映する（一時ファイル → `fsync` → `rename`）
  - C1 により、保持役の起動時に読んだ行はすべて失われた VM のコンテナとして扱う。記録が読めない（形・所有者・権限・行数・同じ世代）ときは起動せず、記録を消さない（fail-closed）
  - 失われた VM のコンテナは上限 64 に数え、参照数（猶予の判定）には数えない。超えた登録は `RESOURCE_EXHAUSTED`（`vm keeper container limit reached`）
  - 照会（state）は失われた VM のコンテナに `UNAVAILABLE`（`backend vm lost`）を返し、解除（delete）は記録から外して成功する。同じ ID の再登録は解除までは `ALREADY_EXISTS`
  - 対象外: kill の経路（VM への振り分けが未配線。#2281）、記録への旧 plugin の pid の保存（異常終了の回収契約）。保持役が生きている間の VM 喪失の検出は下の「#2281 ② の記録」
- **実装の記録（#2281 ②・MAC-4・PLUG-1・PLUG-7・SEC-4。保持役が plugin-macos を常駐させる）**: 保持役は起動時に plugin-macos を core の常駐の入口 `open_backend_resident` で起動し、保持役が生きている間は子として持ち続ける（本体は `crates/supervisor/src/vm_keeper/backend.rs`。core の入口は `crates/core/src/plugin_backend/open.rs`）。CLI から保持役への操作の中継（create などを保持役経由で plugin へ送る）は #2281 の ③ で入れた（下の「#2281 ③ の記録」）。
  - 置き場所: 共有ルート・コンソールログ・監査の状態ルートは、保持役の配置ディレクトリ（`--base` 配下の `fandhe-container/`。0700・自 UID 所有・symlink 不可を `RuntimeDir` が検証済み）の直下の固定名 `vm-default-share/`・`vm-default-console/`・`vm-default-state/` とする。外（引数・環境変数）からは受け取らない。親が自 UID の 0700 のため、ほかのユーザーは中に名前を作れない。保持役は 0700 で作り、既にあれば symlink でない素のディレクトリであることだけを確かめる（違えば `FAILED_PRECONDITION`・固定文言）。この 2 つを `BackendLaunchArgs::macos` で `--share-root=`・`--console-log-dir=` として plugin へ渡す
  - 共有ルートを固定名にする理由: plugin-macos は bundle が共有ルートの配下にあることを create の条件にする（上の項目 2 の記録）。CLI が bundle を置く先は保持役の配置ディレクトリから決まる固定のパスになり、③ で CLI がそこへ bundle を作る。VM 名は承認済みの既定 `default` だけ（オプション方式の名前は #2283）
  - 監査の状態ルート: plugin の信頼性検証で拒否したときの監査の記録先（`FileAuditSink`）と peer 監査の中継に使う。保持役専用の `vm-default-state/` で、CLI の `--root` の `@audit.log` とは別に持つ（基底と `--root` の関係は下の「#2281 ③ の記録」）。記録先を作れなければ plugin を起動しない（fail-closed。SEC-4）
  - 起動の順序: 保持役は所属記録を読んだ後、socket の bind と最初のログ出力より前に plugin を起動する。plugin の起動は fork を含み、core はスレッドを持つプロセスからの fork を拒否するため、起動はスレッドを作る前に済ませる。回転ログの差し込み（`install_keeper_log`）はスレッドを作らないので起動の前に置き、ログの書き手のスレッドは起動の後の最初のログで初めて作る。`run` は VM の起動の直前に、stderr の書き手が未使用であること（Linux では加えて `/proc/self/status` の `Threads:` が 1）を確かめ、破れていれば起動せず `FAILED_PRECONDITION`（`vm keeper must start the vm before creating threads`）で終わる。起動前のログは出さず、起動前の失敗は `run` が返した後に構造化エラーの 1 行として書く。結合試験のシナリオ J（回転ログを差し込んで起動できる）と K（起動前に書き手を使うと起動しない）で照合する。Linux の CI では K の試験子が書き手を使った時点で書き手のスレッドもできるため、`Threads:` の検査だけでも K は通り、書き手の検査が外れても気づけない。そこで 2 つの条件の組み合わせ（どちらか一方が破れれば起動しない）は単体試験 `mac4_threads_absent_requires_both_conditions`（`server.rs`）で照合する
  - 起動の失敗: 起動に失敗したら socket を作らず、ロックを外して終了する（終了コードは入口のエラーコードに対応する値、構造化エラーの 1 行は保持役の回転ログ `vm-keeper-events` へ出る。所属記録は消さない）。起動の期限は core の常駐の起動予算（10 秒）で、起動役が保持役の接続を待つ期限（10 秒）と同じ値のため、起動が遅いと起動役が先に `Timeout` になりうる（実 VM で未計測。#5322）。起動役は保持役が応答前に終わったことを終了コードで見分ける（下の「#2281 ③ の記録」）
  - VM の喪失: 保持役は accept の周回ごと（接続を受けたとき・周回の期限 30 秒・accept の失敗）に plugin へ ping し、失敗したら VM の喪失として扱う。ログ `vm keeper lost the backend vm` を出し、`UNAVAILABLE`（`backend vm lost`）を致命的な失敗として通常の停止の経路へ進む（plugin の回収 → socket の削除 → ロックの解放 → `UNAVAILABLE` の終了コード 9）。喪失に気づいたときに受けていた要求には答えずに閉じる。所属記録は残すため、次の保持役（新しい世代）は、それらのコンテナを #2279 の記録のとおり VM 喪失（`UNAVAILABLE`・`backend vm lost`）として答える
  - 検出までの時間: 何も要求が無い間は最大 30 秒（accept の周回）。応答しない plugin では ping の RPC の期限（10 秒）まで保持役が止まる
  - 停止: 猶予の後と致命的な失敗の後は、plugin へのセッションを閉じて（EOF）`PLUGIN_EXIT_TIMEOUT`（5 秒）まで終了を待ち、過ぎたら kill して回収する。保持役の協調停止の期限（30 秒）はこの経路では使わない。plugin-macos は EOF の検知（最大 1 秒）と `stop_all` の予算（4 秒）で VM を止めて終わるため、合計が 5 秒と同じで、境目では VM の停止の途中で kill されうる（その場合も C1 により VM は plugin と一緒に止まる）。終了コード 0 なら `Stopped`。それ以外の終了（kill を含む）と回収の失敗は停止の失敗で、socket の削除とロックの解放を済ませた後に構造化エラーと非 0 の終了コードで終わる（コードは core の写像のまま。非 0 の自発終了は `UNAVAILABLE`、kill は `INTERNAL`〔`backend vm did not stop cleanly`〕）（致命的な失敗が先にあればそちらを返す。シナリオ J）。停止のたびに子の終了状況と stderr の量（`vm_keeper_backend_exit`。終了コード 0 の終了だけ `info`、それ以外〔非 0・kill・未回収・終了処理の失敗〕は `warn`。終了処理が失敗したときも、失敗と判定した子の終了状況〔`termination`・`exit_code`〕とエラーコードと stderr の量を出す。stderr は untrusted のため本文は出さず、バイト数と切り詰めの有無だけ。死活確認・中継の往復の失敗〔#5340〕と応答の検証の違反〔id・種別の不一致など。#5639〕で先に畳まれた子の分も、停止のときに 1 回だけ出す。違反の子はその場で kill・回収し、stderr の読み切りだけを停止まで待たせる）と入口の操作統計（`op_stats`）を、起動の失敗時には操作統計を、保持役のログへ出す（REPAIR-4）。発見の警告は件数だけを出す。終了の直前に、延期された子の後始末の記録（`take_pending_child_cleanup_failures`）を取り出して回転ログへ出す（plugin-backend-wiring.md 4.7）
  - 子を残さない: plugin は保持役の子で、上の停止の経路が回収する。保持役が SIGKILL されたときは plugin が UDS の切断を検知して自分で VM を止めて終わる（項目 1 の「保持役の異常終了」）
  - macOS 以外では保持役は起動しない（保持役は macOS 専用）。Linux では入口が発見まで進み、plugin-macos が無ければ未導入（`FAILED_PRECONDITION`）で、Windows とその他では非対応のホスト（`UNIMPLEMENTED`）で失敗する。結合試験 `crates/supervisor/tests/vm_keeper.rs` は VM の代わりに偽の `VmLifecycle` を使い、起動の失敗（シナリオ H）と喪失（シナリオ I）を unix 共通で照合する。本物の plugin-macos の常駐の起動・ping・終了は core の `crates/core/tests/plugin_backend_probe_real.rs`（macOS）で照合する
  - 別 issue: 書き込める rootfs の層、1 MiB を超える出力（#5305）、delete でのコンソールログの消去（#5327）、#5320・#5322・#5323・#5325・#5326・#5329・#5339。実 VM での起動時間は実 VM で未計測（#5322）
- **#2281 ③ の記録（MAC-4・CORE-1・REPAIR-4・REPAIR-5。CLI と保持役の中継）**: ③ は 3 本に分ける。1 本にすると 500 行を大きく超え、中継の契約（保持役のプロトコル）と本番の CLI の起動経路の切り替えを同じ PR で判断することになるため。3 本目はさらに 3 本に分ける（下の「3 本目の分け方」）。
  - 1 本目（この記録を足した本）: 起動役の終了コードの扱い、停止の失敗のログ、基底と `--root` の関係の決定（下の 3 項目）
  - 2 本目: 保持役のプロトコルに中継の種類を足し、plugin の `RuntimeRequest` を受けて保持役が持つ `BackendRuntime` へ送る（下の「2 本目の中継」）
  - 3 本目: 本番の CLI の `DetachedLifecycleUnsupported` の拒否を、保持役の起動（`ensure_running`）と中継に切り替える。保持役の実行ファイルの場所、bundle を `vm-default-share/` の下に置く手順、所属の登録・解除と create・delete の順序を入れる
  - ④（#2281 の最後の本）: CLI の実行ファイルから保持役の実プロセスを通す受け入れ試験。bind ソースの書き換えと共有ルート配下の bind が通る受け入れ試験は #5006 へ移した（#5429 は閉じた）
  - ④ の記録（MAC-4・CLI-1）: 受け入れ試験は `crates/plugin-macos/tests/keeper_acceptance.rs`（`harness = false`・macOS のみ。ほかの OS は not applicable）
    - 形: 試験バイナリ自身を保持役（本番の `vm_keeper::run_main`）と plugin（本番の `MacosRuntimeAdapter`。VM とゲスト内 CLI だけを偽のバックエンドに替える）として CLI の隣と plugin の置き場へ写し、許可一覧に載せる。CLI の実行ファイルを期限つきで呼び、create → state → start → state → stop → state → delete → state の各段の stdout・stderr・終了コードと、ゲストへ届いた argv の並びを完全一致で照合する。保持役の起動が 1 回であることと、最後まで保持役・plugin が常駐していること、試験が SIGKILL で片付けた後に残らないことも確かめる（参照数 0 の猶予での自発的な終了は `crates/supervisor/tests/vm_keeper.rs` が確かめる）
    - bind: bind を含む create は plugin が launch の前に `UNIMPLEMENTED` で断る。core が plugin の文言を code だけにするため、CLI の文言は中継の固定文言（`plugin backend call failed with UNIMPLEMENTED; the bundle and the registration were kept for delete`・終了コード 8）になる。登録と置いた bundle は残り、delete で片付く。mounts だけが違う config の create が通ることを対照にする
    - 置き換えの形を採らない理由: bind ソースを書き換えた `config.json` を新しいファイルで置き換えると、元のファイルの権限・グループ・ACL の引き継ぎと、期限切れの古い作業が新しい内容を上書きする競合の扱いが要る。ゲスト側の対応表と実機の確認と一緒に #5006 で決める
    - 置き場所: cli に plugin-macos への dev 依存を足すと `make check-cli-backend-deps`（CLI-1・PLUG-4）が NG になるため plugin-macos 側に置き、CLI は試験バイナリと同じ `target/<profile>/` の `fandhe-container` を使う。無ければ `cargo build -p fandhe-container-cli` を求める固定の文言で失敗する。`cargo test --workspace` は先に作るが、plugin-macos だけの実行では cli の変更の後に作り直さないと古い実行ファイルで試す
    - 実 VM での通しは未計測（偽のバックエンドのため、VM の起動時間・virtiofs・vsock は確かめない。#5322）
  - 起動役の終了コード: 起動役（`KeeperClient::ensure_running`。`crates/supervisor/src/vm_keeper/client.rs`）は、起動した保持役が応答する前に終わったら期限まで待たずに失敗を返す。エラーコードは保持役の終了コードから core の写像（`exit_code_for`）を逆に引いて決め、写像に無い値・終了コード 0・シグナルによる終了は `INTERNAL` にする。文言は固定の接頭辞に終了コードかシグナル番号だけを付ける。応答前の終了を成功とも期限切れとも扱わない。例外はロックの取り合いに負けた保持役の終了コード（`FAILED_PRECONDITION` の 5）で、勝った保持役が応答するまで期限まで照会を続ける。5 は未導入なども返すため、期限までに応答が無ければ、子が終わっていればその終了コードで、終わっていなければ `Timeout` で返す。このため、勝った保持役の起動が期限を過ぎたときも、負けた子を起動した起動役には `FAILED_PRECONDITION`（`exit=5`）が返る（単独の起動役なら `Timeout`）。ロックを試しに取って勝った側の有無を見分ける案は採らない。試しに取る間に別の起動役が起動した保持役がロックを取れずに終わるため。3 本目の CLI は、この `exit=5` を利用者の前提の誤りと決めつけずに扱う。照会の前に子の終了を見るため、照会の失敗の後に終わった子を応答前の失敗と取り違えない。結合試験の子（`crates/supervisor/tests/vm_keeper.rs`）も本番の入口と同じ写像で終わり、シナリオ D（ロックだけ握られ socket が無い）は期限の後に `FAILED_PRECONDITION` を返すことを照合する
  - 基底と `--root`: 3 本目で CLI は保持役の基底（`--base`）を `<--root>/@vm-keeper` にする。保持役の配置ディレクトリは `<--root>/@vm-keeper/fandhe-container/` になる。理由は 3 つ。(1) `--root` をそのまま基底にすると配置ディレクトリ `<--root>/fandhe-container` が、状態ストアのコンテナのディレクトリ `<--root>/<id>` と同じ階層に並び、ID `fandhe-container` と衝突する。`@` は `ContainerId` に使えない文字で、状態ストアはメタデータ名を `@` で始めて衝突を避けている（`crates/core/src/state_store.rs` の配置）ので、それに合わせる。(2) macOS には既定の状態ルートが無く `--root` が必須（[macos-state-root.md](macos-state-root.md)）なので、基底を `--root` から決めれば別の既定パス（`getpwuid` による home 配下）の解決が要らない。(3) 状態ルートごとに保持役（と VM）が 1 つになり、別の `--root` のコンテナが同じ VM に混ざらない
  - 監査の状態ルートは保持役専用の `vm-default-state/` のまま、CLI の `--root` の `@audit.log` とは別に持つ。保持役は CLI より長く生き、CLI の状態ストアの `@lock` を取らずに書くため、同じファイルを 2 つのプロセスで追記させない。監査の記録を `--root` の側へ寄せるかは 3 本目では変えない
  - `sun_path` の上限（macOS は 104 バイト）: 基底が `--root` の下に入る分 socket のパスが長くなる。長い `--root` では保持役の bind が失敗するため、3 本目で起動役が起動の前にパスの長さを確かめ、超えたら固定の文言で断る（実 VM で未確認の値は持ち込まない）
  - 2 本目の中継（`crates/supervisor/src/vm_keeper/`）: 次の 7 項目
    - 形式: 要求は種類 5、応答は種類 0x81。本体は plugin の `ControlMessage` の JSON（要求 1 件・応答 1 件）で、上限は 65535 バイト（ヘッダの長さ欄が u16。create の要求は bundle・注釈・ID の上限の和で約 50 KiB に収まる）。JSON を解く前にフレームの長さを上限と照合し、未知のフィールド・要求以外の型は `INVALID_ARGUMENT` で断る（保持役は応答せずに接続を閉じるため、起動役からは下の `Unknown` に見える。種類 5 を知らない古い保持役でも同じ）。その手前の plugin のフレームの読み取り（`UdsStream::read_frame`）は既存の上限（同じ UID の相手から 16 MiB）のまま
    - 応答: plugin の応答は成功・失敗ともそのまま返し、失敗はエラーコードを保つ。文言は保持役の中の経路が持つ文言をそのまま運ぶ。本番の経路（`PluginVm::relay` → core の `BackendRuntime::relay`）では core が plugin の文言を読まず、`trait_error_from_plugin` の固定文言（`plugin backend call failed with <CODE>`）に置き換える（plugin 由来の文字列を出力へ反射しない方針。#5345 の 1 点目）。結合試験のシナリオ L が確かめる文言の透過は、偽の `VmLifecycle` が返した文言を保持役が書き換えないことまでで、plugin の文言が起動役へ届くことは保証しない。plugin の応答の id・種類が要求と合わない、壊れている、`DATA_LOSS` のような core に無いコードのときは `INTERNAL`（`vm keeper relay reply is malformed` など）にする。保持役が応答を符号化できないとき（上限超えなど）は `INTERNAL` の失敗を返し、ログも失敗にする。保持役の中の core の中継（`BackendRuntime::relay`）は、ほかの操作と同じ検査（応答の種類・ID の一致・状態と pid・終了コードの組み合わせ・create の応答が `created`）を通った応答だけを返し、外れたら plugin との接続を閉じて `INTERNAL` を返す（以後の要求は `UNAVAILABLE`）。起動役も応答の種類（ping は pong、delete は deleted、ほかは status）を照合し、合わなければ成功にせず `Unknown`（`INTERNAL`）にする
    - 期限: 保持役から plugin への RPC は 10 秒（core の `UDS_RPC_TIMEOUT_MAX`。plugin-macos の操作の予算 9 秒より長い）。起動役の中継は全体 15 秒（接続 2 秒・書き込み 2 秒・読み取り 10 秒まで）。起動役の読み取りと保持役の RPC がともに 10 秒で切れると起動役には `Unknown` の `Timeout` が返る。中継が受付を止める問題と、期限で去った起動役の要求の扱いは 3 本目の 1 本目で決めた（下の「中継のスレッド」「去った起動役の要求」）
    - 実行の有無: 起動役の失敗は `RelayError` の 3 つに分け、コードでは決めない。`NotSent`（書き始める前、接続までの失敗。未実行）、`Unknown`（書き始めた後の失敗。書き込みの途中、全量を書いた後の期限確認・期限の復元の失敗、切断・期限切れ・壊れた応答・種類の合わない応答。実行の有無は不明。中継は途中まで書いた失敗と全量を書いた後の失敗を読み分けず、書き始めた後は送った扱いにする）、`Replied`（保持役・plugin が返した失敗。plugin が実行した後の失敗を含みうる）。再送は書き始める前の `UNAVAILABLE` の 1 回だけで、書き始めた後は再送しない（create・kill などを二重に実行しないため）。登録・解除は書き始めた後の `UNAVAILABLE` も 1 回再送する（全量を送る前の切断に限られ、保持役は実行していない。`client.rs` の `call`）。3 本目の CLI は `NotSent` だけを未実行として扱う
    - 所属の記録との関係: 中継は所属記録と封印した状態に触れない。create・delete の順序と VM の喪失時の扱いは 3 本目で決める
    - 観測: 中継ごとに `vm_keeper_op` の 1 行（`op` は `relay`、`kind` は `create`・`start`・`kill`・`stop`・`delete`・`state`・`ping`、`result`、失敗のときだけ `code`、件数・`refcount`・`elapsed_us`）。要求の本体・ID・文言は出さない
    - 試験: 結合試験のシナリオ L（ping・state の成功と `NOT_FOUND` の文言の透過、ログに ID が出ないこと、登録の無い ID の delete が VM へ渡り未登録の create が断られること）と、`protocol.rs`・`server.rs`・`client.rs` の単体試験
  - 3 本目の分け方: 1 本にすると 300 行を大きく超え、保持役の前提（受付と中継の並行・去った起動役の扱い）と本番の CLI の起動経路の切り替えを同じ PR で判断することになるため、次の 3 本に分ける
    - 3 本目の 1 本目（この節の「中継のスレッド」以下を足した本）: 保持役の側の前提だけ。中継を専用スレッドへ出す（#5345 の 2 点目）、期限で去った起動役の要求を実行しない、#5345 の 1 点目の文書の直し。CLI はまだ保持役を使わず、本番の create は今の main と同じく `FAILED_PRECONDITION` で断られる
    - 2 本目: CLI の `DetachedLifecycleUnsupported` の経路を、基底 `<--root>/@vm-keeper` の `ensure_running` と中継に切り替える。`RelayError::NotSent` だけを未実行（やり直してよい）とし、`Unknown`・`Replied` は構造化エラーで返して再実行も成功扱いもしない。要求ごとに種類・結果・時間の構造化された 1 行を出し、要求の本体は出さない。300 行を超えるため 2 本に分ける（下の「2 本目の 1 本目の記録」）
      - 2 本目の 1 本目: start・kill だけを中継する
      - 2 本目の 2 本目: state（出力の形への写像）と stop（猶予）を中継する。300 行を超えるため、state を先に
        出し（下の「3 本目の記録（state）」）、stop の猶予を次の本にした（下の「2 本目の 2 本目の
        記録（stop）」）。stop の猶予の照会が state の中継を使うため、この順にする
    - 3 本目: bundle を `vm-default-share/` の下に置く手順と、所属の登録・解除と create・delete の順序。state は
      その記録から `bundle`・`annotations` を埋めて成功にする。300 行を超えるため、create と所属の登録
      （下の「3 本目の記録（create と所属の登録）」）→ delete → state の出力と結合試験（下の「3 本目の記録（state）」）の 3 本に分ける
  - 中継のスレッド（#5345 の 2 点目。`crates/supervisor/src/vm_keeper/server.rs`）: 受付ループは中継を実行せず、長さ `RELAY_QUEUE_CAP`（4）の待ち行列へ渡して次の接続へ戻る。中継は専用スレッド 1 本が順に 1 件ずつ実行する。VM への操作（死活確認・中継・停止）は 1 つの mutex で直列にし、受付は死活確認に `try_lock` だけを使う（中継の実行中は確かめを飛ばす。その中継の失敗が VM の異常を返す）。このため status・register・unregister は中継の実行中も予算 5 秒の内に応える（結合試験のシナリオ M）
    - 待ち行列が満杯なら中継せずに `RESOURCE_EXHAUSTED`（`vm keeper relay queue is full`）を返し、ログの `result` は `queue_full`。実行はしないが、plugin-macos もゲストのコマンドの失敗を `RESOURCE_EXHAUSTED` で返すため、起動役からは実行後の失敗と区別できない。起動役は他の `Replied` と同じく扱い、再実行しない。深い待ち行列は採らない。1 件が最大 10 秒かかり、起動役の読み取りも 10 秒のため、深く積んでも起動役が去った後の要求が増えるだけになるため
    - 終了の手順では待ち行列を閉じ、残った中継は実行せず `UNAVAILABLE`（`the vm keeper is stopping`。`result` は `stopping`）を返す。実行中の 1 件の終わり（最長で中継の期限 10 秒）を待ってから VM を止める。中継のスレッドが作れない・途中で終わったら（panic を含む。VM の喪失とは数えない）保持役は `INTERNAL`（`vm keeper relay thread ended`）で終わる（停止の順序は保つ）。受付は、スレッドの終わり・VM のロックの poison（ロックを持ったままの panic。`is_finished` より先に見えうる）・待ち行列の受け手の消失（`try_send` の切断。その要求には `UNAVAILABLE` を返す）のどれを見ても、次の接続を受けずに停止の手順へ移る
    - スレッドは VM の起動（fork する）と bind の後に作る（起動の前はスレッドを作らない約束を保つ）
    - 採らない案: 中継以外の要求の予算を中継の最長（10 秒）に合わせる案。保持役が中継で塞がっている間、`ensure_running` の照会が期限切れになり、起動役が要らない保持役を起動する（ロックの取り合いに負けて終わるが、起動のたびに待ちが増える）。受付を止めない方が、他の要求の待ちを中継の長さから切り離せる
  - 去った起動役の要求（`server.rs` の `run_relay`）: 中継のスレッドは VM のロックを取った後、実行の直前に、その接続の起動役がまだ応答を待っているかを 1 ms の読み取りで確かめる。何も届かなければ待っているとみなして実行する。切断（EOF）・余分なバイト・読めない接続は待っていないとみなし、実行も応答もせず、ログの `result` を `abandoned` にする（起動役の期限で去った要求を後から実行しない）
    - プロトコルの規則: 起動役は応答を受け取るまで接続を閉じず、半閉じ（書き側の `shutdown`）もしない（`protocol.rs` のモジュール doc）。半閉じは EOF と見分けられないため、半閉じした起動役の要求は実行されない。`KeeperClient::relay` は半閉じしない。期限で去った起動役は接続を閉じるので、保持役はそれを切断として見る
    - 残る窓: 確かめた後・応答を書く前に起動役が去ると（確かめはロックの後のため、死活確認のロック待ちの間に去った起動役は窓に入らない）、保持役は実行し、起動役は `Unknown` を受ける。2 本目の CLI は `Unknown` を再実行しないため二重には実行しないが、利用者には結果が分からない。plugin-macos は状態で重複を断る（create は `ALREADY_EXISTS`、delete は `NOT_FOUND`、済んだ start は `FAILED_PRECONDITION`）ので、利用者がやり直しても多くは安全に失敗する。kill は冪等でなく、やり直すとシグナルが 2 回届きうる。実 VM で未計測（#5322）
    - 採らない案: 中継の要求に期限の時刻を載せ、過ぎていれば実行しない案。ホストの時計の比較で済むが、プロトコルの形式を変え、切断の確かめと同じく確かめた後の窓は残るため
  - 試験: 結合試験のシナリオ M（中継の実行中に status が応えること、待ち行列の満杯の `RESOURCE_EXHAUSTED` と未実行、送ってすぐ閉じた要求の `abandoned` と未実行）、N（中継の実行中に猶予が過ぎたとき、待ち行列の中継が `UNAVAILABLE` で未実行になり、VM の停止が実行中の中継の後になること）と、`server.rs` の単体試験（`relay` の行の語彙、2 スレッドからの件数、ロックを持ったままの panic で poison したロックが `INTERNAL` になること、受け手の無い待ち行列で中継が `UNAVAILABLE` になり受付へ停止を知らせること）。M の status の段は、中継を受付ループで実行していた base では期限切れで失敗する。poison の単体試験は、poison を VM の喪失と数えていた写像では `UNAVAILABLE` になって失敗する
  - 2 本目の 1 本目の記録（MAC-4・CLI-1・REPAIR-4・REPAIR-5。`crates/cli/src/commands/keeper_relay.rs`）: macOS（cli の `plugin` feature あり）の `start`・`kill` は、状態ストアを使わず保持役へ中継する。cli の `plugin` feature は supervisor の `vm-keeper` を有効にし、plugin 無効の構成には保持役のクライアントが入らない（PLUG-3）
    - 手順: 要求の検証（不正なら状態ルートも保持役も触らない）→ plugin の信頼性検証と死活確認（従来の `plugin_backend` の経路。拒否と監査はそのまま）→ 状態ルートの検証（`FileStateStore::open`）→ 基底 `<--root>/@vm-keeper` を 0700 で作る → `KeeperClient::new`（基底の検証と socket パスの長さ。`sun_path` を超えると起動の前に `INVALID_ARGUMENT` の `socket path is too long`）→ 保持役の実行ファイルの解決 → `ensure_running` → 中継 → 応答の照合
    - plugin の検証は CLI の事前検査で、保持役が plugin-macos を起動するときの検証とは別に行う。保持役は既定の発見規則で探し、CLI の `--plugin-path-search` は渡さない
    - `--plugin-path-search` を保持役へ写さない理由（#5352・PLUG-11）: 選ぶ plugin-macos が変わらないため。CLI の事前検査
      （`open_backend_runtime`）と保持役（`open_backend_resident`）は同じ `crates/core/src/plugin_backend/open.rs` の
      `open_unrecorded` を通り、`PATH` を探しても `registry_without_path`（`crates/core/src/plugin_discovery/admission.rs`。
      #2231 の決定 (7)）が `PATH` 由来の候補を登録の前に除く
      - フラグで変わるのは 2 点だけ: `PATH` 上の候補の警告（CLI は stderr、保持役は件数の 1 行）と、`PATH` 上の
        ディレクトリの走査の失敗（`discover_with_options` の `scan_dir`）で CLI の事前検査だけが落ちうること
      - `PATH` 由来の候補を登録するように決定 (7) を変えるときは、保持役へも写す（同じ場所から探させる）
    - 保持役の実行ファイル: CLI の実体（`current_exe`）と同じディレクトリの `fandhe-container-vm-keeper`。`PATH` は探さない（supervisor の bin と同じ規則）。無ければ起動の前に `FAILED_PRECONDITION`（`the vm keeper executable is not installed next to the cli`）
    - やり直し: `NotSent` のときだけ、`ensure_running` からもう 1 回試す（合わせて 2 回）。`Unknown` は `the vm keeper relay outcome is unknown; the request may have been executed: <中継の文言>` に包み、元のコードのまま返す。`Replied` は保持役・plugin のコードと文言のまま返す。どちらも再実行しない
    - 保持役の socket の不在（#5415）: 起動の確認の後に socket が 2 試行とも消えて中継が接続できなければ、コンテナの `NOT_FOUND`（終了コード 3）と取り違えないよう `UNAVAILABLE`（`the vm keeper is not running`・終了コード 9）で返す（stop の最初の kill・delete も同じ）。読み替えるのは中継の接続の `NOT_FOUND` だけで、起動の確認の `NOT_FOUND`（起動した保持役が終了コード 3 で終わった）と plugin の `NOT_FOUND` はそのまま返す
    - 応答の照合: 応答は `status` で、ID が要求と同じで、状態と pid・終了コードの組み合わせが core と同じ形であること。start は `running` だけを受ける。外れたら `INTERNAL`（`the vm keeper relay reply does not match the request`）にし、成功にしない
    - 観測（REPAIR-4）: 既存の op ログ（`FANDHE_CONTAINER_OP_LOG`）に、`vm_keeper_ensure`、試行ごとの `vm_keeper_relay.<種類>.<結果>`（結果は `ok`・`mismatch`・`not_sent`・`unknown`・`replied`。応答の照合に外れた試行は `mismatch` の失敗で、`ok` に数えない）、コマンド全体の `start`・`kill` を記録する。要求の本体・ID・文言は記録しない。保持役の側の `vm_keeper_op` の行（上の「2 本目の中継」）はそのまま
    - 期限（REPAIR-5）: 1 回の試行は `ensure_running` の 10 秒と中継の 15 秒が上限で、最大 2 回。配分は実 VM で未計測（#5322）
    - 対象外: `start --audit-policy` は保持役の経路で運べないため `UNIMPLEMENTED`（`start --audit-policy is not supported through the vm keeper yet`）。全プロセス宛ての kill は中継し、plugin-macos が `UNIMPLEMENTED` で断る（いまの `kill` に全プロセス宛ての指定は無い）。create・delete は下の「3 本目の記録」で中継する（state・stop は下の「2 本目の 2 本目の記録」で中継する）
    - 現状の効き方: create と delete の本番の入口は、回収の経路（下の「3 本目の記録（delete と回収）」）と同じ本で開いた
      （実 VM で未計測）。回収が無いまま create を開くと、作ったコンテナの登録と bundle が残り、登録が上限 64 件に達すると
      以後の create も断られ、登録がある間は保持役も止まらないため
    - 試験: `keeper_relay.rs` の単体試験（`NotSent` の 1 回のやり直し、2 回で止めること、`Unknown`・`Replied` を再送しないこと、起動の確認の失敗で中継しないこと、応答の ID・状態の照合と不一致の `mismatch` の記録、`start --audit-policy` と kill のシグナル・宛先の写像）。偽の起動・中継で回し、実 VM と保持役の実プロセスは使わない
    - CLI からの通し（`keeper_relay.rs` の `tests::keeper_socket`）: 解析した CLI の引数から `run_with` を呼び、`<--root>/@vm-keeper` の socket で待つ偽の保持役へ start・kill を 1 回ずつ通す（届いた種類・ID・シグナル・宛先、終了コード）。`NotSent` は起動（偽の実行ファイル）を挟んだ 1 回のやり直し、`Unknown` は再送しないことも照合する。差し替えるのは plugin の検証（plugin_backend の試験が受け持つ）と保持役の実行ファイルだけ。実行ファイルを起動する試験にしないのは、信頼済みの plugin-macos（許可済みハッシュと ping）を用意する仕組みが cli の試験に無いため。保持役の窓口は unix の UDS のため、Linux の PR の CI でも回す
  - 3 本目の記録（state。MAC-4・CLI-1・REPAIR-4・REPAIR-5。`keeper_relay.rs` の `run_state`・`state_relayed`）: macOS
    （cli の `plugin` feature あり）の `state` は、状態ストアを読まず、保持役への所属の照会（`State`）と
    `Relay(State)` の中継から OCI state の 1 行を出す。中継の手順・やり直し（`NotSent` だけ 1 回）・期限は 2 本目の 1 本目と同じ
    - 起動しない: 照会も中継も `Spawn::No`。読み取りで VM を起こさない。保持役が居なければ `UNAVAILABLE`
      （`unavailable`）で、起動役を呼ばない。新しい保持役は前の世代の所属を持たないため、入れ替わった後の照会は
      `NOT_FOUND` になり、前の世代のコンテナの状態を新しい VM から読むことはない
    - 照会が先: 所属の登録が無い ID は中継せず `NOT_FOUND`（`container not found`）。登録はバイト一致で照合し、
      大文字小文字だけ違う ID は別物として `NOT_FOUND` になる。VM を失った登録は保持役が `UNAVAILABLE`
      （`backend vm lost`）を返す。照会の結果は op ログの `vm_keeper_membership` に残す
    - 応答の照合: ID が要求と同じで、状態と pid・終了コードの組が core の 4 つの形（`creating`、pid つきの `created`・
      `running`、終了コードつきの `stopped`。pid・終了コードは省略可）のどれかであること。外れたら `INTERNAL` の
      `mismatch` で、出力を作らない
    - 出力: `{"ociVersion":"1.3.0","id":..,"status":..,"bundle":..,"annotations":{}}` の 1 行（supervisor の
      `InspectReport` で組む。Linux の state と同じ形）。`bundle` は create が置いた `<共有ルート>/<ID>`、`annotations` は
      空（create が `--label` を断るため）。`pid` は出さない。plugin-macos の pid はゲスト内の値で、ホストのプロセスではない
    - ロック: state は `IdLock` を取らない。登録も bundle も変えず、create の長い複製の間 create・delete と待たせ合わない
      ため。途中の create・delete は照会か plugin の `NOT_FOUND` で返り、知らないコンテナの bundle を出さない。
      照会と中継の間に delete が終わったときも plugin の `NOT_FOUND` になる
    - 失敗の文言: CLI の固定文言の表（`commands.rs` の約束。保持役・plugin の文言・パス・ID を出さない）に写す。
      保持役へ触れる前の失敗は Linux の state と同じ写し方（状態ルートの親の不在は `NOT_FOUND` の別の文言）。
      保持役か plugin が失敗を答えた（`Replied`）ときは code ごとの固定文言（`NOT_FOUND` は `container not found`）。
      通信・照合の失敗は code ごとの固定文言で、`NOT_FOUND` だけはコンテナの不在と読ませないよう `UNAVAILABLE` にする。
      保持役の実行ファイルの不在だけは CLI 自身の固定文言（`the vm keeper executable is not installed next to the cli`）を出す
    - やり直し: state は読むだけだが、`Unknown`・`Replied` は start・kill と同じく再送しない（中継の約束を操作で分けない）
    - 試験: `keeper_relay.rs` の単体試験（応答の 4 つの形の写像と別 ID・表せない組の `INTERNAL`、ID の検査、固定文言）、
      `tests::keeper_socket` の state（未登録の `NOT_FOUND`・保持役が居ないときの `UNAVAILABLE`、どちらも起動しない、
      `Unknown` は再送しない）と、偽の保持役での create → state → start → state → stop → state → delete → state の
      通し（各段の 1 行の完全一致、大文字小文字違いと delete の後の `NOT_FOUND`、届いた中継と照会の並び）。
      実 VM では未計測。保持役の実プロセスを CLI の実行ファイルから通す受け入れ試験は ④（`crates/plugin-macos/tests/keeper_acceptance.rs`）
  - 2 本目の 2 本目の記録（stop。MAC-4・CLI-1・REPAIR-4・REPAIR-5。`keeper_relay.rs` の `run_stop`）: macOS
    （cli の `plugin` feature あり）の `stop` は、保持役への kill・state の往復で猶予つきの停止を組む。分け方は core の
    proxy の stop（`runtime_proxy.rs`）と同じ。plugin の stop RPC は SIGKILL・猶予 0 しか受けないため使わない
    - 手順: 要求の検証（ID とシグナルは Linux の stop と同じ検査・語彙。未指定は SIGTERM）→ 停止の意図つきの kill を
      起動の確認つきで中継 → 猶予の間 state を照会し、stopped を見たら成功 → 猶予を過ぎたら意図つきの SIGKILL →
      SIGKILL の後の待ちの間 state を照会し、stopped にならなければ `TIMEOUT`（`the container did not stop after SIGKILL`）で
      失敗する。最初の kill の失敗はそのまま返す（停止済みのコンテナは plugin の `FAILED_PRECONDITION`。Linux の stop と同じ）。
      SIGKILL の `FAILED_PRECONDITION` だけは、直前に止まったとみなして照会へ進む（成功は照会の stopped でだけ決める）
    - 時間: 猶予 10 秒（Docker の `docker stop` の既定に合わせた暫定値。`--timeout <秒>` で変えられる。Linux の stop と同じ）、
      SIGKILL の後の待ち 5 秒、照会の間隔 100 ミリ秒（core の proxy の stop と同じ）。照会は期限の内でも少なくとも 1 回行う。
      全体は各往復の期限（起動の確認 10 秒・中継 15 秒、各 2 試行まで）と猶予・待ちの和で有界。実 VM で未計測（#5322）
    - 起動しない照会: 照会と SIGKILL は保持役を起動しない（読み取りと、最初の kill が届いた保持役への続き）。途中で保持役が
      居なくなれば中継は `NotSent` で失敗し、`NotSent` の 1 回のやり直しの後、`UNAVAILABLE`（`the vm keeper is not running`）で
      返す。保持役の socket の不在の `NOT_FOUND` をコンテナの不在と読ませないため。保持役が去るとゲストの VM も止まり停止を
      確かめられないので、成功にしない。起動し直して照会しても、新しい VM にはコンテナが無く `NOT_FOUND` になるだけのため
      起動しない
    - 失敗の扱い: 2 本目の 1 本目と同じ。`NotSent` だけ 1 回やり直し、`Unknown`・`Replied` は再送しない。照会の失敗
      （`Unknown`・`Replied`・応答の照合の外れの `INTERNAL`）は SIGKILL へ移らずそのまま返す。停止の失敗・期限切れを
      成功にしない。終了コードと文言は start・kill と同じ形（op は Linux の stop と同じ `kill`）
    - 観測（REPAIR-4）: 往復ごとの `vm_keeper_relay.kill.<結果>`・`vm_keeper_relay.state.<結果>` と `vm_keeper_ensure`、
      コマンド全体の `kill` に加えて、停止の結果を `vm_keeper_stop.<結果>` で 1 件記録する（結果は `stopped_in_grace`・
      `stopped_after_kill`・`timed_out`・`failed`）。要求の本体・ID・文言は記録しない
    - 試験: `keeper_relay.rs` の単体試験（stop のシグナル・ID の写像）と `tests::keeper_socket` の stop の通し（猶予の内に
      止まる、猶予を過ぎて SIGKILL へ移る、SIGKILL の後も止まらず `TIMEOUT`、照会の応答の ID の食い違いで `INTERNAL`、
      最初の kill の後に保持役が居なくなり `UNAVAILABLE`。届いた要求の列と op ログの行を照合する）。時間は試験で差し替え、
      期限の内に止まる場面は 30 秒の余裕を持たせる
  - 3 本目の記録（create と所属の登録。MAC-4・CLI-1・SEC-1・REPAIR-4・REPAIR-5。`keeper_relay.rs` の `run_create` と
    `keeper_bundle.rs`）: macOS（cli の `plugin` feature あり）の `create` は、保持役へ所属を登録し、bundle を共有ルート
    `<--root>/@vm-keeper/fandhe-container/vm-default-share/<ID>` へ複製してから、その位置を bundle として create を中継する
    - 本番の入口: `commands::run_to` の `Command::Create` は macOS（`plugin` feature あり）で `keeper_relay::run_create` へ
      振り分ける（delete と同じ本。上の「現状の効き方」）。ほかの OS・`plugin` なしは `create_start::run_create` のまま
    - 順序: 起動の確認 → 所属の登録 → 置き場所を排他に作る → config.json と rootfs の複製 → 中継。登録を先にするのは、
      同じ ID の create を保持役の登録簿で排他にするため（後の側は `ALREADY_EXISTS` で置き場所に触れない）と、
      複製が猶予 30 秒より長くかかっても参照数で保持役を生かしておくため。上限超えは登録の `RESOURCE_EXHAUSTED`
    - 片付けの判定（`create_cleanup` の 1 か所）: VM とコンテナが作られていないと確かな失敗だけを片付ける。
      確かなのは、中継の前の失敗（置き場所・複製・要求の組み立て）、2 回とも `NotSent` だった中継、保持役が plugin へ
      渡さずに返した `Replied`（文言が `protocol::NOT_RELAYED` の 5 つ。停止中・待ち行列の満杯・VM の状態の破損・
      所属の未登録・VM の未起動）。plugin からの `Replied` はすべて「作られたかもしれない」として残す。core の
      `trait_error_from_plugin` が plugin の文言を `plugin backend call failed with <CODE>` に置き換えるため、
      plugin-macos の launch の前の拒否（`ALREADY_EXISTS`・共有の未設定・検証の失敗・期限切れ）を CLI では launch の後の
      失敗と見分けられず、code も前後で重なるため
    - 片付け: 片付けると決めた失敗は、置いた bundle を消してから登録を外し、元の失敗を返す（置いた物を先に消すのは、
      登録の無い bundle を残さないため）。置き場所が既にあれば消さずに登録だけ外す（前の create の残りでありうる）。
      片付けの成否は段ごとに `vm_keeper_create_cleanup.remove`・`.unregister` に記録する。失敗しても元の失敗の code を
      返し（成功にしない）、残したもの（bundle・登録）を文言に固定文言で添える
    - 片付けない場合: plugin からの `Replied`・中継の結果が `Unknown`・応答の照合の外れ（plugin が作ったかもしれない）なら、
      bundle も登録も残し、op ログに `vm_keeper_create_cleanup.kept.<replied|unsure>` を記録して、元の code の文言に
      `; the bundle and the registration were kept for delete` を添えて返す。登録の失敗（結果が不明な期限切れを含む）でも外さない。残った登録は delete の本で、plugin の
      `NOT_FOUND` でも登録と bundle を外す形で扱う
    - 登録の時点の socket の不在（#5636）: 起動の確認の後に socket が消えて登録が接続できなければ、コンテナの `NOT_FOUND`
      （終了コード 3）と取り違えないよう `UNAVAILABLE`（`the vm keeper is not running`・終了コード 9）で返す。登録は起動の確認から
      やり直さないので、1 回消えるだけで返る。bundle も登録も残らない。起動の確認の `NOT_FOUND` と登録への保持役の答えは
      そのまま返す
    - 保持役の入れ替わり: create の中継は保持役を起動しない（`Spawn::No`）。起動の確認は登録の前の 1 回だけで、中継の時点で
      保持役が居なければ `NotSent` が 2 回続いて `UNAVAILABLE`（`the vm keeper is not running`）になり、片付けへ進む。
      別の CLI が起こした新しい保持役へ届いた場合は、保持役が待ち行列へ入れる時点で所属が生きた登録か照合し、
      無ければ plugin へ渡さず `FAILED_PRECONDITION`（`the container is not registered with this vm keeper`）で断る。
      このため create で保持役を起こし直しても作れず、VM の起動の費用だけがかかる（`Spawn::No` の根拠）。
      新しい保持役は前の世代の所属を失ったものとして読み、参照数に入れないため、そこで create を通すと猶予の後に
      VM が止まりコンテナを失う。照合は待ち行列へ入れる時点だけで、実行までに解除されても見ない。start・kill は
      `Spawn::Yes` のまま（既存のコンテナに作用し、新しい保持役の plugin にはコンテナが無いので `NOT_FOUND` で止まる）。
      新しい状態を作るのは create だけなので、待ち行列での照合は create にだけ入れる。state は読み取りのため
      `Spawn::No` で、所属の照会を先に行う（上の「3 本目の記録（state）」）
    - 受ける指定: `--bundle` だけ。形式の検査（ID・`--label`・bundle のパス → ネットワーク系 → 起動オプション → pasta）を
      先に行い、形式の不正は運べない指定と組でも `INVALID_ARGUMENT` を返す。`-p` の権限モデルは解決しない（どの解決でも
      下の判定で断るため）。起動オプションの文書は `-p` を除いて組む（`-p` の形式はネットワーク系で検査済みで、
      pasta の記録の無い文書は正しい `-p` も断るため）。正しくても保持役へ運べない指定は `UNIMPLEMENTED`
      （`create through the vm keeper does not accept startup options yet`）で、保持役にも共有ルートにも触れない。
      `--label` を断るのは、plugin-macos の create が annotations をゲストへ渡さず捨てるため（ゲストまで渡すのは範囲外）。
      無い bundle は Linux と同じ `NOT_FOUND`
    - パス境界（SEC-1）: `root.path` は相対で `..` を持たず、bundle から rootfs までの各要素は symlink を辿らずに
      ディレクトリであることを確かめる。絶対パス・`readonly` でない root は plugin-macos と同じく `UNIMPLEMENTED`
      （書き込める rootfs の層は別 issue）。config.json は `lstat` で通常ファイルと長さ（core の `CONFIG_MAX_BYTES`）を見てから
      `O_NONBLOCK` で開き、dev・ino の一致を確かめて上限 + 1 バイトまで読む。rootfs の中は項目ごとに `lstat` し、
      symlink は辿らず symlink として写し（ゲストの中で解決される）、FIFO・ソケット・デバイスは `INVALID_ARGUMENT` で断る。
      通常ファイルも開いた後に dev・ino を照合し、`lstat` の長さだけ写す
    - 上限（REPAIR-5）: 項目数 2^20・合計 32 GiB・深さ 128 を確保と複製の前に確かめ、超えたら `RESOURCE_EXHAUSTED`。
      値は仮で実 VM で未計測（#5322）。複製先の容量・quota の不足（ENOSPC・EDQUOT）も `RESOURCE_EXHAUSTED`、ほかの
      書き込みの失敗は `INTERNAL`
    - TOCTOU の前提: 複製元は利用者自身の入力で、CLI は利用者の権限（非特権）で読む。複製先は保持役が 0700 で作る
      RuntimeDir の下で、置き場所は 0700 で排他に作り、その下では新規作成だけを行う。同じ利用者のほかのプロセスとの競合は
      守らない（同じ権限で同じことができるため）
    - 権限: 置いた物の所有者は利用者のまま、setuid・setgid・sticky は落とす。置き場所と途中のディレクトリは 0755、
      config.json は 0644。ゲストからは virtiofs 越しに所有者以外として読まれうるため（実 VM で未確認）
    - 観測（REPAIR-4）: `vm_keeper_ensure`・`vm_keeper_register`・複製の時間と成否の `vm_keeper_bundle_copy`・
      試行ごとの `vm_keeper_relay.create.<結果>`・`vm_keeper_create_cleanup.<段>` と、コマンド全体の `create`。
      複製した大きさ（rootfs の通常ファイルの合計）は、op_stats が件数と時間しか持たないため、成功ごとに区分の op
      `vm_keeper_bundle_copy.<le_1mib|le_16mib|le_256mib|le_4gib|gt_4gib>` へ同じ時間で記録する。要求の本体・ID・パスは記録しない（文言にもパスを入れない）
    - 後の本: start の失敗の後に state の中継で突き合わせる案は、core 側の扱いと合わせて後の本で扱う
    - 試験: `tests::keeper_socket` の create の通し（登録・配置・中継の成功と置いた物の中身・権限、登録の衝突、置き場所の
      既存、plugin の失敗で残すこと、保持役の `NOT_RELAYED` の 5 つの文言での片付けと片付けの失敗の報告、`Unknown`・照合の外れで
      残すこと、登録の後に保持役が居なくなったとき中継せず片付けること、大文字小文字だけ違う置き場があると登録の前に断ること、`--label` を含む保持役に触れない拒否と、形式の不正が
      運べない指定と組でも `INVALID_ARGUMENT` になること）。本番の入口が保持役の経路へ向くことは
      `crates/cli/tests/binary_entry.rs` の `sec1_create_fails_closed_off_linux` と `setup.rs` の日常コマンドの試験が見ると、保持役の
      `mac4_2281_create_relay_requires_live_registration`（未登録の create を plugin へ渡さない）と
      `keeper_bundle.rs` の単体試験（`root` の形、config.json の symlink と上限、入れ子の root と特殊ファイル、深さの上限、
      共有ルートの形）。実 VM と保持役の実プロセスは使わない
  - 3 本目の記録（delete と回収。MAC-4・CLI-1・SEC-1・REPAIR-4・REPAIR-5。`keeper_relay.rs` の `run_delete`・
    `delete_relayed` と `keeper_bundle.rs` の `remove_placed`）: macOS（`plugin` feature あり）の `delete` は、delete を保持役へ
    中継し、plugin がコンテナを持たないと確かめてから、置いた bundle を消して所属の登録を外す
    - 本番の入口: `Command::Delete` を macOS（`plugin` あり）で `keeper_relay::run_delete` へ振り分ける。ほかは
      `stop_delete::run_delete` のまま。ID の検査は Linux と同じ `build_delete_request` を先に通し、形式の不正は
      `INVALID_ARGUMENT`。`--image-root` は `UNIMPLEMENTED`（`delete --image-root is not supported through the vm keeper yet`。
      create がイメージを受けず外す参照が無い）で、保持役に触れない
    - 片付けへ進む条件: 中継の成功（同じ ID の `Deleted`）か、plugin の `NOT_FOUND`。保持役自身は `NOT_FOUND` を答えないので、
      `NOT_FOUND` は plugin がコンテナを持たないことを表す（create の失敗・保持役の入れ替わりで残った物の回収に使う）。
      ほかの `Replied`（`NOT_RELAYED` の 5 つを含む）・`Unknown`・照合の外れ・中継の前の失敗では何も消さず、
      `vm_keeper_delete_cleanup.kept.<replied|unsure|relay>` を記録して元の失敗を返す（結果が分からないのに消さない）
    - 順序: bundle → 登録。登録が保持役の登録簿で ID の排他を持つので、bundle が消えるまで同じ ID の create を通さない。
      bundle を消せなければ登録は外さず、`; cleanup left the placed bundle and the registration behind` を添えて返す。
      登録を外せなければ `; cleanup left the registration behind` を添える。段ごとに `vm_keeper_delete_cleanup.remove`・
      `.unregister` に記録する（create の片付けと同じ形）。登録簿は失われた VM の所属も解除で外せる（`unregister` が
      lost から外して `Ok`）ので、保持役が入れ替わった後の回収もこの経路で通る。登録が無い（`NotRegistered`）のは失敗にしない
    - 結果: plugin の `NOT_FOUND` で、消す bundle も外す登録も無ければその `NOT_FOUND` を返す（何も無い ID の delete は
      Linux と同じ 3）。片付けた物があれば成功
    - 保持役の起動（`Spawn::Yes`）: delete は保持役を起動してから中継する。保持役・VM が消えた後の回収は、新しい保持役に
      解除を頼むほか無いため。create が `Spawn::No` なのは新しい状態を作るためで、delete は状態を消す側なので入れ替わりで
      取り違えない。登録の解除で接続先の socket が無いとき（接続の `NOT_FOUND`）は、コンテナの `NOT_FOUND` と取り違えないよう
      `UNAVAILABLE`（`the vm keeper is not running`）で返す
    - パス境界（SEC-1）: 消すのは `<共有ルート>/<ID>` だけ。ID は `ContainerId` の検査済み（1 要素で `.`・`..`・`/` を持たない）。
      共有ルートが symlink でないディレクトリであることを確かめ（違えば `FAILED_PRECONDITION`）、`<共有ルート>/<ID>` は
      `lstat` で見て、ディレクトリなら中身ごと消し（中の symlink は辿らない）、symlink ならリンクだけを消す。共有ルートの外には
      触れない。失敗は `INTERNAL`（`the bundle could not be removed from the vm share: <種類>`。パスは入れない）
    - 期限（REPAIR-5）: 中継は start と同じ（1 試行は起動の確認 10 秒と中継 15 秒、最大 2 試行）、登録の解除は 5 秒。
      bundle の削除はローカルのファイル操作で、件数の上限は create の複製の上限（項目数 2^20・深さ 128）が置いた物に効く。
      これはゲストが `<共有ルート>/<ID>` へ書けない前提による（plugin-macos の `share_spec` は共有を読み取り専用で渡す）。
      書き込める層を共有に置く変更では、削除の件数と期限を見直す
    - 名前の照合（IO-5・#5412）: 共有ルートは macOS の既定の APFS（大文字小文字を区別しない）に載るため、`delete Web` の
      `<共有ルート>/Web` は `web` の bundle にも当たる。そこで消す前に `read_dir(<共有ルート>)` の項目名と ID をバイトで
      照合し、完全一致の項目が無ければ消さない（APFS は作ったときの綴りを保つ）。create 側は登録の前に共有ルートの項目名を
      読み、ID と ASCII の大文字小文字だけ違う項目があれば `ALREADY_EXISTS` で断る（FS が区別するかに関わらず、登録も
      配置もしない）。置き場所の排他作成は、その後に並行して置かれた場合の最後の砦として残す。名前を符号化する案は
      採らない（大文字を区別できる ASCII の符号化は最長 510 バイトになり NAME_MAX の 255 バイトを超える）。置き場所の名前は
      `<ID>` のままなので、#5404 の形で置いた bundle の移し替えは要らない（本番の入口はこの本で開いたので、本番で置いた物は無い）。
      保持役の登録簿・plugin・ゲストは大文字小文字を区別するので変えない
    - 排他（#5416）: 同じ ID の create と delete は、プロセスをまたいで `<--root>/@vm-keeper/cli-id-locks/<小文字の ID>` の flock
      （`IdLock`）で直列にする。保持役の登録簿には世代が無く、並行する delete の片付けが新しい create の bundle と登録を
      消しうるため。create は起動の確認の前から片付けの後まで、delete は中継の前から回収の後まで持つ。取得は 5 ミリ秒ごとに
      試し、60 秒（delete の有界な所要: 中継 2 試行 50 秒と解除 5 秒）で `TIMEOUT`（`another create or delete of this
      container is still in progress`）を返す。ロックを持つ間の待ちは保持役への要求（各々期限つき）と起動の確認だけで、
      保持役は CLI の ID のロックを取らず、CLI は ID のロックを 1 つしか持たないので、待ちは輪にならない。APFS では大文字小文字だけ違う
      ID も同じロックファイルを使い、互いに直列になる（害は待ちだけ）。ロックファイルは消さない（消すと別の open と取り違える）。
      ロックファイルは symlink を辿らずに開き（`O_NOFOLLOW`）、FIFO 等も含めて通常ファイルでなければ `INTERNAL`
    - 試験: `tests::keeper_socket` の delete の通し（create の後の delete で bundle と登録が消えることと op ログ、拒否された create が
      残した物の回収、何も無い ID の `NOT_FOUND`、`Replied`・`NOT_RELAYED`・`Unknown`・照合の外れで何も消さないこと、
      `NotSent` の起動からのやり直し、片付けの失敗の報告、保持役に触れない拒否、保持役とのやり取りがすべて ID のロックの中で
      起きることと delete 2 本の後の create が新しい世代を残すこと）、`IdLock` の単体試験（同じ ID だけの排他・解放後の取得・
      FIFO・symlink の拒否）、`check_reply` の単体試験、`keeper_bundle.rs` の `remove_placed` の単体試験（パス境界・大文字小文字だけ
      違う ID で消さないこと）、`binary_entry.rs` の `sec1_stop_delete_fail_closed_off_linux`（入口の振り分け）
  - 別 issue: 書き込める rootfs の層、1 MiB を超える出力（#5305）、delete でのコンソールログの消去（#5327）、#5320・#5322・#5323・#5325・#5326・#5329・#5339・#5342・#5344、platform-macos の vsock の「期限後に届いた接続は閉じる」約束（`vm.rs` の接続の受け付け）。中継の期限の配分と、中継の実行中の待ちの長さは実 VM で未計測（#5322）

## 項目 2: VM 生成後にコンテナ単位の bind mount を届ける方法

候補

- (A) **VM の生成時に構成済みの共有ルートを virtiofs で共有し、ゲスト内でサブツリーを bind する**（推奨）
- (B) I/O 共有プロトコル（`crates/io`）でコンテナ単位に届ける
- (C) 共有を変えるたびに VM を作り直す
- (D) 実行中の VM で virtiofs デバイスの共有を差し替える（`VZVirtioFileSystemDevice` の `share` を実行時に変え、`VZMultipleDirectoryShare` を使う）。一次情報と実機で可否が未確認。後続の候補

採る案は (A)。

- 共有ルートは設定で明示する。上限は `MAX_VIRTIOFS_SHARES` = 8 の範囲内で、既定はホームディレクトリ配下の作業用ルート 1 件とする（既定値は判断事項）
- create の bind mount（`config.json` の `mounts[]`）のソースが共有ルートのどれかの配下にあることをホスト側で検証する（`SharedDirectoryPath::try_new` と同等の正規化、`..`・symlink の拒否）。配下になければ `INVALID_ARGUMENT` で拒否する（fail-closed。VM は作り直さない）
- ゲスト内では core の既存の bind mount 経路（`open_tree` 系・`MOUNT_ATTR_RDONLY`）で、該当サブツリーだけをコンテナの rootfs へ bind する
- アクセス制御: 各コンテナに見えるのは自分の `mounts[]` のサブツリーだけ（mount namespace による）。読み取り専用は bind 時の `ro` で守る。共有ルート自体の `readOnly`（VZ のデバイス構成）はホスト側の境界として別に指定できる
- **残る露出（受け入れる trade-off）**: ゲスト内の特権プロセス（ゲストカーネルや PID 1 を含む）が侵害されると全共有ルートが見える。既定方式（カーネル共有）の性質であり、緩和策はオプション方式を使うこと
- symlink とハードリンク（#1374・#1877）の挙動は未確認。確認できるまで、共有ルート内の symlink は解決せず、bind のソースに含まれる symlink は拒否する
- 上限: 1 コンテナあたりの bind mount 数（既存の `mounts[]` の上限に合わせる）、パス長（全体 4096 バイト・要素 255 バイト）
- 後始末: delete でゲスト内の bind を外す（コンテナの mount namespace と一緒に消える）。共有ルートは VM の寿命のあいだ保つ
- **実装の記録（#2280・MAC-4）**: 共有ルートは「ゲスト mount 指定のある virtiofs 共有」（`VirtiofsSharesSpec`。上限 `MAX_VIRTIOFS_SHARES`）とし、bind ソースの検証は `VirtiofsSharesSpec::resolve_bind_source`（`crates/platform-macos/src/virtiofs.rs`）に置いた。ルートの配下の判定は要素単位で大文字小文字を区別する（綴りの違うソースは拒否。fail-closed）。拒否は `config.bind_source_*` で、plugin-macos が `INVALID_ARGUMENT` に写す。1 コンテナあたりの bind 数（core の `mounts[]` の上限）はこの実装の範囲外
- **実装の記録（#2281・MAC-4）**: plugin-macos の create は共有ルートとコンソールログの置き場所が要る。どちらも既定値を持たず、`with_shares`・`with_console_log_dir` で渡されなければ create を `FAILED_PRECONDITION` で断る（ファイルシステムに触れず、登録もしない）。create は bundle が共有ルートの配下にあることを `resolve_bind_source` で確かめてから VM を起動する（配下に無ければ `INVALID_ARGUMENT`・固定文言）。VM の構成は共有とシリアルコンソール（`<置き場所>/<id>/console.log`。ゲストの mount の報告に要る）を持つ
  - VM へ渡す共有は bundle のディレクトリだけに絞る（共有ルートのタグ・アクセス権・ゲスト側のマウント先のまま、ホスト側だけを bundle にする）。ゲストから見えるのも launch の共有の走査（`SHARE_SCAN_TIMEOUT` 1 秒）も bundle の下に限られ、共有ルートにある他の bundle は見えない。ゲスト側の bundle のパスはマウント先（`/mnt/fandhe/bundles`）そのもの。bind ソースの書き換え（#5006）では、bind ソースを含む共有を足す必要がある
  - コンソールログは ID ごとのディレクトリ（create が 0700 で作り、既にあれば使う）の下の固定名にし、255 バイトの ID でも世代の接尾辞つきの名前が NAME_MAX に収まるようにする。ID は `[A-Za-z0-9._-]` に限られ `.`・`..` を拒まれるため、1 つのパス成分として安全。既にある `<id>` のディレクトリは、symlink でないディレクトリで所有者が plugin の実効 uid・rwx の権限が 0700 のときだけ使い、違えば作り直さず権限も変えずに `FAILED_PRECONDITION`（固定文言）で断る（#5319）
  - 大文字小文字だけが違う ID（`web` と `Web`）は、macOS の既定の APFS（大文字小文字を区別しない）で同じ `<id>` のディレクトリになり、2 つのコンテナのログが混ざる。符号化で避ける案は採らない: ASCII の安全な文字だけで大文字を区別できるように符号化すると名前が伸び（大文字の前に印を付ける方式で最長 510 バイト）、255 バイトの ID が NAME_MAX（255 バイト）に収まらない。非 ASCII の文字を使う符号化は Unicode の正規化（IO-5）の扱いが絡む。小文字化は別の ID が同じ名前になるため使えない。そこで create が、登録中の ID と ASCII の大文字小文字を無視して一致する ID を `ALREADY_EXISTS`（固定文言）で断る（IO-5・#5319）。削除済みの ID のディレクトリを大文字小文字だけ違う ID が使うことは、同じ ID の再 create と同じ扱い（ディレクトリを使い回す）
  - 実バイナリ（`main.rs`）は 2 つを起動引数 `--share-root <絶対パス>`・`--console-log-dir <絶対パス>` で受ける（`=` と空白の両形式。`crates/plugin-macos/src/startup.rs`）。core は plugin を `env_clear` で起動するため環境変数は使わない
  - 引数の形（絶対・`..` なし・NUL なし・重複と空値の拒否）は解析で確かめ、文言は固定（値を含めない）。接続の前に、共有ルートは `SharedDirectoryPath` で、ログの置き場所は UTF-8・`.` の要素なし・末尾の区切りを除いたパスが実在するディレクトリで symlink でない・所有者が plugin の実効 uid で group / other が書けないことを確かめ、使えなければ終了コード 2 で止める（#5318・#5319）。末尾の `/` を除くのは、付いたままの `lstat` が symlink を辿るため（`/.` は `.` の要素として断る）。所有者と権限の基準は `SharedDirectoryPath`・`ConsoleLogPath` と揃える。共有ルートは 1 件・読み取り専用・タグ `bundles`・ゲスト側 `/mnt/fandhe/bundles` の共有にする
  - core の入口（`open_backend_runtime`）は 2 つの引数を `BackendLaunchArgs::macos` で受けて plugin の argv へ渡せる（[plugin-backend-wiring.md](plugin-backend-wiring.md) 4.6）。段階 1 の CLI は都度起動で VM を保てないため渡さない。常駐の保持役（`vm_keeper`）は引数つきで plugin-macos を起動する（項目 1 の「#2281 ② の記録」）。macOS の CLI は操作をこの保持役へ中継する（項目 1 の「#2281 ③ の記録」）。実 VM での起動時間は未計測（#5322）で、予算の配分は今のまま
  - ログは stop で消さない。delete での消去（[macos-vm-strategy.md](macos-vm-strategy.md)「コンソールログの保持」）は VM を止めた後に行う（#5327）
  - bundle の `root` は `readonly: true` で bundle からの相対の `path` だけを受ける。書き込める rootfs と絶対の `path` は `UNIMPLEMENTED`、`..` を含む `path` と `root` の欠落は `INVALID_ARGUMENT`（固定文言）。共有は読み取り専用で、書き込み層の方式と `path` の書き換えは未決（#2281 の範囲外。別 issue）
  - bind mount は、ソースを config の中でゲスト側のパスへ書き換える処理が入るまで `UNIMPLEMENTED` で断る（ホストのパスをゲストへ渡さない）。書き換えと、共有ルート配下の bind が通る受け入れ試験は #5006 で入れる（#2281 の範囲外。項目 1 の「④ の記録」）
  - 共有上のファイルの所有者（未確認）: ゲスト内 CLI は UID・GID 1000 で動き、補助グループを持たない。bundle のファイルの所有者はホストの利用者（例: uid 501）で、VZ の virtiofs がホスト側の uid・gid と mode をそのままゲストへ見せるなら、ゲストからは other の権限で読むことになる。そのため bundle・`config.json`・rootfs は other が読める（ディレクトリは 0755、ファイルは 0644 相当）必要があり、0700 の bundle はゲストの create が `EACCES` で失敗する想定。実 VM での観測は未実施で、e2e（`write_pause_bundle` は umask 022 の既定の権限で作る）を実機で通したときに確かめる。ゲストカーネル（6.18.57）の virtiofs は `default_permissions` を有効にして mount する（`fs/fuse/virtio_fs.c`）ため、所有者と mode の検査はゲストのカーネルが行う。VZ がホストの uid・gid をそのまま見せるかは実 VM で未確認。ホスト側での事前検査や、ゲストの UID をホストに合わせる方式は採っていない（観測の結果で決める）。共有を読むのは create と start（コンテナの rootfs）で、stop・kill・delete・state の中継は共有上のファイルを読まない（状態はゲストの `/run` の tmpfs）ため、この食い違いでずれが増えることはない
  - start の中継の失敗の後の状態のずれ: ゲストで start が進んだかをホストから確かめる手段（state の中継）が無い。このためホストは、アダプタが Args を送る前に止めたと分かる 3 通り（予算の残りなしの `no-time`、vsock の接続失敗の `connect-failed`、接続の枠の枯渇の `connect-busy`）を除き、start の中継が失敗したら VM を止めて登録を外す（create の中継の失敗と同じ扱い。止まったか分からなければ起動失敗として残し、同じ ID の再 create を断る）。接続失敗を未送信とみなすのは、接続が成立していなければ Args は届かず、guest-init は Args を 1 枚読み切るまで CLI を起動しないため。0 以外の終了コードも止める側に入れる。ゲストの start は回収に失敗しても元のコードを保ち、ホストはゲストの文言を見ないため、回収できたかをコードから見分けられない。ゲストの拒否（`rejected-spawn`・`rejected-frame`）は CLI の spawn の後にも返り得て、要求の検証失敗（`invalid-request`）も未送信の根拠を持たないため、どちらも止める側に入れる。ゲストに「実行前か後か」を返させる案は中継の契約を広げるため採らない。start が失敗したコンテナは消える（VM ごと止める）。core 側の扱いは #2281 の後続の本（CLI と保持役の中継）。state の中継は入ったが、start の扱いは変えない。失敗の後に state で確かめると同じ予算 9 秒の中で中継が 2 回要り、確かめられなかったときの扱いが元の問題に戻るため。VM を止めない突き合わせは core 側の扱いと合わせて後続の本で決める
- 採らなかった案: (B) は macOS の vsock と `VirtiofsIoClient` の具象トランスポートが未実装で TASK-191 の範囲で届かない。(C) は他コンテナを止め、既定方式の目的（起動レイテンシ）に反する。(D) は可否が未確認で推奨にしない（確認できたら上限 8 件の制約を外す改善として検討）
- **判断事項**: MAC-1・MAC-3 が想定するデータパス（virtiofs を I/O 共有プロトコルへ接続する）と (A) の関係。推奨は「TASK-191 は (A) で届け、I/O 共有プロトコルの接続は MAC-1・MAC-3 の後続で (B) として重ねる」

## 項目 3: 共用ゲスト内でコンテナを実行する機構

候補

- (i) **ゲスト内で `crates/core`・supervisor・CLI（Linux 版）をそのまま動かし、ホストは中継する**（推奨。Windows の構成 C〔#1415〕と同じ形）
- (ii) ゲスト init に実行役を持たせる（namespace・cgroup・seccomp を init に実装し直す）

採る案は (i)。

- ゲスト内の構成: PID 1 は guest-init のまま。mount・報告に加え、子の回収・協調停止・制御チャネルの受け口を持つ。コンテナの作成と実行はゲスト内の CLI → core → supervisor の Linux の経路で行い、分離は namespaces・cgroups v2・seccomp・Landlock（MAC-4 の期待どおり）。ゲストカーネルは #1874 の Kconfig で cgroup v2・user namespace・seccomp・Landlock を有効にする（足りない設定は実装 issue）
- **ゲスト内の実行ユーザー（root で動かさない）**: 既存 CLI の `supervisor_start` の `privilege_gate` は、UID のいずれかが 0 のとき `start` を `PERMISSION_DENIED` で拒否する（意図した恒久的な拒否。CORE-3・SEC-5・#2241 の決定 D1 A・#4709）。この拒否は解除しない。ゲスト内の CLI・core・supervisor は、guest-init が用意する非特権ユーザー（案: UID 1000。`/etc/passwd` 相当は initrd に固定で梱包）として動かす。guest-init（PID 1）だけが root で、ユーザーの降格（`setgroups`・`setgid`・`setuid`。`sys` モジュール内）の後にゲスト内 CLI を起動する。コンテナ内 root の写像は rootless の user namespace（SEC-5）と、ゲスト内の subordinate ID 範囲（launcher 経由の写像。#2209 の系統）で行う。ゲスト内の launcher を置くか、ゲスト用に subordinate ID を固定の範囲で渡すかは実装 issue で決める（承認事項）
  - 確定値（#4658）: UID 1000・GID 1000、補助グループは 0 件（`setgroups` に空を渡す）。降格は数値の ID で行い `/etc/passwd` を読まない（梱包は #4660）
  - ゲスト内の subordinate ID（#4660 の決定 2026-12-07・[issuecomment-7467651661](https://github.com/Fandhe-AI/fandhe-container/issues/4660#issuecomment-7467651661)・案 A。SEC-5・CORE-6）: 上の「guest-init だけが root」の例外を 1 つ置く。shadow の `newuidmap`・`newgidmap` を静的リンクでビルドし、initrd の `/usr/bin/` に root 所有・04755 で入れる。これらは写像（`uid_map`・`gid_map`）を書く間だけ euid 0 になり、それ以外のプロセスは root で動かない。ゲスト内の launcher は入れない（下の「ゲスト向けバイナリ」のまま）。core・supervisor は変えず、既存の rootless の範囲写像の経路（`/usr/bin/newuidmap` の root 所有の検査・nsswitch の `subid: files`）をそのまま使う
    - 固定の `/etc/subuid`・`/etc/subgid`（`1000:100000:65536`。数値の行）と、`/etc/passwd`・`/etc/group`（UID・GID 1000 の 1 行）・`/etc/nsswitch.conf`（`subid: files`）を root 所有・0644 で梱包する。梱包は `scripts/build-guest-initrd.sh --newuidmap … --newgidmap …`（`--with-runtime` と併用）。helper は `guest/subid/build.sh`（`make guest-subid-build`。shadow 4.20.4 の版と sha256 を `guest/subid/source.lock` に固定し、aarch64 musl で `-all-static -no-pie`）で作る。手順は `guest/subid/README.md`、shadow（BSD-3-Clause）・musl（MIT）の帰属はルートの `NOTICE`
    - 制約: setuid が効くよう、guest-init はゲスト内 CLI に `no_new_privs` を付けず、capability の bounding set を削らず、`SECBIT_NOROOT` を付けない。initrd の rootfs（`/`・`/usr/bin`）を `nosuid` で mount しない。いずれかを破ると範囲写像が失敗する（1 対 1 へは縮退しない）
    - 採らなかった案: B（`newuidmap` 相当を Rust で自作）は setuid の新しい特権コードを抱え、C（guest-init が写像を代書）は PID 1 に要求の受け口を足すため
- **ゲスト内の cgroup 委譲と supervisor の起動（systemd を使わない）**: 既存の `supervisor_start` は `systemd-run --user --scope -p Delegate=yes` と systemd の user マネージャを必須とするが、ゲストは PID 1 を guest-init のままにするため systemd が無い。したがって既存の Linux 起動経路はそのままでは使えない。ゲスト向けには次の方式を案とする
  - guest-init が起動時に cgroup v2 を mount し、共有の親 `/sys/fs/cgroup/fandhe` を作って上記の非特権ユーザーへ所有を移し（`chown`）、必要な controller（`cpu`・`memory`・`pids`・`io`）を `subtree_control` で有効にする。さらに親の下に、コンテナ用の領域 `/sys/fs/cgroup/fandhe/containers`（同じく非特権ユーザー所有・同じ controller を有効化）と、CLI 用の領域 `/sys/fs/cgroup/fandhe/cli` を別々に作る。名前空間を分けるのは、`<container-id>` に `cli` が有効な値として使えるため、同じ階層に置くと衝突するからである（REPAIR-1・CORE-3）。cgroup v2 の no internal process 制約により、controller を有効にした `fandhe` と `containers` にはプロセスを置かず、子 cgroup を束ねるだけにする
  - コンテナごとに専用の委譲 cgroup `/sys/fs/cgroup/fandhe/containers/fc-<container-id>` を作り（名前は `crates/core/src/cgroups.rs` の `CONTAINER_PREFIX`（`fc-`）と同じ接頭辞で組む。`ContainerId::new` は `cgroup.procs`・`cgroup.events`・`memory.max` などのインターフェースファイル名も有効な ID として受理するため、ID をそのまま名前にすると `mkdir` がカーネルのインターフェースファイルと衝突する。接頭辞により衝突しない。CORE-3）（非特権ユーザー所有）、その中に当該コンテナの supervisor だけを置く。これにより supervisor 側の `DelegatedCgroup::prepare` の前提（委譲された cgroup に自分以外のプロセスがいない）を、コンテナが 2 つ目以降でも満たす。`DelegatedCgroup::detect` は自プロセスの cgroup を対象にするため、supervisor は spawn 直後（コンテナ起動の前）に自分をこの専用 cgroup へ移してから `detect` と `prepare` を呼ぶ
  - ゲスト内 CLI は root cgroup には置かない。`DelegatedCgroup::detect` は非 root の euid でルート cgroup を拒否し、ゲストの `delete`・`stop` が CLI から `detect` を呼ぶと失敗するため。guest-init は CLI を `/sys/fs/cgroup/fandhe/cli`（非特権ユーザー所有のリーフで、`subtree_control` は有効にしない。`containers` 配下とは別の兄弟のため、どのコンテナ ID とも衝突しない）へ入れてから起動する。この経路は systemd-run を使わず、特権ランチャーも要らない（guest-init が root で cgroup を用意し、以降は非特権ユーザーだけで成立する）
  - コンテナの cgroup の回収順序と担当: systemd が無いため、`prepare` が専用 cgroup の下に作る `fc-runtime` と `fc-<id>@<instance>` は、systemd のスコープ終了では片付かない。削除は非特権ユーザー（`containers` の所有者）で、次の順に行う。(1) supervisor の終了を確認する（終了確認は delete を呼ぶ CLI が担い、期限内に終わらなければ失敗を返す。REPAIR-5）。(2) `fc-<id>@<instance>` を既存の delete が rmdir する。(3) ゲスト向けモードでは `fc-runtime` も delete が rmdir する（既存 delete は前者しか消さないため、この削除を追加する実装課題とする）。(4) 最後に専用 cgroup `containers/fc-<container-id>` を rmdir する（作成時と同じ命名で回収パスを組む）。(1)〜(3) のいずれかが残る間は (4) を行わず、エラーを返して残存を報告する（スコープの漏れを黙って無視しない。CORE-3）
  - 上記の構成が `DelegatedCgroup::prepare`・`detect` の前提と矛盾しないことは、実装 issue (1)・(2) の結合試験（ゲスト相当の環境で 2 コンテナ以上の同時起動と、非 root の CLI からの delete）で確かめる
  - ゲスト内 CLI の起動は、systemd-run を介さず、委譲済みの cgroup 配下へ supervisor を直接 spawn する承認済みの別経路（ゲスト向けの起動モード）とする。`privilege_gate` の判定と systemd 経路は変えず、ゲスト向けモードは明示的な構成（ビルドの feature または固定の起動引数）でのみ有効にする。通常の Linux ホストで誤って有効にならないことを試験で確かめる
  - 実装課題として、(1) guest-init の cgroup 委譲と非特権ユーザーへの降格、(2) ゲスト向け supervisor 起動モード（cli）、(3) ゲスト内の subordinate ID の供給を新規に起票する（起票は #1906 の承認後。G6・G9 の依存に加える）
  - 実装状況: (1) は #4658、(2) は #4659 で実装済み。有効化は CLI のグローバルフラグ `--guest-cgroup` と supervisor の起動引数 `--guest-cgroup` だけで、ゲスト外（自分の cgroup が `/fandhe/cli` でない）の CLI の `start` と、capability を持つ supervisor は拒否する。delete はフラグに依らず、記録のスコープがゲストのものなら設計の順で回収する。配置の記録前に start が失敗したら、CLI が supervisor の終了を待ってスコープを同じ順で回収する（コンテナ cgroup が残れば消さない）。回収順序は `crates/core/src/cgroups/guest_scope.rs`。ゲスト相当の環境での 2 コンテナ以上の同時起動と非 root の CLI からの delete の確認は #2282 で行う。exec の委譲スコープでの再実行はゲスト向けに切り替えていない
- ホストとゲストの制御経路: vsock（`VZVirtioSocketDevice`）。**接続の方向はホスト開始・ゲスト受け側に統一する**。guest-init がゲスト内の固定ポート 1024（`init` の `RELAY_PORT`。#2273）で `listen` し、保持役配下の plugin-macos が `VZVirtioSocketDevice` の `connectToPort` で接続する（VM のデバイスに触れるのは plugin-macos だけ）。ゲストからホストへ接続する経路は作らない（ホスト側にゲスト由来の待受を持たない）。シリアルコンソール（hvc0）は起動時の報告と ready マーカー専用で、制御には使わない
- **承認事項**: `objc2-virtualization` に vsock 関連の feature（`VZVirtioSocketDevice*` など）を足す必要がある。依存の更新にあたるため [dependency-policy](../../.claude/rules/dependency-policy.md) に従いユーザー承認を要する
- 接続元の確認: ゲスト側の受け口（G6）は accept した peer の CID が `VMADDR_CID_HOST`（2）であることを検証し、それ以外は即切断する。ホスト側の接続（G5）は固定ポートへ接続するだけで、待受（listen）を持たない。network namespace は vsock を分離しないため、コンテナから `socket(AF_VSOCK, …)` を使わせないよう seccomp で拒否し、結合試験で確かめる（実装済み・#2277・CORE-5・SEC-1。`socket` の第 1 引数の下位 32 bit が 40 のとき `EPERM`。カーネルの `int` への切り詰めに合わせ上位 32 bit は見ない。`io_uring` の `IORING_OP_SOCKET`〔Linux 5.19 以降〕は `socket(2)` を通らず引数ルールでは止められないため、`io_uring_setup`・`io_uring_enter`・`io_uring_register` を既定で `ERRNO(EPERM)` で拒否して抜け道を閉じる。#4751 のオーナー判断 2026-11-13・#4803・CORE-5・SEC-1・MAC-4。他ランタイムも同じ既定: moby/moby#46762〔Docker 25.0.0 から EPERM〕・containerd/containerd#9320〔2.0 から〕。再び許す opt-in は作らず、要望は TASK-128 で扱う）。ホスト側の CLI・plugin と保持役の間は UDS の peer UID 照合で守る（PLUG-12）
- 中継の契約: Windows の起動役の中継（[windows-execution-layout.md](windows-execution-layout.md)）と同じ形にする。引数の配列・標準入出力・終了コードを中継し、シェルを経由させない。ゲスト内のバイナリは固定の絶対パスで呼び、`PATH` を探さない。フレームは長さの上限とチェックサムつき（REPAIR-2）。plugin のフレーム（PLUG-2）を再利用するかは実装 issue で決める
- 受け口（ゲスト側。`relay::Gate`・試験は `crates/guest-init/tests/relay_wiring.rs` と `init` の単体試験。MAC-4・SEC-1・#2273）:
  CID が 2 でない接続・同時 8 接続を超えた接続・停止の手順に入った後の接続は、フレームを返さずに閉じて `op=relay-accept` の行を残す。
  受け付けた後に停止へ入った接続は CLI を起動せず `Reject(Spawn)` を返す。計装行は子の表の lock の外で書く（#5278）。
  停止の印は子の表の lock の中で立て、起動の判定から起動の完了までと直列にする（`Gate::stop` が戻った後に子を作らない）。
  中継の CLI の終了は、PID 1 の回収（`waitpid(-1)`）が子の表を通して中継へ渡す
- 中継の約束（ゲスト側。1 接続 = CLI の 1 回の実行。`crates/guest-init/src/relay.rs`・試験は `crates/guest-init/tests/relay.rs`。MAC-4・CLI-1・#2273）
  1. 期限は 1 つ: 数え始めは接続を受けた時、終わりは最後のフレーム（`Exit`・`Reject`）。値はホストがサブコマンドに合わせて決め、
     最初の `Args` フレームの先頭 4 バイト（`deadline_ms`。u32 LE・1 ミリ秒〜24 時間。範囲外は `Malformed`）で渡す。
     ゲストは 24 時間で打ち切る。`Args` を受けるまでは 10 秒（`ARGS_WAIT`）。読み書きは毎回残り時間だけ待つ。
     ホストが 10 秒（`WRITE_STALL`）読まなければ止める
  2. 止め方: 終わりに CLI 側の標準入出力 3 本を自分の側から閉じ、入出力スレッド 3 本の停止を 1 秒（`STOP_CONFIRM`）以内に
     確かめる。止まらなければ件数を結果に残し、最後のフレームを送らない（`replied=false`）。子孫が出力口を持っていても止まる。
     フレームを書きかけのときは 0.5 秒（`FINISH_GRACE`）まで書き終えてから止め、境目を崩さない。
     1 バイト以上書いた後に書けなくなったときだけ、最後のフレームを書かない
  3. `Exit`（終了コード）を返すのは、CLI の終了を観測するまでに書かれた出力を全部送り切ったときだけ。送り切れないときと、
     `Exit` を 1 バイトも書けずに期限が切れたときは `Reject` で理由を返す。終了の観測の後に子孫が書いた出力は運ばない（読み側を `shutdown` し、溜まった分だけ読む）。
     CLI の終了から観測までの短い間に子孫が書いた分は運ぶことがある
  4. 断る理由を分ける: 期限切れ（書き込みの停滞を含む）は `Timeout`、途中切れは `Truncated`、形の誤り（長さ・
     チェックサム・順序・中身）は `TooLong`・`Checksum`・`Unexpected`・`Malformed`、起動の失敗は `Spawn`（CLI が
     絶対パスでないときを含む）。どの経路でも結果・理由・返答の有無・所要時間の行（`op=relay`）を 1 行返す
- 中継のホスト側（plugin-macos の `relay_client`。試験は同ファイルの単体試験と `crates/plugin-macos/tests/relay_client.rs`〔Linux で本物の `Relay` と通す〕。MAC-4・#2281）:
  フレームは guest-init の `frame` を共有する（plugin-macos → guest-init の通常依存。形式の二重定義を避ける）。
  送るのは `Args` と `StdinEof` だけで、標準入力の中継は exec・attach の中継で足す。
  ホストの期限は「ゲストへ渡す期限 + 3 秒（`REPLY_MARGIN`。ゲストの書きかけの完了 0.5 秒・停止の確認 1 秒・最後のフレームの書き込み 1 秒の和に余裕 0.5 秒）」の 1 つで、
  読み書きは毎回残り時間だけ待つ。stdout・stderr はそれぞれ 1 MiB（`MAX_OUTPUT`）まで受け、超えたら読むのをやめて失敗にする。
  大きな出力の扱い（#5305）: 今中継する 6 操作の出力は小さい（stdout は state の 1 行 JSON だけ、stderr はアダプタが捨てる数行）ため、
  上限は 1 MiB のままにする。超えても途中までは返さない（切れた JSON を誤って読ませない）。上限を超えうる logs・exec・attach を
  中継に足すときに、受けたフレームを呼び出し元へ逐次に渡す口を入れる。ゲストは既にフレームごとに送るため、ゲスト側の約束は変えない。
  引数の件数・符号化後の長さは借用のまま上限（`MAX_ARGS`・`MAX_PAYLOAD`）と照らし、通ってから複製する。
  計装はモジュール内で記録せず、どの終了経路でも結果と経過時間を持つ `RelayRun` を返し、記録は配線する呼び出し元が行う（REPAIR-4）。
  アダプタへの配線（#2281）: create（VM の起動の後）と start を中継する。期限は操作ごとの予算 9 秒（`OP_BUDGET`）から
  経過・接続 1 秒・応答の余裕 3 秒・後始末の分（create・start とも失敗時の VM の停止 2 秒）を引き、5 秒までに抑える。残らなければ中継せず
  `TIMEOUT`。create は後ろの分（停止 2 秒・接続 1 秒・最短の期限 1 秒・応答の余裕 3 秒の計 7 秒）を先に取り、
  検証（上限 3 秒）と launch（上限 7 秒）は予算の残りから後ろの分を引いた時間だけ待つ。実 VM では検証と launch に
  合わせて 2 秒が残る。この 2 秒で実 VM の cold start が収まるかは未確認（実機の計測は #2281 の後続）。ゲストの終了コード 1〜10 は ERR-2 の語彙へ戻し、結果と経過時間は `plugin.op` の `relay`・`relay_us` に載せる。
  ゲストの create が失敗したら VM を止める（止まらなければ起動失敗として登録を残す）。保持役が VM の寿命を持つ形は後続で、
  それまでは VM の寿命をアダプタが持ち、VM を止めて登録を外すのは delete だけ（利用者の決定 2026-12-08）。
  中継の失敗（0 以外の終了コード・期限切れ・切断）の扱いは操作ごとに決め、ホストの登録とゲストの状態をずらさない。
  アダプタが送る前に止めたと分かる失敗（予算の残りなしの `no-time`・接続失敗の `connect-failed`・
  接続の枠の枯渇の `connect-busy`）以外は、ゲストで実行されたかもしれないとして扱い、
  終了コードから未実行を決めない:
  - stop・kill: VM と登録を変えない。応答はホストの登録の状態（`created` / `running`）で、ゲストでの停止は core が state で確かめる。
    VM に触れないので、期限切れ・切断でゲストが止めたか分からなくても、ホストに直すものが無い。
    stop は `signal` 9（SIGKILL）・`grace_ms` 0 だけを受けて `stop --signal 9` を中継し、ほかは中継の前に `UNIMPLEMENTED`。
    中継するゲストの stop は待たずに返る形（下の `--guest-signal-only`）で、猶予を stop と kill の 2 回の中継で組むと途中の失敗の扱いが増えるため断る
    （core の stop は Kill と State の照会で組み、Stop RPC を使わない）。
    `stop_intent` の kill も `stop --signal <n>` を中継する。どちらもグローバルの `--guest-signal-only` を付け、
    ゲストの stop は 1 回送って待たずに返る（猶予はホストが数える。ゲストの CLI はホストと同じ版を initrd に入れて配る前提）。
    全プロセス宛ての kill は中継の前に `UNIMPLEMENTED`
  - state: ゲストの state の出力（`creating`・`created`・`running`・`stopped`）を返す。それ以外は `INTERNAL`。登録は変えない。pid は返さない
  - delete: ゲストの delete を中継し、成功したら VM を止めて登録を外す。中継の失敗は VM と登録を残す。断られた delete（running など）で
    コンテナを止めないためと、終了コードからは未実行と言えないため。期限切れ・切断の後にゲストでは消えていた場合、再試行の delete は
    ゲストの `NOT_FOUND`（終了コード 3。CLI の delete は消えた ID に NOT_FOUND を返す）を受けて VM を止めて登録を外し、ホストとゲストがそろう。
    ゲストで消えていなければ再試行の delete が改めて消す。どちらの場合も、ずれは「ホストに登録が残り、ゲストは消えたか元のまま」に限られ、
    ホストだけが登録を外してゲストに残る形は作らない。VM を止められなければ登録を残して再試行（`force` でも可）に任せる。
    ゲストで消えてから再試行の delete までの間は、VM と登録が残り、state・stop・kill はゲストの `NOT_FOUND` を返す（同じ ID の create は通らない）。
    VM の停止の期限は中継の予算から先に取り分けるため、中継が予算を使い切っても停止の時間は残る。
    `force` の delete は中継せずに VM を止める（ゲストの状態ルートは VM の tmpfs にあり、VM と一緒に消える）
  - 停止未確認（`LaunchFailed`）の登録への stop・kill・delete・state は中継せず `FAILED_PRECONDITION`
  渡す argv は `--root /run/fandhe-container create --bundle <共有ルートのゲスト側のマウント先> -- <id>` と
  `--root /run/fandhe-container --guest-cgroup start -- <id>`、
  `--root /run/fandhe-container --guest-signal-only stop --signal <n> -- <id>`、`kill -- <id> <n>`・
  `delete -- <id>`・`state -- <id>`（いずれも `--root` つき。組み立ては adapter の `guest_argv` の 1 か所）。ゲストの CLI は
  `env_clear` の UID 1000 で動き既定の状態ルート（`XDG_RUNTIME_DIR`）を解決できないため `--root` を明示し、`-` で始まる ID は
  `--` で位置引数に固定する。状態ルートは guest-init が起動時に `/run` の tmpfs の下へ 1000:1000・0700 で用意し（#5309）、
  値は guest-init の `run_dir::STATE_ROOT` を adapter の `GUEST_STATE_ROOT` がそのまま使う（両側で 1 か所）。
  実 VM 試験（plugin-macos の `e2e.rs`）の bundle は `tests/support/guest_rootfs.rs` の `write_pause_bundle`（ゲストで動く
  aarch64 の `/pause`。#5310）で作る
  保持役は `--share-root`・`--console-log-dir` を `BackendLaunchArgs` で渡して plugin-macos を起動する（項目 1 の「#2281 ② の記録」）。
  macOS の CLI は操作を保持役へ中継する（項目 1 の「#2281 ③ の記録」）
- rootfs とイメージ: 推奨は、イメージとコンテナの rootfs をゲスト側の永続ディスク（virtio-blk のデータディスク）に置くこと。bundle をホストで作る経路（#1869 4.3 の (a)）では共有ルート経由でゲストへ渡す。MVP は「共有ルート経由の bundle」とし、ゲスト内の pull（VZ の NAT のネットワークと feature 追加が要る）は後続とする（判断事項）
- 状態ファイル: ゲスト内の `/run/fandhe-container/<id>/state.json`（OCI-5 の (1)。上記の非特権ユーザーが書ける `/run` 配下の所有で用意する）。ホストに置くのは項目 1 の所属記録だけ
- ログ: コンテナと supervisor のログはゲスト内に置く（SUP-7 の回転規則）。ホストの `logs` はゲスト内の CLI を中継して読む（1 MiB を超える出力の扱いは「中継のホスト側」の #5305 の決め）。hvc0 のコンソールログは guest-init の診断専用
- ゲスト向けバイナリ: core・supervisor・CLI を `aarch64-unknown-linux-musl` の静的リンクでビルドし、`scripts/build-guest-initrd.sh` で initrd に入れる（またはデータディスクに置く。サイズで判断）。梱包は `scripts/build-guest-initrd.sh --with-runtime`（#2275）で実装済みで、固定パスは `/usr/libexec/fandhe-container/`（root 所有・0755。CLI と supervisor は同じディレクトリ。launcher は入れない）。サイズと実リンクの状況は [guest-initrd-size.md](measurements/guest-initrd-size.md)。musl で型検査しているのは guest-init だけなので、`cross-target-check` に CLI・supervisor の musl 型検査を足す
- guest-init（#1823・#1875）に足すもの: 子の `waitpid` ループと孤児の回収、協調停止（ホストの停止要求 → ゲスト内のコンテナ停止 → `sync` → `reboot(RB_POWER_OFF)`。期限を過ぎたらホストが VZ の強制停止へ切り替える）、子を動かす前の fd 起点の mount（#2080 の P2-4。`openat`＋`O_NOFOLLOW` → `/proc/self/fd`、または `open_tree` / `move_mount`）、vsock の受け口とゲスト内 CLI の起動（#2273 で実装済み）、doc の「TASK-115 で未実装」の記述の修正。#1823 の決定（workspace のメンバー crate・musl・arm64 のみ）は変えない
- 協調停止を先行させるか: 協調停止と回収は 1 コンテナ = 1 VM の現状でも書き込みの損失を減らすので、共用 VM の実装より先に着手できる順序にする。ただし #1906 への依存は付ける
- 採らなかった案: (ii) は分離機構の二重実装になり、core の試験資産が効かず、REPAIR-1 の波及最小化にも反する

## 項目 4: オプション方式（1 コンテナ = 1 VM）の実現経路と選択の UI

- 経路の推奨: 現行の `Vm::launch`（Virtualization.framework）をコンテナごとに使う。項目 1 の保持役を「容量 1 の VM」として使い、ゲスト内の構成（項目 3）も同じにする。両方式の違いを「VM に入れるコンテナ数の上限」と「共有ルートを他コンテナと共有しないこと」に限定でき、コードの経路を分けずに済む
- MVM-5（Hypervisor.framework 上の自前 VMM）の系統は、Linux の KVM 実装が TASK-74・TASK-75（#688・#695）で最小起動フローまで完了、macOS の自前 VMM は TASK-192（spec リポジトリの #27 で 2026-11-03 に新設。`crates/microvm` の macOS バックエンド。MS-7）で実装するが未着手。方針は TASK-78（#705）で [architecture.md](../architecture.md) の「microVM の 3 OS 展開方針（MVM-5）」節に記載。将来の別バックエンドとして扱い、TASK-191 の範囲に入れない
- 選択の UI は spec に定義が無いため本リポでは決めない。文言の案のみ: CLI は `create --isolation=<shared-vm|vm>`、TOML は `isolation = "vm"`。CLI-1（3 OS 同一構文）により、Linux では MVM-1 の microVM、Windows では未定義（`UNIMPLEMENTED`）の意味を持たせる必要があるため、spec 側の課題とする
- MVM-3（切り替えしきい値）は「検討中」のまま。確定扱いしない

## 項目 5: TASK-70・TASK-49 の計測対象

- MAC-2 の「2 秒以内」は、**共用 VM の初回起動**（保持役の起動 → VM の start → ゲストの ready マーカー）を指すと解釈する案。暖まった VM でのコンテナ起動は別指標（CORE-10 型の起動レイテンシ）、オプション方式の 1 コンテナあたりの VM 起動は参考値として測る
- TASK-70（#381）の MAC-3: 既定方式で、共有ルート配下の bind mount の上で測る
- TASK-49（#354）の CORE-8（**判断事項**）: CORE-1 に従う保持役ではコンテナ 0 個のとき VM が無いので、「アイドル時の常駐メモリ（Docker Desktop 比）」の条件を定め直す必要がある。推奨は (1) 猶予後（VM なし）と (2) コンテナ 1 個がアイドル（VM は常駐）の 2 本を測り、Docker Desktop と比べるのは (2) にする
- #1879（cold start の計測ハーネス。実装は [macos-vm-cold-start-bench.md](macos-vm-cold-start-bench.md)。ラベルの対応づけは #1906 の承認後）は計測区間を「ready マーカーまで」にし、方式のラベル（既定 / オプション、初回 / 暖まった状態）を出力に足す。#1880（MAC-3 の手順）は共有ルートの構成を手順に足す

## 期限の表（REPAIR-5）

既存の定数: `RpcTimeout` は 10 秒を超えられない。一方 `DEFAULT_START_TIMEOUT` は 30 秒、`DEFAULT_GUEST_MOUNT_TIMEOUT` は 60 秒、plugin-macos の `LAUNCH_TOTAL_TIMEOUT` は 7 秒である。共用 VM の初回起動を CLI の 1 往復の RPC に収めることはできない。

方式: 保持役が VM を CLI の RPC の外で起動する。CLI は「起動を要求する（即答）→ 期限つきの状態問い合わせでポーリングする（1 往復ごとに `RpcTimeout` 以内）」形で待つ。全体の上限は「VM 起動の期限＋ゲストの ready の期限＋余裕」とし、超えたら保持役が VM を止めて回収し `Timeout` を返す。`LAUNCH_TOTAL_TIMEOUT` 7 秒と VM の start 30 秒の食い違いは、保持役の側だけでは吸収できない。plugin-macos の `PlatformBackend::launch` は 7 秒で打ち切って取り消しフラグを立て、内部の start・ゲスト mount 待ちも各 3 秒に設定しているため、保持役が待ち続けても plugin 側で失敗する。このため非同期化は保持役と plugin の間にも適用する（下記）。

### 保持役と plugin 間の起動契約（plugin-macos の変更。REPAIR-5）

1. 即答と状態照会: 保持役から plugin への起動要求は即答（受理）とし、起動の進行は状態照会（ポーリング。1 往復ごとに `RpcTimeout` 以内）で確認する。CLI と保持役の間と同じ形にそろえる
2. plugin 内部の起動予算: `LAUNCH_TOTAL_TIMEOUT`（7 秒）と start・ゲスト mount 待ちの各 3 秒を、上の期限表（start 30 秒・ready 60 秒）に整合させる。共用 VM の初回起動の経路では、全体の予算を「start 30 秒＋ready 60 秒＋余裕」とし、段階ごとの期限は `OpTimeouts::start`（`DEFAULT_START_TIMEOUT`）と `DEFAULT_GUEST_MOUNT_TIMEOUT` から導く。コンテナ単位の create は VM 起動済みを前提に従来の短い期限を保つ（値は実測で見直す）
3. 取り消しと回収: 全体の上限を超えたら plugin は取り消しフラグを立てて VM の協調停止 → 電源断 → 強制停止の順で回収し、`Timeout` を返す。保持役からの取り消し要求でも同じ回収を行い、起動途中の VM とスレッドを残さない
4. 実装 issue: 上記は G14（#2281）の対象に含める（plugin-macos のアダプタ切り替えと同時に、起動の即答・状態照会・予算の整合・取り消しと回収を実装する）

| 段階 | 期限 | 出どころ |
| ---- | ---- | -------- |
| 保持役のロック待ち | 10 秒 | `RESIDENT_START_TIMEOUT_DEFAULT` |
| plugin の常駐起動 | `ResidentStartTimeout` | 既存 |
| plugin 内部の起動予算 | 30 秒＋60 秒＋余裕（案） | `LAUNCH_TOTAL_TIMEOUT` 7 秒を共用 VM の初回起動で置き換える（承認待ち） |
| VM の start | 30 秒 | `OpTimeouts::start`（`DEFAULT_START_TIMEOUT`） |
| ゲストの ready | 60 秒 | `DEFAULT_GUEST_MOUNT_TIMEOUT` |
| vsock の接続・中継の 1 往復 | 10 秒以内 | `RpcTimeout` の上限（値は案） |
| ゲスト内 CLI の 1 回の中継 | ホストがサブコマンドごとに決める（上限 24 時間） | `Args` の `deadline_ms`（ゲストの `MAX_DEADLINE_MS`） |
| 協調停止（ゲスト内停止 → 電源断 → 強制停止） | 案: 30 秒 | `OpTimeouts::graceful_stop`（`DEFAULT_GRACEFUL_STOP_TIMEOUT`。#2270 で実装、値は承認待ち）。1 コンテナ = 1 VM の plugin は RPC 期限 10 秒に収めるため 5 秒（`PLUGIN_STOP_GRACE`）。ゲスト内の待ちは SIGTERM 3 秒＋SIGKILL 1 秒（`guest-init` の `shutdown`） |
| 保持役の終了猶予 | 案: 30 秒 | 新規（承認待ち） |

### vsock 接続の待ちの枠（REPAIR-5・MAC-4・#5239）

`Vm::connect_vsock` は期限（既定 10 秒）で必ず戻るが、VZ の `connectToPort` には取消の API が無い。
ゲストが待ち受けていないと VZ は完了の block を呼ばず、block をいつ解放するかも VZ が決める。
期限で戻った後も残る資源（VM キューに積んだ closure・VZ が持つ block）を、VM ごとの枠で数えて上限を守る。

- 上限: `vsock::MAX_VSOCK_CONNECTS_IN_FLIGHT` = 8 の 1 つだけ。超えた要求は `TooManyInFlight`
  （構造化エラーの `code` は `vsock.too_many_in_flight`）で即座に断り、VM キューへ積まない
- 数えるもの: 待ち中の呼び出し・VM キュー上の closure・VZ が持つ block の合計
- 枠を取る時点: VM キューへ積む前（`Driver::connect_vsock`）。枠は closure へ移し、VZ へ出すときは block へ移す。
  呼び出し元は枠に触らない。このためキューが滞っても closure は 8 件より多く積み上がらない
- 枠が返る時点
  - closure が VZ へ出さずに終わったとき。締め切りを過ぎていれば `Timeout`、VM が実行中でなければ
    `NotRunning` を返し、どちらも `connectToPort` を呼ばない
  - VZ が block を呼んだとき（遅れた完了は fd を閉じるだけで、枠は 1 つ返る）
  - VZ が block を呼ばずに解放したとき
- 枠が返らない時点
  - 期限切れ: 呼び出し元は戻るが、block は VZ が持ち続けるため数え続ける
  - VM の停止・再起動・破棄: block の解放を確かめずに戻すと、停止のたびに上限件数ずつ積み増せるため戻さない
- 限界: VZ が block を持ち続けると枠は VM が止まっても戻らない。完了しない要求が 8 件溜まると、
  プロセスを起動し直すまでその VM の `connect_vsock` は `TooManyInFlight` で失敗する
- 採らなかった案
  - 期限切れで枠を返し、遅れた完了は fd を閉じるだけにする: 積まれた closure と VZ の block が数の外で増え、
    上限が効かない
  - 待ちの枠と VZ へ出した要求の数を別の上限で持つ: 上限が 2 つになり、キューへ積む前に取る枠でないと
    closure の積み上がりを止められない
  - 停止・再起動で数を 0 に戻す: 上の「枠が返らない時点」の理由
- 中継での扱い（#5382）: plugin-macos の `adapter` が 100 ms 間隔で 3 回まで接続し直し、それでも埋まっていれば
  `RESOURCE_EXHAUSTED`（記録は `connect-busy`）を返す。VM は止めず、作り直さない
  - 理由: 同じ VM の他のコンテナを巻き込み、枠は同じ VM の停止・再起動では戻らない。
    コンテナを強制削除（`delete --force`）して作り直すと新しい VM になり、その VM では枠が空いている。
    通常の `delete` はゲストへ中継するため、枯渇した VM では同じく `RESOURCE_EXHAUSTED` で失敗する。
    `--force` は中継せずに VM を止めて登録を外す
  - Args は届いていないため、`start` は `created` のまま残る（`relay_not_sent`）
  - 利用者へ作り直しを案内する文言は、core が plugin の `message` を捨てるため CLI まで届かない（#5435）
- 未決: block の解放を確かめてから枠を戻す作りと、実機で VZ が block を解放するかの確認は #2282
- 試験
  - 偽の VM（`src/vm/driver_tests.rs` の `repair5_5239_*` 3 件）: キューの滞り・block の保持・遅れた完了と
    解放で、数と VZ への要求の件数を具体値で照合する。停止・再起動で枠が戻らないことは公開 API から
    block の保持を作れないため、ここで照合する
  - 結合試験（`tests/vsock_connect.rs`）: 既定集合（3 OS）1 件が上限 8 と `TooManyInFlight` の表示を照合する。
    実機の `#[ignore]` 1 件（`repair5_5239_real_vm_timeouts_and_in_flight_limit`）は 9 回の期限切れと停止後の
    `NotRunning` を見る。手順は `docs/verification/real-machine-tests.md`、実機での実行と記録は #2282

## Windows の実行構成との比較と PLUG-1 の変化

同じにする点: core・supervisor・CLI はゲスト内で動く。状態はゲスト内に置く（OCI-5 の (4)）。ホストの役割は中継と共有の準備に限る。中継は引数の配列・stdio・終了コードで行いシェルを経由させない。固定の絶対パスで呼び `PATH` を探さない。エラーは固定文言で返す。

| 観点 | macOS（本案） | Windows（#1862） |
| ---- | ------------- | ---------------- |
| ホスト側の役 | plugin（plugin-macos）のまま。VZ の VM が entitlement つきプロセス内にしか存在しない（C1）ため | plugin でない起動役 |
| VM の保持 | 保持役が要る | WSL のサービスが VM を持つ |
| 制御経路 | vsock | `wsl.exe` |
| 共有 | VM 生成時に固定のルート（項目 2） | コンテナごとに準備と解除 |

PLUG-1 の境界表の macOS の行は「plugin（常駐。保持役が持つ）＋ゲスト内の core」になる。plugin-macos の `ContainerRuntime` アダプタは、create = 「VM の確保（保持役）＋共有の検証＋ゲストへの中継」、start・stop・kill・delete・state = ゲストへの中継、に変わる。暫定の `Vec<String>` 契約は #4691 で型つきの本体へ置き換えた。中継を実装していない操作は `UNIMPLEMENTED` のまま返し、実装済みを装わない。

## セキュリティ（OWASP の観点）

- インジェクション: 中継は引数の配列でシェルを経由させない。ゲスト内のパスは固定。共有パスは正規化と検証をしてから使う
- アクセス制御: UDS は 0700 と peer UID の照合。ゲストの vsock の受け口は CID 2 のホストからの接続だけを受ける（接続はホスト開始）。コンテナからの AF_VSOCK は seccomp で拒否する（実装済み・#2277。io_uring 経由の抜け道は `io_uring_*` の拒否で閉じた・#4803）。共有ルートの露出範囲は trade-off として明記済み
- 不安全な設計: すべての待ちに期限を付ける。件数・長さに上限を設ける。異常時は VM・plugin・mount・ゲスト内プロセスを回収する。二重起動はロックで防ぎ、取れなければ fail-closed
- 完全性: plugin-macos は検証済みの fd で起動する（#1869 4.2）。ゲスト向けバイナリは initrd に梱包し、ゲストの `PATH` は探さない。版の不一致の照合を実装 issue にする
- 情報漏えい: エラーは英語の固定文言だけにし、ホストのパスや plugin 由来の文字列は出さない

## 実機で未確認の事項

Apple Silicon の macOS 実機で確かめないと決まらない。すべて「未確認」である。

- VZ の vsock（`VZVirtioSocketDevice`）の接続と、ゲストの CID 2 の判定。ゲストが待ち受けていないとき VZ が完了の block を解放するか（解放しなければ完了待ちの枠 8 件が戻らない）と、接続 fd の意味論（半閉じ・EOF）も含む（#2282）
- guest-init の報告と ready マーカーが実機で届くか（#1628）
- 保持役が CLI の終了後も生き続けるか（launchd・セッションとの関係）。`flock` が死亡時に解放されること
- `HOME` / `TMPDIR` の要否とホスト状態ディレクトリの決め方（#1869 4.6）
- 共有ルート配下のサブツリーの bind の意味論（virtiofs 上の `open_tree`）と symlink・ハードリンク（#1374）
- (D) の実行時の share の差し替えの可否と最低 macOS 版（一次情報の確認も未了）
- cold start の実測値（MAC-2）と暖まった VM でのコンテナ起動
- VM のメモリ、コンテナ数の上限の妥当性（CORE-8）
- ゲストカーネルの cgroup v2・Landlock・user namespace の動作
- 協調停止（`reboot(RB_POWER_OFF)`）が VZ でどの状態遷移になるか
- `requestStop` が PL061 GPIO・gpio-keys の `KEY_POWER` としてゲストへ届くか（#2270 は guest-init の power button 監視と Kconfig の `GPIO_PL061`・`KEYBOARD_GPIO`・`INPUT_EVDEV` を足したが、実 VM での到達は未確認。#1628・#2282。届かなければホストが猶予の後に強制停止する）

## 判断事項・承認事項の一覧（#1906 で確認）

承認事項

- `objc2-virtualization` の vsock 関連 feature の追加（依存の更新）
- 保持役を置く crate（推奨: supervisor）
- ゲスト内の非特権ユーザー降格・cgroup 委譲・ゲスト向け supervisor 起動モード・subordinate ID の供給方式（`privilege_gate` は変えない）
- vsock の方向（ホスト開始・ゲスト受け側）
- MVP のイメージ経路（推奨: 共有ルート経由の bundle）
- 猶予・上限・協調停止の期限の値（案: 猶予 30 秒、コンテナ上限 64、協調停止 30 秒）

判断事項

- #1869 4.4 との食い違い（VM ごと / コンテナごと）
- MAC-1・MAC-3 のデータパスとの関係（(A) を先、(B) を後続）
- CORE-8 のアイドル時の計測条件（2 本測る）
- 協調停止（G1〜G3）を共用 VM より先行させるか
- 共有ルートの既定値

## spec 側の課題（spec リポ側で扱う。本リポからは編集しない）

- TASK-191 の成果物: 「VM ごとの保持役・ゲスト内の core 実行・共有ルート方式（承認後の内容）」を具体化する
- MAC-4: 選択の UI（`--isolation`・TOML キーの案）と 3 OS での意味
- TASK-70・MAC-2: 「2 秒」は共用 VM の初回起動（ready マーカーまで）を指すと明記する。暖まった VM でのコンテナ起動は別指標
- TASK-49・CORE-8: 既定方式のアイドル時の計測条件（猶予後の VM なし / コンテナ 1 個のアイドル）を書き足す
- PLUG-1 の境界表の macOS の行と、OCI-5 の (4) の「ホストに置くのは所属記録だけ」の補足

## 起票した実装 issue

親は Phase 7（#58）。すべて依存欄の行頭に #1906（承認）を置く。

| 案 | issue | 内容 |
| -- | ----- | ---- |
| G1 | #2268 | refactor(platform): guest-init の virtiofs mount を fd 起点にする（#2080 P2-4） |
| G2 | #2269 | feat(platform): guest-init（PID 1）に子の waitpid ループと孤児の回収を足す |
| G3 | #2270 | feat(platform): guest-init の協調停止とホスト側の期限つき強制停止への切り替え |
| G4 | #2271 | build(platform): objc2-virtualization の vsock 関連 feature の追加（承認事項） |
| G5 | #2272 | feat(platform): ホスト側の VZ vsock 接続（ホスト開始・`connectToPort`。platform-macos）と io の vsock 表の更新 |
| G6 | #2273 | feat(platform): guest-init の vsock 受け口（ゲストが listen・CID 2 の peer のみ許可）とゲスト内 CLI の中継 |
| G7 | #2274 | build: core・supervisor・cli の aarch64-unknown-linux-musl 型検査を cross-target-check に足す |
| G8 | #2275 | build(platform): ゲスト向け cli・supervisor を initrd に梱包する |
| G9 | #2276 | feat(platform): ゲストカーネルの Kconfig に cgroup v2・userns・seccomp・Landlock を足す |
| G10 | #2277 | feat(core): seccomp の既定で AF_VSOCK の socket を拒否し結合試験で確かめる |
| G11 | #2278 | feat(supervisor): macOS の VM 保持役（ロック・peer 照合つき UDS・参照数・猶予後の終了） |
| G12 | #2279 | feat(supervisor): 保持役の上限・所属記録の世代と VM 喪失時の応答 |
| G13 | #2280 | feat(platform): 共有ルートの構成と bind ソースの検証 |
| G14 | #2281 | feat(platform): plugin-macos のアダプタを保持役とゲストへの中継に切り替える（起動の即答・状態照会・起動予算の整合・取り消しと回収を含む） |
| G15 | #2282 | chore(platform): macOS 実機で共用 VM の起動・2 コンテナ・保持役の終了を確かめる（人間担当） |
| G16 | #2283 | feat(cli): オプション方式（容量 1 VM）の選択の入口 |

上記に加え、ゲスト内の非特権実行（降格・cgroup 委譲・ゲスト向け起動モード・subordinate ID）の実装 issue を #1906 の承認後に起票する（番号は未定）。G1・G2 は #58 の、G3〜G16 は #1905 の sub-issue（#58 が sub-issue 上限 100 件に達したため）。G1〜G3 と G7・G9・G10 は共用 VM を待たずに進められる。既存の #1877・#1628・#1879・#1880 は新規起票せず関連として参照する。
