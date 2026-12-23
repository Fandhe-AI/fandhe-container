# macOS の VM 利用方式（常駐 VM 共用）

macOS バックエンドの VM 利用方式（既定とオプション）を定める（MAC-4）。

> 方針自体は spec で確定済み（MAC-4 は確定）。本書はその文書化である。「軽量プロセス分離」の解釈と TASK-64 / TASK-65 実装との対応は #370（TASK-66.h1）で 2026-10-12 に条件つきで承認され、本書は確定として扱う。その後 MAC-4 の期待が「方針の文書化」から「既定方式でコンテナを起動できること」まで広がり（2026-10-12・spec #14）、実装は TASK-191 で行う。着手前に本書の未決事項を確定する（#1905。設計の承認は #1906）。

- 対象ビヘイビア: MAC-4（関連: MAC-1・MAC-2・MVM-1・MVM-5・PLUG-1・PLUG-6・CORE-1）
- タスク: TASK-66（MS-5・G5。前提 TASK-65 は完了）。既定方式の実装は TASK-191（前提 TASK-64・65・66・115）
- 関連 issue: #369（本書）・#370（内容確認。2026-10-12 に確認済み）・#1836（本更新）・#1905（未決事項の確定と実装 issue の起票）・#1906（設計の承認）・#705・#707（TASK-78。MVM-5 の追従）
- 出典: `docs/spec/04-behavior/api-platform-macos.md` の `MAC-4`、`api-microvm.md` の `MVM-1`・`MVM-5`、`05-tasks.md` の TASK-66・TASK-191（submodule リビジョン `fe33bef`）

## 2 方式の比較

| 項目 | 既定: 常駐 VM 共用 + 軽量プロセス分離 | オプション: 1 コンテナ = 1 VM |
| ---- | ------------------------------------ | ------------------------------ |
| 優先する性質 | 起動レイテンシ | 分離強度 |
| VM の寿命 | コンテナの起動・停止をまたいで保持し、複数コンテナで共用 | コンテナと同じ |
| コンテナ間の分離境界 | 共用ゲスト内のプロセス分離（ゲストカーネルは共有） | VM 境界（ゲストカーネルを共有しない） |
| 位置づけ | 既定 | 選択可能なオプション（MVM-1 と連携） |

根拠となる PoC（いずれも文献値・他ランタイムの実測であり、本実装の実測ではない）:

- PoC-5: コンテナごとに新規 VM を起動する Apple `container` 方式の cold start は 0.92 秒で、常駐 VM を使い回す Docker Desktop に及ばない trade-off がある
- PoC-11: Apple `container` 1.4.1 の cold start は 0.728 秒、Docker Desktop は 0.136 秒

本実装の VM 起動時間（MAC-2）の実測は TASK-70（人間担当）で行う。TASK-70・TASK-49 の計測対象の推奨は [macos-shared-vm.md](macos-shared-vm.md) の項目 5（承認待ち・#1906）に書いた。

## 既定方式（常駐 VM 共用 + 軽量プロセス分離）

- 常駐 VM: Virtualization.framework で起動した Linux ゲスト VM を、コンテナの起動・停止をまたいで保持し、複数コンテナで共用する
- 軽量プロセス分離: 共用ゲスト内のコンテナ間分離を、ゲスト Linux の namespaces / cgroups v2 / seccomp / Landlock（`crates/core` の機構。CORE 系・SEC 系）で行う、という解釈は #370 で認められた（2026-10-12）。spec の MAC-4 の期待も、この分離をゲスト Linux の namespaces・cgroups v2・seccomp・Landlock で行うと明記している。ただし分離機構のゲスト内での実行は未実装である（TASK-191）
- 分離強度の含意: コンテナ間はゲストカーネルを共有する。したがってカーネル脆弱性クラスへの耐性やマルチテナント分離が要る用途では、既定方式では足りない（次節のオプション方式を使う）。ホストとの境界は VM であり、virtiofs の共有範囲・アクセス権は Virtualization.framework のデバイス構成で強制される
- CORE-1 との関係: 「中央の常駐デーモンを持たない」（CORE-1・D-19）と「常駐 VM」は別の概念である。VM を保持する主体の推奨（VM ごとの保持役）は [macos-shared-vm.md](macos-shared-vm.md) の項目 1（承認待ち・#1906）に書いた

## オプション方式（1 コンテナ = 1 VM）

- コンテナごとに専用 VM を割り当て、ゲストカーネルを共有しない。マルチテナント分離やカーネル脆弱性クラスへの耐性が要る用途向け（MVM-1 の前提）
- MVM-1 は microVM を選択可能なオプションとして提供するビヘイビア（Should・確定）。macOS への展開のバックエンド方針は MVM-5（Hypervisor.framework。文書化は TASK-78〔[architecture.md](../architecture.md) の「microVM の 3 OS 展開方針（MVM-5）」節〕、Linux 側の実装は TASK-74 / TASK-75）
- 本書では断定しない事項: macOS でのオプション方式の実現経路（TASK-64 の Virtualization.framework `Vm` をコンテナごとに起動するか、MVM-5 系統の Hypervisor.framework 上の自前 VMM か）は MAC-4 からは定まらない。選択の UI（CLI フラグ・TOML キー）も未定義である。MVM-3（切り替えしきい値）は spec 上「検討中」のため確定扱いしない

## TASK-64 / TASK-65 実装との対応

どのコンポーネントが「常駐」側に属するかを示す。表と現コードの対応は #370 で一致すると確認済み（2026-10-12）。ただし「既定方式での扱い」の「常駐」への割り当ては既定方式の実装（TASK-191）の前提であり、確定した実装ではない。

| コンポーネント | 実装箇所（TASK） | 既定方式での扱い（案） |
| -------------- | ---------------- | ---------------------- |
| VM 設定・最小デバイス構成（`VmConfigSpec`・`build_vz_configuration`） | `crates/platform-macos/src/config.rs`（TASK-64.2・64.3） | 常駐（VM 生成時に 1 回） |
| VM ライフサイクル（`Vm`・`Vm::launch`・`start` / `stop`・`OpTimeouts`・状態イベント） | `crates/platform-macos/src/vm.rs`（TASK-64.4・64.5） | 常駐（VM 本体） |
| コンソールログの書き出し・ゲスト報告の走査 | `crates/platform-macos/src/console_log.rs`（TASK-64.3） | 常駐（VM に付随） |
| virtiofs 共有のデバイス構成（`VirtiofsSharesSpec`。最大 `MAX_VIRTIOFS_SHARES` = 8 件） | `crates/platform-macos/src/virtiofs.rs`（TASK-65.1） | 常駐（VM 構成の一部。構成構築時に固定） |
| ゲスト内 mount の指示・報告契約（カーネルコマンドライン経由の指示、hvc0 経由の報告） | `crates/platform-macos/src/guest_mount.rs`（TASK-65.3） | 常駐（起動時 1 回。`Vm::launch` 内で待機） |
| I/O 共有プロトコルクライアント（`VirtiofsIoClient`）と再接続（`ReconnectingVirtiofsIoClient`） | `crates/platform-macos/src/virtiofs/io_client.rs`・`reconnect.rs`（TASK-65.2・65.5） | 接続単位（寿命は VM に縛られない。常駐 VM への接続として使う想定。具象トランスポートは未実装） |
| ゲスト init（`crates/guest-init`。#1875。virtiofs の mount と報告・起動完了マーカー） | ソース実装済み（#1875）。initrd の梱包スクリプトは整備済み（#1878。`scripts/build-guest-initrd.sh`・`make guest-initrd-build`。release には添付せず利用者が手元でビルドする〔#2093〕）。実機確認（#1628）は未実施 | VM 単位 |
| ゲスト内のコンテナ実行（軽量プロセス分離の本体） | 未存在 | コンテナ単位（未実装） |

### コンソールログの保持（回転・削除。#2138・MAC-1・REPAIR-4）

- 上限: 1 ファイル・1 回の起動あたり 1 MiB（`MAX_CONSOLE_LOG_BYTES`）、世代は現在を含め 3（`CONSOLE_LOG_GENERATIONS`。`<name>`・`<name>.1`・`<name>.2`）。supervisor のログ（#2067・SUP-7）と同じ値と番号規則（新しいほど小さい）で、パス 1 つあたりの総量は約 3 MiB。起動中は回転せず上限で切る（ブートログの先頭を残すため）。 回転・新規ファイルの open・書き出しへの引き渡し、および全世代の削除は、排他用ファイル `<name>.0`（世代と衝突しない番号。回転で変わらない）の lock を通して持ち、同じログパスの二重書き出しと使用中の削除を拒否する。回転と削除の結果・件数・所要時間は stderr の構造化ログ（`operation` が `rotate` / `remove`。パスは含めない）に残す（MAC-1・REPAIR-4）。
- 回転の時機: `VmConfigSpec::open_serial_console`（`Vm::launch` が呼ぶ）が書き出しの直前に行う。現在のログが無い・空なら世代を消費しない。使用中 lock を先に取り、世代ファイルに異常（symlink・他者所有・リンク数・モード・kernel / initrd / ディスクイメージとの同一性）があれば何も動かさず拒否する。
- 削除の時機: VM の stop・`Vm` の drop・起動失敗では残す（診断材料）。コンテナの delete で `VmConfigSpec::remove_console_logs` が現在のログと全世代を消す。core 側の配線（#1869 の設計、2026-11-13 に #2232 で承認）と plugin-macos の delete からの呼び出し（#5327）は済んだ。create・start の失敗で登録が外れたときのログも残す。
- plugin-macos の delete での消し方（#5327）
  - 置き場所: 登録（`Entry`）が create で組んだ `VmConfigSpec` を持ち、`MacosRuntimeAdapter::delete` が消す。ログの置き場所と構成を持つのはアダプタで、`MacosBackend` に口を足しても構成を渡し直すだけになるため、trait は変えない。
  - 順序: VM を止める → 登録を外す → VM のハンドルを手放す → 消す。書き出しスレッドはハンドルがある間ログの lock を持ち、`remove_console_logs` は使用中のログを消さない。VM を止められなかった delete は登録もログも残す。
  - 消せなかったとき: delete は成功のまま返し、`plugin.op` の行の末尾に `console_log_error`（固定のコード。パスは含めない）を足す。VM は止まり登録も無いので、失敗を返しても再試行は `NOT_FOUND` になり、消す手段にならない。残ったログは同じ ID の再 create で世代へ回転する。消せたときの行は変わらない。
  - 待ちの上限: 作業スレッドで行い、1 秒（`CONSOLE_LOG_REMOVE_TIMEOUT`）と操作の予算（`OP_BUDGET` 9 秒）の残りの短い方まで待つ。ハンドルの解放は VM のキュー上で非同期に進むため、使用中の間だけ最大 0.5 秒（`CONSOLE_LOG_REMOVE_RETRY`。待ちの半分まで）やり直す。中継に渡す時間は削らないので、予算を使い切った delete ではログが残る。実 VM で解放に掛かる時間は未計測。
  - 予約: 期限を過ぎた作業は止められず、戻った時点で全世代を消す。同じ ID の新しいコンテナのログを消さないよう、作業が実際に終わるまで、その ID（大文字小文字違いを含む）の create を `ALREADY_EXISTS` で断る。予約の本体は作業が持つので、panic で終わっても、作業を始められなくても外れる。
  - `<id>/` のディレクトリは空で残す。`remove_console_logs` は親ディレクトリを消さず、同じ ID の再 create が使い回す（[macos-shared-vm.md](macos-shared-vm.md) 項目 2）。
- supervisor との違い: コードは共有しない（platform-macos は supervisor へ依存しない）。共通化しない理由と再評価条件は [rotating-log-sharing.md](rotating-log-sharing.md)（#2172）。起動中の回転もしない。

### 現状の事実（実装済みを装わない。REPAIR-3）

- 現在の `Vm::launch` は「1 回の呼び出しで 1 VM を構成・起動する」API で、virtiofs 共有はカーネルコマンドラインの mount 指示とともに VM 構成の構築時に固定される。構造上は、既定方式よりオプション方式（1 コンテナ = 1 VM）に近い。複数コンテナで VM を使い回す仕組み（共用 VM の保持・コンテナ単位の追加 / 削除）は未実装である
- `Vm` の `Drop` は実行中の VM に停止を要求する。「常駐」させるには `Vm` を保持し続ける主体が要る
- 協調停止（`Vm::shutdown`。ゲストへ `requestStop` を要求し、猶予内に止まらなければ強制停止へ切り替える。#2270）は実装済みで、plugin-macos の終了時の `stop_all` が使う（実 VM でのゲストへの到達は未確認で #1628・#2282）。pause / resume / save / restore は未実装である
- I/O 共有プロトコル（IO-1）のクライアント側 UDS `connect`（`PipelineClient` の本番結合）は未実装である。plugin 境界の `UdsStream::connect`（`fandhe-container-plugin`。plugin-macos が core へ接続する経路）は実装済みで、別物である。io crate の vsock は Linux では実装済み（#1119）だが、macOS の VZ vsock（`VZVirtioSocketDevice`）は `Unimplemented` である
- ゲスト init（指示を読んで mount し報告するもの）は `crates/guest-init` のソース（#1875）と initrd の梱包スクリプト（#1878）が済み、実機確認（#1628）が未実施である。mount 指定つきの `Vm::launch` は、実機で報告が届くかが未確認である
- plugin 境界越しの配線（TASK-115。#384〜#390 は完了）は plugin 側で配線済みである: 起動引数と socket の解決（`startup`）・長さ接頭辞フレームの送受信ループ（`frame_loop`）・peer 認証つき `UdsStream::connect` による core への接続（socket は core が bind する。PLUG-12）・`adapter` による VM の起動・停止の platform-macos への委譲とコンテナの操作のゲスト内 CLI への中継（[macos-shared-vm.md](macos-shared-vm.md)）と `ping`・SIGTERM での `stop_all`・E2E 結合テスト
- 要求本体は型つきの `RuntimeRequest` / `RuntimeResponse`（#4691）で、create は bundle の `config.json` と固定の設置場所のカーネル・initrd から VM の構成を組む。bind mount は未対応で断る（[plugin-backend-wiring.md](plugin-backend-wiring.md) 4.3「W7 の決定」）。core 側から plugin-macos を起動する配線（発見・検証・spawn・型つきの `ContainerRuntime` proxy）は core の入口 `plugin_backend::open_backend_runtime` として実装済みで（W3・W4。設計は [plugin-backend-wiring.md](plugin-backend-wiring.md)、2026-11-13 に #2232 で承認）、cli は起動と死活確認の後に都度起動の段階 1 の `DetachedLifecycleUnsupported` で止まる（W8・#4705。同 4.4）。`VirtiofsIoClient` / `ReconnectingVirtiofsIoClient` は plugin-macos から使われていない。状態はプロセス内のメモリだけに持つ。動作は 1 コンテナ = 1 VM である

## plugin 境界との関係

- macOS バックエンドは core 外の plugin である（D-14・PLUG-1。[architecture.md](../architecture.md) の境界表）
- plugin プロセスの「常駐 / 都度起動」（PLUG-6・PoC-13 の上乗せ 5.032ms / 2.537ms）と、VM の「常駐 / コンテナごと」（MAC-4）は別の軸である。混同しない
- VM の寿命と plugin プロセスの寿命の関係（VM を保持する主体）は未決である

## 未決事項・後続

設計案は [macos-shared-vm.md](macos-shared-vm.md) に書いた。状態はすべて**承認待ち（#1906）**で、確定ではない。

- 共用 VM を保持する主体と寿命: 推奨は VM ごとの保持役（supervisor crate に置く案）。#1869 4.4 との食い違いは判断事項
- bind mount の届け方: 推奨は構成済みの共有ルートを virtiofs で共有し、ゲスト内でサブツリーを bind する
- ゲスト内の実行機構: 推奨はゲスト内で core・supervisor・CLI を動かし、ホストは vsock で中継する（承認事項: objc2-virtualization の vsock feature）
- オプション方式: 容量 1 の VM として同じ経路を使う。選択 UI は spec 側の課題。MVM-3 は検討中のまま
- 計測対象: MAC-2 は共用 VM の初回起動、CORE-8 は 2 本の条件（判断事項）
- 実装 issue は macos-shared-vm.md の一覧（#2268〜#2283）。関連タスク: TASK-70・TASK-49・TASK-74 / TASK-75・TASK-78・TASK-115・TASK-191（#1905・#1906）

## 見直し

MAC-4・MVM-1・MVM-5 の更新時、TASK-191 の未決事項の確定時（#1905・#1906）、architecture.md の MVM-5 節の更新時、core 側配線（#1869・承認は #2232）の確定時に本書を追従する。
