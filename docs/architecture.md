# アーキテクチャ

crate 境界・依存方向・実装コードを持たない確定済み設計判断への索引となる文書（REPAIR-3）。個々の crate の責務・PLUG-1 区分の確定一覧は [crate-naming.md](design/crate-naming.md) を正とし、本書ではそれを層構造・依存方向の観点で要約する。

- 作成日: 2026-09-27
- 関連 issue: #21（TASK-6）・#22（TASK-6.1・本書）・#23（TASK-6.2）・#24（TASK-6.h1）・#30（TASK-72）・#705（TASK-78）・#706（TASK-78.1）・#707（TASK-78.2）・#4（microVM のバックエンドの配置。2026-11-03 オーナー決定。TASK-192 の配置の前提）
- ステータス: 初版（crate 境界・依存関係グラフ・core/plugin 境界表）は #24（TASK-6.h1）でオーナーの内容レビューの承認を得た（2026-09-27 close）。以降に追記した節（WIN-6・MVM-5 等）は、各節に記した issue・PR のレビューに従う
- 対象ビヘイビア: REPAIR-3・PLUG-1（crate 分割の前提として REPAIR-1 も参照）・WIN-6・MVM-5
- 対象マイルストーン: MS-0（「microVM の 3 OS 展開方針（MVM-5）」節は MS-7・TASK-78）

spec（`docs/spec/04-behavior/`）と本書の記述が食い違う場合は spec を正とする（[spec-reference](../.claude/rules/spec-reference.md)）。

## crate 境界

workspace は次の層に分けられる。

1. **境界基盤**: `plugin`（`fandhe-container-plugin`）。plugin 境界機構（UDS・長さ接頭辞フレーム・gRPC）を提供し、core 側・plugin 側の双方から依存される
2. **I/O 共有層**: `io`。バッチ write-back・フラッシュバリア・FS 正規化を提供する
3. **実行層**: `core`。namespace・cgroups v2・seccomp/Landlock・rootless・拡張点トレイト（`ContainerRuntime`・`StateStore`・`NetworkPlugin`・`VolumeProvider`）を持つ
4. **実行層を使う core 側 crate**: `supervisor`（コンテナごとの監視プロセス）・`oci`（イメージ管理）・`gpu`（CDI）・`net`（netlink/nftables）・`stack`（TOML スキーマ）
5. **入口**: `cli`（統一 CLI）。独立ツールとして `compose-convert`（`compose.yaml` → TOML 変換）が別枠である
6. **plugin 境界の外側（バックエンド実装ライブラリ）**: `cri`・`platform-macos`・`platform-windows`・`microvm`。PLUG-1 上は「core」ではなく、対応する plugin バイナリから呼ばれる実装本体
7. **plugin バイナリ（別プロセス）**: `plugin-cri`・`plugin-macos`・`plugin-microvm`・`plugin-mcp`・`plugin-net`。UDS 境界（PLUG-2）を越えて 6. の実装ライブラリを動かす（`plugin-net` は 4. の `net` を動かす設計で、create_network・delete_network・attach・detach の受け口は実装済み（D11 の記録つき経路。#4723・#4724）。supervisor は、start の attach と、start の失敗・最後の終了・孤児の回収の detach を呼ぶ〔feature `net-plugin`・既定は無効。create_network・delete_network はまだ呼ばない。#3074〕。bridge の定義は rootful の `network create` が書く〔#5826〕）
8. **Windows ホストの起動役（plugin 境界の外）**: `plugin-windows`（bin `fandhe-container-windows-host`）。UDS 境界を持たず、`wsl.exe` で WSL2 ゲスト内の CLI へ中継する（#2230 の D2・D7。中継の実装は #4674）

`guest-init`（`fandhe-container-guest-init`）は macOS ゲスト VM の initrd に入れる PID 1 で、ホスト側の層には属さない「ゲスト資産」である（crate-naming.md の表 #20。#1823・#1875）。通常の依存を持たず（std のみ）、`platform-macos` への依存は契約の照合試験（`tests/contract.rs`）のための `[dev-dependencies]` のみ。ホスト側の `plugin-macos` は中継フレーム（`frame` モジュール）を共有するため `guest-init` に通常依存する（#2281）。

`benches`（`fandhe-container-benches`）は上記いずれの層にも属さない、crate をまたぐベンチ回帰専用の `publish = false` workspace メンバーである（crate-naming.md 決定 7）。

### crate 一覧の要約表

短縮名・crate 名・PLUG-1 区分の確定一覧は [crate-naming.md](design/crate-naming.md) の表を参照する（本書での重複転記はしない）。層との対応のみ以下に示す。

| 層 | crate（短縮名） |
| ---- | ---- |
| 境界基盤 | plugin |
| I/O 共有層 | io |
| 実行層 | core |
| 実行層を使う core 側 | supervisor・oci・gpu・net・stack |
| 入口 | cli |
| 独立ツール | compose-convert |
| plugin 境界の外側（バックエンド実装） | cri・platform-macos・platform-windows・microvm |
| plugin バイナリ | plugin-cri・plugin-macos・plugin-microvm・plugin-mcp・plugin-net |
| Windows ホストの起動役（plugin 境界の外） | plugin-windows |
| ゲスト資産（ホスト側の層の外） | guest-init |
| ベンチ専用 | benches |

### crate 境界図

```mermaid
flowchart TB
    subgraph CORE["core 側"]
        plugin_lib["plugin<br/>（境界機構ライブラリ）"]
        io["io"]
        core["core<br/>（拡張点トレイト定義）"]
        supervisor["supervisor"]
        oci["oci"]
        gpu["gpu"]
        net["net"]
        stack["stack"]
        cli["cli"]
    end

    subgraph BACKEND["plugin 境界の外側（バックエンド実装ライブラリ）"]
        cri["cri"]
        platform_macos["platform-macos"]
        platform_windows["platform-windows"]
        microvm["microvm"]
    end

    subgraph PLUGIN_BIN["plugin バイナリ（別プロセス。UDS 境界 PLUG-2）"]
        plugin_cri["plugin-cri"]
        plugin_macos["plugin-macos"]
        plugin_microvm["plugin-microvm"]
        plugin_mcp["plugin-mcp"]
        plugin_net["plugin-net"]
    end

    subgraph HOST_LAUNCHER["Windows ホストの起動役（plugin 境界の外）"]
        plugin_windows["plugin-windows"]
    end

    subgraph STANDALONE["独立ツール"]
        compose_convert["compose-convert"]
    end

    cli --> core
    supervisor --> core
    supervisor --> net
    compose_convert --> stack

    plugin_cri --> cri
    plugin_macos --> platform_macos
    plugin_windows --> platform_windows
    plugin_microvm --> microvm
    plugin_net --> net
    plugin_cri --> plugin_net

    core -. "UDS 境界（PLUG-2）" .-> plugin_cri
    core -. "UDS 境界（PLUG-2）" .-> plugin_macos
    core -. "UDS 境界（PLUG-2）" .-> plugin_microvm
    plugin_mcp -. "UDS 境界（PLUG-2）" .-> core
    supervisor -. "UDS 境界（PLUG-2）" .-> plugin_net

    core --> plugin_lib
    plugin_cri --> plugin_lib
```

実線は「設計上の依存方向」（Cargo 依存関係。現状の `Cargo.toml` にはまだ実装されていない辺を含む。「依存関係グラフ」節を参照）を示し、点線は「UDS 境界（PLUG-2）」ラベルを付した、UDS 境界を越える呼び出し関係のみを示す。`core --> plugin_lib`・`plugin_cri --> plugin_lib`（境界基盤ライブラリへの依存。crate-naming.md 表 #10「core・plugin 双方が依存する境界基盤ライブラリ」）は UDS 呼び出しではなく Cargo 依存関係のため実線で描く。plugin 境界の外側（バックエンド実装ライブラリ）は plugin バイナリ（`platform-windows` は Windows ホストの起動役）からのみ呼ばれ、core 側からは直接依存しない。 `plugin` feature を除外した core のビルドとサイズ記録は [plugin-feature-size-record](design/plugin-feature-size-record.md)（PLUG-3・TASK-111.2）を参照。

## インターフェース契約（拡張点トレイト）

TASK-4（CRI-7）で定義した 4 つの拡張点トレイトは、いずれも定義ファイルが `crates/core/src/traits/` にある。シグネチャの二重管理を避けるため、詳細は各ファイルの rustdoc を参照する（本書では複製しない）。

| トレイト | 定義ファイル | 実装の置き場所（PLUG-1） |
| -------- | ------------ | ------------------------ |
| `ContainerRuntime` | `crates/core/src/traits/container_runtime.rs` | plugin 側（別プロセス＋UDS。`fandhe-container-plugin-cri` 等） |
| `NetworkPlugin` | `crates/core/src/traits/network_plugin.rs` | plugin 側（別プロセス＋UDS） |
| `StateStore` | `crates/core/src/traits/state_store.rs` | core に既定実装（ファイルベース）。別実装は plugin で差し替え可能 |
| `VolumeProvider` | `crates/core/src/traits/volume_provider.rs` | core 側（定義・実装とも。データパス直結のため plugin 境界を持たない。D-14） |

共通型（`ContainerId`・`ErrorCode`・`TraitError` 等）は `crates/core/src/traits/types.rs` に置く。

plugin 境界のワイヤー形式（別プロセス＋長さ接頭辞フレーム、ペイロード serde_json、wire 互換が要る場面のみ gRPC）は PLUG-2 として ID のみ参照する。詳細な実装は TASK-107 系（`plugin` crate 本体）で行う。

plugin プロセスのライフサイクル（PLUG-7）では、親（core 側の proxy 等）が SIGKILL・abort で落ちた場合も plugin 本体が孤児で残らないよう、Linux では `PR_SET_PDEATHSIG`（SIGKILL）を spawn 時に設定する（#1514・#1403 の方式 B。REPAIR-5・CORE-1）。効くのは直接の子だけで、発火条件は子を fork したスレッドの終了のため、常駐 plugin はセッションより長く生きるスレッドから起動する契約とする。孫プロセスは PR #1397・#1513（プロセスグループ回収・シグナル転送）で扱う。macOS には同等の機構がなく残留し得る（kqueue `NOTE_EXIT` は将来課題）。Windows では起動役の補助は plugin ではなく、ゲスト内の core は Linux の規則に乗る（推奨案・承認待ち。[windows-execution-layout.md](design/windows-execution-layout.md)）。

## 依存関係グラフ

### 現状（Cargo.toml の実測）

workspace 内 crate 間の依存辺は、実装が進んだ TASK から順に `Cargo.toml` へ追加されている（例: `cli` → `net`、`platform-macos` → `io`）。網羅的な一覧は下記の確認コマンドで取得する。

確認コマンド:

```bash
cargo metadata --format-version 1 --no-deps | jq '[.packages[] | {name, deps: [.dependencies[].name]}]'
```

依存は各 TASK の実装が進むにつれて追加される。追加時は「設計上の依存方向」の表を更新する。

なお `plugin` → `cri` は `[dev-dependencies]` のみの test 専用辺（TASK-108.3・#455。生成済み CRI サービスの UDS 疎通試験用）で、通常依存の方向規則（plugin が最下位の境界基盤）と PLUG-4 の core 不変性は変えない。cri → plugin の通常依存は足さない。

### 設計上の依存方向

以下は各 TASK・crate-naming.md の決定に基づく設計上の依存方向であり、現状の `Cargo.toml` には未反映の辺を含む。各辺には「確定（出典）」「想定（未確定・該当 TASK で確定）」「未確定（方向を決めない）」のいずれかのラベルを付ける。

```mermaid
flowchart LR
    compose_convert["compose-convert"] -->|確定| stack
    supervisor -->|確定| core
    supervisor -->|確定| net
    gpu -->|確定 Linux のみ #562| core
    supervisor -->|確定 Linux のみ #2774| gpu
    plugin_cri["plugin-cri"] -->|確定| cri
    plugin_cri -->|確定| net
    plugin_cri -->|確定| supervisor
    plugin_cri -->|確定 #4681| plugin_net["plugin-net"]
    plugin_net -->|確定 #4681| core
    plugin_net -->|確定 #4681| net
    cri -->|確定| oci
    plugin_macos["plugin-macos"] -->|確定| platform_macos["platform-macos"]
    plugin_macos -->|確定 #2281| guest_init["guest-init"]
    plugin_windows["plugin-windows"] -->|確定| platform_windows["platform-windows"]
    plugin_microvm["plugin-microvm"] -->|確定| microvm

    core -.->|想定| io
    cli -->|確定| core
    cli -->|確定| oci
    cli -->|確定 #4630| stack
    cli -->|確定| net
    cli -->|確定| supervisor
    cli -->|確定| plugin
    platform_macos -->|確定| io
    plugin_star["plugin-*（バイナリ群）"] -.->|想定| core
    plugin_mcp["plugin-mcp"] -->|確定| core
    core -.->|optional・plugin feature| plugin["plugin（境界基盤）"]
    stack -.->|不採用 #4630| core
```

| 依存元 → 依存先 | 根拠 | 状態 |
| ---------------- | ---- | ---- |
| `compose-convert` → `stack` | crate-naming.md 決定 5（TOML の型は `stack` のものを使う） | 確定 |
| `guest-init` →(dev) `platform-macos` | ゲスト init と `guest_mount` の契約の機械照合（`tests/contract.rs`。MAC-1・#1875。dev-dependencies のみで、通常の依存には入れない。外部クレートの追加ではない） | 確定 |
| `oci` →(dev) `core` | 実機前提ハーネス `tests/pull_e2e.rs` の実行段が TASK-29 の `create` / `start` と `ProductionLauncher` を使う（OCI-1・TASK-55.1・#420。dev-dependencies のみで、通常の依存には入れない。外部クレートの追加ではない。将来 `core` が `oci` に通常依存すると dev 循環になるため、その時はハーネスの置き場所を見直す） | 確定 |
| `core` →(通常) `oci` は張らない | create / delete の OCI-7 参照登録・解除（TASK-183.8.1・#853・#2315）は、core が `oci_runtime::ContainerImageRefs`（依存注入のトレイト。`register` / `release` / `bind` / `registration` / `release_if` の 5 メソッド）を定義する。参照には登録ごとに採番する世代（oci の `ContainerRefGeneration` と core の `ImageRefGeneration`。`from_raw` / `as_raw` で写す）と確定・未確定の状態があり、メソッドは `ImageStore` の `register_container_ref`（未確定で登録する。`Registered` / `AlreadyRegistered` を返し、世代は返さない）・`release_container_ref`（ID 指定。create の失敗経路の巻き戻し用）・`bind_container_ref`（状態作成の成功直後に確定し、世代を返す）・`container_ref_registration`（確定済みの世代だけを返す）・`release_container_ref_if`（世代が一致するときだけ外す。delete 用）に対応する。未確定のまま残った参照の回収（`release_unbound_container_ref_if`・`reconcile_container_refs`）は再起動時の照合（#854・TASK-183.8.2）が起動点を持ち、トレイトには含めない（本番 probe と起動時の配線はアダプタ側の担当）。このトレイトを満たす本番アダプタ（`StoreImageRefs`。`crates/cli/src/commands/image_refs.rs`）は、oci と core の両方に通常依存する上位 crate に置く。置き場所のオーナー判断は #2315 で未取得で（判断材料は [image-store-adapter-placement.md](design/image-store-adapter-placement.md)）、既存の `cli → oci`・`cli → core` の辺だけで足りる cli に暫定で置いた（新しい辺は無い。別 crate に決まったらそのまま移せる）。`create --image-root <dir> --image <digest または name[:tag]>`（タグ参照は永続化済みの在庫から digest へ解決する。#2496）と `delete`（`--image-root <dir>` は任意で、省くと create が状態記録へ残したストア root から解除する。#2499）が配線する（レイヤー展開は #2377、manifest の在庫・タグ・リースの永続化は #2380 で実装済み）。core の依存ツリーに oci の通信・展開系クレートを入れず、`pull_e2e` の dev 依存との循環も作らないため。`oci` の結合試験 `tests/container_image_refs.rs` は dev 依存の core で試験用アダプタを使う | 確定 |
| `supervisor` → `core` | crate-naming.md 決定 6（`StateStore` 既定実装を core に一本化。supervisor は 2 つ目の実装を持たない）。core は `default-features = false` で引く（plugin ゲートを使わず、依存元の実行ファイルで core の `plugin` が再有効化されないようにする。PLUG-3・#3204） | 確定 |
| `plugin-cri` → `cri` | crate-naming.md 表 #15（`cri` の実装を別プロセス化。TASK-114）。`adapter` が `CriRuntimeService` を組み立てる（TASK-114.2・#458。workspace 内 path 依存で外部クレートの追加なし） | 確定 |
| `plugin-cri` → `core` | `adapter` が `ContainerRuntime`・`StateStore`・`NetworkPlugin` の実装を選んで注入し、`oci_runtime`・`state_store` のライブラリ関数を使う（CRI-7・PLUG-1・TASK-114.2・#458。`default-features = false`・workspace 内 path 依存で外部クレートの追加なし）。core・cri から plugin-cri への辺は無い | 確定 |
| `cri` → `oci` | `PullImage` が oci の pull 経路（認証・manifest・blob 取得・digest 検証）を呼び、結果を `ImageStore` の在庫（blob のリース・公開、manifest とタグの登録）へ登録する（#2539・OCI-7。[pull-inventory-wiring.md](design/pull-inventory-wiring.md)）。（CRI-4・OCI-1・TASK-61.3・#446。workspace 内 path 依存で実装済み。外部クレートの追加ではない）。向きはバックエンド実装ライブラリ → core 側で、規則 2 の逆向き（core 側が `cri` に依存しない）のため抵触しない | 確定 |
| `cri` → `core` | `RuntimeAdapter` が `ContainerRuntime` トレイト（`traits` のみ。具象の実行層は参照しない）を呼ぶ（CRI-2・CRI-7・TASK-59.1・#437。workspace 内 path 依存・`default-features = false` で外部クレートの追加なし）。向きはバックエンド実装ライブラリ → core 側で、規則 2 の逆向き（core 側が `cri` に依存しない）のため抵触しない | 確定 |
| `plugin-macos` → `platform-macos` | crate-naming.md 表 #16（TASK-115） | 確定 |
| `plugin-macos` → `guest-init` | ゲスト内 CLI の中継のホスト側（`relay_client`）が、ゲストと同じ中継フレーム（`frame` モジュール。std のみ）で読み書きする（MAC-4・REPAIR-2・#2281）。形式の二重定義を避けるため。workspace 内 path 依存で外部クレートの追加ではなく、`Cargo.lock` に新しいパッケージは増えない。`guest-init` の中継本体（`relay`・`child_table`）は Linux 限定で、macOS ホストでは `frame` だけが入る | 確定 |
| `plugin-macos` → `supervisor`（dev のみ・macOS） | 受け入れ試験 `tests/keeper_acceptance.rs` が試験バイナリを保持役として `vm_keeper::run_main` で動かす（MAC-4・CLI-1・#2281）。cli から plugin-macos への辺を作らないため（`make check-cli-backend-deps`）plugin-macos 側に置く。supervisor は plugin-macos に依存しないため循環しない | 確定 |
| `plugin-windows` → `platform-windows` | crate-naming.md 表 #17（TASK-116）。plugin-windows は Windows ホストの起動役（[windows-execution-layout.md](design/windows-execution-layout.md) の D2。2026-11-13 に #2230 で承認。作り替えは #4672） | 確定（中継は未実装・#4674） |
| `plugin-microvm` → `microvm` | crate-naming.md 表 #18（TASK-117） | 確定 |
| `plugin`（境界基盤） | crate-naming.md 表 #10（core 側・plugin 側双方が依存する境界基盤） | 確定（依存の向きは双方向的な基盤利用であり、上記フローチャートでは個別の辺として描かない） |
| `core` → `io` | `VolumeProvider`（core 実装）がデータパスで I/O 共有層を使う想定（D-14）。#4950 の named volume は bind mount だけで成り立つため張っていない（理由: [volume-provider-implementation.md](design/volume-provider-implementation.md)） | 想定 |
| `cli` → `core` | 統一 CLI が実行層を呼ぶ（core は `default-features = false` で引き、core の `plugin` は cli の `plugin` feature〔既定で有効〕が連動して有効にする。PLUG-3・#3204）。Linux は core を直接、macOS は core の plugin 発見・登録機構（PLUG-4）経由で（Windows は、ゲスト内の CLI が core を直接呼ぶ Linux の経路を使い、ホストの CLI は隣の起動役の補助を起動するだけにする案。承認待ち。[windows-execution-layout.md](design/windows-execution-layout.md)）、platform-* / microvm 系へは直接依存しない（`make check-cli-backend-deps` で normal / build / dev 辺・全ターゲットを機械判定。TASK-79.2〜79.4） | 確定（Windows 部分は設計ドラフト・承認待ち） |
| `cli` → `supervisor` | `start` が supervisor の bin を起動し、結果の 1 行を契約の型（`start_contract::StartReport`）で復号する。`inspect` と `state` が `inspect::inspect` の `InspectReport` をそれぞれ `write_json` / `write_oci_state_json`（OCI Runtime Spec の state の項目だけ。#1903・CLI-1・SUP-11）で出す。`logs` が `logs::read_container_log` でコンテナログ（`<state_root>/@container-logs`）を読む（#1543・CLI-1・SUP-7）。pull 時の展開の所有者は start と同じ `id_model::resolve_rootless_id_source` で解決する（cli の `image_ownership`。#2389・SEC-5・CORE-6）。実行ファイルの固定名（`launcher::SUPERVISOR_FILE_NAME`）もここから得る。`start` の起動・受信の実装は `supervisor::start_client`、`stop` / `delete` の signaler・cgroup remover は `supervisor::control` / `supervisor::cgroup_remover` にあり、plugin-cri と共有する（#2434。CLI は薄い呼び出し層）（TASK-79 追補・#1718・REPAIR-2。workspace 内 path 依存で実装済み。外部クレートの追加ではない。supervisor は core と net にのみ依存し、どちらも supervisor・cli に依存しないため循環しない） | 確定 |
| `cli` → `oci` | `image ls`・`system df`・`image rm [--force]`・`image tag`・`image prune`（#2384。実行前に契機 B の参照照合を行う）が oci の管理 API（`image_management`）を呼ぶ（#2221・#2316・CLI-1・OCI-7・TASK-183。workspace 内 path 依存で実装済み。外部クレートの追加ではない。oci は cli に依存せず循環しない）。あわせて `create --image-root --image` / `delete`（`--image-root` は任意。#2499）が OCI-7 のコンテナ参照の登録・解除に `ImageStore` を使う（#2315。アダプタは cli 内。置き場所の判断材料は [image-store-adapter-placement.md](design/image-store-adapter-placement.md)）。コンテナ参照（#2341・#2352）と manifest の在庫・タグ・リース（#2380）は永続化済みだが、在庫を埋める経路（pull → `ImageStore`）は `cri` の `OciImagePuller::pull` に配線済み（#2539。[pull-inventory-wiring.md](design/pull-inventory-wiring.md)）で、同じ root を `--image-root` に渡せば `image ls` 等から見える（`--image-root` を省くと Linux では `<状態ルート>/.cri/images` が既定で、`--root` を省けば plugin-cri のキャッシュと同じ root になる。macOS ホストは既定なし、Windows ホストは `UNIMPLEMENTED`。[image-root-default.md](design/image-root-default.md)）。本番の `PullImage` へは plugin-cri の ImageService（#2592）から届く。pull していない root の観測値は `image ls` がヘッダのみ・`image rm` / `image tag` / `create --image` が `NOT_FOUND` | 確定 |
| `platform-macos` → `io` | virtiofs 共有の I/O 共有プロトコルクライアント（`PipelineClient`）を使う（MAC-1・TASK-65.2。workspace 内 path 依存で実装済み。外部クレートの追加ではない）。向きはバックエンド → core 側で、規則 2 の逆向きのため抵触しない | 確定 |
| `cli` → `net` | `doctor` が br_netfilter・ホストの `ip filter FORWARD` policy の判定材料を net の読み取り照会（GETCHAIN）で取得する（NET-10・TASK-148.1。workspace 内 path 依存で実装済み。組み合わせ判定・警告・DOCKER-USER 案内・終了コードの評価層は TASK-148.2 で実装済み。CLI 配線は TASK-79） | 確定 |
| `cli` → `plugin`（境界基盤） | バイナリ `fandhe-container` が受けた SIGINT・SIGTERM・SIGHUP を、起動中の plugin へ転送する API（`signal_forward`）を呼ぶ。シグナルハンドラの登録はバイナリの責務（PLUG-7・#1513・#1403。workspace 内 path 依存で実装済み。外部クレートの追加ではない）。`plugin` は境界基盤で `plugin-*` バイナリ crate ではないため規則 2 に抵触しない | 確定 |
| `cli` → `stack` | 統一 CLI が TOML スキーマを呼ぶ想定（G6・TASK-155） | 確定（#4630。2026-11-13 承認。`up` の結線は #4638） |
| `plugin-mcp` → `core` | `tools/call` の `list_containers` が core の `FileStateStore`（OCI-5）を読む（MCP-2・TASK-118.3・#466。workspace 内 path 依存で実装済み。外部クレートの追加ではない）。向きはバックエンド → core で、規則 2 の逆向きのため抵触しない。他の `plugin-*` は個別に確定するまで下行の想定のまま | 確定 |
| `plugin-mcp` → `plugin`（境界基盤） | core が bind した UDS へ peer 認証つき（`UdsStream::connect`）で接続して JSON-RPC を処理する（PLUG-12・MCP-1・TASK-118.4・#467。workspace 内 path 依存で実装済み。外部クレートの追加ではない。core 側との結線とフレーミングの確定は #3457） | 確定 |
| `plugin-net` → `plugin`（境界基盤） | UDS の接続・受信ループ・ネットワークの DTO（`NetworkRequest`・`NetworkResponse`）・`PluginErrorCode` を使う（PLUG-1・PLUG-12・ERR-1・#4673・#4723。workspace 内 path 依存で外部クレートの追加ではない） | 確定 |
| `plugin-net` → `core`・`net` | lib の `netsetup`（plugin-cri と共有）と `recorded`（bin が使う D11 の記録つき経路。Linux 限定）が core の `NetworkPlugin` を実装し、net の統合 API（`create_network`・`attach_prepared_container`・`delete_network`・`create_network_recorded` など）を呼ぶ（NET-1〜NET-3・PLUG-1・REPAIR-1・#4681・#4682・#4723。core は `default-features = false`。workspace 内 path 依存で外部クレートの追加ではない）。core・net は plugin-net に依存しない | 確定 |
| `plugin-cri` → `plugin-net` | netsetup（`NetsetupNetwork`・`LinuxNetsetup`・回収記録）を plugin-net の lib と共有する（D13-1・NET-1・REPAIR-1・#4681・#4682。workspace 内 path 依存で外部クレートの追加ではない）。辺は一方向で、plugin-net は plugin-cri・supervisor に依存しない | 確定 |
| `plugin-*`（バイナリ群） → `core` | トレイト型（`ContainerRuntime` 等の共通型）を参照する想定（TASK-114〜118） | 想定 |
| `core` → `plugin`（境界基盤） | core の `plugin` feature（既定で有効）で optional 依存。`--no-default-features` で除外できる（PLUG-3・TASK-111.1・#262）。plugin 候補の探索は core 側の `crates/core/src/plugin_discovery.rs` に実装済み。登録の成果物も core 側に置く想定（TASK-109） | 確定（optional 辺。探索は実装済み・登録は未実装） |
| `stack` → `core` | `up` コマンドが core の CLI／ライブラリ API を呼ぶ想定（PLUG-1 境界表の stack 行・TASK-155） | 不採用（#4630。状態の読み取りの本番アダプタは cli 側。`make check-stack-deps` が機械判定） |
| `supervisor` → `net` | rootless ネットワーク転送の pasta の起動・監視・回収をコンテナごとの supervisor が行う（NET-9・CORE-1・#1940。`net` は core 側のライブラリに確定〔2026-10-12 オーナー決定、[#4 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-6129145225)〕。辺は #3065 で `Cargo.toml` に追加した。依存の向きは feature を切らない通常の依存に確定〔#1870・[network-wiring.md](design/network-wiring.md) D5〕。起動オプション文書 FCOPT1 の network・add-host・dns を復号のたびに net で再検証する用途も同じ辺を使う〔#3065・NET-6・NET-12〕。外部クレートの追加なし） | 確定 |
| `supervisor` → `plugin` | macOS の VM 保持役（bin `fandhe-container-vm-keeper`）の peer UID 照合つき UDS に `UdsListener` / `UdsStream` を使う（#2278・MAC-4・PLUG-12）。**feature `vm-keeper` の下のみ**の optional な unix 限定の依存で、既定では無効。cli は supervisor を既定 feature で引くため cli の依存木には入らない（`make check-cli-no-plugin`）。feature `vm-keeper` は保持役が plugin-macos を常駐の子として起動するために core の `plugin` feature も有効にするが、cli は `vm-keeper` を有効にしないため cli の plugin 無効構成は変わらない（PLUG-3・#3204・#2281）。workspace 内 path 依存で外部クレートの追加なし。plugin は supervisor に依存しないため循環しない | 確定 |
| `plugin-cri` → `oci`（イメージ参照） | `CoreLifecycleRuntime` の `create` が OCI-7 のコンテナ参照を `ImageStore` へ登録・確定し、`delete` が解除する（`image_refs` の `StoreImageRefs`。CLI の `StoreImageRefs` と同じ式の暫定の 2 つ目のアダプタで、置き場所の判断は [image-store-adapter-placement.md](design/image-store-adapter-placement.md) の承認待ち。キー導出は共有 fixture で照合）。`RemoveImage` は `PersistentImageStore` が同じ `@lock` の区間で使用中を判定して `FAILED_PRECONDITION` にする。既存の辺（plugin-cri → oci・core）のみで依存の追加なし（#2791・OCI-7・CRI-2） | 確定 |
| `plugin-cri` → `supervisor` | `CoreLifecycleRuntime` の `start`・`kill`・`stop` と `delete` の cgroup remover を CLI と同じ本番経路へ結線する（`supervisor::start_client`〔supervisor の bin の委譲 scope 起動と結果の受信〕・`control::production_signaler` / `production_stop_signaler`〔制御チャネル経由。stop の意図は SUP-9〕・`cgroup_remover`・`supervisor_log::remove_guarded_bounded_waiting`〔#2964。コンテナログと共有する期限つきの待ち〕・`logs`〔コンテナログの削除と起動時の回収〕・`container_options::store`。CLI の private 実装を複製せず移設して共有した。#2434・CRI-2・PLUG-1・SUP-1・SUP-9・REPAIR-1。workspace 内 path 依存で外部クレートの追加なし。辺は一方向で、supervisor は core にのみ依存するため循環しない。supervisor が core を既定 feature〔`plugin`〕で引くため、`-p fandhe-container-plugin-cri` のビルドでは feature 統合で core の `plugin` feature が有効になる。PLUG-4 の core 不変性の判定は core 単体のビルドで行うため影響しない） | 確定 |
| `plugin-cri` の bin `containerd-shim-fandhe-container-v2` → `cri`（`shim_v2::bootstrap`）・`core` | 本番の `ContainerRuntime`（`CoreLifecycleRuntime`）が plugin-cri にしか無く、cri から plugin-cri への辺は `crates/cri/tests/dependency_direction.rs` が禁じるため、shim v2 の起動バイナリの置き場所は plugin-cri とした（辺は新設せず、plugin-cri → cri・core の既存の辺の内側。core は変えない。PLUG-4）。cri は引数解析・start / delete / serve の手順・ttrpc サーバーという共有部品だけを持つ。判断・却下案・残りは [shim-v2-production-binary.md](design/shim-v2-production-binary.md)（#3684・CRI-5・CRI-7・PLUG-1・TASK-62.6） | 確定 |
| `plugin-cri` → `net` | net の計装を core の記録器へ写し（`adapter`）、Pod の netns への接続（`streaming::pod_dialer`）と保持役の同一性の照合（`pod_holder`）で net を使う（CRI-7・PLUG-1・TASK-114.4・#460・MS-4。統合 API を呼ぶ `netsetup` は plugin-net へ移した〔#4682〕。workspace 内 path 依存で外部クレートの追加なし。`net` は依存を持たない core 側ライブラリで、辺は一方向）。DNS ヘルパーの起動・停止（NET-5・NET-7）は未実装 | 確定 |
| `gpu` →(Linux のみ) `core` | CDI `deviceNodes` の cgroup device の許可リストを core の `DeviceRule` へ写し、`apply_device_policy_with_extra_rules` で付ける（GPU-4・TASK-129.3・#562）。`default-features = false`・workspace 内 path 依存で外部クレートの追加なし。core は gpu に依存しないため循環しない | 確定 |
| `supervisor` →(Linux のみ) `gpu` | CDI の完全修飾名を gpu で解決し、`deviceNodes` の cgroup device の許可を `CgroupLimitPlan::with_extra_device_rules` へ載せる（`cdi_start`。GPU-1・GPU-4・#2774）。workspace 内 path 依存で外部クレートの追加なし。gpu は supervisor に依存しないため循環しない（`cri-devices-cdi.md` 案 B） | 確定 |
| `gpu` の GPU-1〜4 以外を含む辺 | GPU-5・7・8 は境界表に明示判定なし、GPU-9 は「検討中」（`api-gpu.md`） | 未確定 |
| macOS Venus（GPU-6）関連の辺 | 成果物は `plugin-macos` 側に置く定義のみが確定しており、依存の詳細な方向は未確定 | 未確定 |

### 一方向依存の規則

1. 循環依存を作らない
2. core 側 crate（`io`・`core`・`supervisor`・`oci`・`gpu`・`net`・`stack`・`cli`）は `plugin-*` バイナリ crate・バックエンド実装ライブラリ（`cri`・`platform-macos`・`platform-windows`・`microvm`）に依存しない
3. 複数 crate が共有する型は下位 crate（`core`）に置く
4. plugin の追加で core を変更しない（PLUG-4）。機械判定（core ソース sha256・`cargo tree -p <core> --locked -e normal`・core バイナリ sha256。crate-naming.md 決定 3）は TASK-109 で実装予定であり、本書・本 PR ではスクリプトを追加しない

## core / plugin 境界（PLUG-1）

D-14（方針追記 2）に基づく core / plugin の割り付け表を以下に転記する（PLUG-1）。出典は `docs/spec/04-behavior/plugin-system.md`「境界表」であり、記述が食い違う場合は spec を正とする。crate 単位の PLUG-1 区分は [crate-naming.md](design/crate-naming.md) を正とし、本節では重複させない。

| 対象 | 配置 | 根拠 |
| ---- | ---- | ---- |
| Linux ネイティブ実行層（`api-runtime-core.md`）・I/O 共有プロトコル（`api-io-share.md`）・OCI イメージ（`api-oci-image.md`）・CLI（`screen-cli.md`） | core | D-14 の core 範囲定義そのもの |
| `ContainerRuntime`（`api-cri.md` CRI-7） | plugin（トレイト定義は core、実装を別プロセスへ配置可能） | 制御面のみを扱い、Δp50=5.542μs（長さ接頭辞フレーム）で CORE-10/MAC-2 目標に無視できる影響（PoC-13。フレーム方式の値は bincode ペイロードでの計測値であり、serde_json 変更に伴い TASK-113 で再計測する） |
| `StateStore`（同上） | **core**（トレイト定義・ファイルベースの既定実装とも core。別実装〔分散ストア等〕は plugin として差し替え可能） | 既定実装は core、別実装は plugin で差し替え可能。CLI・supervisor・`create`/`delete` の全経路が使う状態ファイル（OCI-5）であり、plugin 未導入の最小構成でも状態管理を完結させ、常駐デーモンを持たない CORE-1 と整合させるため（ユーザー決定 2026-09-26）。別実装を plugin に出す場合のオーバーヘッドは制御面として許容範囲（PoC-13） |
| `NetworkPlugin`（同上） | plugin（同上） | 制御面（ネットワーク設定操作）でありデータパス（パケット転送そのもの）ではないため同様に許容範囲（PoC-13）。rootful のネットワーク設定（veth・bridge・nftables）もこの実装が `crates/net` を使って行い、core は network namespace を用意してその参照を渡すだけにする（CNI と同じ形。2026-10-15 オーナー決定、[#4 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-6200154873)） |
| `VolumeProvider`（同上） | **core**（トレイト定義・実装とも core に残す） | データパス（ファイル I/O）に接するため。gRPC 境界で PoC-2 batch 比 17.62%、フレーム境界でも 3.71% の劣化が数値で示された（PoC-13 データパス机上見積もり） |
| macOS バックエンド（`api-platform-macos.md`） | plugin（別プロセス、常駐/都度起動いずれも可） | MAC-2 上乗せが常駐 5.032ms（core-harness 起動＋UDS 接続＋4 RPC〔代表操作 A・B〕を含む保守的な値）・都度起動 2.537ms（いずれも 2 秒目標の 0.3%未満、PoC-13）。既定方式では VM ごとの保持役が plugin-macos を常駐で持ち、ゲスト内の core・supervisor・CLI へ中継する（保持役の骨格〔ロック・peer 照合つき UDS・参照数・猶予後の終了〕は #2278 で実装済み、保持役が plugin-macos を常駐させ VM の喪失を検出する部分は #2281 で実装済み、CLI から保持役への操作の中継も #2281 で実装済み。#1906 は承認済み。[macos-shared-vm.md](design/macos-shared-vm.md)） |
| Windows バックエンド（`api-platform-windows.md`） | WSL2 ゲスト内の core（Linux の経路をそのまま使う）＋ Windows ホストの薄い起動役（macOS と同型の「ホストの core と別プロセス plugin」の境界は置かない。#1415、WIN-1・PLUG-1・PLUG-11）。ゲスト内でしか namespace・cgroup・seccomp を適用できず状態ファイルもゲスト内に置く（OCI-5）ため、中継は `wsl.exe` で行う。起動役の crate と plugin-windows crate の扱いは 2026-11-13 に #2230 で承認（[windows-execution-layout.md](design/windows-execution-layout.md)。実装は #4672 ほか） | 上記と同様の制御面境界コストの見込み。実測は macOS 単独のため参考値（PoC-13、Linux/Windows での再確認は Phase 5 へ申し送り） |
| microVM（`api-microvm.md`） | plugin（起動・停止等の制御面のみ。VM 内部の I/O パスは対象外） | 制御面操作である限り上記と同様（PoC-13） |
| CRI サーバー（`api-cri.md`） | plugin | 制御面（`RunPodSandbox` 等）であり PoC-13 の代表操作 (A) そのもの |
| MCP サーバー（`api-mcp.md`） | plugin（`fandhe-container-plugin-mcp` として参照実装済み） | core 無変更で追加可能なことを実証（PoC-13 成功基準 3） |
| CDI の適用・OCI hook の実行（`api-gpu.md` GPU-1〜GPU-4） | core（2026-10-15 オーナー決定、[#4 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-6200154873)） | GPU の device node・mount・env 付与は汎用の mount／device 操作であり D-14 の core 範囲定義（Linux ネイティブ実行層）と整合する。hook はホスト権限でコンテナの rootfs を書き換える（ld キャッシュ更新等）ため、core 内で OCI hook（`createContainer` 相当）を実行する機能として実装する（D-15、gpu-passthrough-cdi〔PoC-14〕）。hook はコンテナ作成の途中（`/proc` のマウントの後・`pivot_root` の前）に実行する必要があり、plugin へ出すと起動の経路にプロセス間の往復が入るため core に置く。hook はホストの権限で動くため、タイムアウト（REPAIR-5）と実行ファイルのパスの検証を必須とする |
| rootless ネットワーク転送（`api-network.md` NET-9） | 例外として認める（2026-10-12 オーナー決定、#340） | ユーザー空間転送（pasta）はデータパス上で動作するプロセスだが、転送は外部ヘルパーのプロセスが担い、core⇔plugin の IPC 往復がデータパスに入るわけではない。この整理を D-14 の原則（plugin 境界をデータパスに置かない）の例外として認める。例外は rootless の経路に限り、rootful の経路（veth・bridge・nftables）は変えない。fandhe-container 側が持つのは pasta の起動・監視（制御面）で、その起動・監視・回収は、コンテナごとの supervisor（core 側）が行う（2026-10-12 オーナー決定、#4・#1935）。pasta はコンテナごとに 1 プロセスで寿命がコンテナと同じであり、コンテナの終了・stop・delete・supervisor の異常終了で確実に回収できるのは親である supervisor のため。常駐デーモンを置かない CORE-1 の下で plugin 側に置くと、都度起動の plugin が親になり回収の仕組みを別に作ることになる。起動の経路に plugin との往復を足さない。 |
| DNS ヘルパー（`api-network.md` NET-5） | 例外として認める（2026-10-12 オーナー決定、#4） | ネットワークごとの DNS ヘルパーはデータパス上で動作するプロセスだが、core⇔plugin の IPC 往復がデータパスに入るわけではなく、ヘルパー自体がネットワークを構成するという点で `VolumeProvider`（データパスのため core 固定）とは性質が異なる（D-18）。判断材料は性質の違いと、実測されたセットアップ時間への影響がないこと。この整理を D-14 の原則（plugin 境界をデータパスに置かない）の例外として認める。DNS ヘルパーは実装済みで、実装は変えない。`VolumeProvider` は core 固定、`NetworkPlugin` は plugin 側（制御面）のまま変えない。DNS ヘルパーの起動・停止は `NetworkPlugin` の実装（plugin 側）が行う（2026-10-12 オーナー決定、#4・#1935）。寿命がネットワーク単位で、参加者の数で起動・停止する（NET-7）ため、`NetworkPlugin` の `create_network`・`delete_network`・`attach`・`detach` を持つ側の状態になる。名前解決の問い合わせはコンテナからヘルパーへ直接届き、plugin 境界を通るのは起動・停止・名前の登録（制御面）だけなので、上の例外の理由と矛盾しない。参加者の数をプロセスをまたいで数える方法と、起動した親から切り離して動かし続ける方法は、実装側で扱う（NET-7・TASK-144）。 |
| supervisor（コンテナごとの監視プロセス、`api-supervisor.md`、D-19） | core | コンテナのライフサイクルに従属する軽量監視プロセスであり、CORE-1 の「中央の常駐デーモンを持たない」への読み替え（D-19）の実装主体そのものである。PLUG-2 の plugin 境界を経由せず実行層コアの一部として動作する（supervisor-model、PoC-17。own n=0 で常駐プロセス 0 個を実機確認）。この配置は 2026-10-15 にオーナーが追認した（[#4 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-6200154873)） |
| 複数コンテナ定義の `up`／`down` 等（`api-stack.md`） | 独立した plugin 境界を持たない | `up` は TOML（STACK-1）を解析し、`depends_on` のトポロジカルソート順に core の CLI／ライブラリ API を順に呼ぶオーケストレーションで、別プロセス plugin 境界を持たない（`api-supervisor.md` SUP-1 の監視プロセス起動 API 等。supervisor-model、PoC-17 の `supervisor up` 実装で確認） |

転記元: `docs/spec/04-behavior/plugin-system.md`（submodule リビジョン `2241961`）の境界表。追加分 3（2026-09-23）の 4 行（CDI の適用・OCI hook の実行／DNS ヘルパー・rootless ネットワーク転送／supervisor／複数コンテナ定義の `up`／`down`）を含む。「DNS ヘルパー・rootless ネットワーク転送」の行は、2026-10-12 の決定（#340）で rootless ネットワーク転送と DNS ヘルパーの 2 行に分かれた（この 2 行はリビジョン `0b284cf` に合わせた。DNS ヘルパーの行は 2026-10-12 の決定〔#4〕で『例外として認める』になり、2 行とも同日の配置の決定〔#4・#1935〕が反映されている）。CDI の適用・OCI hook の実行・`NetworkPlugin`・supervisor の行は、2026-10-15 の決定（#4。Fandhe-AI/fandhe-container-spec#22）に合わせた。

補足:

- 未解決疑問点 11 の残り（CDI の適用・OCI hook の実行・supervisor・rootful ネットワーク設定の配置）は 2026-10-15 に決まり、11 は解消した（[#4 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-6200154873)。spec への反映は Fandhe-AI/fandhe-container-spec#22）
- rootless ネットワーク転送（NET-9）は D-14 の原則の例外として認められた（2026-10-12・#340。rootless の経路に限る）。DNS ヘルパー（NET-5）も D-14 の原則の例外として認められた（2026-10-12・#4）。2 つのプロセスの配置は 2026-10-12 に決まった（[#4 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-6129145225)）。pasta は core 側（コンテナごとの supervisor が起動・監視・回収。CORE-1）、DNS ヘルパーは plugin 側（`NetworkPlugin` の実装が起動・停止。NET-7）で、プロセスの寿命を持つ側に置く。`crates/net` は core 側のライブラリで、supervisor と `NetworkPlugin` の実装の両方がリンクする（PLUG-4 が数える「core」〔`crates/core`〕には入らない）。未解決疑問点 11 のほかの論点も 2026-10-15 に決まった（上の項目）
- GPU-5・7・8・9 は境界表に明示判定がない（[crate-naming.md](design/crate-naming.md) 注 1 を参照）

## Windows ネイティブコンテナ・Hyper-V 直接方式の MVP スコープ（WIN-6）

MVP における Windows 対応の主経路は WSL2 経由（WIN-1）である。その上で、以下の 2 方式については MVP スコープを次のとおり判断する。

- **Windows ネイティブコンテナ**（Windows Server ベースイメージ専用のコンテナ実行）は、本プロジェクトの主目的である「OCI 準拠 Linux コンテナ実行基盤」とは別カテゴリの技術であり、**MVP の射程外**とする
- **Hyper-V 直接方式**（WHP〔Windows Hypervisor Platform〕API 経由で VMM をフルスクラッチ実装する経路）は、将来の強い分離オプションとして**設計上は残すが MVP には実装しない**。これは microVM の 3 OS 展開方針（`api-microvm.md` MVM-5。本書「microVM の 3 OS 展開方針（MVM-5）」節を参照）で Windows（WHP）を将来オプションと位置づけているのと同系統の扱いである。この方式を実装する場合の crate 配置は 2026-11-03 に決定した（[#4 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-6595003343)）。新しい crate は作らず、`crates/microvm` の Windows バックエンド（`cfg(target_os = "windows")`）に置き、`plugin-microvm` が動かす。`plugin-windows` には載せない。詳細は本書「microVM の 3 OS 展開方針（MVM-5）」節の「バックエンドの配置（2026-11-03 決定）」を参照する。WHP は引き続き将来オプションで、MVP には実装しない

根拠は PoC-4 の机上検証であり、実機性能計測ではない点に注意する（`README.md` 記載の PoC 位置づけと同様）。

出典: `docs/spec/04-behavior/api-platform-windows.md`（submodule リビジョン `2241961`）の `WIN-6`。

## microVM の 3 OS 展開方針（MVM-5）

microVM は Linux の既定（namespaces）に加える選択式のオプション（MVM-1）で、`fandhe-container-plugin-microvm` が `crates/microvm` を別プロセスで動かす plugin として提供する（PLUG-1。境界は制御面のみ）。VMM はフルスクラッチで、rust-vmm 系クレートは使わない（MVM-4。[from-scratch-policy.md](design/from-scratch-policy.md)）。OS ごとの方針と実装優先順位は次のとおり。

| 優先順位 | OS | バックエンド | 位置づけ | 現状 |
| -------- | -- | ------------ | -------- | ---- |
| 1 | Linux | KVM | KVM ioctl を直接扱う自前実装（MVM-4） | TASK-74・TASK-75（#688・#695）で最小起動フローまで実装済み（`crates/microvm`。未実装事項の正は crate の doc）。x86_64 と aarch64 が対象（MVM-1）。aarch64 は vGICv3・irqfd・VM の組み立て・起動レジスタまで実装済み（#3696。実機未確認。AP の POWER_OFF 初期化と PSCI CPU_ON による SMP は #3899 で実装済み・実機未確認）で、PSCI（#3896）・実カーネルの起動試験（#3897）・シリアル（#3898）も実装済み。実機での記録は #3781 が残る |
| 2 | macOS | Hypervisor.framework | libkrun の設計を参考にする。参考は設計に限り、libkrun のコードと libkrun が使う rust-vmm 系クレートは採用しない（MVM-4） | 実装済み（実機確認は合成ゲストまで。記録は #3803。実 Linux ゲストは #3988）。TASK-192（`crates/microvm` の `cfg(target_os = "macos")`〔aarch64〕のバックエンド。`fandhe-container-plugin-microvm` の start / stop から動かす。#3927）。対応は macOS 15 以降（GICv3 の API の版。15 未満は `UNIMPLEMENTED`）・Apple Silicon のみ。SMP（#3884・#3891）などの未実装事項の正は crate の doc。TASK-78 は方針の文書化のみ。TASK-64・TASK-65（MAC-1）は Virtualization.framework の実装で、別バックエンドである |
| 対象外（将来オプション） | Windows | WHP（Windows Hypervisor Platform）経由 | PoC-4 の結論（MVP の Windows の主経路は WSL2 経由で、WIN-1・WIN-2。実装は TASK-67）により将来オプション。MVP には実装しない（WIN-6 の Hyper-V 直接方式と同系統） | 未実装。配置は `crates/microvm` の Windows バックエンド（`cfg(target_os = "windows")`。2026-11-03 決定。下の「バックエンドの配置」を参照）。実装の計画は無い |

実装は Linux（KVM）→ macOS（Hypervisor.framework）の順で進め、両方とも実装済みである（macOS の実機確認は合成ゲストまで）。Windows（WHP）は優先順位の外に置く。

### バックエンドの配置（2026-11-03 決定）

microVM の OS ごとのバックエンド（KVM・Hypervisor.framework・WHP）は、新しい crate を作らず `crates/microvm` の中に `cfg(target_os = ...)` で置き、`fandhe-container-plugin-microvm` が別プロセスで動かす（PLUG-1）。FFI は各バックエンドの `sys` モジュールに置く。

- 決定: [#4 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-6595003343)（2026-11-03 オーナー決定）
- 理由: `crates/microvm` の責務は OS ではなく VMM の実装ライブラリで、virtio のデバイスモデル・ゲストメモリ・起動フローを OS 間で共有する。`platform-windows` は WSL2 の主経路（WIN-1・WIN-2）を担うため、microVM のバックエンドを載せない
- 採らなかった案: `crates/microvm-windows` の新設、`crates/platform-windows` への配置。いずれも [crate-naming.md](design/crate-naming.md) の確定一覧（REPAIR-1）を変えることになるため採らない
- WHP の FFI の宣言方法（既存の `windows-sys`〔=0.61.2〕へ feature `Win32_System_Hypervisor` を足すか、自前宣言か）は実装の計画時に決める。feature の追加はユーザー承認を経る（[dependency-policy](../.claude/rules/dependency-policy.md)）
- Hypervisor.framework の FFI は `sys` の自前宣言（`#[link(name = "Hypervisor", kind = "framework")]`）とし、新しい依存を足さない。TASK-192 は #4 の決定どおり `src/sys/hvf.rs` の自前宣言で実装し、新しい依存は足していない（TASK-192.20・#3802 の再実行で確認。[microvm-dependencies.md](design/microvm-dependencies.md)）。これは Agent の判断であり、オーナーの承認対象は WHP のみとする
- microVM の FFI は各 crate の `sys` の自前宣言とし、`libc` は dev-dependencies の機械照合と試験での呼び出し（#4937）だけに使う。`nix` は採用しない（MVM-4）
- WHP は引き続き将来オプションで、MVP には実装しない（MVM-5・WIN-6）

本書で断定しない事項:

- macOS の microVM オプションと macOS バックエンド（MAC-1 の Virtualization.framework、TASK-64 の `Vm`）との関係、TASK-65（MAC-1）の virtiofs 共有と I/O 共有プロトコルを microVM の I/O パスが再利用するか、MAC-4 の「1 コンテナ = 1 VM」オプションの実現経路は、[macos-vm-strategy.md](design/macos-vm-strategy.md) が未定としているのに合わせて決めない
- GPU-6・MAC-5 の VMM 統合先は TASK-172 の 3 段目の判定（#1057。TASK-172.h5）で分岐し、統合は TASK-180 が担い、不可の場合に限り Hypervisor.framework 上の自前 VMM（MVM-5 の macOS 展開と共通化）へ切り替える。本節はその判定を先取りしない

根拠は PoC-6（microvm-isolation-cost）と PoC-4（windows-support-path）の机上検証であり、実機計測ではない。PoC-6 の「Linux は rust-vmm 活用」の記述は MVM-1・MVM-4（rust-vmm 不使用）とフルスクラッチ方針で上書きされている。

出典: `docs/spec/04-behavior/api-microvm.md`（submodule リビジョン `644661b`）の `MVM-5`、`docs/spec/05-tasks.md` の TASK-78（整合確認の参照: TASK-64・TASK-65・TASK-67・TASK-180）と TASK-192（macOS 展開。前提 TASK-75・TASK-78・TASK-117。spec リポジトリの #27 で新設）、`docs/spec/06-roadmap.md` の MS-7。

## 確定済み設計判断（実装コードを持たないもの）

| ID | 要約 | spec 出典 | 本リポ側の詳細 |
| -- | ---- | --------- | --------------- |
| CRI-8 | オーケストレーション本体（スケジューラ・マルチノード調整）は MVP 対象外とし、4 つの拡張点トレイトの設計のみを MVP に含める | `api-cri.md` | [orchestration-scope.md](design/orchestration-scope.md)（TASK-5・#20） |
| WIN-6 | Windows ネイティブコンテナは MVP の射程外。Hyper-V 直接方式は将来の強分離オプションとして設計上残す | `api-platform-windows.md` | 本書「Windows ネイティブコンテナ・Hyper-V 直接方式の MVP スコープ（WIN-6）」節を参照 |
| MAC-4 | 既定は常駐 VM＋軽量プロセス分離とし、1 コンテナ = 1 VM はオプション扱いとする | `api-platform-macos.md` | [macos-shared-vm.md](design/macos-shared-vm.md)（TASK-191 の未決事項の設計案。承認待ち #1906）・[macos-vm-strategy.md](design/macos-vm-strategy.md)（TASK-66・#369。#370〔TASK-66.h1〕で確認済み・2026-10-12。既定方式の実装は TASK-191〔#1905・#1906〕） |
| OCI-5・SEC-4・WIN-1 の Windows ホストの `FileStateStore` | Windows ホストでは設計上恒久的に拒否する（案 C。2026-11-09 のオーナー判断）。`open` は `FailedPrecondition`。状態はゲスト内の Linux パスに置く。Windows ホストで状態を持つ構成になったら再評価 | `04-behavior/` の OCI-5 (4) | [windows-state-store-acl.md](design/windows-state-store-acl.md)（#2428・#4332。呼び出しの棚卸し表を含む） |
| REPAIR-1・REPAIR-4・MAC-1 のログ回転の共通化 | supervisor の `RotatingFileSink` と platform-macos のコンソールログ回転は共通化せず 2 か所に置く（オーナー決定ではなく現状維持の判断。再評価条件あり） | REPAIR 系・MAC-1・SUP-7 の各ビヘイビア | [rotating-log-sharing.md](design/rotating-log-sharing.md)（#2172） |
| REPAIR-1・PLUG-4 の frame_loop の置き場所 | plugin-macos・plugin-windows・plugin-microvm の受信ループは既存の `crates/plugin` に共通化する（案 a。2026-11-03 オーナー決定。共通化できない部分は案 c） | REPAIR-1・PLUG-1・PLUG-4・OSS-3 | [plugin-frame-loop-sharing.md](design/plugin-frame-loop-sharing.md)（#3772・[#3773](https://github.com/Fandhe-AI/fandhe-container/issues/3773#issuecomment-6595749900)） |
| MVM-1・MVM-4 のゲスト物理メモリアクセス型の所有先 | アクセス型は TASK-74.1 側（OS 非依存・コピー API・heap backing で試験）、mmap と KVM 登録は TASK-75.1 側（オーナー決定ではなく Agent の記録した判断。再評価条件あり） | MVM-1・MVM-4 | [microvm-memory-ownership.md](design/microvm-memory-ownership.md)（#876） |
| virtio の `VIRTIO_F_RING_RESET`（キュー個別の reset・再有効化） | 非対応（提示しない・要求は拒否・`QueueReady=1` の再有効化は無視・復帰は Status=0 から。Agent の記録した判断。再評価条件あり） | MVM-1・MVM-5 | [microvm-virtio-ring-reset.md](design/microvm-virtio-ring-reset.md)（#4169） |
| ioeventfd 通知スレッドの停止 | wake 用 eventfd で即時に止め、`poll` の待ちは後詰めの 1 s にする（アイドル時の起床 約 100 回/秒 → 1 回以下。CORE-7 の RSS には直接効かない）。`StopSignal` は `Weak` でのみ保持 | MVM-1・CORE-7・REPAIR-5 | [microvm-ioevent-wake.md](design/microvm-ioevent-wake.md)（#4160） |
| macOS（HVF）の複数領域と `hv_vm_protect` | 対象外（RAM は単一領域で MMIO の窓は RAM より下、保護変更の要件なし）。再評価条件は RAM 内の MMIO の穴・読み取り専用領域が要るとき（オーナー決定 2026-11-07） | MVM-5・MVM-1 | [microvm-memory-ownership.md](design/microvm-memory-ownership.md)（#4023・#4033） |
| MVM-5 | microVM の 3 OS 展開は Linux（KVM）→ macOS（Hypervisor.framework）の順で進め、Windows（WHP）は将来オプションとする | `api-microvm.md` | 本書「microVM の 3 OS 展開方針（MVM-5）」節を参照（TASK-78・#705・#706・#707） |
| MVM-5・WIN-6 のバックエンドの配置 | microVM の OS ごとのバックエンド（KVM・Hypervisor.framework・WHP）は `crates/microvm` の中に `cfg` で置き、`plugin-microvm` が動かす。FFI は `sys`。新しい crate は作らない | `api-microvm.md`・`api-platform-windows.md` | 本書「バックエンドの配置（2026-11-03 決定）」節と [#4 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-6595003343)（2026-11-03 オーナー決定。Hypervisor.framework への適用は Agent の判断） |
| NET-9 | rootless ネットワークの外部ヘルパー: pasta を採用（同梱もリンクもせず利用者が導入したものを exec。ポート公開の bind の既定は loopback） | `api-network.md` | [rootless-network.md](design/rootless-network.md)（TASK-147・#340。起動点・同期・入口・版の固定は 12 章・#1935） |
| NET-5 | DNS ヘルパーを D-14 の原則の例外として認める | `plugin-system.md` | [#4 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-6128207567)（2026-10-12 オーナー決定） |
| NET-5・NET-9 の配置 | pasta は core 側（コンテナごとの supervisor が起動・監視・回収）、DNS ヘルパーは plugin 側（`NetworkPlugin` の実装が起動・停止）、`crates/net` は core 側のライブラリ（プロセスの寿命を持つ側に置く） | `plugin-system.md` | [#4 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-6129145225)（2026-10-12 オーナー決定） |
| NET-6・NET-12 の CLI・起動経路への結線 | `--network` / `--add-host` / `--dns` は `create` で受け FCOPT1 で supervisor へ渡す。supervisor → net は通常の依存。none は rootless の中間プロセスで netns と `lo` を用意し、hosts / resolv.conf は `@container-etc` に生成して bind mount。ネットワーク定義は `@networks` のファイルストア（rootful の実行主体を除く） | `api-network.md` | [network-wiring.md](design/network-wiring.md)（#1870） |
| NET-1・PLUG-1・SUP-14 の rootful のユーザー定義ネットワークの実行主体 | 新 crate `fandhe-container-plugin-net`（lib と bin。#4673・#4723）に `NetworkPlugin` の実装を置き、plugin-cri と netsetup を共有する。カーネル資源は最初の attach で作り最後の detach で消す（2026-11-13 オーナー承認。bin は create_network・delete_network・attach・detach の受け口を実装済み〔D11 の記録つき経路。#4723・#4724〕。bridge の定義は rootful の `network create` が書く〔#5826〕。CLI からの結線は未実装） | `plugin-system.md`・`api-network.md` | [network-wiring.md](design/network-wiring.md) D13（#1870・#3207。結線は #3074） |
| 未解決疑問点 11 の残りの配置 | CDI の適用・OCI hook の実行は core（hook のタイムアウトとパスの検証を必須）、supervisor は core（追認）、rootful のネットワーク設定は plugin 側（`NetworkPlugin` の実装が `crates/net` を使う。core は network namespace を渡すだけ） | `plugin-system.md` | [#4 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-6200154873)（2026-10-15 オーナー決定） |
| REPAIR-11 | モデル規模で自己補修の可否を一律禁止せず、ハーネス（REPAIR-7・REPAIR-12）を通過した変更のみ採用する | `ai-self-repair.md` | [small-model-repair-policy.md](design/small-model-repair-policy.md)（TASK-92。当該メモ自体は #44〔TASK-92.h1〕で再承認待ち） |
| REPAIR-1 | 20 crate＋追補の `guest-init`＋`benches` の workspace 構成（crate 分割の前提として本書冒頭の「crate 境界」節が参照する） | `ai-self-repair.md` | [crate-naming.md](design/crate-naming.md)（TASK-1.h1・#9） |
| CORE-4 | MVP のリソース制限は cgroups v2 単独対応とし、cgroups v1（hybrid 含む）・systemd cgroup driver には対応しない | `api-runtime-core.md` | [cgroups.md](design/cgroups.md)（TASK-34・#166） |
| SEC-4 | seccomp・Landlock の拒否の配送: ERRNO の 40 件は USER_NOTIF で supervisor が記録して EPERM で応答、KILL_PROCESS の 3 件はカーネル監査と終了シグナル（補助）、Landlock はカーネル監査（未対応なら縮退を明示）。確実な層は fail-closed・カーネル監査頼みは警告して続行・厳格モードは opt-in | `security-isolation.md` | [audit-delivery.md](design/audit-delivery.md)（TASK-41 追補・#1835。2026-10-15 オーナー決定・#2018。実装は #2023〜#2028・#2004） |
| REPAIR-4・REPAIR-1・PLUG-1 の計装アダプタの配置 | 各 crate の計装トレイトを core の `OpRecorder` へつなぐアダプタは、その操作を本番で呼び `OpRecorder` を持つ crate に置く。計装だけのために依存辺は足さない | `ai-self-repair.md`・`plugin-system.md` | 本書の下の「計装アダプタの配置」・[#1322 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/1322#issuecomment-6118815409)（2026-10-12 オーナー決定。#1860） |
| IO-1・IO-2（追補） | ワイヤー上のファイル操作要求（`Create`・`WriteFile`・`Close`・`Nack`。`PROTOCOL_VERSION` 2。ファイル操作モード）と UDS クライアントの本番結合を設計確定（#3159〜#3166 で実装済み。crash_safety・break_detection は #3167）。FLUSH ACK の範囲は 1 接続内の複数ファイルとディレクトリエントリ。spec の確認事項はオーナーへ報告済みで、回答次第で見直す | `api-io-share.md` | [io-protocol.md](design/io-protocol.md)「ワイヤー上のファイル操作要求と UDS クライアント」節（#1886） |

### 計装アダプタの配置（REPAIR-4・REPAIR-1・PLUG-1）

core を参照しない crate（`io`・`net`・`oci`・`cri`・`platform-windows`）は、自前の計装トレイト（`IoOpRecorder`・`NetOpRecorder`・`OciOpRecorder`・`CriOpRecorder`・`WinOpRecorder`）を持つ。これを core の `OpRecorder` へつなぐアダプタの置き場の原則は次のとおり（TASK-84 追補。2026-10-12 オーナー決定、[#1322 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/1322#issuecomment-6118815409)）。

- 配置: アダプタは、その操作を本番で呼び、かつ `OpRecorder` を持っている crate に置く
- 依存辺: 計装だけのために workspace 内の依存辺は足さない。機能上の辺（例: core → io の `VolumeProvider`〔named volume の実装では張らなかった。#4950〕、core → net の依存辺の採否（net の PLUG-1 区分は core 側ライブラリで確定済み））を入れる issue で、アダプタも一緒に入れる
- 対象外: plugin の計装（`crates/plugin/src/lifecycle.rs` の observer）は、core 側の proxy を配線する場所で `OpRecorder` に渡す（[plugin-backend-wiring.md](design/plugin-backend-wiring.md)）
- #653（TASK-98.2）は出力形式の統一で、配置とは独立。5 つのトレイトの統合は #653 の後に再検討する
- 採らなかった案: cli か core に集める。計装のための辺が増えるため。core → net は net が core 側ライブラリに確定済みだが、依存辺の採否（向き・feature の切り方）が未決（#1870）

現状の当てはめ（詳細の正は各 crate の `instrument` モジュールの doc）:

- plugin-cri: `CoreCriRecorder`（cri）・`CoreNetRecorder`（net）・`CoreOciRecorder`（oci）
- cli: `CliOciRecorder`（oci の `image ls` / `rm` / `tag` / `prune`・`system df`、`create --unpack` の展開、create / delete と `up` の事前検査が開くイメージストアの排他取得など）
- io: 本番で io の write 経路を呼ぶ crate が無く、未配線
- platform-windows: 本番の呼び出し元は起動役の plugin-windows だが core に依存せず、`OpRecorder` へは未接続（stderr の JSON 行に出している）

## 設計ドラフト（採否未決）

- `VolumeProvider` の core 側実装の担当 TASK と時期（CRI-7・PLUG-1・IO-7）: [volume-provider-implementation.md](design/volume-provider-implementation.md)（#2451 で決定し、#4950 で `volume_store` を `up` / `down` へつないだ。io との結線・IO-7 の再計測・非 Linux は未実装）
- イメージストア root の検査の基準（OCI-7・SEC-1）: [image-store-root-trust.md](design/image-store-root-trust.md)（#2547。権限ビットと所有者の基準はオーナー承認待ち。決まるまで現行を保つ）
- macOS の既定の状態ルート（OCI-5・SEC-4）: [macos-state-root.md](design/macos-state-root.md)（#2431・#4665。案 A 承認済み。macOS の `resolve(None)` は `FailedPrecondition` の恒久拒否で `--root` 必須）
- Windows の実行構成（ゲスト内の core とホストの起動役。WIN-1・TASK-116 追補）: [windows-execution-layout.md](design/windows-execution-layout.md)（#1862。論点 1〜5 と中継の契約は 2026-11-13 に #2230 で承認）
- 非 Linux の監査の記録経路（Windows の主経路の隔離・代替経路。SEC-4・REPAIR-3）: [audit-non-linux.md](design/audit-non-linux.md)（#2430。2026-11-24 に W-C・N-0 で決定）
- 電源断・カーネルクラッシュ後の媒体永続化の検証方式（IO-2・IO-3）: [io-power-loss-verification.md](design/io-power-loss-verification.md)（#1965。オーナー承認待ち。実機前提の試験 `power_loss` は用意済みで実行は人間）
- ランタイム自身の封印複製（方式 B。CORE-5・CORE-7〜9・REPAIR-3）: [runtime-self-sealed-copy.md](design/runtime-self-sealed-copy.md)（#2686。オーナー承認待ち。決まるまで現行の A・B'・C を保つ）
- fdinfo の `mnt_id` 解析（core・net・gpu の 3 か所）の置き場所（GPU-2・SEC-1・REPAIR-1）: [fdinfo-mnt-id-parsing.md](design/fdinfo-mnt-id-parsing.md)（#3140。共有せず共有 fixture の照合試験で一致を担保する案 C を採用。新しい辺は無い。共有下位 crate の案 B はオーナー承認待ち）
- `flock_release` の `ExplicitUnlockFile`（core・oci・cri・plugin-cri・supervisor・net・plugin-net の 7 か所）の置き場所（OCI-5・CORE-2・REPAIR-1・REPAIR-5）: [flock-release-audit.md](design/flock-release-audit.md)（#4532・#4566。共有せず共有の試験ケースで一致を担保する案 C を採用し、7 つ目の複製を受けた #5818 でも継続。新しい辺は無い。7 crate すべてが群 A・B を照合する）
- rootfs の overlay 共有（同じイメージのコンテナ間のページキャッシュ共有。OCI-2・CORE-8・CORE-9・SEC-1）: [shared-rootfs-overlay.md](design/shared-rootfs-overlay.md)（#5395・#4655。`unsafe` は D2 で承認済み。`up` の既定〔#5999。`--unpack` で複製に戻す〕。`create` は `--rootfs-overlay` で選び、CRI の既定はコンテナごとの展開）
- `build:`・Docker ソケットを使う既存構成の移行方針（STACK-7・未解決疑問点 13・15）: [build-migration.md](design/build-migration.md)（#615。オーナー承認待ち。外部ビルド手順の概要は現行実装の記述）

## 見直し

REPAIR-3・PLUG-1、または [crate-naming.md](design/crate-naming.md) が更新されたら本書も追従する。`plugin-system.md` の境界表が更新されたら「core / plugin 境界（PLUG-1）」節も追従する。`api-platform-windows.md` の `WIN-6` が更新されたら「Windows ネイティブコンテナ・Hyper-V 直接方式の MVP スコープ（WIN-6）」節も追従する。`api-microvm.md` の `MVM-5` が更新されたら「microVM の 3 OS 展開方針（MVM-5）」節も追従する。TASK-64・TASK-65・TASK-67 の方針や TASK-172 の 3 段目の判定（#1057）が変わったときも同節を見直す。依存を追加した際は「依存関係グラフ」節の「現状」を更新する。採否未決の設計ドラフトを追加したら「設計ドラフト」の小節を設け、方式が決まったら確定済み設計判断の表へ移す。
