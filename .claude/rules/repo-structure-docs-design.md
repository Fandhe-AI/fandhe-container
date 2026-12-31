---
paths:
  - "docs/design/**"
---

# リポジトリ構造の詳細（docs/design）

[CLAUDE.md](../../CLAUDE.md)「Repository Structure」の木のうち、`docs/design/` の配下の詳細。ほかの `docs/` の配下は
[repo-structure-docs](repo-structure-docs.md)、`.cargo/`・`scripts/`・`benches/`・`guest/`・`poc/` の配下は
[repo-structure](repo-structure.md) にある。`crates/` の配下は [repo-structure-crates](repo-structure-crates.md)、ほかの部分は CLAUDE.md にある。新しいファイルを足したらここに追記する。

```text
fandhe-container/
├── docs/
│   ├── design/                    # 設計決定・拡張点・リソース効率目標
│   │   ├── orchestration-scope.md # オーケストレーション スコープ（TASK-5・CRI-8）
│   │   ├── from-scratch-policy.md # フルスクラッチ方針・依存基準（TASK-7・MS-0）
│   │   ├── resource-efficiency-target.md  # リソース効率目標値（TASK-48・CORE-8）
│   │   ├── declarative-config.md  # 宣言的起動設定の方針メモ（TASK-82・CLI-4）
│   │   ├── build-migration.md     # build:・Docker ソケット bind の外部ビルド手順の概要と CI ランナー等の移行方針の判断記録（TASK-154.2・#615・STACK-7。移行方針はオーナー承認待ち）
│   │   ├── small-model-repair-policy.md  # 小型モデル自己補修方針（TASK-92・REPAIR-11/13/14）
│   │   ├── cgroups.md             # cgroups v2 単独対応・v1 / systemd cgroup driver 非対応（TASK-34・CORE-4）
│   │   ├── ffi-libc-check.md      # 自前 FFI 宣言と libc の機械照合の方式（dev-dependencies のみ・const 評価。適用状況・CI での評価箇所。#1838・#1837・MVM-4・REPAIR-7・REPAIR-12）
│   │   ├── io-protocol.md         # I/O 共有層のワイヤーフレーム・チェックサム（TASK-11・IO-1・REPAIR-2）
│   │   ├── license-deny-fail-closed-report.md  # 非許可ライセンス検出の fail-closed 確認記録（TASK-90.2・OSS-4・OSS-5・REPAIR-9）
│   │   ├── microvm-dependencies.md  # rust-vmm 禁止クレートの判定結果の記録と TASK-74/75 後の再実行手順（TASK-73.3・MVM-4）
│   │   ├── microvm-ioevent-wake.md  # ioeventfd 通知スレッドの停止を wake 用 eventfd で即時にする判断記録（起床回数の実測・`IOEVENT_IDLE_WAIT` の根拠・Weak 所有・再評価条件。#4160・MVM-1・CORE-7・REPAIR-5）
│   │   ├── microvm-memory-ownership.md  # ゲスト物理メモリアクセス型の所有先（アクセス型は TASK-74.1 側・mmap と KVM 登録は TASK-75.1 側）と /dev/kvm 試験の分離の判断記録（Agent の記録した判断。TASK-74.1.3・#876・MVM-1・MVM-4）。末尾に HVF の複数領域・`hv_vm_protect` を対象外とするオーナー判断の記録（#4023・#4033・MVM-5）
│   │   ├── microvm-virtio-ring-reset.md  # virtio の VIRTIO_F_RING_RESET（キュー個別の reset・再有効化）を非対応とする判断記録（提示しない・要求は拒否・再有効化は無視・復帰は Status=0 から。Agent の記録した判断。#4169・MVM-1・MVM-5）
│   │   ├── break-detection-ci-report.md  # BREAK-1/BREAK-2 の CI 検出実証レポート（TASK-89.2・REPAIR-7）
│   │   ├── io-fio-bench.md        # fio 4K ランダム write ベンチスクリプトの契約（TASK-25.1・IO-8）・Docker ベースライン計測手順・目標値案（TASK-25.2）
│   │   ├── small-files-bench.md   # 小ファイル多数の files/s 計測ハーネスの計測定義（TASK-189・IO-6・IO-7・REPAIR-8。2 経路 wire〔UDS〕/ server-api・ゲートは wire〔#2074〕。metrics.json・BENCH_NAMES 登録済み・baseline 未登録）
│   │   ├── mac-small-files-bench.md  # MAC-3 小ファイル多数ワークロードの計測定義（Docker Desktop 基準。p95 の取り方はオーナー確認待ち・own 側は CLI 契約で実装済み（`make mac-small-files-own`・#3106。実経路は後続）。TASK-70 準備・#1880）
│   │   ├── startup-latency-bench.md  # 起動レイテンシ p95 ベンチの計測定義（TASK-190・REPAIR-8・CORE-10。実機前提・ゲート未登録）
│   │   ├── rust-container-tools-survey.md  # Kiri・Kern など Rust 製の似た道具の公開値・速い理由と fandhe の値の対応、改善の候補（採否は #5395。#5984・CORE-9・CORE-10）
│   │   ├── bench-calibration.md   # ベンチ基準値の校正記録・試行ログ（TASK-88.2・REPAIR-8。実測は前提ベンチ未実装のため保留）
│   │   ├── measurements/
│   │   │   ├── guest-initrd-size.md  # ゲスト initrd へ cli・supervisor を入れた梱包の配置とサイズの実測（#2275・#4773・MAC-4・TASK-191）
│   │   │   ├── idle-memory-local.md  # アイドル時常駐メモリのローカル実測レポート（TASK-45.2・CORE-7。root 権限での確定計測は TASK-47）
│   │   │   ├── state-lock-contention.md  # 状態ストア `@lock` の取り直しによる飢えの計測と対策（#2229・SUP-1・REPAIR-5）
│   │   │   ├── supervisor-long-line-pss.md  # 64 KiB 超の行を処理している間の supervisor の PSS の実測と目標との比較（#4653・CORE-7・SUP-2・SUP-7）
│   │   │   ├── oci-pull-e2e-local.md  # pull_e2e の公開イメージ 5 種での実行記録（TASK-55.2・OCI-1・#421。run 段の終了コード 0 は人間へ引き継ぎ・#2313）
│   │   │   ├── sec4-2480-thread-count-lag.md  # sec4_2480 の間欠失敗の原因（join 後の `Threads:` 減算の遅れ）と修正・回帰試験・300 回の記録（#2766・SEC-4・SUP-6・SUP-8・REPAIR-5・REPAIR-12）
│   │   │   ├── flaky-2538-queue-full-sigsys.md  # sup_repair5_2008（キュー満杯の前提が排出スレッドの取り出しの時機に依存）と sec4_2004（SIGSYS の core dump を systemd-coredump が受けて回収が遅れる）の間欠失敗の原因と 300 回の記録（#2538・SUP-1・REPAIR-5・SEC-4・REPAIR-12）
│   │   │   ├── production-launcher-tmpfiles-flock.md  # production_launcher の create が間欠的に「start is in progress in another process」で失敗した原因（systemd-tmpfiles の aging 走査の flock との競合）と対策の記録。他の実機前提試験への展開と共通補助 `crates/core/tests/support/scratch_root.rs`、既定のテスト集合への展開〔試験ごとの `ScratchDir`〕（#2840・#2887・#2958・#3026・#3141・CORE-2・CORE-5・REPAIR-12）
│   │   │   └── plugin-stderr-reader-stop-macos.md  # one-shot の stderr 読み手停止（#3003 の修正後）を macOS で 100 回以上繰り返す照合の手順と結果欄。結果は dispatch 後に記入（#3138・REPAIR-5・PLUG-7・PLUG-12・REPAIR-12）
│   │   ├── io-power-loss-verification.md  # 電源断・カーネルクラッシュ後の媒体永続化（IO-2）の検証方式の比較と推奨（dm-flakey。#1965・オーナー承認待ち）。実機前提試験 crates/io/tests/power_loss.rs
│   │   ├── macos-vm-strategy.md   # macOS の VM 利用方式（既定: 常駐 VM 共用＋軽量プロセス分離／オプション: 1 コンテナ = 1 VM。TASK-66・MAC-4）
│   │   ├── macos-vm-cold-start-bench.md  # 実 VM の cold start 計測ハーネスの計測区間・分解能・出力（crates/platform-macos/tests/vm_cold_start.rs。実機前提・合否は出さない。TASK-70 準備・#1879・MAC-2。区間はオーナー確認待ち）
│   │   ├── macos-shared-vm.md     # macOS 既定方式（常駐 VM 共用）の未決事項の設計案（保持役・bind mount・ゲスト内実行・計測対象。TASK-191・#1905・MAC-4。承認待ち #1906）
│   │   ├── macos-isolation-vm.md  # macOS の `--isolation vm`（1 コンテナ = 1 VM）の構成（vm 用ディレクトリ・容量 1 の保持役・ロックの順・経路の混在の拒否・後始末。#5437・MAC-4・CLI-1）
│   │   ├── fs-normalization.md   # FS 正規化（NFC/NFD の別表記の衝突を検出して拒否・名前は書き換えない。TASK-21・IO-5）
│   │   ├── oci-layer-special-bits.md  # レイヤー展開の setuid / setgid / sticky を所有者の写像に合わせて保持する条件（既定は落とす。#1810・OCI-1・SEC-5）と、tar の uid/gid を subuid 範囲へ写像して chown する経路・rootful で特殊ビットを残す条件（#2225）
│   │   ├── pull-inventory-wiring.md  # pull の結果を ImageStore の在庫へ登録する配線の判断記録（入口は cri の OciImagePuller::pull・手順と順序・孤児リースの分析と fsync・subuid のずれの検出方針・スコープ外。#2539・OCI-1・OCI-7・CRI-3）
│   │   ├── channel-send-resource-audit.md  # supervisor と plugin 4 crate のチャネル send 後の資源保持の点検表（該当は logs.rs のリーダー〔#3507〕と plugin-macos isolate.rs の作業枠〔#3549〕・期限切れ直後の送信値〔#3574〕の 2 件で、いずれも修正済み。PLUG-2・REPAIR-5・SUP-1・SUP-7）
│   │   ├── flock-release-audit.md  # close だけで flock を外す RAII の点検表（core の image_rootfs を明示 unlock に修正・他 crate は修正 issue #4513〜#4517。#4492・OCI-5・CORE-2・REPAIR-5）
│   │   ├── stack-down-wiring.md   # `down` の本番配線（CLI の `stop`・`delete` を子で呼ぶ停止と削除・ネットワークの削除・期限・失敗と排他。#5901・#5908・STACK-8・SUP-9）
│   │   ├── stack-up-wiring.md     # `up` の本番配線（cli 側アダプタ・bundle・env_files の fd 起点検査・フィールド判断表・残余。#4638・STACK-8・#4630）
│   │   ├── child-exit-pipe-eof-audit.md  # 子の終了直後に pipe の EOF を即時に要求する判定の点検表（gpu は修正済み・core の read_exec_status は Threads: 1 の fork のため無害。修正箇所なし。#4641・REPAIR-5・REPAIR-12・GPU-2）
│   │   ├── crate-naming.md        # crate 短縮名・plugin crate 配置の確定内容（TASK-1・REPAIR-1）
│   │   ├── network-wiring.md      # CLI・起動経路への network 結線の設計（`--network` / `--add-host` / `--dns` の受け渡し・none / host・hosts / resolv.conf・ネットワーク定義の状態ストア・プロセスをまたぐ状態・実装 issue の一覧・create の op ログ 2 組の契約〔D17・#3558〕。rootful の実行主体〔D13〕は #3074 で実装・CLI の解禁は #5839。#1870・NET-6・NET-12）
│   │   ├── bridge-create-echo.md  # bridge・veth の作成要求に `NLM_F_ECHO` を付け、作成通知の ifindex を使う判断記録（採用・下限の版・戻し経路・残る窓・実機での確認状況・版ごとの一次情報の確認と `netns_link_index` を echo で置き換えない判断。#1972・#3205・#3293・TASK-139 追補・NET-1）
│   │   ├── image-root-default.md  # `--image-root` を省いたときの既定の位置（Linux は `<状態ルート>/.cri/images`・macOS ホストは既定なし〔#2431 案 A〕・Windows ホストは `UNIMPLEMENTED`）と `image prune` の配線の判断記録（Linux・Windows はオーナー確認待ち。#2384・OCI-7・CLI-1・MAC-4・WIN-1）
│   │   ├── rootless-network.md    # rootless ネットワーク外部ヘルパーの判断記録（TASK-147・NET-9。pasta を採用〔#340〕。実装・実証は #341）
│   │   ├── privilege-separation.md  # 権限分離方式の比較と必要最小権限の設計書（TASK-171.1.1・SUP-14。方式承認済み〔#1454〕）
│   │   ├── user-manager-connect-precheck.md  # start の事前検査への実 connect と connect 先の SO_PEERCRED 照合の判断記録（#2448・CORE-3・SUP-14。D1 = C・D2 = A で決定・実装は #4942）
│   │   ├── rootful-host-root.md   # RootfulHostRoot（ホスト root のまま分離する権限モデル）を許すかの判断記録（#2241・SEC-5・CORE-6。2026-11-13 に D1 A で恒久拒否と決定）
│   │   ├── launch-sealed-copy.md  # launch に封印複製（B'）を適用しない判断の記録（ローカル実測つき。#2687・CORE-5・CORE-7〜9・REPAIR-3）
│   │   ├── runtime-self-sealed-copy.md  # ランタイム自身の封印複製（memfd + seal。方式 B）を組み込むかの判断記録（#2686・CORE-5・REPAIR-3。オーナー承認待ち）
│   │   ├── healthcheck-exec-helper.md  # healthcheck コマンドを exec する HealthProbe の本番アダプタ（exec 専用 helper プロセスの方式・fd の割り当て・結果行・出力の扱い・タイムアウトの層・ambient・残余。#2441・SUP-4・SUP-6・SEC-1・SEC-4）
│   │   ├── healthcheck-argv-timeout.md  # healthcheck の argv[0] の解決方式と timeout の上限の判断記録（#2439・SUP-4・TASK-161 追補。オーナー承認待ち）
│   │   ├── exec-pidfd-handover.md # CLI の exec へ起動時 pidfd を supervisor の制御チャネル（kind 6・SCM_RIGHTS）で渡す方式の判断記録と、CLI の exec の配線・終了コード（#2626・SUP-6・SEC-4・CLI-1。案 A は 2026-11-03 にオーナー承認）
│   │   ├── subid-owner-resolution.md  # rootless の subuid / subgid の所有者名を passwd 優先・無ければ `getent`（NSS）で解決する方針の判断記録（#2390・SEC-5・CORE-6。shadow 4.13 の `newuidmap` の照合に合わせる）
│   │   ├── dev-default-mounts.md  # OCI 既定の /dev の残り（/dev/pts・/dev/ptmx・/dev/shm・/dev/console）と rootless の /dev 供給方式の設計ドラフト（TASK-29 追補・#1609。方式を確定し実装 issue を #54 配下に起票）
│   │   ├── volume-provider-implementation.md  # VolumeProvider の core 側実装（named volume の実体化）の担当 TASK と時期の判断記録（#2451・CRI-7・PLUG-1・IO-7。オーナー承認待ち）
│   │   ├── image-store-adapter-placement.md  # ImageStore 系アダプタ（ContainerImageRefs ほか）の置き場所の判断材料（#2315・OCI-7・OCI-5。オーナー承認待ち）
│   │   ├── image-store-root-trust.md  # イメージストア root の検査の基準（権限ビット・所有者）と ACL・再検査・libc 照合の採否の判断記録（#2547・OCI-7・SEC-1。基準は現行を保つ決定）
│   │   ├── macos-state-root.md    # macOS の既定の状態ルート（`StateRoot::resolve(None)`）の判断記録（#2431・#4665・OCI-5・SEC-4。案 A 承認済み: 既定なし・`--root` 必須）
│   │   ├── windows-execution-layout.md  # Windows の実行構成（WSL2 ゲスト内の core とホストの起動役）の設計（論点 1〜5 と中継の契約は 2026-11-13 に #2230 で承認。実装は #4672 ほか。TASK-116 追補・#1862・WIN-1）
│   │   ├── audit-non-linux.md     # 非 Linux の監査の記録経路（Windows の主経路の隔離・代替経路）の判断記録（#2430・SEC-4。W-C・N-0 で決定。実装は #4943）
│   │   ├── audit-delivery.md      # seccomp・Landlock の拒否を監査の記録先へ届ける配送経路の設計（2026-10-15 に方式を採用・#2018。実装は #2023〜#2028・#2004。TASK-41 追補・#1835・SEC-4）
│   │   ├── audit-seccomp-reader.md  # AUDIT_SECCOMP の読み手と CAP_AUDIT_READ の付与の判断記録（v6.12 の原文での確認結果を含む。#2237・SEC-4・SUP-14。2026-11-13 決定〔D1 A・D2 A〕）
│   │   ├── plugin-backend-wiring.md  # バックエンド plugin の検証後の起動と RPC の配線の設計（#1869・TASK-115・TASK-79 追補・PLUG-1・PLUG-7。2026-11-13 に #2232 で承認・W1〜W10 実装済み）
│   │   ├── mcp-2026-07-28-migration.md  # MCP 2025-06-18 から 2026-07-28 への差分と plugin-mcp の対応方針（TASK-119.1・#715・MCP-3。決定 D1〜D7 は #720 で承認済み）
│   │   ├── rootless-id-map-holder.md  # 範囲写像の書き込み先を専用の holder プロセスへ分け、中間プロセスが dumpable になる窓をなくす設計（#2374・CORE-6・SEC-5・SEC-1）
│   │   ├── cri-cgroup-parent.md   # CRI の cgroup_parent の受け入れ方針の判断記録（#2672・CRI-2・CORE-4。オーナー承認待ち。判断が出るまで `UNIMPLEMENTED`）
│   │   ├── cdi-non-gpu-generalization.md  # 非 GPU デバイスの CDI spec 一般化の机上検証・GPU 固有前提の洗い出し・#571 向け PoC 手順（TASK-132・GPU-9〔検討中〕。判断は #571）
│   │   ├── cri-devices-cdi.md     # CRI の devices・CDI の受け入れ方針の判断記録（#2673・CRI-2・GPU-1・SEC-1。案 B を 2026-12-17 に採用・配線は #2774。入力に接続するまで `UNIMPLEMENTED`）
│   │   ├── cdi-rootless-device-nodes.md  # rootless での CDI deviceNodes をホストのノードの bind で供給する方式の設計・判断シート（#2986・GPU-2・GPU-4・CORE-6・SEC-5。2026-12-17 オーナー承認済み・#3000）
│   │   ├── gpu-rootfs-overlay.md  # 読み取り専用 rootfs と CDI の createContainer hook の両立の設計・判断シート（hook の書き込み先の一覧・順序の契約〔案 A〕・#568・#569 への引き継ぎ。#567・TASK-131.1・GPU-8・CORE-5。D1 案 A・D2 は 2026-12-17 にオーナー承認済み）
│   │   ├── config-id-mappings.md  # config の linux.uidMappings / gidMappings を受けるかの判断記録（#2240・SEC-5・CORE-6。拒否の維持で決定済み〔2026-11-13・案 A〕）
│   │   ├── windows-state-store-acl.md  # Windows の FileStateStore の所有者 SID 照合・保護 DACL の実装方式（windows-sys / 自前宣言 / 恒久拒否）の判断記録（#2428・#4332・OCI-5・SEC-4。案 C〔Windows ホストは恒久拒否〕で決定）
│   │   ├── oci-mounts-implicit-entries.md  # mounts[] の bind・sysfs 以外（暗黙に供給済みの /proc・/dev 系・tmpfs 等）を受けるかの判断記録（#2347・TASK-29 追補・OCI-4・SEC-1。2026-11-13 に A-2 で決定・任意宛先の tmpfs〔B〕は見送り。実装は #4713〜#4718）
│   │   ├── network-reclaim-persistence.md  # 作成失敗の回収待ちの記録（請求書）と attach の取り残しの記録を plugin の再起動をまたいで残す設計（置き場所・形式・排他・書く/消す時点・起動時の読み込み・再起動後に回収できる範囲・write-ahead を採らない判断。IPAM 等は #1870 の後続。#2604・#2681・NET-1・NET-6・REPAIR-3・REPAIR-4・REPAIR-5）
│   │   ├── container-ref-reconcile.md  # コンテナ参照の照合とクラッシュ復旧 GC の起動点（create ゲートの共有 / 排他・契機 A / B・probe の写し方。`Present` かつ未確定の参照は昇格しない〔#2607 で決定〕。#2495・OCI-7・CLI-1・CORE-1）
│   │   ├── container-options-delivery.md  # 起動オプション（ulimit・env・label ほか）の CLI から supervisor への受け渡し（状態ルート配下の 0600 の文書 `FCOPT1`・経路・却下案・残余。#2713・SUP-12・CLI-1・SEC-1）
│   │   ├── rotating-log-sharing.md  # supervisor の RotatingFileSink と platform-macos のコンソールログ回転を共通化しない判断の記録（置き場所の候補・依存方向・検査の差・再評価条件。#2172・REPAIR-1・REPAIR-4・MAC-1）
│   │   ├── plugin-frame-loop-sharing.md  # plugin-macos・plugin-windows・plugin-microvm の frame_loop の差分表と置き場所の判断記録（案 a: crates/plugin を採用。2026-11-03 オーナー決定・#3773。共通化できない部分は案 c。#3772・REPAIR-1・PLUG-4）
│   │   ├── cli-store-io-deadlines.md  # CLI のストア I/O の期限の一覧と、開いた後をローカル FS の前提に頼る理由・残余（#4785・REPAIR-5・CLI-1・ERR-1）
│   │   ├── container-log-removal-wait.md  # コンテナログ削除で sink の閉鎖を期限つきで待つ方式と、失敗のコード別内訳の観測・`RemoveContainer` の全体の上限と kubelet の期限（#2634・#3027・#3142・SUP-7・CRI-2・REPAIR-4・REPAIR-5）
│   │   ├── image-rootfs-lifetime.md  # イメージ由来 rootfs（core が create_with_image で作ったもの）の所有・delete での削除・失敗時の扱い（#2378・OCI-7・OCI-5）
│   │   ├── shared-rootfs-overlay.md  # 同じイメージのコンテナ間で展開済みの木を overlay の下位層として共有する設計（見積もり・安全の見直し・unsafe の範囲〔D2 は 2026-12-10 承認〕・採らない案・計測の前提。`up` の既定。#5395・#4655・OCI-2・CORE-9・SEC-1）
│   │   ├── exec-without-supervisor.md  # supervisor 不在時（孤児化・再起動後）の exec の方式（起動時の同一性の証跡と re-adopt での pidfd の取り直し）の判断記録（#2688・SUP-4・SUP-6・SUP-8・SEC-1。オーナー承認待ち）
│   │   ├── init-mechanism.md      # init 相当機構（ゾンビ回収・シグナル転送・孤児の re-adopt / 終了）の方式の比較と採用案（supervisor 内蔵＋自前の最小 init の opt-in。孤児の既定は終了〔supervisor 不在の間は止めない〕。#510・TASK-165・SUP-8。D1〜D4 は 2026-12-16 窓口の決定）
│   │   ├── mount-propagation.md   # mount の propagation（rslave を受け rshared を受けない理由・事前複製の方式・却下案・rshared の緩和点・残余。#2669・CRI-2・OCI-4・SEC-1）
│   │   ├── cri-status-rpc.md      # CRI の Status・Version・UpdateRuntimeConfig RPC（#2896 を併記。RuntimeReady・NetworkReady の判定材料と待ちが無い設計・runtime_handlers・features・verbose で info を出さない方針・kubelet / containerd の一次情報・本番で NetworkReady=false になる帰結・死活確認を足さない判断と再評価条件。#2830・#2897・CRI-1・CRI-2・PLUG-1・PLUG-4・REPAIR-3・REPAIR-5）
│   │   ├── cri-streaming-server.md  # CRI ストリーミングサーバー基盤と URL 発行（POD の PortForward の helper 方式の設計は #3766）（loopback 既定・外部は opt-in・トークン 32 バイト単回使用・TTL 60 秒・接続の上限と期限・SPDY/3.1 は #680〜#682・本番 backend の設計〔Exec の helper と kind 6/7 の再利用・Attach の段階方式・PortForward の NODE / POD。#3752〕。TASK-63.1・#679・#678・CRI-6・REPAIR-5）
│   │   ├── fdinfo-mnt-id-parsing.md  # core・net・gpu の fdinfo `mnt_id` 解析を共有せず、共有 fixture `crates/core/testdata/fdinfo_mnt_id_cases.txt` の照合試験で一致を担保する判断記録（共有下位 crate の案 B はオーナー承認待ち。#3140・GPU-2・SEC-1・REPAIR-1）
│   │   ├── userns-extract-helper.md  # plugin-cri が範囲写像の user namespace の中で展開・削除するための再 exec helper の設計（隠し引数・fd の割り当て・要求の型と上限・期限・手順の順序・H1〔入口。#4795〕の範囲と H2〜H7 の引き継ぎ・Agent の判断の区別。SEC-5・OCI-1・OCI-7・CORE-6・REPAIR-5・#4777）
│   │   ├── pod-namespace-holder.md  # pod の namespace 保持役・netns の共有・本番の PodNetworkProvider 注入の設計と実装単位（pid・uts・/dev/shm・TARGET の方式は #2903・#2838・CRI-2・CORE-3・SEC-5・NET-3）
│   │   ├── start-chain-resume.md  # 回復後に記録済み cgroup の配置から start の連鎖を再開する API〔`resume_recorded_scope`〕と回復結果の構造化ログ〔`NoProcessEvidence`〕の判断記録・CLI 経路で再開できない理由と選択肢（オーナー判断待ち）。#2245・CORE-2・OCI-6・REPAIR-4
│   │   ├── restart-relaunch-single-thread.md  # restart の再 launch を単一スレッドを要求する本番 launcher で成り立たせる設計記録（常駐スレッドの停止と監視スレッドでの直接 launch・比較した方式・制御チャネルの扱い・残余。#2043・SUP-3・CORE-1）
│   │   ├── cri-record-readoption.md  # plugin-cri の再起動をまたぐ sandbox・コンテナ記録の再採用の設計と実装単位（#2902・CRI-1・CRI-2・OCI-7・CORE-1）・自然終了の取り込み方式（照会時の読み取り。#4173）
│   │   ├── cri-op-stats-export.md  # plugin-cri の操作統計を stderr 以外へ出す方式の比較と採用案（原子的に置き換えるスナップショットファイル・opt-in。2026-11-09 にオーナー承認・#4295）・作業単位 W1〜W5（#4335〜#4341。実装済み）（#4228・CRI-6・REPAIR-4）
│   │   ├── cri-log-partial-lines.md  # CRI ログの部分行 `P` の方式（64 KiB 超の行を捕捉側の断片で渡し CRI ログへ P / F で書く・期限での書き出しは採らない・containerd v2.1.0 の一次情報との差。実装 #4580・#4582、`fandhe logs` は 64 KiB のまま（#4581 の判断 (a)）・開き直し（ReopenContainerLog。#4652）との関係。#4574・CRI-2・SUP-7・REPAIR-3）
│   │   ├── shim-v2-truncated-mark.md  # shim v2 の ttrpc 応答と macOS の VM 保持役の中継へ message の切り詰めの印を運ばない判断（containerd 1.7・2.x の `details` の読み方の実測・再評価条件。#5784・ERR-4・CRI-5・MAC-4）
│   │   ├── cri-config-acceptance.md  # CRI の未受理項目の受け入れ順序と担当、イメージ User の名前解決の方式（fd 起点の passwd / group 読み取り。#2606・CRI-2・CRI-7・SEC-1・SEC-5）
│   │   ├── cri-reopen-container-log-decisions.md  # ReopenContainerLog（#4908）のレビューで逆向き・設計の分かれ道・当たらないとした点の理由と、閉じられない窓・残る制約・#4924 の決定（D6）（#4913・CRI-2・SUP-7・REPAIR-3・REPAIR-5・SEC-1）
│   │   ├── net-tcp-rtt-bench.md   # 1 バイト TCP 往復の計測プログラムとトポロジー保持入口（`network_paths_privileged --hold`）の契約・隔離の判断・暫定値の扱い（TASK-140 準備・#1881・NET-2・NET-3）
│   │   ├── vendored-skills-review.md  # 上流から取り込んだスキル（`.agents/skills/`）に当てるレビュー基準のオーナー判断の記録（#5738・#5745）
│   │   └── plugin-hash-allowlist.md  # plugin の許可済みハッシュ一覧の置き場所・読み込み経路・一覧ファイル自体の検証の設計（TASK-122 追補・#1868・PLUG-11。2026-11-13 に #2231 で承認・I1〜I5 実装済み）
```
