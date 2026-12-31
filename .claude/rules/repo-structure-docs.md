---
paths:
  - "docs/*.md"
  - "docs/api/**"
  - "docs/setup/**"
  - "docs/verification/**"
  - "docs/rules/**"
  - "docs/spec"
  - "docs/spec/**"
---

# リポジトリ構造の詳細（docs）

[CLAUDE.md](../../CLAUDE.md)「Repository Structure」の木のうち、ルート直下の `docs/` の配下の詳細。`docs/design/` の配下は
[repo-structure-docs-design](repo-structure-docs-design.md)、`.cargo/`・`scripts/`・`benches/`・`guest/`・`poc/` の配下は
[repo-structure](repo-structure.md) にある。`crates/` の配下は [repo-structure-crates](repo-structure-crates.md)、ほかの部分は CLAUDE.md にある。新しいファイルを足したらここに追記する。

```text
fandhe-container/
├── docs/
│   ├── architecture.md            # crate 境界・依存関係グラフ・確定済み設計判断の索引（TASK-6・REPAIR-3・PLUG-1）
│   ├── api/                       # 利用者向け API 契約
│   │   ├── io-barrier.md          # I/O 共有層の ACK と永続化保証の契約（TASK-17・IO-2）
│   │   ├── network.md             # `create` の `--network`（none / host）・`--add-host`・`--dns` の書き方・既定が none であること・host の扱い・ユーザー定義名・`-p` の受理条件〔rootless のみ・定義の照合〕と未結線の指定〔`container:`・rootful〕の `UNIMPLEMENTED`（#1873・NET-6・NET-12・SEC-1・CLI-1）
│   │   ├── port-publish.md        # `create` の `-p` / `--publish`（rootless の pasta のみ）の書き方・rootful の `PortPublish` との差・現状の `UNIMPLEMENTED`（#3200・NET-9・NET-3・CLI-1）
│   │   ├── isolation.md           # `create --isolation <shared-vm|vm>`・TOML の `isolation` の書き方と OS ごとの既定・`UNIMPLEMENTED`（#2283・CLI-1・STACK-1・MAC-4・MVM-1・WIN-1）
│   │   ├── id-mappings.md         # config の `linux.uidMappings` / `gidMappings` を受けない（`INVALID_ARGUMENT`・固定文言・空配列は受ける）理由と Docker / runc との差（#4711・#2240・SEC-5・CORE-6）
│   │   ├── bind-mounts.md         # `config.json` の `mounts[]` の bind mount の書き方・受けるオプション・Docker / runc との差（TASK-29 追補・#1915・OCI-4）
│   │   └── sysfs-mounts.md        # `config.json` の `mounts[]` の `/sys` の sysfs（読み取り専用）の受ける条件・供給方式・覆うパス（#2020・SEC-2・OCI-4）
│   ├── design/                    # 設計決定・拡張点・リソース効率目標
│   ├── setup/                     # 利用者向けセットアップ手順
│   │   ├── linux.md               # Linux の配置手順（CLI・supervisor・launcher を同じディレクトリに置く。rootful はインストールスクリプト、rootless は利用者所有のディレクトリ。`PATH` 上の symlink。#2068・SUP-14・CORE-6）
│   │   ├── windows.md             # Windows セットアップ前提条件（WSL2・Developer Mode・`.wslconfig` の virtiofs。TASK-69・WIN-5。NTFS セマンティクス差異への対応〔TASK-68・WIN-4〕を統合）
│   │   ├── macos.md               # macOS セットアップ前提条件（対応版・Virtualization.framework の entitlement とコード署名・ゲストカーネル / initrd の用意・plugin の配置と信頼性検証の要件と署名後のハッシュの注意。実装済み / 未実装・#1906 等の判断待ちを区別。#2602・MAC-1・CLI-2）
│   │   ├── network-reclaim-recovery.md  # 作成失敗で残った資源の観測と、印を刻む前に失敗した別名なし bridge の手動回収の手順（#2604・NET-1・REPAIR-4）・ハンドルを持たない DNAT ルールの手動回収と v2 請求書のダウングレード（#3413）
│   │   ├── cri-record-recovery.md  # plugin-cri の再起動後に照合できない CRI 記録の見分け方と手動回収の手順（#2939・CRI-1・REPAIR-4）
│   │   ├── container-log-recovery.md  # delete・RemoveContainer の後に残ったコンテナログ・supervisor ログの見分け方と手動削除の手順（#2698・#3034・SUP-7・CRI-2・CLI-1）
│   │   ├── rootfs-reclaim-recovery.md  # 権限モデルを変えた後に回収できず残る展開済み rootfs の見分け方と手動回収の手順（#5454・OCI-7・SEC-5）
│   │   ├── exec-mount-identity-recovery.md  # マウント識別子が無い旧コンテナで exec が拒否されたときの見分け方と作り直しの手順（#3201・SEC-1・SEC-4・CORE-5）
│   │   ├── state-revision-recovery.md  # `create` が `revision high-water mark is missing` で失敗し続ける状態ルートの見分け方と作り直しの手順（#5850・OCI-5・PLUG-12）
│   │   ├── volume-attachment-recovery.md  # 別のホストで付けたか確かめられない attach の記録で `up`・`down` が断られたときの見分け方と手動削除の手順（#5966・CRI-7・SEC-1）
│   │   └── plugin-socket-recovery.md  # plugin socket の `ALREADY_EXISTS` の見分け方と記録の無い socket の手動削除の手順（#1859・PLUG-12）
│   ├── verification/              # 実機確認の記録雛形（real-machine-tests.md: 実機前提テストの必要環境・実行コマンド・成功の基準・照合行。AGENTS.md から移設。#3980・REPAIR-10。regression-commands.md: 回帰確認コマンドの一覧・成功の基準・CI ジョブとの対応。AGENTS.md から移設。#6153・REPAIR-10。test-checklist.md: 新機能追加時に更新すべきテスト一覧のうち net・計測・横断の行。AGENTS.md から移設。#6153・REPAIR-10。crictl-smoke.md: crictl runp→create→start の疎通確認の手順書と結果雛形。TASK-60・CRI-1。結果記入は #442。cli-cross-platform-parity.md: CLI ライフサイクル系コマンド（kill・state を含む）の 3 OS 同一構文・挙動チェックリスト。TASK-125.1・CLI-1。結果記入は #661。supervisor-measurement-runbook.md: 監視プロセス系の実機計測〔#499・#485・#491・#219〕の実行手順。#1820。rootless-start-cgroup.md: 本番の rootless start と委譲 cgroup の prepare の実機確認・delete の通し試験の手順と結果雛形。#2062・CORE-3・CORE-6・SEC-1・CLI-1。dev-fd-perm-check-macos.md: macOS での `/dev/fd/N` 経由の権限検査が効かない原因の観測手順と結果雛形。#2088・MAC-1。結果記入は #2088（人間担当）。rootless-sysfs-readonly.md: rootless の /sys の読み取り専用 rbind の実機確認と、user namespace の root から ro を外せるかの測定の手順と結果雛形。#2305・SEC-2・SEC-1。landlock-audit-exec.md: Landlock ABI 7 以上の実カーネルで LOG_NEW_EXEC_ON 付き restrict_self が受理され拒否が監査ログに残ることの確認手順と結果雛形。#2306・SEC-4・CORE-5。plugin-peer-uid-after-close-macos.md: macOS で connect 直後に close された接続の peer UID 取得（`getpeereid`）の観測手順と結果雛形。PLUG-12・SEC-4・#2252 P2-2。結果記入は #2405。plugin-cri-peer-auth-reject.md: plugin-cri の別 UID connector 拒否の実機確認の手順書と結果雛形。PLUG-12・TASK-114.5。結果記入は #2485。bind-rslave-propagation.md: `rslave` の bind でホスト側で後からマウントした内容がコンテナ内に見えることの実機確認手順と結果雛形。#2669・CRI-2・OCI-4。結果記入は人間担当。subid-nss-ambient-getent.md: LDAP / sssd・`subid: sss` での所有者名の解決と、ambient capability つきの本番構成で `getent` の子に capability が渡らないことの実機確認手順と結果雛形。SEC-5・CORE-6・SUP-14・#2637。結果記入は #2637。plugin-cri-restart-readoption.md: running のコンテナを残した plugin-cri の再起動と記録の再採用の実機確認の手順と結果雛形。CRI-1・CRI-2・#2942。結果記入は #2942〔人間担当〕。io-uds-client-peer-uid.md: UDS クライアントの接続後の peer uid 照合を別 uid のサーバーで確かめる手順と結果雛形。PLUG-12・SEC-4・IO-1・#3167。人間担当。arm64-real-machine-steps.md: 実機前提のステップを ubuntu-24.04-arm で dispatch 1 回回した記録〔前提・ステップごとの結果・所要時間〕と、arm64 の leg へ広げた決定〔案 A〕。REPAIR-7・#4810・#4892）
│   ├── claude-md-details.md       # `CLAUDE.md` から原文のまま移した詳細
│   ├── rules/ci/workspace-full-check.md  # ワークスペース全体の手元確認の任意のコマンド（`.claude/rules/ci.md`「ローカルゲート」から移設。context 予算）
│   └── spec/                      # fandhe-container-spec submodule（private・要アクセス権）
```
