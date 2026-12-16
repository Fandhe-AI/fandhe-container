---
paths:
  - ".github/**"
  - "scripts/**"
  - "benches/**"
  - ".cargo/**"
  - "docs/verification/**"
  - "Makefile"
  - "deny.toml"
  - "about.toml"
  - "Dockerfile"
---

# CI の構成の詳細（リポ固有。REPAIR 系ビヘイビア）

[ci](ci.md) の「CI の構成」「3 OS CI」の詳細。ローカルゲート・実機前提テストの原則・ワークフロー変更時の注意は
[ci](ci.md) 側にある（常に読み込まれる）。

## CI の構成（REPAIR-7 の 5 段階ゲート）

5 段階の一覧は [ci](ci.md) の同名の節。

現状の `.github/workflows/ci.yml` は lint-docs・1・2（`rust-ci`〔ubuntu〕・`platform-ci`〔PR は ubuntu・main は 3 OS〕）・3（`platform-ci` ジョブ）・4 の比較の仕組み（`bench-regression` ジョブ）・5（rust-base-ci）相当のすべてに加え、アーキ・OS 網羅の型検査ゲート（`cross-target-check` ジョブ）を持ち、発火条件は `workflow_dispatch`・`pull_request`・`push`（main）で稼働している（TASK-86.1・TASK-86.2・TASK-86.3・REPAIR-7）。

`exec_setns_join` は #2770 で `FANDHE_CONTAINER_TEST_ID_HELPER=1` を付け、範囲写像の対象への非 root の `process.user` と `additionalGids` の場面（成功行 `exec_setns_join: exec user 1000:1000 with groups 2000,3000 applied via subordinate ids`）も照合する。

実機前提のステップ（arm64 の leg での扱い・AppArmor の緩和・委譲スコープ・期限つき実行補助・`scope-hang-probe`・各実機試験の組み込み・失敗後の残骸の回収）の詳細は [ci-real-machine-steps](ci-real-machine-steps.md) を読む。

ジョブ・ステップの詳細は、主題ごとに次のファイルにある（各ファイルは本文が名指しする workflow・スクリプト・docs を読む・編集すると読み込まれる）。

| 旧段落（主題） | 移動先 |
| ---- | ---- |
| 「crash_safety（IO-3）」「試験用 feature 無効の `-p` 単独 lib/bin ビルドの clippy」「ステージ 3」「`platform-ci` のジョブ上限」「ubuntu ランナーのディスク枯渇」「`platform-ci` ジョブは結合試験に続けて、スクリプトの自己テスト」「`cli-parity-native-reclaim-check`」「ルート workspace 外の PoC パッケージ」「rustdoc の警告」 | [ci-platform-ci-steps](ci-platform-ci-steps.md) |
| 「試験バイナリ単位の watchdog」「間欠失敗する試験の修正確認」「並列モード」「`repeat-user-scope=true` の入力」 | [ci-test-watchdog-repeat](ci-test-watchdog-repeat.md) |
| 「macOS cold start 上乗せ確認」「`bench-regression` ジョブ」（ベンチ・基準値の現状・plugin 境界ベンチの Δp50） | [ci-bench-regression](ci-bench-regression.md) |

## 3 OS CI（macOS・Windows・Linux 一級対応）

この節の項目は、主題ごとに次のファイルにある。

| 旧項目 | 移動先 |
| ---- | ---- |
| 3 OS のネイティブ実行の時機（pull_request・main への push・release 前・`workflow_dispatch` の `legs`・main の concurrency・必須チェック）・arm64 の Linux の leg・arm64 の `--all-features` の分離・ネイティブ実行はクロスコンパイル前提にしない・main への push の matrix・ジョブ構成・集約の理由・x86_64 の ubuntu の leg の分割 | [ci-3os-matrix](ci-3os-matrix.md) |
| ベンチ回帰チェックの例外・deny.toml の [bans] とライセンスの fail-closed 自己テスト・venus 試験治具の依存監査・サードパーティのライセンス表記の生成（ubuntu-latest 単独） | [ci-ubuntu-only-checks](ci-ubuntu-only-checks.md) |
| クロス型検査（`cross-target-check` ジョブ） | [ci-cross-target-check](ci-cross-target-check.md) |
