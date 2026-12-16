---
paths:
  - ".github/workflows/ci.yml"
  - "Makefile"
  - "deny.toml"
  - "about.toml"
  - "Dockerfile"
  - "scripts/versions.sh"
  - "scripts/check-microvm-deps.sh"
  - "scripts/deny-bans-fail-closed-selftest.sh"
  - "scripts/deny-license-fail-closed-selftest.sh"
  - "scripts/targets/deny-bans-fail-closed-selftest.sh"
  - "scripts/targets/deny-license-fail-closed-selftest.sh"
  - "scripts/targets/deny-poc-venus-jig.sh"
  - "scripts/generate-third-party-licenses.sh"
  - "scripts/generate-third-party-licenses-selftest.sh"
  - "scripts/targets/third-party-licenses.sh"
  - "scripts/targets/install-cargo-about.sh"
---

# CI の構成の詳細: ubuntu-latest だけで実行するもの（リポ固有。REPAIR 系ビヘイビア）

[ci-pipeline](ci-pipeline.md)「3 OS CI（macOS・Windows・Linux 一級対応）」から移した、3 OS の例外として ubuntu-latest だけで実行するもの（ベンチ回帰チェック・deny.toml の fail-closed 自己テスト・venus 試験治具の依存監査・サードパーティのライセンス表記の生成）。
索引は [ci-pipeline](ci-pipeline.md)、3 OS の原則は [ci](ci.md)「3 OS CI」、matrix と leg の詳細は [ci-3os-matrix](ci-3os-matrix.md) にある。

## 3 OS CI（macOS・Windows・Linux 一級対応）

- ベンチ回帰チェック（`bench-regression` ジョブ）は例外として ubuntu-latest 単独で実行する。ベンチの数値は OS 間の実行環境差で比較できず、3 OS matrix にしても意味のある回帰検出にならないため（[ci-3os-matrix](ci-3os-matrix.md) の 3 OS ネイティブ実行はビルド・テストのゲートを対象とする規則であり、ベンチ回帰チェックはその対象外）
- deny.toml の [bans] の rust-vmm 禁止クレートの fail-closed 自己テスト（`platform-ci` の `make deny-bans-fail-closed-selftest` ステップ。TASK-73.2・#686・MVM-4・REPAIR-9）も同じ理由で ubuntu-latest のみで実行する。禁止名の正は `scripts/check-microvm-deps.sh --list`。`make ci` には含めない
- deny.toml のライセンス fail-closed 自己テスト（`platform-ci` の `make deny-license-fail-closed-selftest` ステップ。TASK-90.2・#127・OSS-4・OSS-5・REPAIR-9）も ubuntu-latest のみで実行する。使い捨て workspace と本物の `deny.toml` で GPL / LGPL / AGPL / MPL の拒否を照合する依存方針の検査で、結果が OS に依らないため。`make ci` には含めない
- venus 試験治具の依存監査（`platform-ci` の `make deny-poc-venus-jig` ステップ）も例外として ubuntu-latest のみで実行する。`deny.toml` に `targets` の指定が無く cargo-deny は実行ホストに関係なく全ターゲットの依存グラフ（macOS 専用の objc2 系を含む）を検査するため結果が OS に依らず、ビルド・テストのゲートではなく依存監査であるため 3 OS ネイティブ実行の対象外とする（cargo-deny の導入ビルドを 3 重に払わない）
- サードパーティのライセンス表記の生成（`platform-ci` の `make third-party-licenses-selftest`・`make install-cargo-about` ＋ `make third-party-licenses` ステップ。TASK-103.1・TASK-103.2・OSS-5）も ubuntu-latest のみで実行する。`about.toml` が 5 ターゲットを固定するため生成結果が OS に依らず、cargo-about の導入ビルド（C コンパイラが要る）を 3 回払わないため。cargo-about は Makefile の `CARGO_ABOUT_VERSION`（Dockerfile と同期）へ `--locked --features cli` で固定導入し、版の完全一致を検査する。reusable の `rust-ci` に cargo-about を足す入力が無く、ジョブを増やすと check-run が増えるため `platform-ci` のステップとした。導入版のユーザー承認は未取得（PR で承認待ち）
