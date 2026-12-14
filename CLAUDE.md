# CLAUDE.md

## Overview

Rust でフルスクラッチ開発する軽量なコンテナ実行基盤の実装リポジトリ。Docker の課題（リソース消費の大きさ・ボリューム I/O のボトルネック・macOS / Windows での VM 越境オーバーヘッド）の是正を目指す。

- **本リポは public**。仕様・ビヘイビア定義の SSOT は private リポ [fandhe-container-spec](https://github.com/Fandhe-AI/fandhe-container-spec)（`docs/spec` submodule の `04-behavior/`）。spec の内容は本リポに載せてよいが、ビヘイビア ID を併記して SSOT へ辿れるようにする（[spec-reference](.claude/rules/spec-reference.md)）
- 実装方針の要点は README「実装方針（要点）」を参照（フルスクラッチ・OCI / CRI 互換・I/O レイヤー再設計・3 OS 一級対応・plugin 分割・GPU / network / 複数コンテナ定義 / 監視・AI 自己補修）
- 依存は最小・`=x.y.z` 完全固定・ユーザー承認制。youki / Firecracker / Cloud Hypervisor / rust-vmm のコード・クレートは使わない（[dependency-policy](.claude/rules/dependency-policy.md)）。ライセンスは中核 Apache-2.0 単独、補助 crate `fandhe-container-plugin` のみ `MIT OR Apache-2.0`（[licensing](.claude/rules/licensing.md)）。外部の資産（定数一覧・プロファイル・スキーマ等）を写す前と依存を足す前には [licensing](.claude/rules/licensing.md)・[dependency-policy](.claude/rules/dependency-policy.md) を読む
- **実装の着手はユーザーの明示指示を経てから**行う。タスク定義は spec の `05-tasks.md`（TASK-n・グループ G0〜G12）、マイルストーンは `06-roadmap.md`（MS-1〜14）
- 進捗・ステータスは本ファイルに逐次記録しない（Issue で管理する）

## Repository Structure

「（予定）」は spec のタスク定義に基づく計画上の配置で、まだ存在しない。crate の短縮名は [crate-naming.md](docs/design/crate-naming.md)（TASK-1・REPAIR-1）で確定済み。

scripts・benches・guest・poc・docs の配下の一覧（各ファイルの役割・関係する issue）は [repo-structure](.claude/rules/repo-structure.md) にある（それらのディレクトリのファイルを読む・編集すると読み込まれる）。

```text
fandhe-container/
├── CLAUDE.md                      # Claude 運用方針（本ファイル）
├── AGENTS.md                      # AI PR レビュー観点集 / ビルド・回帰確認コマンド（REPAIR-10。実機前提テストの手順本体は docs/verification/real-machine-tests.md）
├── README.md                      # 概要・実装方針（要点）・クイックスタート・開発環境構築
├── CONTRIBUTING.md                # コントリビュータ向け最小骨子（TASK-2・OSS-1/OSS-2・MS-0。PR フロー詳細は TASK-99・OSS-6・MS-6 で後日整備）
├── MAINTAINERS.md                 # メンテナンス体制・コアチーム（TASK-100・OSS-6）
├── LICENSE-APACHE                 # Apache License 2.0（中核 crate は Apache-2.0 単独）
├── LICENSE-MIT                    # MIT License（補助 crate fandhe-container-plugin は MIT OR Apache-2.0）
├── NOTICE                         # 第三者の帰属告知（Apache-2.0 4(d)。moby の readonlyPaths / maskedPaths 既定一覧の出典。#1894・OSS-3・OSS-5）
├── rust-toolchain.toml            # stable + rustfmt/clippy（単一真実源）
├── .editorconfig / .gitattributes # インデント・改行（LF 固定）・文字コード規約
├── skills-lock.json               # 導入スキルのロックファイル
├── Makefile                       # 開発タスク集約の薄い入口（実体は scripts/。lint-docs・fmt・clippy・test・doc・deny・docker-*。`make help`。編集規約は .claude/rules/makefile.md）
├── lefthook.yml                   # git hooks（staged の整形・秘密情報検査・commit-msg。CI と重複する検査は置かない）
├── commitlint.config.mjs          # commitlint 設定（type を 9 種に限定）
├── Dockerfile / compose.yaml      # 開発コンテナ（環境非依存の `make docker-ci`）
├── .markdownlint.jsonc / .yamllint / .editorconfig-checker.json  # lint-docs 設定
├── deny.toml                      # cargo-deny 設定（ライセンス・advisories・sources 検査）
├── about.toml / about.hbs         # cargo-about 設定・テンプレート（サードパーティのライセンス表記の生成。TASK-103.1・OSS-5。導入と CI 接続は TASK-103.2）
├── Cargo.toml                     # workspace 定義（members は TASK-1.3 で有効化）
├── crates/                        # crate 名前空間は fandhe-container-*（Cargo.toml・src/lib.rs は TASK-1.3 雛形。本体は各 TASK）
│   ├── io/                        #   I/O 共有層（バッチ write-back・フラッシュバリア・FS 正規化）
│   ├── core/                      #   実行層（namespace・cgroups v2・seccomp/Landlock・rootless。testdata/ は net・gpu の試験も読む共有 fixture。tests/support/ の reap.rs〔期限つき回収の正本〕・scratch_root.rs・flock_release_cases.rs・flock_release_with_cases.rs〔flock_release の複製 6 か所の一致の照合。#4566〕等は他 crate の試験も `#[path]` で共有する。#3410）
│   ├── supervisor/                #   コンテナごとの軽量監視プロセス（bin: fandhe-container-supervisor・特権ランチャー fandhe-container-launcher〔TASK-171 追補・#1719〕・macOS の VM 保持役 fandhe-container-vm-keeper〔feature `vm-keeper`・既定は無効。plugin-macos を常駐させる。#2278・#2281・MAC-4〕）
│   ├── guest-init/                #   macOS ゲスト VM の initrd に入れる Rust 製 PID 1（bin: fandhe-container-guest-init。静的リンクの aarch64-unknown-linux-musl。PR の cross-target-check で cli・supervisor とともにリンクまで検査する〔#4774〕。TASK-64 追補・#1875・MAC-1）
│   ├── oci/ / cri/                #   OCI イメージ・ライフサイクル / CRI（shim v2 の起動バイナリ containerd-shim-fandhe-container-v2 は本番の ContainerRuntime を持つ plugin-cri の bin。cri は引数解析・start / delete / serve の手順・ttrpc サーバーを提供。#872・#3684・CRI-5）
│   │   └── cri/proto/             #     cri-api の .proto（kubernetes/cri-api v0.37.1 無改変）と出典 README（TASK-56.2・CRI-3）
│   ├── platform-macos/ / platform-windows/ / microvm/  # プラットフォーム層
│   ├── gpu/ / net/                #   GPU パススルー（CDI）/ network
│   ├── plugin/                    #   plugin 境界機構（UDS＋長さ接頭辞フレーム。fandhe-container-plugin。plugin 側の共通受信ループ `frame_loop` を含む。#3774・#3773。plugin-microvm が利用済み〔#3776〕。plugin-windows は #4672 で外れた。tests/support/json_lines_contract.rs は「1 行 1 JSON」の共有検査器で core・cli・io・plugin の試験が `#[path]` で取り込む。ERR-4・#3122）
│   ├── cli/ / stack/              #   統一 CLI / 複数コンテナ定義（TOML スキーマ・起動順）
│   ├── compose-convert/           #   compose.yaml → TOML 片方向変換ツール（fandhe-container-compose-convert）
│   └── plugin-*/                  #   fandhe-container-plugin-cri / -macos / -windows / -microvm / -mcp
├── .cargo/config.toml             # cargo の runner 設定（試験バイナリの期限つき wrapper）
├── scripts/                       # Makefile ターゲットの実体・共通ヘルパー・ベンチ / 計測 / 判定スクリプトと自己テスト
├── benches/                       # crate をまたぐベンチ回帰（fandhe-container-benches）
├── guest/                         # macOS ゲストのカーネル（kernel/）・subid helper（subid/）のビルド素材
├── poc/                           # 製品外の PoC パッケージ（ルート workspace の外）
├── docs/                          # architecture.md・api/・design/・setup/・verification/・spec/（submodule）
├── .github/workflows/             # ai-review・update-external・ci（稼働）/ release（crates.io 公開。Fandhe-AI/actions の crates-release.yml を @latest で呼ぶ。公開対象が無く起動しても失敗する）
├── .agents/skills/                # npx skills add の導入実体
└── .claude/
    ├── agents/                    # カテゴリ別 subagent 定義
    ├── rules/                     # 運用ルール
    ├── skills/                    # 導入スキル（.agents/skills への symlink）
    ├── workflows/                 # implement-issue-tree.js（相対 symlink）
    └── settings.json              # SessionStart / PostToolUse hooks
```

## 委譲方針（必読）

main セッションはオーケストレーションに徹し、調査・実装・レビューは subagent へ委譲してコンテキスト消費を抑える。詳細は [delegation](.claude/rules/delegation.md)（調査）・[delegation-impl](.claude/rules/delegation-impl.md)（実装）を参照。

## Sub-agents

| カテゴリ | subagent_type | model | 役割 |
| -------- | ------------- | ----- | ---- |
| research | explorer | sonnet | コードベース・spec 横断調査 |
| research | reference-researcher | sonnet | 外部仕様・依存候補クレートの調査 |
| implement | io-builder | sonnet | io crate（I/O 共有層・フラッシュバリア・FS 正規化） |
| implement | runtime-builder | sonnet | core・supervisor crate（分離・cgroups・seccomp/Landlock・監視プロセス） |
| implement | oci-cri-builder | sonnet | oci・cri crate・plugin-cri（イメージ・ライフサイクル・CRI） |
| implement | platform-builder | sonnet | macOS / Windows / microVM の platform・plugin crate |
| implement | gpu-builder | sonnet | gpu crate（CDI・`/dev/dxg`・Venus） |
| implement | net-builder | sonnet | net crate（netlink・nftables・bridge/veth/netns・DNS） |
| implement | plugin-builder | sonnet | plugin crate・plugin-mcp（境界機構・信頼性検証・MCP） |
| implement | cli-stack-builder | sonnet | cli・stack・compose-convert crate（統一 CLI・TOML スキーマ・compose 変換） |
| implement | infra-builder | sonnet | workspace・3 OS CI・5 段階ゲート・deny・Makefile・Dockerfile・scripts・benches |
| testing | test-runner | sonnet | cargo test / clippy 実行と失敗解析（実機前提テストの区別を含む） |
| quality | reviewer | sonnet | 設計原則・AI 自己補修性・フルスクラッチ方針・規約準拠のレビュー |
| quality | security-auditor | sonnet | 分離・plugin 信頼境界・外部入力・unsafe/FFI・OWASP 監査 |
| quality | linter | haiku | rustfmt / clippy / cargo deny / lint-docs 等の機械的確認 |
| docs | docs-writer | haiku | README・CLAUDE.md・AGENTS.md・docs/design・.claude/ 更新 |

## Rules

「読み込み」が「常時」のものは起動時に読まれる。それ以外は frontmatter の `paths:` に合うファイルを読む・編集したときに読まれる（[Claude Code の path-specific rules](https://code.claude.com/docs/en/memory)）。

| ファイル | 内容 | 読み込み |
| -------- | ---- | -------- |
| [delegation.md](.claude/rules/delegation.md) | 調査フェーズの委譲原則・パスベース切り替え・model 配分 | 常時 |
| [delegation-impl.md](.claude/rules/delegation-impl.md) | 実装フェーズの委譲マッピング・標準フロー・着手条件（明示指示・人間担当タスク・root 権限） | 常時 |
| [security.md](.claude/rules/security.md) | 秘密情報・コンテナ分離・plugin 境界・OWASP Top 10 | 常時 |
| [japanese-style.md](.claude/rules/japanese-style.md) | 日本語出力スタイル | 常時 |
| [conventional-commits.md](.claude/rules/conventional-commits.md) | Conventional Commits 詳細規約（type/scope 一覧） | 常時 |
| [out-of-scope-tracking.md](.claude/rules/out-of-scope-tracking.md) | スコープ外事項の Issue 追跡フロー | 常時 |
| [spec-reference.md](.claude/rules/spec-reference.md) | **リポ固有**: spec（SSOT）の参照・ID 併記・編集禁止 | 常時 |
| [ci.md](.claude/rules/ci.md) | **リポ固有**: ローカルゲート（変更範囲に限った確認。全体は CI）・5 段階 CI ゲートと 3 OS CI の要点・実機前提テストの扱い・ワークフロー変更時の注意 | 常時 |
| [pr-scope.md](.claude/rules/pr-scope.md) | **リポ固有**: PR の大きさの指針（レビュアーが一度で判断できる大きさ。行数・時間は目安） | 常時 |
| [coding-rust.md](.claude/rules/coding-rust.md) | Rust 規約（crate / plugin 境界・型設計・外部入力・タイムアウト・unsafe/syscall・クロスプラットフォーム・テスト） | `*.rs`・`Cargo.toml` |
| [code-comment-style.md](.claude/rules/code-comment-style.md) | コメント規約（役割・契約・理由を短く。経緯は書かない） | ソースコード・スクリプト |
| [dependency-policy.md](.claude/rules/dependency-policy.md) | **リポ固有**: フルスクラッチ・禁止クレート・`=x.y.z` 固定・ユーザー承認制 | `Cargo.toml`・`Cargo.lock`・`deny.toml` |
| [licensing.md](.claude/rules/licensing.md) | **リポ固有**: 中核 Apache-2.0 単独・補助 crate の選択肢・コピーレフト禁止・外部の資産を写すときの帰属 | `Cargo.toml`・`deny.toml`・`about.*`・`NOTICE`・`LICENSE-*` ほか |
| [ci-pipeline.md](.claude/rules/ci-pipeline.md) | **リポ固有**: CI のジョブ・ステップの詳細（実機前提のステップ・委譲スコープ・watchdog・bench-regression・3 OS / arm64 / leg の分割・クロス型検査） | `.github/`・`scripts/`・`benches/`・`.cargo/`・`docs/verification/`・`Makefile` ほか |
| [repo-structure.md](.claude/rules/repo-structure.md) | **リポ固有**: scripts・benches・guest・poc・docs の配下の一覧 | `scripts/`・`benches/`・`guest/`・`poc/`・`docs/`・`.cargo/` |
| [makefile.md](.claude/rules/makefile.md) | **リポ固有**: Makefile は薄い入口・実体は scripts/・ターゲット追加時の手順・スクリプト規約 | `Makefile`・`scripts/` |
| [github-actions.md](.claude/rules/github-actions.md) | **リポ固有**: runner 方針（public は GitHub ホステッド。軽量の job は `gha-light-public` 可）・必須チェック名・発火条件・ジョブ追加チェックリスト・所要時間 | `.github/workflows/` |
| [git-hooks.md](.claude/rules/git-hooks.md) | **リポ固有**: lefthook の時間予算・CI との役割分担（CI と重複する検査をフックに置かない） | `lefthook.yml` ほか |

## Current Skills

`npx skills add`（Fandhe-AI/agent-cli-skills・Fandhe-AI/agent-reference-skills）で導入済み。ロックは `skills-lock.json`。

- **ワークフロー系**: create-commit / create-pr / create-issue / create-issue-tree / create-plan / implement-issue / implement-issue-tree / implement-review / implement-review-pr / update-issue-tree / update-docs / comment-code
- **メンテ系**: init-claude / update-claude / contribute-skill / setup-repo-guards
- **リファレンス系**: make / rust / github-docs / commitlint / lefthook / editorconfig / anthropic-claude-code / anthropic-claude-code-extend / anthropic-api-tools-mcp / nvidia-cuda / dgx-spark / proxmox-ve / windows-interop-modernize

## Conventions

- **ローカル検証**: 変更範囲に限った軽量な確認に留める。`make fmt` で整形し、変更した crate の `cargo clippy -p <パッケージ名> --all-targets -- -D warnings`・`cargo test -p <パッケージ名>` を通してからコミットする（共有の型・公開トレイト・`Cargo.toml`・feature・`cfg` を変えたら `cargo check --workspace --all-targets` も。試験用 feature を持つ crate は `cargo clippy -p <パッケージ名> --lib --bins -- -D warnings` も）。ワークスペース全体の検証は CI がマージゲートとして担い、`make ci` は任意（[ci](.claude/rules/ci.md)「ローカルゲート」）。ビルド・テストは `docs/spec` 抜きで成立させる
- **日本語**: やりとり・報告・コミット説明文・コード内コメントは日本語（プログラム出力文字列は英語）
- **Conventional Commits**: `--no-verify` 禁止
- **セキュリティレビュー**: PR 作成前に OWASP Top 10＋コンテナ分離・plugin 信頼境界を確認
- **ユーザー承認フロー**: 実装の着手 / 依存の追加・更新 / 事前承認の範囲（各 crate の `sys` モジュールの syscall・ioctl・FFI ラッパー）外の `unsafe` の新規追加（[coding-rust](.claude/rules/coding-rust.md)） / ライセンス判断 / root 権限コマンドの実行 / Issue 起票 / 既存ファイル上書き / implement-issue の実装開始（計画承認後）は必ずユーザー承認を経る
- **spec 参照**: `docs/spec` の内容を引用・要約する際は TASK-n・ビヘイビア ID（`<PREFIX>-<N>`）・MS-n を併記する。`docs/spec` は本リポから編集しない
- **implement-issue-tree**: `.claude/workflows/implement-issue-tree.js`（相対 symlink）を named workflow として利用できる

## hooks（settings.json）

- **SessionStart**: 日本語・委譲・Conventional Commits・`--no-verify` 禁止・spec 参照（ID 併記）・依存承認制とフルスクラッチ・実装着手条件・root 権限コマンドのリマインダーを表示
- **PostToolUse**（Edit|Write）: `*.rs` 編集後に rustfmt で自動整形。edition はルート `Cargo.toml` から取得し（未作成時は 2024）、jq / rustfmt 未導入時は何もしない。整形失敗で作業を止めない
