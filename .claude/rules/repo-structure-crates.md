---
paths:
  - "crates/**"
---

# リポジトリ構造の詳細（crates）

[CLAUDE.md](../../CLAUDE.md)「Repository Structure」の木のうち、ルート直下の `crates/` の配下の詳細。`.cargo/`・`scripts/`・
`benches/`・`guest/`・`poc/` の配下は [repo-structure](repo-structure.md)、`docs/` の配下は [repo-structure-docs](repo-structure-docs.md)
（`docs/design/` の配下は [repo-structure-docs-design](repo-structure-docs-design.md)）にある。ほかの部分は CLAUDE.md にある。
新しいファイルを足したらここに追記する。

```text
fandhe-container/
├── crates/                        # crate 名前空間は fandhe-container-*（Cargo.toml・src/lib.rs は TASK-1.3 雛形。本体は各 TASK）
│   ├── io/                        #   I/O 共有層（バッチ write-back・フラッシュバリア・FS 正規化）
│   ├── core/                      #   実行層（namespace・cgroups v2・seccomp/Landlock・rootless。testdata/ は net・gpu の試験も読む共有 fixture。tests/support/ の reap.rs〔期限つき回収の正本〕・scratch_root.rs・flock_release_cases.rs・flock_release_with_cases.rs〔flock_release の複製 6 か所の一致の照合。#4566〕・nproc_limit.rs〔`RLIMIT_NPROC` の上限の下げ方と、免除・`prlimit` の欠如の扱い。#4930〕等は他 crate の試験も `#[path]` で共有する。#3410）
│   ├── supervisor/                #   コンテナごとの軽量監視プロセス（bin: fandhe-container-supervisor・特権ランチャー fandhe-container-launcher〔TASK-171 追補・#1719〕・macOS の VM 保持役 fandhe-container-vm-keeper〔feature `vm-keeper`・既定は無効。plugin-macos を常駐させる。#2278・#2281・MAC-4〕）
│   ├── guest-init/                #   macOS ゲスト VM の initrd に入れる Rust 製 PID 1（bin: fandhe-container-guest-init。静的リンクの aarch64-unknown-linux-musl。PR の cross-target-check で cli・supervisor とともにリンクまで検査する〔#4774〕。TASK-64 追補・#1875・MAC-1）
│   ├── oci/ / cri/                #   OCI イメージ・ライフサイクル / CRI（shim v2 の起動バイナリ containerd-shim-fandhe-container-v2 は本番の ContainerRuntime を持つ plugin-cri の bin。cri は引数解析・start / delete / serve の手順・ttrpc サーバーを提供。#872・#3684・CRI-5）
│   │   └── cri/proto/             #     cri-api の .proto（kubernetes/cri-api v0.37.1 無改変）と出典 README（TASK-56.2・CRI-3）
│   ├── platform-macos/ / platform-windows/ / microvm/  # プラットフォーム層
│   ├── gpu/ / net/                #   GPU パススルー（CDI）/ network
│   ├── plugin/                    #   plugin 境界機構（UDS＋長さ接頭辞フレーム。fandhe-container-plugin。plugin 側の共通受信ループ `frame_loop` を含む。#3774・#3773。plugin-microvm が利用済み〔#3776〕。plugin-windows は #4672 で外れた。tests/support/json_lines_contract.rs は「1 行 1 JSON」の共有検査器で core・cli・io・plugin の試験が `#[path]` で取り込む。ERR-4・#3122）
│   ├── cli/ / stack/              #   統一 CLI / 複数コンテナ定義（TOML スキーマ・起動順）
│   ├── compose-convert/           #   compose.yaml → TOML 片方向変換ツール（fandhe-container-compose-convert）
│   └── plugin-*/                  #   fandhe-container-plugin-cri / -macos / -windows / -microvm / -mcp / -net（予定。#4673。crates/plugin-net/ はまだ無い）
```
