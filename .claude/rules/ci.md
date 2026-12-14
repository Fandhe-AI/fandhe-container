# CI・ローカル検証規約（リポ固有。REPAIR 系ビヘイビア）

## ローカルゲート（コミット・PR 前）

開発速度を優先し、ローカルでは変更範囲に限った軽量な確認だけを行う（オーナー決定 2026-10-11）。ワークスペース全体の検証（clippy・test・doc・deny・lint-docs・3 OS・`--all-features`）は GitHub Actions の CI（`.github/workflows/ci.yml` の `rust-ci`・`platform-ci`・`cross-target-check`・`lint-docs`・`bench-regression`）を正のゲートとし、ローカルでは重複実行しない。

コミット・PR 前に必須とするのは次だけである。

1. 整形: `make fmt`（または `cargo fmt --all`）で整形する。`make fmt-check` は速いので通してよい
2. 変更した crate だけの lint とテスト: `cargo clippy -p <パッケージ名> --all-targets -- -D warnings` と `cargo test -p <パッケージ名>`（複数 crate なら `-p` を並べる）。`<パッケージ名>` はディレクトリ名ではなく Cargo のパッケージ名（`fandhe-container-<短縮名>`。例: `crates/io` は `-p fandhe-container-io`）。ワークスペース全体の `make lint`・`make test` は必須にしない
3. Rust 以外の変更: 変更したスクリプトに対応する自己テスト（`make <name>-selftest`）や、変更した Markdown / YAML だけの lint（必要なら）に限る。docs のみの変更ではビルド・テストを省略してよい
4. 他 crate へ波及しうる変更（共有の型・公開トレイト・`Cargo.toml`・feature・`cfg` 分岐の変更）では、`cargo check --workspace --all-targets` を追加で通す（型検査のみで速い）
   - 試験用 feature（`escape-probe`・`exec-test-support`・`*-test-support` 等）を持つ crate（core・supervisor・cli・plugin・net）や共有の型・`cfg` を変えたときは、`cargo clippy -p <パッケージ名> --lib --bins -- -D warnings`（または全メンバーを回す `make check-standalone-clippy`。warm で数十秒）も通す。`--all-targets` は自 crate の dev-dependency の自己参照で試験用 feature が有効になり、自 crate の `dead_code`・`unused_imports` を見逃すため（#2640・REPAIR-12）
5. PR のマージゲートは CI。CI が失敗したら、失敗したジョブ・テストの範囲だけを手元で再現して直す

維持するもの（ローカルを軽くしても変えない）:

- fail-closed: 変更した crate のテストを全件実行し、失敗・警告を 1 件でも残したまま進めない。ワークスペース全体は CI が検証し、CI の全ジョブが緑であることをマージの条件とする（失敗・警告を残したままマージしない）
- テストの skip・ignore・アサーション弱体化で通さない。clippy 警告 0 件を維持する
- `git commit --no-verify` を使わない
- 実機前提テストの扱い（下記「実機前提テスト」）と、ビヘイビア ID に対応づけたテストを書く義務（[coding-rust](coding-rust.md)「テスト」）

### 任意（CI の失敗の再現・リリース前の手元確認）

ワークスペース全体を手元で確認したいときは次を使う。ローカル必須ではない。

```bash
make fmt-check   # cargo fmt --all --check
make lint        # cargo clippy --workspace --all-targets -- -D warnings
make test        # cargo test --workspace
make doc         # RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
make ci          # 上記 + lint-docs + deny を一括実行
```

- Cargo.toml・メンバー crate が未作成の間、cargo 系ターゲットは scripts/targets/ 側で skip される（Cargo.toml・メンバー crate の有無の判定。`scripts/lib.sh` の `skip_unless_workspace`）
- git hooks（lefthook）はこれらを実行しない（CI と重複するため。[git-hooks](git-hooks.md)）。上記の変更範囲の確認は手動で行う

## CI の構成（REPAIR-7 の 5 段階ゲート）

1. ビルド（`cargo build`・型検査）
2. ユニット / 統合テスト
3. タイムアウト保護された結合試験（ACK 未送信等のハングを検出。REPAIR-5）
4. ベンチ回帰チェック（15% 超の悪化で fail。REPAIR-8）
5. セキュリティチェック（`cargo deny`・禁止 API / 禁止クレート検査。REPAIR-9・MVM-4）

ジョブ・ステップの構成（実機前提のステップ・委譲スコープ・watchdog・bench-regression など）の詳細は
[ci-pipeline](ci-pipeline.md) の同名の節にある。`.github/`・`scripts/`・`benches/`・`.cargo/`・
`docs/verification/`・`Makefile` などを読む・編集すると読み込まれる。

## 3 OS CI（macOS・Windows・Linux 一級対応）

- pull_request は Linux（ubuntu-latest）のネイティブでビルド・テスト・結合試験を行い、macOS・Windows は `cross-target-check` の型検査で代える
- main への push は `platform-ci` を ubuntu / macos / windows の 3 OS と arm64 の Linux（`ubuntu-24.04-arm`）で回す。release 前は `gh workflow run ci.yml --ref <ref> -f legs=all` で 3 OS のネイティブを全部回す
- 特定 OS のみの skip で CI を通さない。PR で macOS・Windows のネイティブ実行を省くのはイベント単位の方針で、個別のテスト・ステップを特定 OS だけ飛ばしてよいという意味ではない
- 下位の項目（arm64 の Linux の leg・arm64 の `--all-features` の分離・x86_64 の ubuntu の leg の分割・クロス型検査・必須チェックなど）の詳細は [ci-pipeline](ci-pipeline.md) の同名の節にある

## 実機前提テスト

- root 権限・KVM・GPU・特定カーネル版数（Landlock ABI 等）・WSL2 を要するテストは、GitHub ホステッド runner で実行できないため既定のテスト集合から明示的に分離する（分離の仕組みは該当タスクで決め、`docs/verification/real-machine-tests.md` に実行コマンドと必要環境を記し、`AGENTS.md`「実機前提テスト」の対応一覧に試験名を足す）
- 分離したテストには理由（必要な権限・環境）とビヘイビア ID を記し、実機での実行結果を PR に記録する
- 既定のテスト集合で動くはずのテストを、CI 通過のために実機前提テストへ移さない
- 実機での実測・判定が「人間」担当のタスクは、Agent は計測スクリプトの準備までに留める

## ワークフロー変更時の注意

- GitHub Actions のサードパーティ action はコミット SHA で固定する（`Fandhe-AI/actions` のみ `@latest` を許可）
- `permissions` は最小権限で明示する
- secrets を `pull_request` イベントのログへ出力しない
- CI 設定の変更は infra-builder が担当し、reviewer / security-auditor のレビューを経る
