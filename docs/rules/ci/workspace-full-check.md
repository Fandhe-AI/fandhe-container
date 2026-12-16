# ワークスペース全体の手元確認（任意）

[ci](../../../.claude/rules/ci.md)「ローカルゲート」の「任意（CI の失敗の再現・リリース前の手元確認）」から移した。

ワークスペース全体を手元で確認したいときは次を使う。ローカル必須ではない。

```bash
make fmt-check   # cargo fmt --all --check
make lint        # cargo clippy --workspace --all-targets -- -D warnings
make test        # cargo test --workspace
make doc         # RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
make ci          # 上記 + lint-docs + deny を一括実行
```

- Cargo.toml・メンバー crate が未作成の間、cargo 系ターゲットは scripts/targets/ 側で skip される（Cargo.toml・メンバー crate の有無の判定。`scripts/lib.sh` の `skip_unless_workspace`）
