---
paths:
  - ".github/workflows/ci.yml"
  - "docs/verification/real-machine-tests.md"
---

# CI の実機前提のステップ（索引）

[ci-pipeline](ci-pipeline.md)「CI の構成（REPAIR-7 の 5 段階ゲート）」から移した、`platform-ci` の実機前提のステップの詳細は、主題ごとに次のファイルにある。
実機前提テストの原則は [ci](ci.md)「実機前提テスト」にある。

| 旧段落（主題） | 移動先 |
| ---- | ---- |
| 「以下の実機前提のステップは」（arm64 の leg での扱い・AppArmor の緩和・ステップの一覧・成功行の照合・Docker Hub の残量プローブ） | [ci-real-machine-step-list](ci-real-machine-step-list.md) |
| 「委譲スコープ」「`\| tee` を使っていた残りの実機前提ステップ」「`scope-hang-probe` のプローブのステップ」（期限つき実行補助・試験の watchdog、補助、ステップ、ジョブの順） | [ci-user-scope-deadline](ci-user-scope-deadline.md) |
| `rootless_launch` から `local_image_gc` までの実機試験（rootless・`production_launcher`・`exec_subordinate_e2e`・`pod_holder`・`healthcheck_exec_real`・`stream_exec_real`・`local_image_gc`） | [ci-real-machine-tests-runtime](ci-real-machine-tests-runtime.md) |
| `shim_v2_containerd_real` から `production_binary_attach_real` までの実機試験と「失敗後の残骸の回収（#4285）」 | [ci-real-machine-tests-cri](ci-real-machine-tests-cri.md) |
