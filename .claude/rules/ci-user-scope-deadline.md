---
paths:
  - ".github/workflows/ci.yml"
  - "scripts/run-in-user-scope.sh"
  - "scripts/run-in-user-scope-selftest.sh"
  - "scripts/run-with-deadline.sh"
  - "scripts/run-with-deadline-selftest.sh"
  - "scripts/check-success-lines.sh"
  - "scripts/targets/repeat-test.sh"
  - "scripts/targets/plugin-feature-size.sh"
---

# CI の実機前提のステップ: 委譲スコープと期限つき実行補助（リポ固有。REPAIR 系ビヘイビア）

[ci-pipeline](ci-pipeline.md)「CI の構成（REPAIR-7 の 5 段階ゲート）」から移した、`platform-ci` の実機前提のステップの詳細のうち、委譲スコープ（`run-in-user-scope.sh`）・scope を作らない期限つき実行補助（`run-with-deadline.sh`）・`scope-hang-probe`。
索引は [ci-real-machine-steps](ci-real-machine-steps.md)、実機前提テストの原則は [ci](ci.md)「実機前提テスト」にある。

委譲スコープ（`systemd-run --user --scope -p Delegate=yes`）で実行する 14 ステップ（`production_launcher`・`exec_subordinate_e2e`・`exec_launch_netns_rootless`・`start_stop_delete_real`・`network_modes_real`・`local_image_gc`・`local_image_gc` の 50 並行・`local_image_gc` のクラッシュ復旧・`delete_cgroup_real`・`start_recover_real`・`shim_v2_kill_all_real`・`shim_v2_exec_real`・`shim_v2_containerd_real`・`container_grpc` の 2 件）は、`scripts/run-in-user-scope.sh`（#3486・REPAIR-5・REPAIR-7）で実行する。PR #3458 の run 40926425955 で、`systemd-run ... | tee` の形のステップが `timeout-minutes: 10` で止まらずジョブ上限（60 分）を過ぎても動いたため。原因の候補は (1) scope へ移った試験にシグナルや回収が届かない、(2) 子孫が出力の書き込み端を持ったまま残り `tee` が EOF を受け取れない、(3) シグナル後の後始末の停止で、切り分けは `workflow_dispatch` の `scope-hang-probe` 入力（`scope-orphan-pipe`・`scope-orphan-devnull`・`noscope-orphan-pipe`・`scope-main-hang` が現行の形への注入、`helper` が対策後の形の実証。ref ごとに dispatch する。結果の run URL は未記入で、dispatch 後に追記する）で行う。対策は、出力を pipe ではなくログファイルへ直接書く（孤児が書き込み端を持っても待ちが戻る。ライブ表示は無くなり、終了後にまとめてログへ出る）、名前付き unit（`fandhe-ci-<name>-<pid>`）にして期限切れ時に `systemctl --user kill --signal=SIGKILL` と `stop` で scope ごと止める、期限切れは `error: code=deadline_exceeded` の行と終了コード 124 で失敗にする、の 3 点。全体期限は `timeout-minutes` × 60 - 60 秒（10 分のステップは 540 秒、container_grpc は 32 分・1860 秒。試験の watchdog、補助、ステップ、ジョブの順に効く層を保つ。ただし PR・push の ubuntu ではジョブ上限が 35 分のため、container_grpc ではジョブの上限が先に効きうる〔#3505〕。外側の待ちの上限は期限 + 約 40 秒）。残余: D 状態で KILL が効かない子と、CLI の `start` が別 scope へ逃がした子孫は補助では止めない（pipe を持たないので待ち続けの原因にはならない。試験自身の停止は #3485）。`repeat-test.sh` の `USER_SCOPE` モードは既に `--unit`・ファイルへのリダイレクト・`run_limited` を持つため変更しない。`supervisor_bin_real`・`start_scope_real` は試験自身が scope を作る（外側を包むと感度が逆になる）ため包まない。自己テストは `make run-in-user-scope-selftest`（Linux のみ。x86_64 の ubuntu は `bench-regression`、arm64 の Linux は `platform-ci`。Linux のステップからしか呼ばれず `setsid` を使うため）。

`| tee` を使っていた残りの実機前提ステップ（`unshare_isolation` から `capabilities`・`rootless_*`・`seccomp`・`supervisor_bin_real`・`start_scope_real` までの 35 ステップ。#3505・REPAIR-5・REPAIR-7）も同じ理由（孤児が書き込み端を持つと `tee` が EOF を受け取れない）で、`scripts/run-with-deadline.sh`（scope を作らない兄弟の補助。引数・終了コード 124・`code=deadline_exceeded` の契約は `run-in-user-scope.sh` と同じ）へ移した。出力はログファイルへ直接書き、終了後にまとめて再出力する。期限も `timeout-minutes` × 60 - 60 秒（5 分のステップは 240 秒、10 分は 540 秒）で、効く順は 試験の watchdog、補助、ステップ、ジョブのまま。委譲スコープで包むと試験プロセスの cgroup が変わり、`start_scope_real` のシナリオ B・`supervisor_bin_real`（試験自身が scope を作る）の検出の感度が変わるため、これらは scope を作らない補助で期限だけ持つ（補助は `set -m` による新しいプロセスグループ以外は変えない）。成功行の照合（`check-success-lines.sh`）は同じログを読むので変わらない。残余: `setsid` した子孫・試験自身が別 scope に置いた子孫はプロセスグループ宛ての kill では止まらない（pipe を持たないので待ちは主プロセスの終了で戻る。孤児の停止は #3485）。D 状態の子は補助の待ちを戻さず、その場合はステップの `timeout-minutes` が最後の層。意図して `| tee` を残すのは、旧い形を注入する `reclaim-hang-probe`・`scope-hang-probe` の各ケースと `helper` 系の外側の tee、実機前提でない `bench-regression` の `plugin-feature-size` のみ。自己テストは `make run-with-deadline-selftest`（Linux のみ。x86_64 の ubuntu は `bench-regression`、arm64 の Linux は `platform-ci`）。`scope-hang-probe` の `helper-noscope` で、この補助が期限内に `deadline_exceeded` で失敗することを実証できる。`scope-hang-probe` の切り分け（fd の保持 / scope / 主プロセス）の dispatch 結果と run URL は未実施・未記入で、push 後に追記する。

`scope-hang-probe` のプローブのステップは Linux の leg だけで実行する（`if: runner.os == 'Linux'`）。プローブの入力では `workflow_dispatch` の matrix を絞らず（matrix は入力 `legs` だけが選ぶ。2026-12-09 のオーナー判断）、macOS・Windows の leg にはプローブ用のステップを置かない（#3556・REPAIR-5・REPAIR-7。プローブの入力で matrix を絞る案は採らない。`repeat-user-scope` の dispatch も同じ扱いで、詳細は [ci-pipeline](ci-pipeline.md) の繰り返しの節・#3571）。`bench-regression` の `make plugin-feature-size | tee -a` は、スクリプトが子を切り離さず（`setsid`・`nohup`・`&` を持たない）孤児が書き込み端を持つ余地が無いため残す。dispatch の実測（`scope-hang-probe` の 6 値の止まり方・`repeat-user-scope` の繰り返しステップの開始時刻・`dns_helper_process` の 3 OS 100 回）は未実施で、run URL つきの記録は #3556 で追う（結果が出るまでこの節の「run URL は未記入」は維持する）。
