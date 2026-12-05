# Landlock `LOG_NEW_EXEC_ON` 付き restrict_self の実機確認 手順書と結果記録（#2306）

ABI 7 以上の実カーネルで `landlock_restrict_self` に `LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON`（値 2）を渡す適用が受理され、拒否が監査ログに残ることと、`CONFIG_AUDIT=n` または監査が無効なカーネルで flags 2 が受理されるかを実機で確かめる手順と、結果記録の雛形。対応する ID は SEC-4・CORE-5・TASK-41 追補・REPAIR-12。関連 issue は [#2306](https://github.com/Fandhe-AI/fandhe-container/issues/2306)（本確認。人間担当）・#2026・#2291・#2027・#2062。

実行・結果の記録・成否の判定は人間が行う。Agent は root のコマンドを実行しない。本書のコマンドは作成時に未実行である。ホスト名・アドレス・ユーザー名・`auid` / `ses` の値・`XDG_RUNTIME_DIR` の実パスは記録しない。

## 背景

- 本番の適用（`crates/core/src/landlock/apply.rs`）は ABI 7 以上で flags 2 を渡す。失敗しても flags 0 でやり直さず起動を拒否する（fail-closed）。監査が無効なホストで flags 2 が拒否されると、そのホストで起動できなくなるおそれがある
- Agent の事前確認（非 root）: `cargo test -p fandhe-container-core --test landlock_enforcement -- --no-capture` は ABI 7 以上のホストで flags 2 を通す。出力に `abi=<n> restrict_self_flags=<0|2> audit_mode=<語彙>` の行が出る

## カーネルソースでの確認（Agent。実機未確認）

Linux v6.15 `security/landlock/syscalls.c` と `limits.h` の原文で次を確認した（v7.0 は未確認）。

| 点 | 内容 |
| -- | ---- |
| ABI | `landlock_abi_version = 7`。`LANDLOCK_CREATE_RULESET_VERSION` はこの値を返し、`CONFIG_AUDIT` に依らない |
| flags の検査 | `landlock_restrict_self` の先頭で `(flags \| LANDLOCK_MASK_RESTRICT_SELF) != LANDLOCK_MASK_RESTRICT_SELF` なら `-EINVAL`。マスクは `LOG_SUBDOMAINS_OFF` までの全ビットで、`CONFIG_AUDIT` の条件分岐の外 |
| `CONFIG_AUDIT` | ログ関連の状態更新だけが `#ifdef CONFIG_AUDIT` の中にあり、`CONFIG_AUDIT=n` では flags は受理されて無視される |

見立ては判定表の (ii)（受理される）。実カーネルでの確認は下の手順で行う。

## 事前確認

- `uname -r`（6.15 以上）
- `grep -E '^CONFIG_(AUDIT|AUDITSYSCALL|SECURITY_LANDLOCK)' /boot/config-$(uname -r)`
- `cat /sys/kernel/security/lsm` に `landlock` がある
- `systemctl is-active auditd`、`/var/log/audit/audit.log` があり読めること、`sudo auditctl -s` の `enabled`
- auditd の導入・起動の要否は人間が判断する

## シナリオ A（監査有効・受け入れ条件 1）

```bash
cargo test -p fandhe-container-core --test landlock_audit_exec --no-run   # 出力された実行ファイルのパスを控える
sudo <控えたパス> --ignored
```

`sudo cargo test` は使わない（PATH・`CARGO_HOME`・`target/` の所有者がずれるため）。成功行 `landlock_audit_exec: ok` と、audit ログの `type=LANDLOCK_ACCESS`・`blockers=fs.make_reg` の行（PID とパスだけ残し、`auid`・`ses` は伏せる）を記録する。行が出ないときは `audit_enabled` と backlog を確認する。

## シナリオ B（本番の起動・任意）

ABI 7 以上のホストで [rootless-start-cgroup.md](rootless-start-cgroup.md) のシナリオ 1 の `start` を実行し、`state.json` の `launchIsolation.landlock.audit.mode` が `kernel_audit_requested` であることを記録する。

## シナリオ C（監査無効・受け入れ条件 2）

`CONFIG_AUDIT=n` のカーネル、または監査が無効なホスト（auditd 停止・`audit=0`）で、非 root のまま次を実行する。

```bash
cargo test -p fandhe-container-core --test landlock_enforcement -- --no-capture
```

`abi=` と `restrict_self_flags=` の行と成否を記録する。拒否された場合は `landlock_restrict_self_failed` と errno を記録する。

## 判定表

| 結果 | 判定 |
| ---- | ---- |
| (i) ABI が 7 未満と報告され `restrict_self_flags=0` | 問題なし（flags 2 を渡さない） |
| (ii) ABI 7 以上で `restrict_self_flags=2` が受理される | 問題なし |
| (iii) ABI 7 以上で flags 2 が `EINVAL` 等で拒否される | 縮退方針を決める issue を起票する（flags 0 でのやり直しは監査の記録を黙って失うため、オーナーが決める） |

## 結果記録の雛形

| 項目 | 記録 |
| ---- | ---- |
| 日付 | |
| kernel 版 | |
| 検出した ABI | |
| `CONFIG_AUDIT` / `CONFIG_AUDITSYSCALL` | |
| auditd・`audit_enabled` | |
| シナリオ A（成否・audit 行〔伏せ字つき〕） | |
| シナリオ B（`audit.mode`） | |
| シナリオ C（`abi=`・`restrict_self_flags=`・成否） | |
| 判定 | |

## GitHub ホステッド runner（ubuntu-latest）での計測（#2483）

`.github/workflows/linux-env-probe.yml` の `escape-suite-probe` ジョブが、auditd の導入・`landlock_audit_exec --ignored`（シナリオ A 相当）・`escape_suite` の opt-in のカーネル監査の段を実行して Step Summary に記録する。ABI 7 は #2022 で計測済み。本計測は #2306 の実機確認（人間担当）の代わりではない。

`linux-env-probe.yml` を `workflow_dispatch` で回した 2 回の記録（Step Summary とジョブログから転記し、`auid` / `ses` は載せない。計測ステップは `set +e` で各モードの終了コードを `exit=` として記録して進み、集計ステップは通常モードの出力が無いときだけ失敗する。そのため run の結論は 2 回とも success だが、下の段は失敗している。合否は Step Summary の各モードの `exit=` で読む）。

| 項目 | run [39882252287](https://github.com/Fandhe-AI/fandhe-container/actions/runs/39882252287) | run [41236591009](https://github.com/Fandhe-AI/fandhe-container/actions/runs/41236591009) |
| ---- | ---- | ---- |
| 日付・ブランチ | 2026-10-23・`ci/2483-escape-suite-kernel-audit-probe` | 2026-10-31・`ci/2016-escape-suite-platform-ci` |
| イメージ | ubuntu-24.04（20261012.334.1） | ubuntu-24.04（20261026.354.1） |
| kernel 版・ABI | 6.17.0-1022-azure・ABI 7 | 7.0.0-1017-azure・ABI 8 |
| `CONFIG_AUDIT` / `CONFIG_AUDITSYSCALL` | `y` / `y` | `y` / `y` |
| auditd の導入・起動・`auditctl -s` の `enabled` | 導入前は無し。`apt-get install` 成功・`active`・`enabled 1`（`lost 0`） | 同左 |
| `landlock_audit_exec`（root） | 失敗（exit 101。`no LANDLOCK_ACCESS record ... after the exec'd denial`） | 同左 |
| `escape_suite` opt-in の段（root） | 失敗（exit 101。ESC-01・07・10 が `MissingAudit { layer: "landlock" }`） | 同左 |
| `escape_suite` opt-in の段（非 root・ACL） | 失敗（exit 101。`setfacl` は成功、同じ 3 件が `MissingAudit`） | 同左 |
| `escape_suite` 既定の段（参考） | 非 root `14 of 17`・root `13 of 17`（当時は 17 ケース） | 非 root `15 of 18`・root `14 of 18`。どちらも `verdict=fail` なし |
| `LANDLOCK_ACCESS` の件数 | 0 | 0 |

判定（#2483）: 計測した `ubuntu-latest`（x86_64・上表の ubuntu-24.04 イメージ 2 版）では、auditd が `enabled 1` で動いていても Landlock の拒否が audit ログに残らず、カーネル監査の段は通らなかった（原因は未調査。arm64 や更新後のイメージは未計測）。この結果を受けた運用判断として、 opt-in の段は `platform-ci` へ組み込まず、専用の CI 機も用意しない。ESC-01・07・10 の監査の照合は実機で手で回す（手順は [real-machine-tests.md](real-machine-tests.md) の `escape_suite` の opt-in の段〔`FANDHE_CONTAINER_TEST_KERNEL_AUDIT=1`〕。実機の記録は #206）。本書のシナリオ A は ESC 3 件の監査の確認には使えず、exec 後の Landlock の拒否 1 件が監査に残ることを確かめる独立した試験（SEC-4・CORE-5）として実機で回す（記録は #2306）。`escape-suite-probe` は監査の段が失敗しても run が success になり退行の検知にならないため、リリース前に手動で回して上の行を確かめる（[ci.md](../../.claude/rules/ci.md)「3 OS CI」の release 前）。
