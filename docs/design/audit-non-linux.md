# 非 Linux の監査の記録経路（判断記録）

`FileAuditSink` の主経路の隔離（Windows）と代替経路（非 Linux 全般）をどうするかを、同じ比較軸で並べた判断資料と、その決定。

> **位置づけ**: **決定済み**（#2430。2026-11-24 にオーナーが判断。6 章の判断シート）。Windows ホストは記録先を持たず（W-C）、非 Linux は代替経路を持たない（N-0）。記録できないときは `SinkFailed` で拒否を保ち（fail-closed）、その旨を #2027 の語彙で表示する（D4）。実装は #4943、macOS ゲスト VM 内の監査記録の持ち出しの追跡は #4944。

- 対象ビヘイビア: SEC-4（関連: REPAIR-3・REPAIR-5・CLI-1・OCI-5・WIN-1・MAC-4・PLUG-11）
- タスク: TASK-41 追補、#2430（親 #2247）
- 作成日: 2026-10-20
- 関連: #2018（配送経路の方式採用。[audit-delivery.md](audit-delivery.md)）・#2429（macOS の主経路）・#2428（Windows の `FileStateStore` は案 C で恒久拒否に決定・2026-11-09）・#2459（#2428 の判断資料）・#1415 / #1539（Windows 構成 C）・#2027（縮退の扱い）
- 出典: SSOT は `docs/spec` の `04-behavior/`（SEC-4 ほか）。本書は ID で参照し、長い引用はしない

## 1. 背景と現状

`FileAuditSink`（`crates/core/src/audit_log/file_sink.rs`）は、主経路（監査ファイルへの追記）を fork した使い捨て子プロセスで隔離して期限を付け（`run_isolated`。REPAIR-5）、失敗時は代替経路（`KernelAuditFallback`。NETLINK_AUDIT）へ回す。非 Linux では次の 3 か所が塞がっている。

| 箇所 | 非 Linux の現状 | 担当 |
| ---- | --------------- | ---- |
| `run_isolated`（主経路の隔離） | macOS は実装済み（#2429。pidfd が無いため SIGCHLD の自動回収と `SIG_DFL` 以外の独自ハンドラを事前に拒否し、継承 fd は `proc_pidinfo` の列挙で閉じて再列挙で確かめる）。Windows は常に失敗（`IsolationUnavailable`） | Windows は本書の論点 1（W-C で隔離を実装しない） |
| `file_writer.rs` の `open_checked` | macOS は実装済み（#2429。fd 相対 open と拡張 ACL の拒否）。Windows は `Unsupported` | Windows は #2428 |
| `kernel_audit.rs`（代替経路） | `UnsupportedTransport`（N-0 で非 Linux は代替経路を持たない） | 本書の論点 2 |

| 環境 | 拒否が起きる場所 | 現 main の記録先の状態 |
| ---- | ---------------- | ---------------------- |
| Linux | 同一ホストの seccomp・Landlock | 実装済み・一部未着手（audit-delivery.md） |
| macOS ホスト | ホスト側の層（plugin の信頼性検証・CLI）のみ | `FileStateStore` は通り（#2247）、主経路は実装済み（#2429）で成功すれば記録される。代替経路は持たず（N-0）、主経路が失敗すれば `SinkFailed` と縮退の表示 |
| macOS ゲスト VM | ゲストの Linux 内（seccomp・Landlock） | 本書の論点外（9 章） |
| Windows ホスト | ホスト側の層のみ（構成 C ではゲスト内の core が分離を担う。#1415・#1539） | `FileStateStore::open` が設計上の拒否 `FailedPrecondition`（#2428 の案 C・#4332）で構築入口も fail-closed。記録先を持たない（W-C）ことを縮退の表示で示す |
| WSL2 ゲスト | ゲスト内の Linux | Linux の実装がそのまま動く |

どの案でも、記録できないときに拒否が許可へ倒れない（`SinkFailed` で拒否を保つ。fail-closed）ことを前提とする。

## 2. 一次情報の確認状況

2026-10-21 に Microsoft Learn の該当ページで確認した項目を「確認済み」とする。確認できなかった項目は確定扱いにせず、判断の前に確かめる。

| 項目 | 内容 | 状態 |
| ---- | ---- | ---- |
| Windows の Job Object | `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` は最後のハンドルを閉じたとき、ジョブ配下の全プロセスを終了させる。`JOBOBJECT_EXTENDED_LIMIT_INFORMATION` の使用が要る | 確認済み（[JOBOBJECT_BASIC_LIMIT_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_limit_information)） |
| Windows の I/O 取り消し | `CancelIoEx` は自プロセス内のハンドルの未完了 I/O に取り消しを要求する。待たずに戻り、取り消しが間に合わず正常完了することもある。`CancelSynchronousIo` は指定スレッドの同期 I/O が対象で `THREAD_TERMINATE` 権が要り、同様に即時の保証は無い。いずれのページにも `FlushFileBuffers` への言及は無い | 確認済み（[CancelIoEx](https://learn.microsoft.com/en-us/windows/win32/fileio/cancelioex-func)・[CancelSynchronousIo](https://learn.microsoft.com/en-us/windows/win32/fileio/cancelsynchronousio-func)）。`FlushFileBuffers` を取り消せるかは文書に記載なし |
| Windows の Event Log / ETW | 書き込みの権限要件（セキュリティログは `SeAuditPrivilege`） | 未確認 |
| macOS の unified logging | `os_log` は C マクロで、書式化の実体は非公開の内部シンボルと見込まれる。動的な値は `%{public}` を付けないと伏せられる見込み | 未確認（Apple の公式ページからは本文を取得できず、一次資料での裏付けが無い） |
| macOS の `syslog(3)` | unified logging へ流れる | 未確認 |
| OpenBSM の `audit_submit(3)` | 監査の権限（root）が要る。Apple による非推奨化の有無と時期 | 未確認 |

## 3. 棚卸し（非 Linux から監査の記録先へ到達する呼び出し元）

origin/main の `git grep` による。

| 呼び出し元 | 内容 | 非 Linux での到達 |
| ---------- | ---- | ----------------- |
| `crates/cli/src/commands/plugin_backend.rs` | `FileAuditSink::open_in_state_root` を作り `verify_candidate_audited` に渡す | macOS は到達し、主経路が成功すれば記録される（失敗すれば `SinkFailed`）。Windows は `FileStateStore::open` が設計上の拒否 `FailedPrecondition`（#2428 の案 C）のため構築で fail-closed |
| `crates/supervisor/src/exec.rs` | `open_in_state_root`（supervisor はゲスト内の Linux で動く想定） | Windows ホスト・macOS ホストでは動かさない想定 |
| `crates/core/src/plugin_trust/report.rs` | `verify_candidate_audited` / `record_plugin_trust_rejection` | 上の CLI 経由 |

## 4. 論点 1: Windows の主経路の隔離

軸は、期限（REPAIR-5）・残留資源・依存と承認の要否・`unsafe` の置き場・試験のしやすさ・#2428 との整合。

| 案 | 内容 | 期限 | 依存・承認 | 課題 |
| -- | ---- | ---- | ---------- | ---- |
| **W-C（採用）** | Windows ホストには監査の記録先を持たず、現状の fail-closed を保つ。記録はゲスト内の Linux 経路が担う | 該当なし | 追加なし | 前提は、ホスト CLI の `plugin_backend` 経路が `SinkFailed` で拒否を保つこと（3 章）。#2428 の案 C と整合 |
| W-P | 自分の exe（`current_exe()` と固定の隠しサブコマンド。`PATH` は探さない）を別プロセスで起動し、Job Object（`KILL_ON_JOB_CLOSE`。2 章で確認済み）で期限後に終了させる。レコードは stdin で渡す | プロセス終了で強制 | core に `windows-sys` の依存辺（承認が要る。#2428 の案 A と同じ）か `sys/windows.rs` の自前宣言 | 起動コスト、exe の置き場所の信頼（PLUG-11 と同系統） |
| W-T | スレッド＋overlapped I/O＋`CancelIoEx`（同期 I/O は `CancelSynchronousIo`） | 取り消し | 同上 | Windows には「単一スレッドでないと fork できない」制約が無く、Linux でスレッドを避けた理由は当てはまらない。取り消しは要求であり即時の保証が無く（2 章）、`FlushFileBuffers` を取り消せる記載も無いため、取り消せない I/O ではスレッドが残る（上限の設計が要る） |
| 不採用 | 隔離しない同期書き込み | なし | - | REPAIR-5 に反する |

W-C を採用した（#2430）。#2428 の案 C（Windows の `FileStateStore` の恒久拒否）と揃う。

## 5. 論点 2: 非 Linux の代替経路

軸は、権限・改ざん耐性・主経路と別の故障経路になるか・依存と FFI・期限・記録の機密。

| 案 | 内容 | 評価 |
| -- | ---- | ---- |
| **N-0（採用）** | 代替経路を持たず、監査ファイル（主経路）だけにする。両方失敗したときと同じく固定スキーマの stderr 通知と `INTERNAL`（`SinkFailed`）で扱い、拒否は覆らない | macOS ホストで記録が要るのはホスト側の層（plugin 信頼検証）だけで件数が少なく、独立した経路を足す利点が小さい。依存・FFI の追加なし |
| N-L | macOS の unified logging（`os_log` / `syslog(3)`） | 非特権で書け、ストレージ停止と別の故障経路になる見込み。改ざん耐性・保持期間はファイルと同程度か短い見込み。`sys/macos.rs` の FFI で足りれば新規 crate は不要（事前承認の `sys` の範囲。入口がマクロかの確認が先）。外部由来の値のエスケープと、固定書式（`%{public}s`）が要る。件数の上限（レート制限）の要否も書く |
| N-B | BSM（OpenBSM の `audit_submit`） | root が要り rootless の CLI では使えない。非推奨化が一次資料で確かめられれば不採用とし出典を書く |
| N-E | Windows の Event Log / ETW | W-C を採るなら不要 |

## 6. 承認事項（判断シート）

承認の窓口は #2430。2026-11-24 にオーナーが全件を判断した（「判断」列）。

| 番号 | 判断事項 | 選択肢 | 推奨 | 影響 | 判断 |
| ---- | -------- | ------ | ---- | ---- | ---- |
| D1 | 論点 1: Windows の主経路の隔離（4 章） | W-C / W-P / W-T | W-C | **#2428 と同時に判断する**（W-C なら #2428 は案 C が自然。[windows-state-store-acl.md](windows-state-store-acl.md)）。W-P / W-T は D3 と依存の承認が要る | **W-C**（#2428 の案 C と揃う） |
| D2 | 論点 2: 非 Linux の代替経路（5 章） | N-0 / N-L / N-B | N-0 | N-L は入口の確認（2 章の未確認）が先。N-B は root が要る | **N-0** |
| D3 | D1 が W-P / W-T のときだけ: core の Win32 FFI の方式 | `windows-sys =0.61.2` の依存辺（feature を絞る）/ `sys/windows.rs` の自前宣言 | なし（D1 に従属） | 依存の追加は別の承認事項（`dependency-policy`） | **不要**（D1 = W-C のため） |
| D4 | D2 が N-0 のとき: 縮退を表示へ出すか | 出す（#2027 の語彙に載せる）/ 出さない | なし | 利用者に記録できない旨が見えるか | **出す**（#2027 の語彙。7 章） |
| D5 | macOS ゲスト VM 内の監査記録をホストへ持ち出すかを追う issue（9 章。MAC-4） | 起票する / しない | なし | 追跡の置き場 | **起票する**（#4944） |

決定に沿った実装は 7 章のとおり。

## 7. 決定に沿った実装

親 #2247 の受け入れ条件 2（非 Linux で拒否の記録が残る、または残せない旨が明示される）には、記録できたときは監査ファイル、できないときは下の縮退の表示で応える。W-C・N-0・D4 は #4943 で実装した。

- W-C: CLI の本番の記録先（`production_audit_sink`）は Windows ホストで `--root` の有無によらず作れず、記録は `FailedPrecondition` で失敗し、拒否 `TrustNotPerformedOnHost` は覆らない（試験 `sec4_4943_windows_host_has_no_audit_sink`）
- N-0: 本番の代替経路（`production_fallback`）は非 Linux で常に `Unsupported` で、主経路が失敗すれば `SinkFailed` になり拒否は覆らない（試験 `sec4_4943_non_linux_production_fallback_is_absent`）
- D4: 非 Linux で記録が失敗したとき、CLI は既存の通知に続けて次の固定の 1 行を stderr へ出す（`component`・`operation`・`outcome: degraded` は #2027 の語彙。パス・errno は含めない）。記録の成否と CLI の終了コードは変えない（試験 `sec4_4943_host_audit_gap_lines_are_fixed`・`sec4_4943_host_audit_sink_notices_only_on_failure`）
  - 記録先を作れない（Windows ホスト・macOS で `--root` が無い）: `{"component":"core.audit","operation":"audit_record","outcome":"degraded","reason":"no_audit_sink_on_host"}`
  - 監査ファイルへ書けず、代替経路も無い（macOS）: `{"component":"core.audit","operation":"audit_record","outcome":"degraded","reason":"no_audit_fallback_on_host"}`

## 8. 残余とセキュリティ上の論点

- 代替経路（os_log・syslog・Event Log）へ書く値（パス・plugin 名）は untrusted で、エスケープし、書式文字列に外部の値を渡さない
- W-P は exe の解決に `PATH` を使わず、`current_exe()` の隣の固定名に限り、置き場所の書き込み権限を検証する（PLUG-11 と同系統）
- 無制限の出力による DoS を避けるため、件数の上限を持つ
- rootless では改ざん耐性が無いという既存の限界（`file_sink.rs` の SEC-5 の記述）は変わらない
- 権限を広げる案（`SeAuditPrivilege`・root の付与）は承認事項として分ける
- 依存の追加は本書では行わない（`=x.y.z` 固定・ユーザー承認制）
- macOS の拡張 ACL の判定不能は可用性の制約になる（#3630・SEC-4）: `acl_get_link_np` / `acl_get_fd_np` が `ENOENT` 以外（`ENOTSUP` 等）を返すと判定不能として拒否する。症状は 2 段ある。(a) `open_in_state_root` が先に通る `FileStateStore::open` で `INTERNAL`（`failed to inspect the ACL of a state entry`）となり sink の構築に失敗する（CLI では `UnavailableAuditSink`）。(b) 構築を通っても `record` ごとの `open_checked` で判定不能なら種別 `Open` で主経路が失敗し、macOS は代替経路を持たない（N-0）ため `SinkFailed` になる。どちらも fail-closed で、拒否は覆らない（`state_store` の同じ制約を引き継ぐ）。ACL を扱えない FS の状態ルートでは主経路が常に失敗する。対象の FS と errno、`acl_get_link_np` と `acl_get_fd_np` が同じ errno を返すかは実機未確認
- macOS の ACL の判定不能の種別は分けない（#4048・SEC-4・CORE-1。Agent の判断で、オーナー承認済みではない）: どの種別でも拒否（fail-closed）は同じで、運用者が見る結果は変わらない。`sys` の層は `SysError::Os(errno)` を保つが、呼び出し元 4 箇所は `Err(_)` で捨てており、種別を運用で見分けるには `state_store`（`Internal`）・`file_writer`（`Open`。子の終了コードとの写像 `PRIMARY_KINDS` も変わる）・`plugin_trust`（`Io`）の 3 層に手を入れる必要がある。ACL を扱えない FS が返す errno は実機未確認で、いま分けると推測で種別を設計することになる。macOS は代替経路が無く、主経路の失敗は `SinkFailed` に畳まれるため、分けても記録の側で見える差が無い。却下案: `AuditWriteErrorKind` への種別追加、`SysError` への変種追加（Linux の `sys` と同形という契約を崩す）、`PluginTrustErrorKind` への追加。再評価の条件: ACL を扱えない FS での実機の errno がそろったとき、代替経路（#2430）か縮退の表示（N-0）が主経路の失敗の種別を記録・表示するようになったとき、運用で判定不能と ACL ありを見分ける必要が出たとき（前例は `IsolationFdsNotClosed`）。あわせて #4048 で、ACL の取得（`acl_get_link_np`・`acl_get_fd_np`）は errno の値（`ENOENT`）で「ACL 無し」の成功側へ分岐するため、呼び出しの直前に errno を 0 にし、0 のままなら判定不能として拒否する（古い `ENOENT` を拾って許可側へ倒れない）。ACL の実体が返った後の `acl_get_entry` の曖昧な結果（`EINVAL`・成功でエントリが NULL）は「ACL あり」として拒否し、パスでの検査の `ENOENT` はパスの存在を確かめ直して、無ければ拒否する（#2373）。ほかの `last_errno()` の呼び出しは -1 / `NULL` / `SIG_ERR` を返して errno を設定する関数の失敗の直後で、errno の値で成功側へ倒れる分岐を持たない
- macOS の SIGCHLD の独自ハンドラは緩めない（#3630・SEC-4・CORE-1。Agent の判断で、オーナー承認済みではない）: ハンドラが `waitpid` するかは disposition から見えず、pidfd の無い macOS で緩めると `Ok(None)` の確認から `kill` までに pid が再利用される窓が開く。現在の呼び出し元（CLI の `plugin_backend`）は SIGCHLD を `SIG_DFL` に戻すため該当せず、緩める実益が無い。多スレッドのランタイム（tokio の signal 等）は `MultiThreaded` で fork しないため、緩めても主経路は使えない。再評価の条件: SIGCHLD ハンドラを持つ単一スレッドの呼び出し元が macOS の主経路へ入るとき（pid を再利用に依らず指す別の手段を検討する。方式は未決定）

## 9. 論点外

- macOS の主経路（`open_checked`・`run_isolated` の macOS 版）は #2429、Windows の `FileStateStore` は #2428 が担う
- macOS ゲスト VM 内（Linux）の監査記録をホストへ持ち出して保存するか（MAC-4）は本 issue の論点外。追跡は #4944（D5）
