# sup_repair5_2008・sec4_2004 の間欠失敗の原因と 300 回の記録（SUP-1・REPAIR-5・SEC-4・REPAIR-12・#2538）

間欠的に失敗した 2 件の試験の原因の裏づけと、修正（#2610・ba97cbd4）後の 300 回の繰り返しの記録。

1. `crates/supervisor/src/start_entry.rs` の `start_entry::tests::sup_repair5_2008_full_queue_does_not_block`
2. `crates/core/src/oci_runtime/launch.rs` の `oci_runtime::launch::tests::sec4_2004_sink_failure_does_not_change_exit`

## 試験 1: キュー満杯の前提が排出スレッドの取り出しの時機に依存

### 現象

- main の b4d3c8e6（#2519）の `platform-ci (macos-latest)` で 1 回失敗。
- 失敗箇所は `start_entry.rs:3278` で、`left: Some(Some(Queued))`、`right: Some(Some(QueueFull))`。

### 原因

1. `StderrSink::spawn(writer, 1)` のキューは容量 1（`sync_channel(1)`）で、`emit` は `try_send` が `Full` のとき `QueueFull` を返す。
2. 修正前の試験は、排出スレッドが 1 行目を取り出して書き込み先で止まるのを待たずに 8 回続けて `emit` し、最後の結果が `QueueFull` であることを見ていた。
3. 取り出しが遅れ、連続 `emit` の途中（最後の 1 回の直前）で起きると、そこで 1 枠空いて最後が `Queued` になる。macOS の CI ランナーのように負荷でスレッドの起床が遅れる環境で窓に当たる。

### 修正（#2610）

`stderr_sink::test_support::stuck()` の書き込み先は、`write` に入った時点で `arrived` を送ってから止まる。試験は `arrived.recv_timeout(5 秒)` で排出スレッドが止まったことを確かめてから 8 回 `emit` する。この時点でキューは空、排出スレッドは書き込み中で取り出さないので、結果は `Queued` 1 回と `QueueFull` 7 回に決まる。照合は弱めていない。最後の 1 回だけを見ていたものを 8 回の結果の完全一致に強め、1 秒未満の所要時間の照合は残した。

## 試験 2: SIGSYS の core dump を systemd-coredump が受けて回収が遅れる

### 現象

- PR #2531 の lib 全体の繰り返しで 1 回失敗。
- `wait(10s)` が `None` を返した。期待は `Signaled(31)`。

### 原因

1. 修正前の試験は `sh -c 'kill -SYS $$; sleep 30'` を子にしていた。SIGSYS は core dump を伴うシグナルで、`sh` は dumpable のため core dump が起きる。
2. GitHub ホステッドの ubuntu ランナーは systemd-coredump が入っている。`kernel.core_pattern` はパイプ（`|/usr/lib/systemd/systemd-coredump ...`）、`kernel.core_pipe_limit=16` になっている（下の「確認」）。
3. カーネルは、パイプの `core_pattern` で `core_pipe_limit` が 0 でないとき、dump helper が読み終えるまで待ってから終了処理を進める（`fs/coredump.c` の `if (ispipe && core_pipe_limit) wait_for_dump_helpers(cprm.file);`）。systemd の設定のコメントも「the kernel will delay reaping until we are done」と書いている。
4. lib 全体の並列実行で helper の処理が遅れると、子が回収できる状態になるまで 10 秒を超え、`wait(10s)` が `None` になる。

### 修正（#2610）

子は試験バイナリ自身の再 exec（印の環境変数 `SIGSYS_CHILD_MARK`）とし、`set_non_dumpable()`（`PR_SET_DUMPABLE` 0）をしてから自分へ SIGSYS を送る。カーネルは dumpable でないプロセスの core dump を `fs.suid_dumpable` の値に関係なく飛ばす（`fs/coredump.c` の `if (!__get_dumpable(cprm.mm_flags)) goto fail;`）。helper を待たずに回収されるので、`wait(10s) == Some(Signaled(31))` は待ち時間に依存しない。アサーションは修正前と同じで、失敗時は `/proc/<pid>/status` の `State:`・`CoreDumping:` を添える。

### 確認

- CI ランナーの値（`make repeat-test` の Linux での `info:` 行）:

  | run | イメージ | `core_pattern` | `core_pipe_limit` |
  | --- | -------- | -------------- | ----------------- |
  | [44356340248](https://github.com/Fandhe-AI/fandhe-container/actions/runs/44356340248) | ubuntu-26.04 | `\|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h %d %F` | 16 |
  | [44364702858](https://github.com/Fandhe-AI/fandhe-container/actions/runs/44364702858) | ubuntu-24.04-arm | `\|/usr/lib/systemd/systemd-coredump %P %u %g %s %t 9223372036854775808 %h %d` | 16 |

- 由来: actions/runner-images の toolset（2404・2404-arm64・2604・2604-arm64）の `apt.cmd_packages` に `systemd-coredump` がある。systemd v255 の `sysctl.d/50-coredump.conf.in` が `core_pattern` のパイプ・`core_pipe_limit=16`・`fs.suid_dumpable=2` を設定する。
- カーネル: Linux v6.8 の `fs/coredump.c`（`__get_dumpable` の判定と `wait_for_dump_helpers`）。
- 修正前の失敗そのものは再現していない。再現にはパイプの `core_pattern` が要り、これはホスト全体の設定（`/proc/sys/kernel/core_pattern`）の変更になるため行わない。下の Linux コンテナ（OrbStack）は `core_pattern=core`・`core_pipe_limit=0` で、待ちの経路に入らない。

## 試行条件と結果

対象コミット: 0defa6ff（main）。いずれも `make repeat-test`。

| 試験 | 環境 | コマンド | 結果 |
| ---- | ---- | -------- | ---- |
| 1 | macOS 26.6.2・Apple M5（10 コア）・rustc 1.100.0 | `make repeat-test PACKAGE=fandhe-container-supervisor TEST=start_entry::tests::sup_repair5_2008_full_queue_does_not_block COUNT=300` | `passed=300 failed=0` |
| 1 | 同上 | `make repeat-test PACKAGE=fandhe-container-supervisor PARALLEL=1 FILTER=start_entry::tests:: COUNT=300` | `passed=300 failed=0`（`tests_per_run=15`） |
| 2 | Linux コンテナ（OrbStack・カーネル 7.2.12-orbstack・aarch64・非 root）・rustc 1.100.1 | `make repeat-test PACKAGE=fandhe-container-core TEST=oci_runtime::launch::tests::sec4_2004_sink_failure_does_not_change_exit COUNT=300` | `passed=300 failed=0` |
| 2 | 同上 | `make repeat-test PACKAGE=fandhe-container-core PARALLEL=1 FILTER=oci_runtime::launch::tests:: COUNT=300` | `passed=300 failed=0`（`tests_per_run=18`） |

並列モードは同じ filter の試験を libtest の既定の並列度で同時に回し、他の試験と競合する場面も含めて数える。

## 残余

- 3 OS の CI（`workflow_dispatch` の `legs=all`・`repeat-package`・`repeat-test`・`repeat-count`）での 300 回は、マージ前に別途実行する。
- SIGSYS で死ぬ他の試験の同種の待ちは #2629 で追う。
