---
paths:
  - ".github/workflows/ci.yml"
  - ".github/workflows/bench-fio-docker.yml"
  - "Makefile"
  - "benches/**"
  - "scripts/bench/**"
  - "scripts/check-bench-regression.sh"
  - "scripts/check-bench-regression-selftest.sh"
  - "scripts/run-parallel.sh"
  - "scripts/lib.sh"
  - "scripts/targets/bench-baseline.sh"
  - "scripts/targets/bench-baseline-manual.sh"
  - "scripts/targets/bench-check.sh"
  - "scripts/targets/bench-check-manual.sh"
  - "scripts/targets/bench-plugin-boundary.sh"
  - "scripts/targets/concurrent-memory-selftest.sh"
  - "scripts/targets/plugin-feature-size.sh"
  - "scripts/fio-baseline-ratio-selftest.sh"
  - "scripts/fio-randwrite-4k-selftest.sh"
  - "scripts/measure-restart-latency.sh"
  - "scripts/measure-restart-latency-selftest.sh"
  - "scripts/install-privileged-launcher.sh"
  - "scripts/install-privileged-launcher-selftest.sh"
  - "scripts/cri/crictl-smoke.sh"
  - "scripts/cri/crictl-smoke-selftest.sh"
  - "scripts/verify-supervisor-independence-selftest.sh"
  - "scripts/check-plug4-core-invariance.sh"
  - "scripts/check-plug4-core-invariance-selftest.sh"
  - "scripts/cli-parity-check-selftest.sh"
  - "scripts/cli-parity-native-reclaim-check-selftest.sh"
  - "scripts/build-guest-initrd-selftest.sh"
  - "scripts/build-microvm-test-initrd-selftest.sh"
  - "scripts/repeat-test-selftest.sh"
  - "scripts/lib-selftest.sh"
  - "scripts/run-with-deadline-selftest.sh"
  - "scripts/run-in-user-scope-selftest.sh"
  - "scripts/test-bin-watchdog-selftest.sh"
---

# CI の構成の詳細: ベンチ回帰（リポ固有。REPAIR 系ビヘイビア）

[ci-pipeline](ci-pipeline.md)「CI の構成（REPAIR-7 の 5 段階ゲート）」から移した、ベンチ回帰（`bench-regression` ジョブ・ベンチと基準値の現状）と macOS cold start 上乗せ確認。
索引は [ci-pipeline](ci-pipeline.md)、5 段階ゲートと 3 OS の原則は [ci](ci.md) にある。

## CI の構成（REPAIR-7 の 5 段階ゲート）

macOS cold start 上乗せ確認（TASK-113.4・PLUG-6・MAC-2）は `benches/tests/macos_cold_start.rs` の結合試験（`cfg(target_os = "macos")`。他 OS は skip を明示）として `platform-ci` の macos（main への push と、`legs` で macOS を選んだ `workflow_dispatch`）で実行する。`bench-regression`（ubuntu 単独）のジョブ構成は変えず、基準値比較にも接続しない（模擬制御コアの計測で、実バックエンドは TASK-115）。

`bench-regression` ジョブは次の 38 個の `make`（下記 1〜18・14a・14b・14c・14d・14e・14f・14g・14h と `make cli-parity-native-reclaim-selftest`・`make repeat-test-selftest`・`make lib-selftest`・`make guest-subid-build-selftest`（#4660）、platform-ci の x86_64 の ubuntu から移した 8 個）を実行する（自己テストはスタブ・疑似 /proc・fixture のみで照合し、実機は使わない）。1〜14・14a・14b・14c・14d・14e・14f・14g・14h の自己テスト（と `make cli-parity-native-reclaim-selftest`・`make repeat-test-selftest`・`make lib-selftest`。後ろ 2 つは待ちが大半で platform-ci の ubuntu のクリティカルパスだったため移した。macOS・Windows は platform-ci で実行。#4475）と、platform-ci の x86_64 の ubuntu（`matrix.os == 'ubuntu-latest'`）から移した 8 個（`make plug4-core-invariance-selftest`・`make cli-parity-selftest`・`make guest-kernel-build-selftest`・`make guest-initrd-build-selftest`・`make microvm-test-initrd-build-selftest`・`make run-with-deadline-selftest`・`make run-in-user-scope-selftest`・`make test-bin-watchdog-selftest`。直列で計約 96 秒が PR のクリティカルパスの `platform-ci (ubuntu-latest)` に載っていたため。macOS・Windows・arm64 の Linux の leg は platform-ci で実行し、検証範囲は変わらない。ジョブの上限は 20 分、並列ステップの上限は 15 分で、移した 8 件のうち並列グループに入れた 6 件の `platform-ci` でのステップ単位の上限〔5 分。`cli-parity-selftest` だけ 10 分〕を置き換える。先例は #4475〔AGENTS.md「推奨タイムアウト値」〕。`make guest-initrd-build-selftest`・`make microvm-test-initrd-build-selftest` の 2 件は並列グループに入れず、並列ステップの直後の直列のステップ〔上限 5 分〕で実行する。並列グループで `tail -c +N | head -c M` の照合が EPIPE で失敗したため分けた〔PR #4981 の run 46100053285〕。読み方は #4982 で直したが、直列のまま残している。自己テストの照合・期待値は変えない）は互いに独立なため（直列の 2 件を除く）、`scripts/run-parallel.sh 3` で最大 3 並列に実行する（所要時間の短縮。経過秒を照合する自己テストがあるため同時実行数は 3 に絞る。1 つでも失敗すればジョブは失敗する）。15 以降は ci.yml の並びどおりに直列で実行する。

1. `make fio-bench-selftest`（fio 4K ランダム write ベンチスクリプトの自己テスト。TASK-25.1・IO-8）
2. `make fio-baseline-ratio-selftest`（fio ベースライン比の算出の自己テスト。TASK-25.2・IO-8）
3. `make bench-check-selftest`（比較スクリプトと段階登録の絞り込み・照合の自己テスト。REPAIR-8・REPAIR-12）
4. `make bench-baseline-selftest`（baseline.json 生成スクリプト `scripts/bench/generate_baseline.sh` の自己テスト。TASK-88.1）
5. `make startup-latency-selftest`（起動レイテンシ計測スクリプトの自己テスト。TASK-46.1・CORE-10）
6. `make net-setup-timing-selftest`（ネットワーク作成/接続/削除の所要時間計測スクリプトの自己テスト。TASK-139.5・NET-4）
7. `make dns-helper-measure-selftest`（DNS ヘルパー計測スクリプトの自己テスト。TASK-141.3・NET-5）
8. `make idle-memory-selftest`（アイドル時常駐メモリ計測スクリプト `scripts/bench/idle_memory.sh` の自己テスト。疑似 /proc のみで照合し実計測はしない。TASK-45.1・CORE-7・SUP-1）
9. `make concurrent-memory-selftest`（50 コンテナ同時起動の集約メモリ計測スクリプトと、Docker 比の前後処理 `scripts/bench/concurrent_memory_vs_docker.sh` の自己テスト。TASK-50.1・TASK-50.2・#5057・CORE-9・SUP-1）
10. `make idle-memory-supervised-selftest`（監視プロセス付きのアイドル時常駐メモリ計測の自己テスト。TASK-47・CORE-7・SUP-1）
11. `make supervisor-independence-selftest`（監視プロセス独立性の実証スクリプトの自己テスト。TASK-162・SUP-5）
12. `make supervisor-pss-selftest`（監視プロセス常駐メモリ計測スクリプト `scripts/bench/supervisor_pss.sh` の自己テスト。疑似 /proc のみ。TASK-158・SUP-2）
13. `make restart-latency-selftest`（restart レイテンシ計測スクリプト `scripts/measure-restart-latency.sh` の自己テスト。スタブ（CLI・systemd-run・supervisor）のみ。TASK-160・SUP-3）
14. `make install-launcher-selftest`（特権ランチャーのインストールスクリプト `scripts/install-privileged-launcher.sh` の自己テスト。スタブ・一時ディレクトリのみで root 不要。TASK-171 追補・#1721・SUP-14）
14a. `make crictl-smoke-selftest`（crictl 疎通確認スクリプト `scripts/cri/crictl-smoke.sh` の自己テスト。スタブの crictl と一時ディレクトリの UNIX ソケットのみ。python3 が必要。実機は #442 で人間が行う。TASK-60・CRI-1）
14b. `make small-files-compare-selftest`（bind / named volume の 2 構成比較スクリプト `scripts/bench/small_files_compare.sh` の自己テスト。スタブのハーネスと fixture のみ。実測は #107、評価は #110。TASK-24.1・IO-7）
14c. `make mac-small-files-selftest`（MAC-3 小ファイル多数計測スクリプト `scripts/bench/mac_small_files.sh` の自己テスト。スタブの docker・自前 CLI と一時ディレクトリのみ。bash 3.2 以上・perl（`Time::HiRes`）が必要で、`/bin/bash` が別にあればそれでも回す。macOS では `/usr/bin/perl` の経路も回し、使えなければ失敗にする（Linux では PATH の perl と同じ実体なら飛ばす。#3354）。ubuntu の `/bin/bash` は 5.x のため、3.2 の実行は `platform-ci` の macOS のステップが担う。実測は #381・#354 で人間が行う。TASK-70 準備・#1880・MAC-3）
14d. `make net-throughput-rtt-selftest`（iperf3 スループットと 1 バイト TCP 往復の計測・Docker 比スクリプト `scripts/bench/net_throughput_rtt.sh` の自己テスト。スタブの保持入口・nsenter・iperf3・probe・docker のみ。実測は #319 で人間が行う。TASK-140 準備・#1882・NET-2・NET-3）
14e. `make fio-bind-compare-selftest`（fandhe と Docker の fio 4K ランダム write 比較スクリプト `scripts/bench/fio_bind_compare.sh` の自己テスト。スタブの docker・systemd-run・systemctl・CLI のみ。Linux のみ。実測は dispatch の `bench-fio-docker.yml`。#5056・IO-8）
14f. `make npm-ci-compare-selftest`（fandhe と Docker の npm ci 10 並列比較スクリプト `scripts/bench/npm_ci_compare.sh` の自己テスト。スタブの docker・node・npm・systemd-run・systemctl・sudo・CLI・seed（overlay の道。#5395）と偽の /proc のみ。Linux のみ。約 40 秒。実測は dispatch の `bench-fio-docker.yml`。#5332・#5383）
14g. `make docker-latest-selftest`（Docker を公式の最新の安定版へ入れ替えるスクリプト `scripts/bench/docker_latest.sh` の install の自己テスト。スタブの apt-get・apt-cache・gpg・curl・systemctl・docker と一時ディレクトリの /etc のみ。Linux のみ。#5529）
14h. `make startup-vs-docker-kiri-selftest`（Docker・Kiri・fandhe の起動から片付けまでの時間の比較スクリプト `scripts/bench/startup_vs_docker_kiri.sh`、待機中のメモリ〔PSS〕の比較スクリプト `scripts/bench/memory_vs_docker_kiri.sh`、fandhe の起動の内訳 `scripts/bench/startup_breakdown.sh`〔作った ftrace の出力で照合。#6000〕、固定した版の Kiri を入れる `scripts/bench/kiri_fixed.sh` の自己テスト。スタブの docker・curl・dpkg・systemctl・systemd-run・sudo・cc・CLI・seed と偽の /proc のみ。Linux のみ。実測は dispatch の `bench-fio-docker.yml`。#5985）
15. `make bench-check`（ベンチ実行・基準値比較。現状はプレースホルダの配線確認のみ）
16. `make bench-plugin-boundary`（plugin 境界ベンチの計測と CORE-10 比のログ出力のみ。基準値比較なし。TASK-113.3）
17. `make plugin-feature-size`（CLI の実行ファイルの既定 / plugin 除外 release ビルドとサイズ・経過秒の記録。PLUG-3・TASK-111.2・#3204。cli の `plugin` feature と supervisor の `default-features = false` で実行ファイルを計れる。サイズ差に閾値は設けない。release ビルド 2 回で warm 数十秒、cold 約 1 分）
18. `make plug4-core-invariance`（plugin の追加で core が変わらないことの判定。pull_request では base ブランチを fetch して比較する。自己テスト `make plug4-core-invariance-selftest` は `platform-ci` ジョブ（macOS・Windows・arm64 の Linux）と本ジョブの並列グループ（x86_64 の ubuntu）で実行する。core の成果物は rlib の sha256 を比べる〔理由は crate-naming.md 決定 3 の補足・#2136〕。TASK-109.4・PLUG-4）

`make bench-baseline` は登録ベンチと `benches/metrics.json`（direction・unit の SSOT）から baseline.json を再生成する道具である。ベンチ・基準値の現状は次のとおり（spec 側の判断は先取りしない）。

- 現時点で基準値比較の対象は `benches/benches/regression_placeholder.rs`（決定的な固定値の stub）と `benches/baseline.json`（`placeholder: true` の暫定値）だけで、動作確認の段階にある。計測対象がプレースホルダのため、現時点では実装の性能悪化を検出せず、性能回帰ゲートとして機能しない
- plugin 境界ベンチ（TASK-113〔#269〕・closed。`benches/benches/plugin_boundary*.rs`）は実装済みだが、baseline 未登録のため `bench-check` の比較対象外
- files/s のベンチは TASK-189（`benches/benches/small_files.rs`）で実装済みで、`metrics.json`・`BENCH_NAMES` へ登録済み（#1899。引数は `scripts/lib.sh` の `bench_args_for`、Windows では実行しない）だが、baseline 未登録のため `bench-check` の比較対象外（段階登録の絞り込み・照合は `scripts/bench/assemble_results.sh`、`BENCH_STAGED_NAMES` に名前を足すだけで使える）。起動 p95 のベンチは TASK-190（`benches/benches/startup_latency.rs`・#1900）で実装済みだが、実機前提（Linux・非 root・`systemd-run --user`）で CI では実行せず、`metrics.json` へ実機前提として登録済み（#1901）。`BENCH_NAMES`・共有 baseline.json には入れず（`lib.sh` の `BENCH_MANUAL_NAMES`）、基準値は `benches/baseline-manual.json`（未作成。実測は #230）。人が実機で採った結果を `make bench-check-manual BENCH_RESULTS=<絶対パス> [BENCH_HOST_KIND=<bare-metal|vm|wsl2>]`（結果の `host_kind` が語彙内なら省略可） で比べる（基準値は `make bench-baseline-manual` で作り、arch・ホストの種類が食い違うと 2。#2095。基準値が無い間は `skip:`。`make ci`・CI には含めない）。CI では回帰を検出できず、REPAIR-8 の「CI で 15% 超の悪化を fail」は未充足（CI の扱いは `docs/design/bench-calibration.md`「CI の扱いの決定（TASK-190）」で暫定決定・オーナー確認待ち）
- 校正記録は TASK-88.2（#229）で `docs/design/bench-calibration.md` に整備済み。実測は前提ベンチが無いため保留している
- 実測基準値の確定は TASK-88.h1（#230）・TASK-113.h1（#274）（どちらも open）

plugin 境界ベンチの Δp50（`plugin_boundary_*_delta_p50`。TASK-113.3）は `make bench-plugin-boundary` ステップで計測と CORE-10 比のログ出力のみ行い（基準値比較なし）、15% 回帰判定は `make bench-check-selftest` の fixture で検証している。常時比較は実測基準値の登録と `bench-check` への組み込み（TASK-88.h1・TASK-113.h1）後に有効になる。
