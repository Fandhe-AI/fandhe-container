---
paths:
  - ".github/workflows/ci.yml"
  - "Makefile"
  - "deny.toml"
  - "scripts/check-crash-summary.sh"
  - "scripts/check-crash-summary-selftest.sh"
  - "scripts/check-standalone-clippy.sh"
  - "scripts/check-standalone-clippy-selftest.sh"
  - "scripts/targets/check-standalone-clippy.sh"
  - "scripts/check-plug4-core-invariance-selftest.sh"
  - "scripts/cli-parity-check-selftest.sh"
  - "scripts/cli-parity-native-reclaim-check.sh"
  - "scripts/cli-parity-native-reclaim-check-selftest.sh"
  - "scripts/build-guest-initrd-selftest.sh"
  - "scripts/build-microvm-test-initrd-selftest.sh"
  - "scripts/probe-dev-fd-perm-selftest.sh"
  - "scripts/check-commit-msg-line-length-selftest.sh"
  - "scripts/check-plugin-launch-target-construction.sh"
  - "scripts/check-plugin-launch-target-construction-selftest.sh"
  - "scripts/targets/check-launch-target.sh"
  - "scripts/check-lock-sites.sh"
  - "scripts/check-lock-sites-selftest.sh"
  - "scripts/cri/docker-hub-ratelimit-probe-selftest.sh"
  - "scripts/bench/mac_small_files_selftest.sh"
  - "scripts/lib.sh"
  - "scripts/lib-selftest.sh"
  - "scripts/targets/poc-venus-jig-check.sh"
  - "scripts/targets/deny-poc-venus-jig.sh"
  - "scripts/targets/deny.sh"
---

# CI の構成の詳細: platform-ci のステップとジョブ上限（リポ固有。REPAIR 系ビヘイビア）

[ci-pipeline](ci-pipeline.md)「CI の構成（REPAIR-7 の 5 段階ゲート）」から移した、`platform-ci` ジョブのステップ（crash_safety の集計・試験用 feature 無効の単独 clippy・スクリプトの自己テスト・`cli-parity-native-reclaim-check`・venus 試験治具・rustdoc）と、ジョブ上限・ubuntu ランナーのディスク枯渇の対策。
索引は [ci-pipeline](ci-pipeline.md)、5 段階ゲートと 3 OS の原則は [ci](ci.md) にある。

## CI の構成（REPAIR-7 の 5 段階ゲート）

crash_safety（IO-3）の有効 / 無効の試行数・損失件数は、「結合試験の実行」ステップだけが環境変数 `FANDHE_CONTAINER_CRASH_SUMMARY_DIR`（`runner.temp` 配下）を受け取り、直後の「crash_safety 件数の集計」ステップが `make crash-summary-check` で検証して `GITHUB_STEP_SUMMARY` に表を出す（#1833。新ジョブなし・check-run 件数不変）。ジョブ全体の env には置かない（macOS・Windows の `--all-features` ステップが同じディレクトリへ書いて排他作成が衝突するため）。

試験用 feature 無効の `-p` 単独 lib/bin ビルドの clippy（`make check-standalone-clippy`。#2640・REPAIR-7・REPAIR-12。経緯は #2550）: ワークスペース単位の clippy は feature 統一で `escape-probe`・`exec-test-support` 等が有効になり、無効の単独ビルドでだけ出る `dead_code`・`unused_imports`・cfg 漏れを見逃す。そこで全メンバーを `cargo metadata` で列挙（表で固定しない）し、`cargo clippy -p <名前> --lib --bins -- -D warnings`（dev-dependency を含めない最小構成）を 1 件ずつ回す。1 件失敗しても最後まで回し、失敗名を列挙して非 0 で終わる（0 件・metadata の失敗も fail-closed）。新しいジョブ・check-run は増やさず、`cross-target-check` の x86_64 Linux（ホスト。`--target` なし）のステップと `aarch64-apple-darwin`・`x86_64-pc-windows-msvc` のステップ（`CLIPPY_TARGET=<target>`。既定 feature の clippy の直後）、main への push と `workflow_dispatch` の `platform-ci` の arm64 の Linux の leg のステップ（既定 feature の clippy の直後）で実行する（x86_64 Linux の分は PR のクリティカルパスの `platform-ci (ubuntu-latest)` から `cross-target-check` へ移した。同じ x86_64 の ubuntu ランナーで同じ make ターゲットを実行する型検査で、検査の範囲は変わらない）。macOS・Windows のネイティブでは回さない（型検査段の結果で `--target` と同じため、PR では cross-target-check が担う）。実測（ローカル warm・10 コア）は host 約 15〜26 秒・各 target 約 21〜26 秒。範囲外: dev-dependency が一部だけ入る中間構成、テスト側の `cfg(not(feature))` 分岐、`aarch64-unknown-linux-gnu` の単独構成。自己テストは `make check-standalone-clippy-selftest`（スタブの cargo。`platform-ci` の自己テスト群で 3 OS）。

ステージ 3（タイムアウト保護された結合試験）は `platform-ci` ジョブ（PR は ubuntu のみ・main への push は 3 OS の matrix・`workflow_dispatch` は入力 `legs` で選んだ OS。実行ステップ 10 分・ジョブ全体 60 分〔ubuntu は 35 分〕の timeout-minutes）が担う（TASK-86.2・#36。旧 `integration-test` ジョブ）。

`platform-ci` のジョブ上限は ubuntu だけ 35 分、macOS・Windows は 60 分とする（#3505）。ubuntu でランナー VM ごと止まる間欠事象があり、止まるとステップの `timeout-minutes` が効かずジョブ上限まで動き続けて PR の CI を 1 時間詰まらせるため。35 分は、部分に分ける前の成功したジョブが 20〜26 分だった 2026-10-30 の実測（直近 110 件）で決めた（2026-12-30 の実測では、分けた部分が 5〜18 分、分けない 1 本が 29〜35 分。分けない 1 本に余裕が無いため、`workflow_dispatch` の `legs=all` も分ける。今の値は [ci-3os-matrix](ci-3os-matrix.md)「x86_64 の ubuntu の leg の分割」。#6109）。`workflow_dispatch` で繰り返し（`repeat-test`・`repeat-test-bin`・`repeat-user-scope`）かハングプローブ（`hang-probe`・`reclaim-hang-probe`・`scope-hang-probe`）を指定したときは ubuntu も 60 分を保つ（プローブは止まり方の観測が従来の上限を前提にするため）。ただし `repeat-user-scope` の dispatch の ubuntu と、それに `repeat-os=ubuntu-24.04-arm` を併せた dispatch の arm64 の leg（#5643。[ci-3os-matrix](ci-3os-matrix.md)「arm64 の Linux の leg」）だけは 100 分とする（#3528・#6109・REPAIR-5・REPAIR-7）。委譲スコープの繰り返しのステップ（55 分）はジョブ開始から約 25〜31 分後（2026-12-30 の分けない 1 本 4 件の 1519〜1857 秒）に始まり、60 分では 55 分の上限より先にジョブが取り消されて `reason=timeout` や集計行が残らなかったため。守る関係は「ステップ上限 55 分 <= ジョブ上限 100 分 - 開始の最大経過 約 31 分 - 後続と余裕 約 10 分」で、占有の代償は明示した手動 dispatch の ubuntu に閉じる。arm64 の leg の守る関係と代償は [ci-3os-matrix](ci-3os-matrix.md)「arm64 の Linux の leg」にある。判定は job の `timeout-minutes` の式で `matrix.os` と `inputs` を見る（job の式では `runner` を使えない。`inputs` は dispatch 以外で null のため `github.event_name` で先に絞る）。check-run 名・ジョブ数は変わらない。代償: ubuntu の `container_grpc` のステップがハングすると、上限 35 分のジョブは補助の期限（1860 秒）より先に取り消され、`deadline_exceeded` の行は残らない。試験の watchdog（各 900 秒）は、分けた部分（PR・push・`legs=all`）では約 7〜9 分に始まるため計算では先に効く。分けない 1 本では約 29〜35 分に始まるため、watchdog よりも先に取り消され、`WATCHDOG EXPIRED` の行も残らない（2026-12-30 の実測。#6109。[ci-user-scope-deadline](ci-user-scope-deadline.md) の「試験の watchdog、補助、ステップ、ジョブの順」は、このステップでは上限 35 分の ubuntu で成り立たない）。

ubuntu ランナーのディスク枯渇（#3868・REPAIR-7）: main の run 41743066226 の `rust-ci (ubuntu-latest) / cargo test` で試験バイナリのリンク中に `No space left on device`（`ld` の Bus error、`Free space left: 0 MB`）が出て落ちた。PR #3847 の `platform-ci (ubuntu-latest)` の初回でも同じ。成功した run 41753866068 と失敗 run は同じ `ubuntu-26.04`・キャッシュ約 578 MB で、空きがぎりぎりのため転び方が揺れる。依存は #1773 で `line-tables-only` だったが、ワークスペースメンバーは full debuginfo のままで、約 400 本の試験バイナリが core・cli・supervisor の debuginfo を重複して抱えていた。reusable の `rust-ci` にはステップも env も差し込めないため、両ジョブに効くリポジトリ側の手はルート `Cargo.toml` のプロファイルだけ。

- 採用: `[profile.dev] debug = "line-tables-only"`（test は dev を継承）。実測（ローカル、`cargo test -p fandhe-container-core -p fandhe-container-supervisor -p fandhe-container-net --all-features --no-run`、全体ではなく 3 crate）: `target/debug` が 8.6 GB から 3.6 GB（約 58% 減）。バックトレースの file:line は `debuginfo=1`（line-tables-only 相当）で残る（`panicked at` と各フレームの `at file:line` を確認。`debuginfo=0` はフレームの行が消えるため採らない）。メンバーの変数をデバッガで見たいときは `CARGO_PROFILE_DEV_DEBUG=full` で上書きする
- 不採用: `[profile.test]` だけ下げる案（dev と test で成果物が 2 組になりうる）、`debug = 0`（行番号が消える）、`platform-ci` で事前導入物を消す案（`rust-ci` に効かず sudo も要る）、`split-debuginfo`（std のバックトレースと他 target での受理の確認が要る）。再評価条件: 本変更後も `df` の空きが数 GB 未満、または再びディスク枯渇で落ちたとき
- 監視: `platform-ci` の `cargo test` の直後に `df -h /` と `du` を出す診断ステップ（失敗にしない、ubuntu のみ、check-run 件数は不変）を足した。`rust-ci` 側は採れない。導入後の CI の `df`・`du` の値は PR 本文に記録する
- キャッシュ: `rust-ci` の key は `Cargo.toml` を含まない。依存は `package."*"` で既に同設定のため成果物は変わらない見込みだが、PR の `cargo test` ログで外部依存の `Compiling` が大量に出ていたら、マージ後に main の `fandhe-container-Linux-{clippy,test}-v4-*` を `gh cache delete` で消す（キャッシュ方針は github-actions-cache.md）

`platform-ci` ジョブは結合試験に続けて、スクリプトの自己テストを実行する（main への push と、`legs` で選んだ `workflow_dispatch` では 3 OS。Windows は Git Bash。下の `make plug4-core-invariance-selftest`・`make cli-parity-selftest`・`make guest-kernel-build-selftest`・`make guest-initrd-build-selftest`・`make microvm-test-initrd-build-selftest` の x86_64 の ubuntu 分は `bench-regression` で実行し（initrd の 2 件は直列のステップ、ほかは並列グループ）、`platform-ci` では macOS・Windows・arm64 の Linux の leg で実行する。PR のクリティカルパスの短縮で、検証範囲は変わらない）: `make plug4-core-invariance-selftest`（PLUG-4 判定スクリプト。TASK-109.4）・`make cli-parity-selftest`（CLI 3 OS 比較。TASK-125.1・CLI-1）・`make vz-virtio-gpu-guest-check-selftest`（virtio-gpu ゲスト側確認スクリプト。合成 fixture のみ。TASK-172.6・GPU-6）・`make guest-kernel-build-selftest`（ゲストカーネルのビルドスクリプト。スタブのみで取得も実ビルドもしない。#1874・MAC-1。3 OS）・`make guest-subid-build-selftest`（ゲスト initrd 用の shadow の newuidmap・newgidmap のビルドスクリプト。スタブのみ。#4660・SEC-5。3 OS。x86_64 の ubuntu 分は `bench-regression` の並列グループ）・`make guest-initrd-build-selftest`（ゲスト initrd の梱包スクリプト。疑似 ELF とスタブ cargo のみで実ビルドしない。#1878・MAC-1。3 OS）・`make microvm-test-initrd-build-selftest`（microVM 実カーネル試験用の最小 initrd 生成スクリプト。一時ディレクトリとスタブ gzip のみ。Windows は拒否の契約だけを照合。#3770・MVM-1・REPAIR-12。3 OS）・`make dev-fd-perm-probe-selftest`（`/dev/fd/N` 経由の権限検査の観測スクリプト。一時ファイルのみ。macOS では観測値を assert せず形式だけ照合。#2088・MAC-1・REPAIR-12。3 OS）・`make commit-msg-line-length-selftest`（commit-msg フックの本文行長検査。Issue #1295・REPAIR-12）・`make crash-summary-check-selftest`（crash_safety 件数サマリー検証。#1833・IO-3・REPAIR-12）・`make check-launch-target-selftest`（plugin 起動対象の構築箇所の判定。#1857・PLUG-11・REPAIR-12）・`make check-lock-sites-selftest`（ロックの取得箇所の照合。#6126・NET-1・REPAIR-5・REPAIR-12）・`make check-standalone-clippy-selftest`（試験用 feature 無効の単独 clippy の判定。スタブの cargo と jq のみ。#2640・REPAIR-12）・`make docker-hub-ratelimit-probe-selftest`（Docker Hub 匿名 pull 残量プローブ。最低残量の境界も照合。スタブの curl のみ。#2818・CRI-3）・`make mac-small-files-selftest`（macOS のみ。`/bin/bash` 3.2 と、PATH の perl とは別に macOS 標準の `/usr/bin/perl`（wrapper で経路を証跡つきで照合。Darwin で使えなければ失敗。#3354）も回す。#3104・MAC-3・REPAIR-12。ubuntu は `bench-regression` で実行済み。Windows は対象外で、macOS の Docker Desktop 向けの計測のため）・`make lib-selftest`（`scripts/lib.sh` の workspace 判定と `run_limited`〔期限つき実行。3 スクリプトの共通化。#2092・REPAIR-1・REPAIR-5〕の回帰テスト。PR #1756。macOS では `/bin/bash` 3.2 でも回す）。本判定 `make check-launch-target`（構築口 `PluginLaunchTarget::from_verified_file` を呼ぶのが core の変換と許可した試験コードだけか。#1857・PLUG-11）と `make check-lock-sites`（ロックの取得箇所が許可リストと一致するか。#6126・NET-1・REPAIR-5）も `platform-ci` のステップとして実行する（`test-core-no-plugin` と同じ扱い）。あわせて `make cli-parity-native-reclaim-check`（タイムアウト回収のネイティブ exe 実測。#1548）と `make cli-parity-native-reclaim-selftest`（その全体期限の自己テスト。#1688・REPAIR-5・REPAIR-12）も実行する（後者の ubuntu 分は約 90 秒の待ちでクリティカルパスだったため `bench-regression` の並列グループへ移した。macOS・Windows は main の `platform-ci` で実行する）。いずれもステップごとに timeout-minutes 5 を付け（`make cli-parity-selftest` だけは Windows の Git Bash の実測が最悪 5 分 8 秒だったため 10 分とし（#3378・#3399 の後の main の Windows は 149〜152 秒で上限比 25%・件数 92。Phase B〔監視の刻みを 1 秒へ〕は未決定で、3 OS の dispatch 実測は #3502 で採り #3299・#3481 に記録した。変更前の Windows は 110〜152 秒の 2 群に分かれる。採否は #3481 で決める）、直後のステップで所要時間と上限比を Step Summary に出す。#3238・CLI-1・REPAIR-5）、新しいジョブ・check-run 名は増やさない。

`cli-parity-native-reclaim-check` はスクリプト自身が wall clock の全体期限（既定 150 秒。`CLI_PARITY_RECLAIM_DEADLINE_SECS`）を持ち、超えたら子孫を回収して `deadline_exceeded` の行つきで失敗する（Windows でステップの timeout-minutes が効かずジョブ上限まで止まらなかったため。#1688）。ハング注入は `CLI_PARITY_RECLAIM_TEST_HANG`、止まり方の実証は `workflow_dispatch` の `reclaim-hang-probe` 入力（none / step-timeout / script-deadline。PR ブランチへ `--ref` で dispatch すると `legs` で選んだ OS で回り、concurrency group が PR の CI と衝突しない）で行う。PR の CI は ubuntu のみのため、Windows での確認は `workflow_dispatch`（`-f legs=ubuntu+windows` か `all`）で行う。

ルート workspace 外の PoC パッケージ `poc/venus-decoder/jig`（venus 試験治具。`crates/plugin-macos` へ path 依存。TASK-172.4・GPU-6）は `cargo build` / `cargo test --workspace` の対象に入らないため、`platform-ci` ジョブ（PR は ubuntu・main は 3 OS）の既定 feature 側ステップの末尾で `make poc-venus-jig-check`（fmt-check・clippy・test。clippy / test は `--locked` で治具の `Cargo.lock` を固定。timeout-minutes 15）を実行し、plugin-macos 側の変更による治具の破損を検出する。PR では macOS 向けの破損を `cross-target-check` の `aarch64-apple-darwin` 型検査（治具の `cargo check` / `cargo clippy --locked`）で検出する。実機前提テストは `#[ignore]` で分離済みで CI では走らない。治具の `Cargo.lock` は rust-ci の `cargo deny`（ルート workspace のみ）の対象外のため、同ジョブの ubuntu で `make deny-poc-venus-jig`（ルートの `deny.toml` を共有し 4 種を `--locked` で検査。timeout-minutes 20）を実行する（ステージ 5）。ローカルの `make deny`（`make ci`）も治具の検査を含む。

rustdoc の警告（壊れた intra-doc リンク・private 項目へのリンク等。REPAIR-3）は `platform-ci` ジョブ（PR は ubuntu・main は 3 OS）の `make doc` ステップ（`RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`。既定 feature。timeout-minutes 10）で fail させる（#1300）。新ジョブにせず既存ジョブのステップとしたのは check-run 件数を変えないため。main で 3 OS で実行するのは、`cfg(target_os)` 限定の項目へのリンクが OS ごとに解決結果を変えるため（PR では ubuntu のみのため、macOS / Windows でだけ壊れるリンクは `cross-target-check` の `aarch64-apple-darwin`・`x86_64-pc-windows-msvc` 向けの `cargo doc` で、`cfg(target_arch)` 限定の項目〔x86_64 専用など〕へのリンクが aarch64 Linux でだけ壊れる場合は `aarch64-unknown-linux-gnu` 向けの `cargo doc` で検出する。#3956）。doc コメントでは他 OS・他アーキテクチャで存在しない項目・private 項目へリンクせず、コード表記（バッククォートのみ）にする。
