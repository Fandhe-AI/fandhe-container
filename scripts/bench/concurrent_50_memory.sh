#!/usr/bin/env bash
# 50 コンテナ同時起動時の集約メモリ計測スクリプト（own 側 TASK-50.1・Docker 側と統合レポート TASK-50.2・CORE-9・SUP-1）。
#
# 役割: N（既定 50）個のコンテナを完全に同時に起動し、全コンテナが起動し終えた状態の PSS 合計
# （主指標）と RSS 合計（参考）を /proc から集計して、試行ごとの中央値を出力する。CORE-9（50 コンテナ
# 同時起動時の集約メモリ。PSS 合計が主指標）と SUP-1（監視プロセス込みの集約メモリが Docker の 80%
# 以下）は同一の測定で、本スクリプトはその計測ハーネスである。`--mode own`（TASK-50.1）が own 側、
# `--mode docker`（TASK-50.2）が Docker 側を同じ手法で測り、`--mode report`（TASK-50.2）が両者の結果を
# 1 つのレポートへまとめる。実機での実測と合否判定（SUP-1 の 80% 以下）は人間担当の TASK-50.h1（#219）で行い、
# 本スクリプトは合否を出さない。
# 呼び出し元は Makefile の `concurrent-memory`・`concurrent-memory-docker`・`concurrent-memory-report`
# ターゲット。アイドル時メモリ（idle_memory.sh。TASK-45.1）
# と起動時間（startup_latency.sh。TASK-46.1）の計測スクリプトと同じ流儀（fail-closed・終了コード・
# 出力スキーマ）に揃えてある。
#
# PoC-17（supervisor-model）の教訓: 当初の実測値は起動競合（pivot_root・cgroup 参加の ENOENT）で
# 試行ごとに最大 20 個が未起動のまま合算され、無効だった。そのため本スクリプトは次を中核要件とする。
#   - 起動完了数が N 未満なら失敗として報告する（非ゼロ終了。結果は標準出力にも --output にも公開しない）
#   - PSS が 0 のコンテナ・読めない値・数値でない値を黙って合算しない
#   - 起動をずらさない（PoC-17 でも、ずらしは起動競合を隠す回避策として撤去された。競合そのものを
#     計測条件に含め、起動失敗として顕在化させる）
#
# 使い方:
#   concurrent_50_memory.sh --bin-dir <絶対パス> --bundle <dir> --target <名前> --run-as <ログイン名>
#       [--systemd-run <絶対パス（既定 /usr/bin/systemd-run）>] [--setpriv <絶対パス（既定 /usr/bin/setpriv）>]
#       [--mode own] [--count N] [--trials N] [--min-procs N] [--settle SECS] [--idle-window SECS] [--timeout SECS]
#       [--id-prefix STR] [--format json|text] [--output FILE] [--failure-log FILE] [--help]
#   concurrent_50_memory.sh --mode docker --docker <docker CLI の絶対パス> --target <名前>
#       [--image REF] [--count N] [--trials N] [--min-procs N] [--settle SECS] [--idle-window SECS] [--timeout SECS]
#       [--id-prefix STR] [--format json|text] [--output FILE]
#   concurrent_50_memory.sh --mode report --own-result <file> --docker-result <file> [--output FILE]
#
# 「同一手法」の定義（own・docker 共通。違うのは集計対象のプロセス集合だけで、出力の method で区別する）:
#   指標 = /proc/<pid>/smaps_rollup の Pss 合計（主）と status の VmRSS 合計（参考）。N 個（既定 50）をずらさず
#   同時に起動し、N/N 起動を必須とし（未達・PSS 0・読めない値・数値でない値は失敗で結果を公開しない）、試行ごとの
#   集約値の中央値（偶数試行は中央 2 値の平均を小数 1 桁）を出す。JSON スキーマも共通（加算フィールドのみ異なる）。
#   method: own = "launcher-tree"（launcher を根とする子孫全体）、
#           docker = "docker-daemons-and-shim-trees"（PoC-17 の measure_docker と同じ集合。comm が dockerd・
#           containerd のプロセス＋コンテナごとの containerd-shim を根とする子孫ツリー）。
#
# docker モードの契約（差し替え点は dk_* 関数群に隔離している）:
#   - 起動: `docker run -d --pull never --cidfile <tmp>/<id>.cid --label fandhe.concurrent-memory.run=<実行ごとの
#     トークン> <image> sleep <秒>` を N 個、バックグラウンドで同時に起動する（配列で直接 exec。eval・sh -c 不使用。
#     --privileged・マウント・ポート公開は付けない）。イメージは事前に手動で pull しておく（暗黙の取得をしない）。
#   - 所有の証明: cidfile の 64 桁小文字 16 進 ID だけを、本スクリプトが起動したコンテナの証明として扱う。破壊的操作
#     （docker rm -f）はこの ID だけに行い、ラベルが一致しても cidfile で証明できないコンテナには触れず、残存として
#     報告して終了コード 4 にする。
#   - 起動完了: 全 ID が State.Status=running・State.Pid が正で、ローカルの /proc に存在すること（リモートの
#     デーモンは拒否）。--settle 後に再確認し、集計後にも全件 running のままであることを再確認する。
#   - 計測前の拒否（結果は公開しない）: イメージ未取得（image-not-present）・他のコンテナが稼働中
#     （foreign-containers-running。他コンテナの shim とデーモン負荷が合算値を歪めるため）・ローカルに dockerd が
#     見つからない（docker-daemon-not-local）。
#   - docker の全呼び出しを timeout で包む（REPAIR-5）。計測は権限付きシェルから実行する前提で、スクリプト内で sudo は呼ばない。
#   - 停止: 試行ごとに cidfile で証明した ID を docker rm -f し、ラベルでの一覧が空になることを確認する。
#
# report モード: own・docker の結果ファイルを非信頼 JSON として検証し（symlink・1 MiB 超・スキーマ・mode と method の
#   固定値・N/N 起動・中央値の再計算。count が own と docker で一致しなければ拒否）、1 つのレポート
#   （benchmark = concurrent_memory_report）へまとめる。SUP-1 の合否は出さない（#219 で人間が判定）。jq が必要。
#
# 起動契約（crates/supervisor/src/start_contract.rs・start_entry.rs。#1717・#1819。差し替え点は ln_prepare / ln_spawn /
# ln_ready / ln_stop / ln_collect_pids に隔離している。以下の「launcher」は supervisor の bin のこと）:
#   - 準備: コンテナごとに bundle の複製を作り（supervisor は start 中 bundle へ flock を取り、同じ bundle への同時 start は
#     失敗する。複製は cp -a --reflink=auto で inode を共有しない
#     複製にする（製品の rootfs 検査 check_no_external_hardlinks は rootfs 外にもリンクを持つ inode を起動前に拒否するため
#     cp -al は使えない）。複製どうしの page cache は共有されないため、Docker の lower 共有より PSS が大きく出うる比較条件
#     として結果の解釈に含める。複製が失敗したら終了コード 2。複製の前に config.json の root.path を検証し、絶対パス・bundle 外へ出る相対パス・
#     外を指す symlink は 2 で拒否する〔cp -a は root.path を書き換えず、全コンテナが元の同じ rootfs を共有するため。
#     書き換えはしない〕。--bundle は計測専用の使い捨てを使うこと）、
#     `<bin-dir>/fandhe-container --root <状態ルート> create --bundle <複製> <id>` を期限付き（--timeout）で済ませる
#     （mkdir・cp・create は対象の利用者へ降格して実行する。下の「権限（案 A）」）。
#   - 起動: `<systemd-run> --user --scope --quiet --collect --unit=fc-bench-<token>-<試行>-<番号> -p Delegate=yes -- <bin-dir>/fandhe-container-supervisor start --root <状態ルート> <id>`
#     を降格した状態（下の「権限（案 A）」）で、本スクリプトの直接の子としてバックグラウンドで起動する（--scope は同じプロセスのまま exec する。supervisor は
#     親 cgroup に自分だけがいることを要求するため、supervisor ごとに新しいスコープへ入れる）。supervisor は「コンテナ 1 つを
#     監視するプロセス」としてフォアグラウンドに留まる（デーモン化・二重 fork で親子関係を切らない。SUP-1 のコンテナごとの
#     監視プロセスと一致する）。CLI の start を経由しない理由: CLI の start は supervisor を別プロセスグループで起動し、
#     標準エラーを捨て、子として wait しないため、「launcher の子孫を数える」前提と後始末が成立しない。
#   - 起動完了の通知: supervisor は標準出力（FIFO でなければ拒否する）へ `FCSUP1 OK <pid>`（pid はコンテナ側 init の
#     ホスト上 pid）か `FCSUP1 ERR <CODE> <exit> <msg>` の 1 行を出す。本スクリプトは FCSUP1 OK の行を起動完了の明示的な
#     ready 状態として扱い、プロセス数（--min-procs）だけでは完了と判定しない（起動途中の一時的な子プロセスで N/N 起動と
#     誤判定しない）。ready 行は起動完了待ち・計測直前（measure_container）・全コンテナ集計後の再確認で確認する。
#   - ログ: launcher とその子孫（コンテナ内の処理）へはリソース制限（ulimit -f 等）を掛けない（計測条件を
#     変えないため）。ログの上限は収集側（本スクリプト）で設ける: launcher の標準出力・標準エラーは
#     コンテナごとの FIFO へ流し、本スクリプトの直接の子である収集プロセスが先頭 LOG_MAX_KIB KiB だけを
#     ログファイルへ書き、それ以降は読み捨てる（launcher は書き込みを拒否されず、SIGPIPE・SIGXFSZ も
#     受けない）。試行ごとのログは次の試行の前に削除するので、ディスク消費は試行回数によらず
#     「起動数 × LOG_MAX_KIB KiB」を超えない（REPAIR-5）。`FCSUP1 OK` 行は先頭
#     LOG_MAX_KIB KiB 以内に出すこと（それより後の `FCSUP1 OK` は記録されず、起動未完了として失敗になる）。
#     収集プロセスは launcher の子孫ではないので PSS・RSS の集計には入らない（参考値の
#     mem_available_delta_kb には、コンテナごとに 2 プロセス程度の分が含まれる）。
#   - 停止: まず降格した CLI の stop（SIGTERM から始まる）を送り、受理された supervisor が猶予内に終わるのを待つ。stop の
#     失敗・期限切れ（ハング）・猶予内に終わらない場合だけ、直接の子へ SIGTERM、期限内に終了しなければ SIGKILL を送り、
#     記録済みの子孫（record_tree）へ起動時刻を照合して SIGKILL する（stop は 10 秒以下の期限で打ち切るので、猶予後の SIGKILL の前に切れうるため残す）。
#     stop で自分から終わったスロットは、回収を確かめた後に委譲スコープの中で CLI の delete を呼ぶ（失敗は後始末の失敗に
#     しない。状態ルート・bundle の複製は従来どおり降格した rm -rf が消す）。後始末は試行の結果を記録した後で、計測区間は
#     変えない（SUP-9・OCI-6・REPAIR-5）。シグナルは、起動直後に記録した起動時刻（/proc/<pid>/stat の 22 番目）と親 pid が
#     一致する場合にだけ送る（launcher の終了後に pid が再利用されても無関係なプロセスへ送らない）。
#     launcher が先に死んで子孫が再親化（孤児化）しても回収できるよう、起動時に環境変数
#     FANDHE_BENCH_OWNER=<実行ごとの乱数トークン> を launcher へ渡し、後始末では /proc/*/environ の
#     トークン一致で所有プロセスを列挙して SIGKILL・残存確認する（子孫は環境を継承する。cgroup の作成には
#     特権が要るためトークン方式にしている）。
#   - 集計対象: launcher の pid を根とする子孫プロセスの全体（/proc/<pid>/task/<tid>/children を
#     幅優先でたどる。読めない環境では status の PPid 走査）。supervisor はコンテナ用 cgroup に入らない
#     （crates/core/src/cgroups.rs の fc-runtime リーフ）ため、cgroup.procs の列挙では監視プロセス込みに
#     ならない。
#   - 所有の証明: supervisor は dumpable=0 で /proc/<pid>/environ を読めず、コンテナ側プロセスは環境変数を継承しない
#     （OCI の process.env から作られる）。そのため FANDHE_BENCH_OWNER のトークンだけでは追跡できない。計測中に PPid 連鎖で
#     観測した子孫の「pid:起動時刻」を記録し（record_tree）、その同一性で集計の対象と後始末の回収を決める。記録できない
#     プロセスが木にあれば untracked-process で失敗にする（fail-closed）。トークンは補助の追跡として残す。
#   - 現状（REPAIR-3）: 製品バイナリ（CLI・supervisor の bin）は提供済みだが、own の実測値は未取得（#219）。
#     受け入れは自己テスト（スタブ・疑似 /proc）で照合しており、実機（root）での実行・検証は人間担当（#485・#219）。
#
# 権限（案 A。#2090 のオーナー決定・#2099・SUP-2・CORE-9・SUP-14）:
#   - supervisor は起動時に dumpable=0 にする（SUP-14）ため、同じ利用者の非 root からは smaps_rollup（PSS）を読めず、
#     一方 rootful 起動を拒否する（SEC-5）。両立のため own モードは root で実行し、root で行うのは計測
#     （/proc・cgroupfs の読み取りとシグナル送信、root 所有の作業ディレクトリの操作）だけにする。bundle の複製・create・
#     systemd-run・supervisor の起動と、対象の利用者の領域（状態ルート・bundle の複製）への書き込み・削除は、
#     `--run-as <ログイン名>` の利用者へ降格して実行する（`setpriv --reuid --regid --init-groups`。製品の dumpable=0 と
#     SEC-5 は変えない）。root の環境変数は持ち込まず `env -i` の許可リスト（HOME・USER・LOGNAME・PATH=/usr/bin:/bin・
#     XDG_RUNTIME_DIR=/run/user/<uid>・DBUS_SESSION_BUS_ADDRESS・起動時のみ FANDHE_BENCH_OWNER）だけを渡し、fd 3 以上は
#     exec の前に閉じる。capability は inheritable・ambient を空にする。--no-new-privs は付けない（rootless の
#     user namespace の設定が setuid の newuidmap / newgidmap を使うため。計測条件を変えない）。
#   - 起動前に、降格した `id -u` / `id -g` / `id -G` が passwd の値と一致すること（不一致は終了コード 3）と、対象の利用者の
#     user マネージャの bus（/run/user/<uid>/bus）が利用者所有のソケットであること（無ければ 3）を確かめる。起動後は各
#     supervisor の /proc/<pid>/status の Uid・Gid（4 値すべて）・Groups と、cgroup が対象の利用者の user@<uid>.service 配下の
#     本スクリプトのスコープ（fc-bench-...scope。supervisor が退避リーフ fc-runtime へ移った場合を含む）であることを確かめ、
#     違えば reason=demotion-mismatch / scope-mismatch（終了コード 1。結果は公開しない）。
#   - 作業ディレクトリは 2 つ: root 所有 0700 の一時ディレクトリ（ログ・FIFO。root の収集プロセスが利用者の差し替えられる
#     パスを開かないため）と、利用者所有の一時ディレクトリ（状態ルート・bundle の複製。降格した mktemp が作る）。root は
#     利用者の領域に書かず、削除も降格した rm で行う（利用者が管理する木を root が再帰削除しない）。後始末では、利用者の
#     領域に root 所有のファイルが無いこと、スコープが残っていないこと、利用者の領域が消えたことを確かめる。回収できない
#     ものは識別子つきで報告して終了コード 4。
#   - --bundle のテンプレートは対象の利用者が読めること。--output は root 所有のディレクトリに置くこと。
#   - 非 root での実行は終了コード 3、--run-as が uid 0 に解決されたら終了コード 2（fail-closed）。
#   - 自己テスト専用の差し替え口（すべて FANDHE_CONCURRENT_MEMORY_SELFTEST=1 のときだけ有効）:
#     ..._SELFTEST_EUID（実効 uid の注入）・..._SELFTEST_RUNTIME_DIR（/run/user/<uid> の代わり）・
#     ..._SELFTEST_CGROUP_FS（/sys/fs/cgroup の代わり）・..._SELFTEST_SCOPE_CHECK=off（実 /proc 上のスタブには systemd の
#     スコープが無いため cgroup の照合だけ省略）・..._SELFTEST_ROOT_UID（root 所有ファイル検査の uid）。スタブの setpriv は
#     root 所有でないため、所有者検査もこのときだけ緩める。名前が STUB_ で始まる変数と FAKE_PROC は降格後も通す。
#
# 計測手順（1 試行）: N 個を同時起動 → 起動完了待ち（期限 --timeout。launcher が生存し、`FCSUP1 OK` 行を
#   出力済みで、ツリーのプロセス数が --min-procs 以上）→ --settle 秒待機して再確認 → 全ツリーの Pss（smaps_rollup）・
#   VmRSS（status）を合算 → --idle-window 秒（既定 0 = 測らない）の CPU 使用量 → 全コンテナの起動条件を再確認（集計中に終了したコンテナがあれば失敗）→
#   全 launcher を停止・回収。--trials 回繰り返し、試行ごとの集約 PSS の
#   中央値（偶数試行は中央 2 値の平均を小数 1 桁）を出力する。1 試行でも無効なら全体を失敗にする。
#
# 終了コード:
#   0 = 全試行で N/N 起動し計測成功
#   1 = （docker モードでは計測前の拒否・docker 呼び出しの失敗も含む）起動数不足・PSS 0 混入・メモリ値を読めない／数値でない・起動完了待ちの期限切れ・トークンを
#       継承しない（後始末で回収できない）プロセスの混入・集計中のコンテナ終了・子プロセス一覧を
#       読めない（結果は公開しない）
#   2 = 引数・入力エラー（--proc-root は FANDHE_CONCURRENT_MEMORY_SELFTEST=1 なしでは拒否。own では --run-as の欠如・
#       不正な名前・uid 0）、出力先エラー、
#       未対応の --mode、report モードの入力（結果ファイル）の検証失敗
#   3 = 前提欠如（非 Linux・smaps_rollup 非対応・bash 5 未満・docker モードの timeout 欠如・report の jq 欠如・
#       own モードの非 root 実行・降格の不一致〔demotion-mismatch〕・対象の利用者の user マネージャの bus が無い等。
#       0 を返して合格に見せない）
#   4 = 後始末失敗（起動したプロセス・コンテナ・スコープ・利用者の作業ディレクトリが残存、または利用者の領域に root 所有の
#       ファイルが残存。他の失敗より優先して返す。docker モードでは
#       docker rm -f の後にラベル一致のコンテナが残る場合と、docker run クライアント（timeout・docker CLI）の
#       終了を確認できない場合を含む）。own では、FCSUP1 OK で報告されたコンテナ側 init を pid・起動時刻つきで
#       記録できず、init 自身のトークン観測でも帰属を証明できない場合も 4（追跡不能。launcher の生存・一時的な
#       子孫の記録・無報告・報告前の中断でも同じ。状態ディレクトリを残し、stderr の "state kept at" のパスを手で回収する。
#       init を記録して回収できた場合だけ従来の 1・143 を返す。SUP-5）
#   129 / 130 / 143 = HUP / INT / TERM による中断（後始末は必ず実行し、残存があれば 4 を優先する。
#       後始末中に再度シグナルを受けても後始末を最後まで続ける）
#   上記以外の値（set -e の暗黙終了等）を返さないよう、失敗しうる操作は明示的に分岐する。
#
# 出力（JSON。scripts/check-bench-regression.sh の results.json 互換）: schema_version・benchmark・
#   behavior・task・mode・target・timestamp・kernel・arch・count・trials・n_started_min・metrics
#   （concurrent_<count>_pss_median_kb と参考の ..._rss_median_kb。unit kB）・trial_results[]。
#   加算フィールド: 両モードに method、docker のみ params.image と trial_results[] の daemon_pss_kb・
#   containers_pss_kb・daemon_process_count（デーモン固定分の内訳。#219 が見る）。--idle-window が
#   1 以上なら trial_results[].idle_cpu（CPU 使用量と数えた範囲）。text 形式は両モード共通の 4 行。
#   launcher・bundle・docker CLI のパス、コンテナ ID、cmdline、環境変数は出力しない。
#
# 既知の制約:
#   - launcher が親子関係を切ると過少計上になる。--min-procs 未達として検出し失敗にする。
#   - 退避リーフ fc-runtime に入る共有プロセスが launcher ツリー外に出る構成になった場合は、列挙方法
#     （cgroup 併用）を見直す。
#   - user namespace 内のプロセスの smaps_rollup は権限不足で読めないことがある。0 として足さず失敗に
#     する。操作者が権限付きシェルから実行する（スクリプト内で sudo は呼ばない）。
#   - 後始末は環境変数トークンで所有プロセスを追跡する。計測時に子孫の environ がトークンを持たない・
#     読めない場合（環境を消去して exec・別ユーザー権限）は追跡不能として失敗にする（成功を公開しない）。
#     launcher 正常終了後に新規に生じてトークンを持たない子孫までは検出できない（cgroup 方式は特権要）。
#   - --output は新規ファイルに限る（既存のパスは拒否し、上書きしない）。公開は ln -T（hard link）で行う。
#   - --output の親ディレクトリは実行ユーザー所有・group/other 書き込み不可で、祖先を含む全パス要素が非 symlink（".." 不可）に限る。
#     / までの祖先ディレクトリは、所有者が実行ユーザーか root で、group/other 書き込み不可か sticky 付きに限る
#     （startup_latency.sh・idle_memory_supervised.sh と同じ規則）。
#   - --failure-log は own モードが失敗した回だけ、その試行の supervisor とコンテナの出力を 1 つの新規ファイルへ写す。
#     --run-as の利用者の権限で書くので、その利用者が書ける場所を指定する。写せなくても終了コードは変わらない。
#   - 集計後の再確認は「launcher の生存・`FCSUP1 OK`・プロセス数」を見る。集計中に子孫が入れ替わっても
#     プロセス数が --min-procs 以上なら検出しない。
#   - 起動時刻の照合からシグナル送信までの間に pid が再利用される可能性は残る（bash からは pidfd を
#     使えない）。照合の直後に送ることで窓を最小にしている。
#   - /proc の読み取り自体にはタイムアウトがない（Makefile の各ターゲットが timeout で包む）。
#   - docker モードは、ローカルの rootful Docker（dockerd・containerd・containerd-shim）だけを対象にする。
#     rootless Docker・リモートデーモン・containerd 以外のランタイム構成・1 つの shim を複数コンテナで共有する
#     構成は対象外（失敗として検出する）。他のコンテナが稼働していると計測を拒否する。
#   - docker モードの値はデーモン（dockerd・containerd）の固定分を含む。own には対応する常駐デーモンがないため、
#     比較時は daemon_pss_kb の内訳を見る（methods_differ は report が明示する）。CORE-9・SUP-1 の Docker 基準値
#     （PoC-17。n=50 の PSS 中央値）との整合確認は #219 で人間が行う。
#   - 実 Docker での計測（50 コンテナの起動・docker rm -f）は実機前提で、本スクリプトの自己テストは
#     スタブ docker CLI・疑似 /proc でのみ行い、実測値は未取得（TASK-50.h1 の担当）。
#   - stderr に出す外部由来の文字列（ログ末尾等）は印字可能な ASCII 以外を `?` に置換する。

set -euo pipefail

readonly MAX_TREE=4096
readonly MAX_DEPTH=16
readonly MAX_SCAN_ATTEMPTS=10
readonly POLL_INTERVAL=0.2
readonly MAX_REPORT_IDS=5
readonly MAX_LOG_TAIL=5
# launcher 1 つのログの上限（KiB）。収集プロセスがこの量だけをログへ書き、以降は読み捨てる（launcher へ
# ulimit は掛けない）。ディスク消費の上限は「--count の最大 1024 × 256 KiB = 256 MiB」になる。
readonly LOG_MAX_KIB=256
# 10 進整数（先頭 0 付きは bash 算術で 8 進になるため拒否。13 桁まで）。
readonly num_re='^(0|[1-9][0-9]{0,12})$'
# idle_cpu.counted の値（数えた範囲）。report は、この文字列と一致する結果だけを受ける
readonly IDLE_COUNTED="cpu.stat usage_usec of every cgroup holding a process counted in process_count; daemon_usec is the utime+stime of the daemons among them"

err() {
  local LC_ALL=C msg
  msg="error: $1: $2"
  msg="${msg//[^[:print:]]/?}"
  printf '%s\n' "$msg" >&2 || true
}

usage() {
  sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

bin_dir=""
systemd_run="/usr/bin/systemd-run"
# own モードの降格（案 A）。run_as は対象の利用者のログイン名（既定値なし）、setpriv_bin は降格に使う util-linux の setpriv。
run_as=""
setpriv_bin="/usr/bin/setpriv"
env_bin="/usr/bin/env"
ra_uid=""
ra_gid=""
ra_home=""
ra_groups=""
ra_rt=""
cli_bin=""
sup_bin=""
bundle=""
docker=""
image="alpine:3.20"
own_result=""
docker_result=""
# 明示指定されたオプション名（モードごとに無関係なオプションを拒否するため。値は含めない）。
given=" "
target_name=""
mode="own"
count=50
trials=3
min_procs=2
settle=2
idle_window=0
timeout_s=30
id_prefix="fc-bench50"
format="json"
output=""
failure_log=""
proc_root=""
proc_root_given=0

need_val() { [ "$1" -ge 2 ] || { err "invalid-argument" "$2 requires a value"; exit 2; }; }

while [ $# -gt 0 ]; do
  case "$1" in --*) given+="$1 " ;; esac
  case "$1" in
    --bin-dir) need_val $# "$1"; bin_dir="$2"; shift 2 ;;
    --systemd-run) need_val $# "$1"; systemd_run="$2"; shift 2 ;;
    --run-as) need_val $# "$1"; run_as="$2"; shift 2 ;;
    --setpriv) need_val $# "$1"; setpriv_bin="$2"; shift 2 ;;
    --launcher) err "invalid-argument" "--launcher was replaced by --bin-dir"; exit 2 ;;
    --bundle) need_val $# "$1"; bundle="$2"; shift 2 ;;
    --docker) need_val $# "$1"; docker="$2"; shift 2 ;;
    --image) need_val $# "$1"; image="$2"; shift 2 ;;
    --own-result) need_val $# "$1"; own_result="$2"; shift 2 ;;
    --docker-result) need_val $# "$1"; docker_result="$2"; shift 2 ;;
    --target) need_val $# "$1"; target_name="$2"; shift 2 ;;
    --mode) need_val $# "$1"; mode="$2"; shift 2 ;;
    --count) need_val $# "$1"; count="$2"; shift 2 ;;
    --trials) need_val $# "$1"; trials="$2"; shift 2 ;;
    --min-procs) need_val $# "$1"; min_procs="$2"; shift 2 ;;
    --settle) need_val $# "$1"; settle="$2"; shift 2 ;;
    --idle-window) need_val $# "$1"; idle_window="$2"; shift 2 ;;
    --timeout) need_val $# "$1"; timeout_s="$2"; shift 2 ;;
    --id-prefix) need_val $# "$1"; id_prefix="$2"; shift 2 ;;
    --format) need_val $# "$1"; format="$2"; shift 2 ;;
    --output) need_val $# "$1"; output="$2"; shift 2 ;;
    --failure-log) need_val $# "$1"; failure_log="$2"; shift 2 ;;
    --proc-root) need_val $# "$1"; proc_root="$2"; proc_root_given=1; shift 2 ;;
    --help | -h)
      if ! usage 2>/dev/null; then err "output-failed" "cannot write usage to stdout"; exit 2; fi
      exit 0
      ;;
    *) err "invalid-argument" "unknown argument: $1"; exit 2 ;;
  esac
done

# 数値引数は許可リスト（10 進整数と範囲）で検証する。
check_range() { # <名前> <値> <最小> <最大>
  if ! [[ "$2" =~ $num_re ]] || [ "$2" -lt "$3" ] || [ "$2" -gt "$4" ]; then
    err "invalid-argument" "$1 must be an integer from $3 to $4"
    exit 2
  fi
}
check_range --count "$count" 1 1024
check_range --trials "$trials" 1 20
# launcher 自身も 1 プロセスとして数えるため、2 未満だと launcher だけが生存していても起動完了になる（CORE-9）。
check_range --min-procs "$min_procs" 2 16
check_range --settle "$settle" 0 600
check_range --idle-window "$idle_window" 0 600
check_range --timeout "$timeout_s" 1 3600

case "$mode" in own | docker | report) ;; *) err "invalid-argument" "--mode must be own, docker or report"; exit 2 ;; esac
case "$format" in json | text) ;; *) err "invalid-argument" "--format must be json or text"; exit 2 ;; esac

# モードに無関係なオプションを黙って無視しない（取り違えた計測を成立させない）。
reject_opts() { # <オプション名...>
  local o
  for o in "$@"; do
    case "$given" in
      *" $o "*) err "invalid-argument" "$o is not valid with --mode $mode"; exit 2 ;;
    esac
  done
}

case "$mode" in
  own) reject_opts --docker --image --own-result --docker-result ;;
  docker) reject_opts --bin-dir --systemd-run --bundle --run-as --setpriv --failure-log --own-result --docker-result ;;
  report)
    reject_opts --bin-dir --systemd-run --bundle --run-as --setpriv --failure-log --target --docker --image --count --trials --min-procs --settle --idle-window --timeout --id-prefix --proc-root
    [ "$format" = "json" ] || { err "invalid-argument" "--format must be json with --mode report"; exit 2; }
    [ -n "$own_result" ] && [ -n "$docker_result" ] || { err "invalid-argument" "--own-result and --docker-result are required with --mode report"; exit 2; }
    ;;
esac

if [ "$mode" != "report" ]; then
  [[ "$target_name" =~ ^[a-z0-9][a-z0-9._-]{0,31}$ ]] || { err "invalid-argument" "--target is required (^[a-z0-9][a-z0-9._-]{0,31}\$)"; exit 2; }
  [[ "$id_prefix" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]] || { err "invalid-argument" "--id-prefix must match ^[a-z0-9][a-z0-9-]{0,31}\$"; exit 2; }
fi

# bundle の config.json の root.path が、複製した bundle の中へ解決される相対パスであることを検証する（SEC・OCI の rootfs）。
# cp -a は config.json を書き換えないため、root.path が絶対パス（や bundle 外へ出る相対パス・外を指す symlink）だと、
# 複製した全コンテナが元の同じ rootfs を共有し、独立した複製という計測条件が崩れる（書き込みの相互干渉・page cache の共有）。
# 書き換えではなく拒否にする理由: 計測対象の設定を本スクリプトが改変しない／bundle 外の rootfs には書き換え先がなく、
# 全コンテナ分の rootfs の複製が別途要る。--bundle はテンプレートなので、複製の前に 1 度だけ検証する（複製は同一内容）。
# 違反は終了コード 2（create・起動の前）。jq・realpath が無ければ 3。
check_bundle_root_path() {
  local rp resolved
  command -v jq >/dev/null 2>&1 || { err "unsupported-os" "jq is required to validate the bundle config.json"; exit 3; }
  command -v realpath >/dev/null 2>&1 || { err "unsupported-os" "realpath is required to validate the bundle config.json"; exit 3; }
  # root.path が無ければ OCI の慣例どおり rootfs として扱う。読む量は 1 MiB に絞る（巨大ファイルを jq へ渡さない）。
  if ! rp="$(head -c 1048577 -- "$bundle/config.json" 2>/dev/null | jq -er '(.root // {}) | (.path // "rootfs") | select(type=="string")' 2>/dev/null)"; then
    err "invalid-argument" "the bundle config.json must be valid JSON with a string root.path (or none)"
    exit 2
  fi
  case "$rp" in
    '' | /* | *$'\n'*) err "invalid-argument" "the bundle root.path must be a relative path inside the bundle (an absolute path would share one rootfs across all copies)"; exit 2 ;;
  esac
  resolved="$(realpath -m -- "$bundle/$rp" 2>/dev/null)" || { err "invalid-argument" "the bundle root.path cannot be resolved"; exit 2; }
  case "$resolved" in
    "$bundle"/?*) ;;
    *) err "invalid-argument" "the bundle root.path must stay inside the bundle (no .. or symlink to the outside)"; exit 2 ;;
  esac
}

# --run-as（対象の利用者）を passwd から解決する（案 A。uid 0 は拒否）。名前は許可リストで検証してから getent へ渡す。
# 結果は ra_uid・ra_gid・ra_home・ra_groups（id -G を数値の昇順・重複なしにした空白区切り）・ra_rt（user マネージャの
# ランタイムディレクトリ）。ここでは実行ファイルを起動しない（getent・id は読み取り専用）。
resolve_run_as() {
  local line f rest
  [[ "$run_as" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { err "invalid-argument" "--run-as is required (login name matching ^[a-z_][a-z0-9_-]{0,31}\$)"; exit 2; }
  command -v getent >/dev/null 2>&1 || { err "unsupported-os" "getent is required for --mode own"; exit 3; }
  line="$(getent passwd -- "$run_as" 2>/dev/null | head -n 1)" || line=""
  [ -n "$line" ] || { err "invalid-argument" "--run-as user was not found"; exit 2; }
  IFS=: read -ra f <<<"$line"
  ra_uid="${f[2]:-}"
  ra_gid="${f[3]:-}"
  ra_home="${f[5]:-}"
  [[ "$ra_uid" =~ $num_re ]] && [[ "$ra_gid" =~ $num_re ]] || { err "invalid-argument" "--run-as user has a malformed passwd entry"; exit 2; }
  if [ "$ra_uid" -eq 0 ]; then err "invalid-argument" "--run-as must resolve to a non-root user (uid 0 refused)"; exit 2; fi
  [[ "$ra_home" =~ ^/[A-Za-z0-9._/@+-]*$ ]] || { err "invalid-argument" "--run-as user has an unusable home directory"; exit 2; }
  rest="$(id -G -- "$run_as" 2>/dev/null)" || { err "invalid-argument" "cannot resolve the groups of --run-as user"; exit 2; }
  # shellcheck disable=SC2086 # id -G の出力は空白区切りの数値で、意図して単語分割する
  ra_groups="$(printf '%s\n' $rest | sort -nu | tr '\n' ' ')"
  ra_groups="${ra_groups% }"
  ra_rt="/run/user/${ra_uid}"
  if [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST:-}" = "1" ] && [ -n "${FANDHE_CONCURRENT_MEMORY_SELFTEST_RUNTIME_DIR:-}" ]; then
    ra_rt="$FANDHE_CONCURRENT_MEMORY_SELFTEST_RUNTIME_DIR"
  fi
}

# setpriv・env は root が実行するため、実体だけでなく根から実体までのすべての要素を検証する（SUP-14・SUP-2。権限分離設計
# docs/design/privilege-separation.md 7 章、crates/supervisor の launcher と同じ方針）。非特権ユーザーが書ける祖先ディレクトリが
# あると、検証の後でエントリを差し替えられ、root のまま任意のコードを実行されるため。
#   - ディレクトリ: root 所有・group / other 書き込み不可（sticky でも免除しない）。
#   - symlink: root 所有のものだけ許し、自前で解決して解決後の経路の各要素にも同じ条件を課す（`..` は解決済みの経路を戻る）。
#   - 最終要素: 通常ファイル・root 所有・group / other 書き込み不可・実行可能。
# 自己テスト（FANDHE_CONCURRENT_MEMORY_SELFTEST=1 かつ FANDHE_CONCURRENT_MEMORY_SELFTEST_EXE_WALK=1）のときだけ、所有者の uid を
# FANDHE_CONCURRENT_MEMORY_SELFTEST_EXE_OWNER_UID、検証の起点を FANDHE_CONCURRENT_MEMORY_SELFTEST_EXE_WALK_BASE（それより上の
# 要素は検査しない）で差し替える。EXE_WALK が 1 でない自己テストのスタブは root 所有でないため、通常ファイルの検査に緩める。
root_exe_is_safe() { # <絶対パス>
  case "$1" in /*) ;; *) return 1 ;; esac
  [ -x "$1" ] || return 1
  if [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST:-}" = "1" ] && [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST_EXE_WALK:-}" != "1" ]; then
    [ -n "$(find -L "$1" -maxdepth 0 -type f -print 2>/dev/null)" ]
    return
  fi
  local owner=0 base="" cur="/" rest comp next info uid mode kind target n_links=0 comps=() tcomps=()
  if [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST:-}" = "1" ]; then
    owner="${FANDHE_CONCURRENT_MEMORY_SELFTEST_EXE_OWNER_UID:-0}"
    base="${FANDHE_CONCURRENT_MEMORY_SELFTEST_EXE_WALK_BASE:-}"
  fi
  [[ "$owner" =~ ^[0-9]+$ ]] || return 1
  # 起点（本番は "/"）自体も検査し、起点以下の経路を要素に分ける。
  if [ -z "$base" ]; then
    root_dir_ok "/" "$owner" || return 1
    IFS=/ read -ra comps <<<"${1#/}"
  else
    case "$1" in "$base"/*) ;; *) return 1 ;; esac
    root_dir_ok "$base" "$owner" || return 1
    cur="$base"
    IFS=/ read -ra comps <<<"${1#"$base"/}"
  fi
  while [ "${#comps[@]}" -gt 0 ]; do
    comp="${comps[0]}"
    comps=("${comps[@]:1}")
    case "$comp" in
      '' | .) continue ;;
      ..)
        # 解決済みの経路（symlink を含まない）の親へ戻る。起点より上へは出さない。
        [ "$cur" != "/" ] && [ "$cur" != "$base" ] || return 1
        cur="${cur%/*}"
        [ -n "$cur" ] || cur="/"
        continue
        ;;
    esac
    if [ "$cur" = "/" ]; then next="/${comp}"; else next="${cur}/${comp}"; fi
    # 種別は翻訳されない生のモード（%f。16 進）から判定する（%F は英語以外のロケールで翻訳され、/ まで拒否してしまう）。
    info="$(stat -c '%u %f' -- "$next" 2>/dev/null)" || return 1
    uid="${info%% *}"
    mode="${info#* }"
    [[ "$uid" =~ ^[0-9]+$ ]] && [[ "$mode" =~ ^[0-9a-fA-F]{1,8}$ ]] || return 1
    [ "$uid" = "$owner" ] || return 1
    kind=$((16#$mode & 16#F000))
    mode=$((16#$mode))
    case "$kind" in
      $((16#A000)))
        # symlink は root 所有のものだけ解決する（上で所有者を確認済み）。循環・過剰な連鎖は拒否する。
        n_links=$((n_links + 1))
        [ "$n_links" -le 40 ] || return 1
        target="$(readlink -- "$next" 2>/dev/null)" || return 1
        [ -n "$target" ] || return 1
        IFS=/ read -ra tcomps <<<"${target#/}"
        case "$target" in
          /*)
            # 絶対 symlink は根から辿り直す。起点指定の自己テストでは起点の外へ出る symlink を拒否する。
            [ -z "$base" ] || return 1
            cur="/"
            ;;
        esac
        comps=("${tcomps[@]}" "${comps[@]}")
        ;;
      $((16#4000)))
        [ $((mode & 8#022)) -eq 0 ] || return 1
        cur="$next"
        ;;
      $((16#8000)))
        [ $((mode & 8#022)) -eq 0 ] || return 1
        # 最終要素でなければ（残りが '.' / 空だけでなければ）拒否する。
        for rest in "${comps[@]}"; do
          case "$rest" in '' | .) ;; *) return 1 ;; esac
        done
        [ -x "$next" ] || return 1
        return 0
        ;;
      *) return 1 ;;
    esac
  done
  # 解決した先が通常ファイルに至らなかった（ディレクトリで終わった等）。
  return 1
}

# ディレクトリ 1 つが所有者 uid で group / other 書き込み不可であること（root_exe_is_safe の起点用）。
root_dir_ok() { # <dir> <uid>
  local info uid mode
  info="$(stat -c '%u %f' -- "$1" 2>/dev/null)" || return 1
  uid="${info%% *}"
  mode="${info#* }"
  [[ "$uid" =~ ^[0-9]+$ ]] && [[ "$mode" =~ ^[0-9a-fA-F]{1,8}$ ]] || return 1
  mode=$((16#$mode))
  [ $((mode & 16#F000)) -eq $((16#4000)) ] && [ "$uid" = "$2" ] && [ $((mode & 8#022)) -eq 0 ]
}

if [ "$mode" = "own" ]; then
  # 起動する 3 つの実行ファイルは固定名で解決し（PATH 探索なし。別のバイナリを測らない）、絶対パス・通常ファイル
  # （symlink でない）・実行可能であることを確かめる。
  case "$bin_dir" in
    /*) ;;
    *) err "invalid-argument" "--bin-dir must be an absolute path (no default: avoids measuring the wrong binary)"; exit 2 ;;
  esac
  case "$systemd_run" in
    /*) ;;
    *) err "invalid-argument" "--systemd-run must be an absolute path"; exit 2 ;;
  esac
  case "$setpriv_bin" in
    /*) ;;
    *) err "invalid-argument" "--setpriv must be an absolute path"; exit 2 ;;
  esac
  cli_bin="${bin_dir}/fandhe-container"
  sup_bin="${bin_dir}/fandhe-container-supervisor"
  for exe in "$cli_bin" "$sup_bin" "$systemd_run"; do
    { [ ! -L "$exe" ] && [ -f "$exe" ] && [ -x "$exe" ]; } || { err "invalid-argument" "fandhe-container, fandhe-container-supervisor (in --bin-dir) and --systemd-run must be executable regular files (not symlinks)"; exit 2; }
  done
  case "$bundle" in
    '' | -*) err "invalid-argument" "--bundle is required and must not start with '-'"; exit 2 ;;
  esac
  [ -d "$bundle" ] || { err "invalid-argument" "--bundle is not a directory"; exit 2; }
  # cp -a はシンボリックリンクをリンクのまま複製し、全コンテナの bundle が同じ実体を指して flock 競合する。
  # 実体の絶対パスへ解決してから複製する。
  bundle="$(cd -- "$bundle" 2>/dev/null && pwd -P)" || { err "invalid-argument" "--bundle cannot be resolved"; exit 2; }
  check_bundle_root_path
  resolve_run_as
fi

if [ "$mode" = "docker" ]; then
  case "$docker" in
    /*) ;;
    *) err "invalid-argument" "--docker must be an absolute path to the docker CLI (no PATH lookup: avoids measuring the wrong binary)"; exit 2 ;;
  esac
  { [ -f "$docker" ] && [ -x "$docker" ]; } || { err "invalid-argument" "--docker is not an executable file"; exit 2; }
  # イメージ参照は許可リストで検証する（先頭 - を拒否してオプション注入を防ぐ）。
  [[ "$image" =~ ^[a-z0-9][A-Za-z0-9._/:@-]{0,255}$ ]] || { err "invalid-argument" "--image must match ^[a-z0-9][A-Za-z0-9._/:@-]{0,255}\$"; exit 2; }
fi

# --proc-root（疑似 /proc）は selftest 専用。通常利用で実 /proc を迂回できないようにする。
if [ "$proc_root_given" -eq 1 ]; then
  if [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST:-}" != "1" ]; then
    err "invalid-argument" "--proc-root is for selftest only (set FANDHE_CONCURRENT_MEMORY_SELFTEST=1)"
    exit 2
  fi
  case "$proc_root" in -* | '') err "invalid-argument" "invalid proc root"; exit 2 ;; esac
  [ -d "$proc_root" ] || { err "invalid-argument" "proc root is not a directory"; exit 2; }
fi

# 引数のディレクトリ 1 つが、他のユーザーに中のエントリを差し替えられないことを確かめる
# （startup_latency.sh・idle_memory_supervised.sh の dir_is_safe と同じ規則）。symlink でない実ディレクトリで、
# 所有者が実行ユーザーか root で、group / other の書き込み権がないか sticky ビット付きであること。
dir_is_safe() {
  local d="$1" uid
  uid="$(id -u)"
  [ -n "$(find -P "$d" -maxdepth 0 -type d \( -user "$uid" -o -user 0 \) -print 2>/dev/null)" ] || return 1
  [ -z "$(find -P "$d" -maxdepth 0 \( -perm -0020 -o -perm -0002 \) ! -perm -1000 -print 2>/dev/null)" ]
}

# --output の親ディレクトリから / までの全ディレクトリが dir_is_safe で、パスに symlink を含まない
# （論理パスと物理パスが一致する）ことを確かめる（startup_latency.sh・idle_memory_supervised.sh の
# output_path_is_safe と同じ規則）。権限付きで実行したときに、検査後に他のユーザーが祖先ディレクトリを
# 差し替えて、後段の mktemp・ln を意図しない場所へ誘導する経路を塞ぐ。経路上の全ディレクトリへ
# 書き込めるのが実行ユーザーと root だけであることが、検証から公開までパスが変わらないことの根拠になる。
output_path_is_safe() {
  local logical physical d parent depth
  logical="$(cd -- "$1" && pwd -L)" || return 1
  physical="$(cd -- "$1" && pwd -P)" || return 1
  while [[ "$logical" == //* ]]; do logical="${logical#/}"; done
  while [[ "$physical" == //* ]]; do physical="${physical#/}"; done
  [ "$logical" = "$physical" ] || return 1
  d="$physical"
  depth=0
  while :; do
    dir_is_safe "$d" || return 1
    parent="$(dirname -- "$d")"
    [ "$parent" = "$d" ] && break
    depth=$((depth + 1))
    [ "$depth" -le 256 ] || return 1
    d="$parent"
  done
  return 0
}

if [ -n "$output" ]; then
  # 既存のパス（種別を問わない。symlink・ディレクトリを含む）は拒否し、上書きしない（出力先の取り違えで
  # 既存データを失わない。startup_latency.sh の --output と同じ契約）。計測前に検査して早く止め、公開時にも
  # ln -T で「存在しない場合だけ作成」を保証する。
  if [ -e "$output" ] || [ -L "$output" ]; then
    err "invalid-argument" "output path already exists (refusing to overwrite; --output must be a new file)"
    exit 2
  fi
  output_dir="${output%/*}"
  [ "$output_dir" != "$output" ] || output_dir="."
  [ -n "$output_dir" ] || output_dir="/"
  [ -d "$output_dir" ] || { err "invalid-argument" "output directory does not exist"; exit 2; }
  # 権限付きで実行されても書き込み先を誘導されないよう、出力先ディレクトリ自体の symlink を拒否し、
  # 物理パスへ正規化したうえで所有者（実行ユーザー）と書き込み権限（group・other 不可）を検証する。
  # 正規化後のパスだけを以降の mktemp・mv に使う（親ディレクトリの symlink を辿らせない）。
  # 祖先を含む全パス要素の symlink を拒否する（cd -P は祖先の symlink を辿るため、末尾要素の検査だけでは
  # 攻撃者制御の接頭辞経由で別ディレクトリへ誘導される）。相対パスは物理 cwd を起点にし、".." は拒否する。
  case "$output_dir" in
    /*) od_walk="$output_dir" od_cur="" ;;
    *)
      if ! od_cur="$(pwd -P 2>/dev/null)"; then err "invalid-argument" "cannot resolve current directory"; exit 2; fi
      [ "$od_cur" != "/" ] || od_cur=""
      od_walk="$output_dir"
      ;;
  esac
  od_rest="$od_walk"
  while [ -n "$od_rest" ]; do
    od_rest="${od_rest#/}"
    [ -n "$od_rest" ] || break
    od_part="${od_rest%%/*}"
    case "$od_rest" in */*) od_rest="${od_rest#*/}" ;; *) od_rest="" ;; esac
    case "$od_part" in
      '' | .) continue ;;
      ..) err "invalid-argument" "output directory must not contain '..'"; exit 2 ;;
    esac
    od_cur="${od_cur}/${od_part}"
    [ ! -L "$od_cur" ] || { err "invalid-argument" "output directory path contains a symlink"; exit 2; }
  done
  if ! output_dir="$(cd -P -- "$output_dir" 2>/dev/null && pwd -P)"; then
    err "invalid-argument" "cannot resolve output directory"
    exit 2
  fi
  if ! od_stat="$(stat -c '%u %a' -- "$output_dir" 2>/dev/null)"; then
    err "invalid-argument" "cannot inspect output directory"
    exit 2
  fi
  od_uid="${od_stat%% *}"
  od_mode="${od_stat##* }"
  [[ "$od_uid" =~ $num_re ]] && [[ "$od_mode" =~ ^[0-7]{3,4}$ ]] || { err "invalid-argument" "cannot inspect output directory"; exit 2; }
  if [ "$od_uid" != "$(id -u)" ]; then
    err "invalid-argument" "output directory is not owned by the current user"
    exit 2
  fi
  if [ $((8#$od_mode & 8#022)) -ne 0 ]; then
    err "invalid-argument" "output directory is writable by group or others"
    exit 2
  fi
  # 親だけでなく / までの祖先ディレクトリも検証する（他のユーザーが書き込める祖先があると、検査後に
  # 途中のディレクトリを差し替えられる）。親ディレクトリには上の検査（実行ユーザー所有・group / other
  # 書き込み不可）をそのまま課し、祖先には main の他の計測スクリプトと同じ規則を使う。
  if ! command -v find >/dev/null 2>&1 || ! command -v id >/dev/null 2>&1 || ! command -v dirname >/dev/null 2>&1; then
    err "unsupported-os" "find, id and dirname are required to validate the output directory"
    exit 3
  fi
  if ! output_path_is_safe "$output_dir"; then
    err "invalid-argument" "the path of --output must not contain symlinks, and every directory above it must be owned by you or root and not writable by others (unless sticky)"
    exit 2
  fi
  case "$output_dir" in
    /) output="/${output##*/}" ;;
    *) output="${output_dir}/${output##*/}" ;;
  esac
fi

# --- 前提確認（欠如は 3。0 を返して合格に見せない） ---
if [ "${BASH_VERSINFO[0]}" -lt 5 ]; then err "unsupported-os" "bash 5 or later is required"; exit 3; fi
if [ "$mode" = "report" ]; then
  # report は結果ファイル（JSON）を読むだけで /proc を使わない。
  for req in jq mktemp ln wc; do
    command -v "$req" >/dev/null 2>&1 || { err "unsupported-os" "jq, mktemp, ln and wc are required for --mode report"; exit 3; }
  done
fi
if [ "$(uname -s 2>/dev/null || true)" != "Linux" ] && [ "$mode" != "report" ]; then err "unsupported-os" "only Linux is supported"; exit 3; fi
if [ "$mode" = "report" ]; then
  proc="/proc"
elif [ "$proc_root_given" -eq 0 ]; then
  proc="/proc"
  [ -r /proc/self/smaps_rollup ] || { err "unsupported-os" "/proc/<pid>/smaps_rollup is not available (Linux 4.14+ required)"; exit 3; }
else
  proc="${proc_root%/}"
fi
if [ "$mode" != "report" ]; then
  for req in sleep mktemp grep tail ln mkfifo dd cat wc; do
    command -v "$req" >/dev/null 2>&1 || { err "unsupported-os" "sleep, mktemp, grep, tail, ln, mkfifo, dd, cat and wc are required"; exit 3; }
  done
  # ログ収集は dd の status=none（進捗を stderr へ出さない指定）を使う。使えない dd では止める。
  if [ "$(printf 'xy' | dd bs=1 count=1 status=none 2>/dev/null || true)" != "x" ]; then
    err "unsupported-os" "dd with status=none is required (GNU coreutils 8.21 or later)"
    exit 3
  fi
  [ -r /proc/self/stat ] || { err "unsupported-os" "/proc/<pid>/stat is not available"; exit 3; }
fi
# own モードは root で実行する（案 A）。supervisor は dumpable=0 で非 root から smaps_rollup を読めないため計測は root で行い、
# supervisor の起動は --run-as の利用者へ降格する（rootful 起動は SEC-5 で拒否される）。非 root は起動前に 3 で止める
# （0 を返して合格に見せない）。cp・timeout は bundle の複製と create の期限、find・sort・tr は検査に使う。
if [ "$mode" = "own" ]; then
  for req in cp timeout find sort tr head sed; do
    command -v "$req" >/dev/null 2>&1 || { err "unsupported-os" "cp, timeout, find, sort, tr, head and sed are required for --mode own"; exit 3; }
  done
  euid="$(id -u)"
  if [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST:-}" = "1" ] && [ -n "${FANDHE_CONCURRENT_MEMORY_SELFTEST_EUID:-}" ]; then
    euid="$FANDHE_CONCURRENT_MEMORY_SELFTEST_EUID"
  fi
  if [ "$euid" -ne 0 ]; then
    err "unsupported-os" "--mode own must run as root (measurement reads smaps_rollup of dumpable=0 supervisors; launch is demoted to --run-as)"
    exit 3
  fi
fi
# docker モードは全ての docker 呼び出しを timeout（coreutils）で包む（REPAIR-5）。
if [ "$mode" = "docker" ]; then
  command -v timeout >/dev/null 2>&1 || { err "unsupported-os" "timeout (coreutils) is required for --mode docker"; exit 3; }
fi

# --- 状態 ---
tmpdir=""
# 対象の利用者が所有する作業ディレクトリ（状態ルート・bundle の複製。降格した mktemp が作る）。tmpdir は root 所有（ログ・FIFO）。
user_tmp=""
unit_tok=""
DEM=()
root_uid=0
cgroup_fs="/sys/fs/cgroup"
if [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST:-}" = "1" ] && [ -n "${FANDHE_CONCURRENT_MEMORY_SELFTEST_CGROUP_FS:-}" ]; then
  cgroup_fs="$FANDHE_CONCURRENT_MEMORY_SELFTEST_CGROUP_FS"
fi
out_tmp=""
pids=()
pstart=()
cpids=()
cstart=()
snaps=()
known=()
STOPPED=() # ln_cli_stop が埋める delete の対象（CLI の stop で自分から終わったスロット）
CLI_OK=()  # ln_cli が埋める成功したスロット
# 報告された init を記録できないまま後始末へ入った場合に 1 にする（追跡不能。後始末の成功とは判定せず、
# 一時ディレクトリも削除しない）。
untracked=0
keep_tmpdir=0 # ln_stop が 4（回収失敗）を返したら 1。手動回収のため作業ディレクトリを残す（SUP-5）
untracked_cand=" " # untracked の候補（空白区切りの「スロット番号:報告された init の pid」。ln_stop の中で、その init の pid が所有トークンを継承していると観測できたときだけ解除し、それ以外は untracked へ確定する）
owned_pids=" "     # 所有トークンを観測できたプロセスの pid（空白区切り）。中間プロセスなど別の pid の観測は init の追跡証明に使わない
# 起動した子プロセス（収集プロセス・launcher）を配列へ登録し終えるまでの間は 1。この間に受けた
# TERM / INT / HUP は pending_sig へ記録するだけにして、登録後に処理する（on_signal・spawn_section_end）。
in_spawn=0
pending_sig=""
# launcher を起動し得る区間へ入ったら 1。pids が空でも、所有トークンでの走査・回収を省略しない。
need_sweep=0
owner_tok=""
OWNED=()
tree_pids=()
children=()
ok_flags=()
cpu_pids=()
declare -A cpu_cgs=()
# docker モードの状態（TASK-50.2）。dk_active は最初のコンテナ起動を試みる直前から 1（on_exit が dk_stop を通す）。
dk_active=0
# on_exit（EXIT trap）に入ったら 1。sig_release が後始末後にシグナル処理を戻してよいかの判定に使う。
in_exit=0
# sig_hold が保留したシグナルの終了コード（空なら無し）。
held_sig=""
dk_cpids=()
# docker run クライアント（timeout）の起動時刻。dk_cpids と同じ添字（読めなければ空で、シグナルを送らない）。
dk_cstart=()
KILLED_KIDS=""
DK_CLIENT_FAILED=0
dk_ids=()
dk_pid=()
DK_LISTED=()

# 外部由来の文字列を stderr 用に無害化する（印字可能な ASCII 以外を ? へ）。
sanitize() { local LC_ALL=C s="$1"; printf '%s' "${s//[^[:print:]]/?}"; }

# 実 /proc 上で pid が生存（ゾンビ・消滅でない）か。launcher は本スクリプトの子のため生存確認に使う。
proc_alive() {
  local s rest
  { IFS= read -r s <"/proc/$1/stat"; } 2>/dev/null || return 1
  rest="${s##*) }"
  case "${rest:0:1}" in Z | X | x) return 1 ;; esac
  return 0
}

# pid の起動時刻（pid 再利用の判別用。/proc/<pid>/stat の 22 番目）を ST へ入れる。読めなければ 1。
# 同時起動の直後にも呼ぶため、コマンド置換（fork）を使わず変数で返す。
read_starttime() {
  local s rest f
  ST=""
  { IFS= read -r s <"/proc/$1/stat"; } 2>/dev/null || return 1
  rest="${s##*) }"
  read -ra f <<<"$rest"
  [ -n "${f[19]:-}" ] || return 1
  ST="${f[19]}"
}

# pid が「記録した起動時刻のまま生存している同一プロセス」か。消滅・ゾンビ・起動時刻の不一致（pid の
# 再利用）・起動時刻を記録できなかった場合は 1。第 3 引数（親 pid）を渡すと親の一致も要求する。
# stat を 1 回だけ読んで状態・親・起動時刻を同じ時点の値で判定する。
same_proc_alive() { # <pid> <起動時刻> [<親 pid>]
  local s rest f
  [ -n "${2:-}" ] || return 1
  { IFS= read -r s <"/proc/$1/stat"; } 2>/dev/null || return 1
  rest="${s##*) }"
  read -ra f <<<"$rest"
  case "${f[0]:-}" in Z | X | x | '') return 1 ;; esac
  [ "${f[19]:-}" = "$2" ] || return 1
  [ -z "${3:-}" ] || [ "${f[1]:-}" = "$3" ]
}

# 起動時刻（と任意で親 pid）が一致する同一プロセスにだけシグナルを送る。本スクリプトのシグナル送信は
# すべてここを通す（launcher・観測済みの子孫・トークン所有プロセス。無関係なプロセスを終了させない）。
sig_same_proc() { # <シグナル名> <pid> <起動時刻> [<親 pid>]
  same_proc_alive "$2" "$3" "${4:-}" || return 0
  kill "-$1" "$2" 2>/dev/null || true
}

# コンテナ i の launcher が生存しているか（本スクリプトの直接の子で、起動時刻が起動直後の記録と一致）。
ln_alive() { # <i>
  same_proc_alive "${pids[$1]}" "${pstart[$1]:-}" "$$"
}

# pid が本スクリプトの直接の子として生存しているか（起動時刻は問わない）。起動時刻を照合できない
# launcher を「シグナルは送らないが残存として報告する」ために使う（黙って残さない）。
own_child_alive() { # <pid>
  local s rest f
  { IFS= read -r s <"/proc/$1/stat"; } 2>/dev/null || return 1
  rest="${s##*) }"
  read -ra f <<<"$rest"
  case "${f[0]:-}" in Z | X | x | '') return 1 ;; esac
  [ "${f[1]:-}" = "$$" ]
}

# 本スクリプトの直接の子 <pid> と、その時点の子プロセス（1 階層）へ SIGKILL を送る。子は親の終了後に
# 再親化されて親子関係をたどれなくなるため、先に「pid:起動時刻」で控えてから親を終了させ、控えた子へは
# 起動時刻が一致するもの（pid 再利用でないもの）にだけ送る。控えた子は KILLED_KIDS へ残す（呼び出し側が
# 残存確認に使う）。ログ収集プロセス（collectors_stop）と docker クライアント（dk_stop）が共用する。
# 子は実 /proc から読む（--proc-root の疑似 /proc は集計専用で、本スクリプトの子は常に実プロセス）。
# children ファイルが無いカーネルでは全プロセスの stat を走査して親が一致するものを控える。
kill_child_with_kids() { # <pid> <起動時刻>
  local c=() desc d
  KILLED_KIDS=""
  if [ -e "/proc/$1/task/$1/children" ]; then
    { read -ra c <"/proc/$1/task/$1/children"; } 2>/dev/null || true
  else
    for d in /proc/[0-9]*; do c+=("${d#/proc/}"); done
  fi
  for desc in "${c[@]}"; do
    [[ "$desc" =~ $num_re ]] || continue
    # 起動時刻を読んだ後に、その起動時刻のプロセスの親が <pid> であることを確かめる（列挙から読み取り
    # までの間に終了して pid が再利用された無関係なプロセスを控えない）。
    if read_starttime "$desc" && same_proc_alive "$desc" "$ST" "$1"; then KILLED_KIDS+="${desc}:${ST} "; fi
  done
  sig_same_proc KILL "$1" "$2" "$$"
  for desc in $KILLED_KIDS; do
    sig_same_proc KILL "${desc%%:*}" "${desc#*:}"
  done
}

# --- launcher 契約の差し替え点（実 CLI 提供後はここだけ合わせる。REPAIR-3） ---

# コンテナ 1 つ分のログ収集プロセスを起動し、pid を LAST_CPID、起動時刻を LAST_CSTART へ入れる。
# FIFO（<logfile>.fifo）から読み、先頭 LOG_MAX_KIB KiB だけを <logfile> へ書いて、以降は EOF まで
# 読み捨てる（読み手を残すことで launcher の書き込みを止めず、SIGPIPE も起こさない）。dd は bs=1 で
# 1 バイトずつ読んでその都度書く。FIFO からの read は書き込み単位ごとの部分読みになり、dd は部分読みも
# 1 レコードと数えるため、bs を大きくすると短い行を count 回読んだ時点で（上限バイト数より前に）打ち切って
# `FCSUP1 OK` を取りこぼす。bs=1 なら count がそのままバイト数になり、`FCSUP1 OK` 行も出力された時点でログに現れる
# （head -c は標準出力がファイルのとき stdio でバッファするため使わない）。launcher の起動を遅らせないよう、全コンテナ
# 分を launcher より先に起動しておく（FIFO の open は launcher 側の open と揃うまで待つ）。
# 本スクリプトの直接の子で、環境変数トークンを持たず launcher のツリーにも入らない。TERM / HUP / INT は
# 無視させ（外側 timeout はプロセスグループ全体へ送る）、全書き手の終了による EOF で自然に終わる。
# 残った場合は後始末（collectors_stop）が SIGKILL する。FIFO を作れなければ 1。
log_collector_start() { # <logfile>
  LAST_CPID=""
  LAST_CSTART=""
  # FANDHE_CONCURRENT_MEMORY_SELFTEST_FIFO_FAIL_AT は selftest が「途中のコンテナで FIFO を作れない」
  # 状況を模すための専用フック（それまでに起動した収集プロセスを残さないことを照合する）。
  if [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST:-}" = "1" ] && [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST_FIFO_FAIL_AT:-}" = "$((${#cpids[@]} + 1))" ]; then
    return 1
  fi
  mkfifo -m 600 -- "$1.fifo" 2>/dev/null || return 1
  (
    trap '' TERM HUP INT
    exec <"$1.fifo" >"$1" || exit 0
    dd bs=1 count="$((LOG_MAX_KIB * 1024))" status=none 2>/dev/null || true
    exec cat >/dev/null
  ) &
  LAST_CPID=$!
  if read_starttime "$LAST_CPID"; then LAST_CSTART="$ST"; fi
}

# 収集プロセスを回収する。launcher と子孫（FIFO の書き手）が全て終了していれば EOF で自然に終わるので、
# まず最大 2 秒待つ。残ったもの（書き手が残存している・FIFO の open 待ちのまま）は、起動時刻と親 pid を
# 照合してから SIGKILL する。収集プロセスが dd を実行中なら、その子（dd）も起動時刻を照合して終了させる。
collectors_stop() {
  local i waited=0 alive
  [ "${#cpids[@]}" -gt 0 ] || return 0
  while [ "$waited" -lt 10 ]; do
    alive=0
    for i in "${!cpids[@]}"; do
      if same_proc_alive "${cpids[i]}" "${cstart[i]:-}" "$$"; then alive=1; break; fi
    done
    [ "$alive" -eq 1 ] || break
    sleep "$POLL_INTERVAL"
    waited=$((waited + 1))
  done
  for i in "${!cpids[@]}"; do
    if same_proc_alive "${cpids[i]}" "${cstart[i]:-}" "$$"; then
      kill_child_with_kids "${cpids[i]}" "${cstart[i]}"
    fi
    # 終了済み・SIGKILL 済みの収集プロセスを回収する（照合できない生存プロセスは待たない）。
    if ! own_child_alive "${cpids[i]}" || [ -n "${cstart[i]:-}" ]; then
      wait "${cpids[i]}" 2>/dev/null || true
    fi
  done
  cpids=()
  cstart=()
}

# コンテナ 1 つ分の bundle の複製と create を済ませる（supervisor の起動前。起動をずらさないため、全コンテナ分を先に行う）。
# 状態ルートと bundle の複製は利用者所有の user_tmp に置き、mkdir・cp・create はすべて降格して実行する（root は利用者の領域に
# 書かない）。複製の失敗は終了コード 2（別ファイルシステム・テンプレートを利用者が読めない等）、
# create の失敗は計測失敗の 1。create は --timeout を上限にし（timeout は root 側から外側に掛ける）、出力・パスは出さない（REPAIR-5）。
ln_prepare() { # <id>
  local rc=0
  run_demoted mkdir -m 0700 -p -- "$user_tmp/state" "$user_tmp/bundles" </dev/null >/dev/null 2>&1 || { err "invalid-input" "cannot create the state directory"; exit 1; }
  if ! run_demoted cp -a --reflink=auto -- "$bundle" "$user_tmp/bundles/$1" </dev/null >/dev/null 2>&1; then
    err "invalid-argument" "cannot copy the bundle template (it must be readable by the --run-as user)"
    exit 2
  fi
  [ -f "$user_tmp/bundles/$1/config.json" ] || { err "invalid-argument" "the bundle must contain config.json"; exit 2; }
  (
    close_extra_fds
    build_demote
    exec timeout --kill-after=5 "$timeout_s" "${DEM[@]}" "$cli_bin" --root "$user_tmp/state" create --bundle "$user_tmp/bundles/$1" "$1" </dev/null >/dev/null 2>&1
  ) || rc=$?
  if [ "$rc" -ne 0 ]; then err "measurement-failed" "id=$1 reason=create-failed exit=$rc"; exit 1; fi
}

# スロット i（0 始まり）の supervisor を入れる systemd スコープの unit 名（現在の試行 t の番号つき。検証と残存報告に使う）。
scope_unit() { # <i>
  printf 'fc-bench-%s-%s-%s' "$unit_tok" "$t" "$(($1 + 1))"
}

# スロット i の supervisor が、対象の利用者へ降格済みで、その user マネージャの委譲スコープに入っていることを確かめる。
# /proc/<pid>/status の Uid・Gid（real・effective・saved・fs の 4 値すべて）が対象の uid・gid で、Groups（に gid を足した集合）が
# passwd の補助グループの集合と一致すること。cgroup（0:: 行）が user@<uid>.service 配下の本スクリプトのスコープであること
# （supervisor が退避リーフ fc-runtime へ移った場合の接尾辞を許す）。不一致は m_reason を設定して 1。
verify_demotion() { # <i>
  local stf="$proc/${pids[$1]}/status" line a b c d seen_uid=0 seen_gid=0 gs="" cg="" re
  m_reason="demotion-mismatch"
  read_proc "$stf" || return 1
  while IFS= read -r line; do
    case "$line" in
      Uid:*)
        read -r _ a b c d <<<"$line" || true
        [ "$a" = "$ra_uid" ] && [ "$b" = "$ra_uid" ] && [ "$c" = "$ra_uid" ] && [ "$d" = "$ra_uid" ] || return 1
        seen_uid=1
        ;;
      Gid:*)
        read -r _ a b c d <<<"$line" || true
        [ "$a" = "$ra_gid" ] && [ "$b" = "$ra_gid" ] && [ "$c" = "$ra_gid" ] && [ "$d" = "$ra_gid" ] || return 1
        seen_gid=1
        ;;
      Groups:*) gs="${line#Groups:}" ;;
    esac
  done <<<"$PROC_TEXT" || return 1
  [ "$seen_uid" -eq 1 ] && [ "$seen_gid" -eq 1 ] || return 1
  # shellcheck disable=SC2086 # Groups: 行は空白区切りの数値で、意図して単語分割する
  gs="$(printf '%s\n' $gs "$ra_gid" | sort -nu | tr '\n' ' ')"
  [ "${gs% }" = "$ra_groups" ] || return 1
  if [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST:-}" = "1" ] && [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST_SCOPE_CHECK:-}" = "off" ]; then
    m_reason=""
    return 0
  fi
  m_reason="scope-mismatch"
  read_proc "$proc/${pids[$1]}/cgroup" || return 1
  while IFS= read -r line; do
    case "$line" in 0::*) cg="$line" ;; esac
  done <<<"$PROC_TEXT" || return 1
  re="^0::/user\.slice/user-${ra_uid}\.slice/user@${ra_uid}\.service/(.+/)?$(scope_unit "$1")\.scope(/.*)?\$"
  [[ "$cg" =~ $re ]] || return 1
  m_reason=""
  return 0
}

# コンテナ 1 つ分の supervisor を直接の子として起動し、pid を LAST_PID、起動時刻を LAST_START へ入れる
# （起動時刻を読めなければ空。空の launcher は以後「生存していない」と扱い、シグナルも送らない。
# その pid が直接の子として生存し続けていれば、後始末で残存として報告し終了コード 4 にする）。
# 引数は配列で直接 exec する（eval・sh -c を使わない）。supervisor とその子孫へ ulimit 等のリソース制限は
# 掛けない（コンテナ内の書き込みが失敗して計測条件が変わるため）。標準出力・標準エラーは
# log_collector_start が用意した FIFO（<logfile>.fifo）へ流し、ログの上限は収集プロセス側で設ける
# （supervisor は標準出力が FIFO であることを要求する）。
ln_spawn() { # <id> <logfile>
  (
    close_extra_fds
    build_demote "FANDHE_BENCH_OWNER=${owner_tok}.s${#pids[@]}"
    exec "${DEM[@]}" "$systemd_run" --user --scope --quiet --collect "--unit=$(scope_unit "${#pids[@]}")" -p Delegate=yes -- "$sup_bin" start --root "$user_tmp/state" "$1" </dev/null >"$2.fifo" 2>&1
  ) &
  LAST_PID=$!
  # FANDHE_CONCURRENT_MEMORY_SELFTEST_SIGNAL_IN_SPAWN は selftest が「launcher を起動した直後、pid を
  # 登録する前にシグナルを受ける」状況を模すための専用フック（その launcher も回収されることを照合する）。
  if [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST:-}" = "1" ] && [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST_SIGNAL_IN_SPAWN:-}" = "1" ]; then
    kill -TERM "$$"
  fi
  LAST_START=""
  if read_starttime "$LAST_PID"; then LAST_START="$ST"; fi
  # FANDHE_CONCURRENT_MEMORY_SELFTEST_STALE_START は selftest が「記録した起動時刻と一致しない pid
  # （再利用された pid）」を模すための専用フック。一致しない pid へはシグナルを送らないことを照合する。
  if [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST:-}" = "1" ] && [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST_STALE_START:-}" = "1" ]; then
    LAST_START="0"
  fi
}

# pid p の子（全スレッド分）を children へ入れる。children ファイルが無い環境では PPid 走査。
# 存在するのに読めない一覧（権限不足・スレッドの終了）が 1 つでもあれば 1 を返す。読めた分だけで成功に
# すると、読めなかったスレッドの子孫が集計から抜けて過少計上になるため（CORE-9・SUP-1）。プロセス p 自体が
# 消えた場合は 0（消滅は呼び出し側がメモリ値の読み取り時に検出して走査をやり直す）。
ln_children() {
  local p="$1" f d line got=0 ppid
  children=()
  for f in "$proc/$p/task/"*/children; do
    # glob が一致しない（children 非対応のカーネル）場合はパターン文字列のまま来るので除く。
    [ -e "$f" ] || continue
    got=1
    # 空の一覧（子なし）でも read は非 0 を返すので、終了コードでは open の失敗と区別できない。番兵を
    # 入れておき、read が実行されなかった（open に失敗した）場合だけ番兵が残ることで判定する。
    line=("unread")
    read -ra line 2>/dev/null <"$f" || true
    if [ "${line[0]:-}" = "unread" ]; then
      [ -d "$proc/$p" ] || return 0
      return 1
    fi
    children+=("${line[@]}")
  done
  [ "$got" -eq 0 ] || return 0
  [ -d "$proc/$p" ] || return 0
  for d in "$proc"/[0-9]*/status; do
    [ -e "$d" ] || continue
    ppid=""
    if ! read_proc "$d"; then
      # 走査中に終了したプロセスは対象外。存在するのに読めない status は親を判定できないので失敗。
      [ -e "$d" ] || continue
      return 1
    fi
    while IFS= read -r line; do
      case "$line" in
        PPid:*)
          ppid="${line#PPid:}"
          ppid="${ppid//[[:space:]]/}"
          break
          ;;
      esac
    done <<<"$PROC_TEXT"
    if [ "$ppid" = "$p" ]; then
      d="${d%/status}"
      children+=("${d##*/}")
    fi
  done
}

# launcher の pid を根とする子孫（根を含む）を tree_pids へ入れる。根が消えていれば 1、プロセス数の
# 上限超過は 2、深さ上限（MAX_DEPTH）に達しても未探索の子孫が残る場合は 3、子プロセス一覧を読めない
# プロセスがある場合は 4 を返す（過少計上を成功にしない）。失敗時の tree_pids は「それまでに見つけた分」で、後始末（ln_stop）が利用する。
ln_collect_pids() {
  local root="$1" depth=0 p c cur next
  tree_pids=()
  [ -d "$proc/$root" ] || return 1
  tree_pids=("$root")
  cur=("$root")
  while [ "${#cur[@]}" -gt 0 ] && [ "$depth" -lt "$MAX_DEPTH" ]; do
    next=()
    for p in "${cur[@]}"; do
      ln_children "$p" || return 4
      for c in "${children[@]}"; do
        [[ "$c" =~ $num_re ]] || continue
        tree_pids+=("$c")
        next+=("$c")
        [ "${#tree_pids[@]}" -le "$MAX_TREE" ] || return 2
      done
    done
    cur=("${next[@]}")
    depth=$((depth + 1))
  done
  [ "${#cur[@]}" -eq 0 ] || return 3
  return 0
}

# 直近の ln_collect_pids の結果（根を除く子孫）を「pid:起動時刻」で known[i] へ追記する。launcher が
# 子孫より先に死ぬと親子関係をたどれなくなる（子は親を失って再親化される）ため、生存中に観測した
# 子孫を覚えておき、後始末で起動時刻が一致するもの（pid 再利用でないもの）にだけ SIGKILL を送る。
record_tree() { # <i>
  local i="$1" pid desc
  for pid in "${tree_pids[@]:1}"; do
    if read_starttime "$pid"; then
      desc="${pid}:${ST}"
      case " ${known[i]:-} " in
        *" ${desc} "*) ;;
        *) known[i]="${known[i]:-}${desc} " ;;
      esac
    fi
  done
}

# supervisor が標準出力（ログ）へ `FCSUP1 OK <pid>` 行を出したか（起動完了の明示的な ready 状態）。
# ログは収集プロセスが LOG_MAX_KIB KiB で打ち切るため、読む量もその範囲に収まる。
ln_ready() { # <logfile>
  [ -r "$1" ] && grep -qxE -- 'FCSUP1 OK [1-9][0-9]{0,9}' "$1" 2>/dev/null
}

# 集計対象の pid が本計測への帰属を証明できるか。supervisor 自身は spawn した直接の子（起動時刻の一致を ln_alive が確認）、
# 子孫は record_tree が生存中に記録した「pid:起動時刻」と一致するもの。環境変数トークンも補助の根拠にする
# （supervisor は dumpable=0 で environ を読めず、コンテナ側は環境変数を継承しないため、トークンだけでは足りない）。
tracked_pid() { # <i> <pid>
  if [ "$2" = "${pids[$1]}" ] && ln_alive "$1"; then return 0; fi
  if read_starttime "$2"; then
    case " ${known[$1]:-} " in *" $2:${ST} "*) return 0 ;; esac
  fi
  owned_by_token "$2"
}

# 実 /proc 上で pid の real uid が --run-as の利用者か（疑似 /proc ではなく実プロセスの所有者。読めなければ 1）。
real_uid_is_target() { # <pid>
  local line a
  read_proc "/proc/$1/status" || return 1
  while IFS= read -r line; do
    case "$line" in
      Uid:*)
        read -r _ a _ <<<"$line" || true
        # 終了状態は明示的に返す（bash 5.2 では、リダイレクト付きループ内の引数なし return が直前の [ ] の結果を返さず、
        # 一致していても失敗扱いになることを CI〔Ubuntu 24.04・bash 5.2〕で確認した）。
        if [ "$a" = "$ra_uid" ]; then return 0; fi
        return 1
        ;;
    esac
  done <<<"$PROC_TEXT"
  return 1
}

# 環境変数トークン FANDHE_BENCH_OWNER が一致する生存プロセス（launcher の孤児化した子孫を含む）を
# 「pid:起動時刻」で OWNED へ入れる。トークンは実行ごとの乱数。列挙からシグナル送信までの間の pid
# 再利用に備え、送信時は起動時刻とトークンを再照合する（owned_kill）。
owned_scan() {
  local f p tok_re="${owner_tok//./\\.}"
  OWNED=()
  [ -n "$owner_tok" ] || return 0
  while IFS= read -r f; do
    p="${f#"$proc"/}"
    p="${p%%/*}"
    [[ "$p" =~ $num_re ]] || continue
    # root で実行すると全利用者の environ を読めてしまうため、実プロセスの real uid が対象の利用者のものだけに絞る（最小権限）。
    if real_uid_is_target "$p" && read_starttime "$p" && proc_alive "$p"; then
      OWNED+=("${p}:${ST}")
      case "$owned_pids" in *" ${p} "*) ;; *) owned_pids="${owned_pids}${p} " ;; esac
    fi
  done < <(grep -lzE -- "^FANDHE_BENCH_OWNER=${tok_re}\.s[0-9]+\$" "$proc"/[0-9]*/environ 2>/dev/null || true)
}

# pid の environ が実行ごとのトークンを継承しているか（読めない・無ければ失敗）。
owned_by_token() { # <pid>
  [ -n "$owner_tok" ] || return 1
  local tok_re="${owner_tok//./\\.}"
  [ -r "$proc/$1/environ" ] && grep -qzE -- "^FANDHE_BENCH_OWNER=${tok_re}\.s[0-9]+\$" "$proc/$1/environ" 2>/dev/null
}

# OWNED の各プロセスへ、トークンと起動時刻を再照合してから SIGKILL を送る。
owned_kill() {
  local desc pid
  for desc in "${OWNED[@]}"; do
    pid="${desc%%:*}"
    if owned_by_token "$pid"; then sig_same_proc KILL "$pid" "${desc#*:}"; fi
  done
}

any_alive() {
  local i
  for i in "${!pids[@]}"; do
    if ln_alive "$i"; then return 0; fi
  done
  return 1
}

# スロット i の supervisor が標準出力（ログ）へ出した `FCSUP1 OK <pid>`（コンテナ側 init のホスト上の pid）を返す。
# 無ければ空。複数行あれば最初の 1 件。ログは収集プロセスが LOG_MAX_KIB KiB で打ち切るため読む量は上限内。
ln_init_pid() { # <i>
  local f="$tmpdir/${id_prefix}-${t}-$(($1 + 1)).log"
  [ -r "$f" ] || return 0
  sed -n 's/^FCSUP1 OK \([1-9][0-9]\{0,9\}\)$/\1/p' "$f" 2>/dev/null | head -n 1 || true
}

# known[i]（生存中に記録した「pid:起動時刻」）に init の pid（$2）があれば 0。pid が空なら失敗。
init_in_known() { # <i> <init pid>
  local desc
  [ -n "$2" ] || return 1
  # 報告された pid が launcher 自身なら、launcher は生存中の同一性（起動時刻）で追跡・回収している。
  [ "$2" != "${pids[$1]:-}" ] || return 0
  for desc in ${known[$1]:-}; do
    [ "${desc%%:*}" = "$2" ] && return 0
  done
  return 1
}

# CLI の <stop|delete> を、引数のスロットごとに降格して並列に呼ぶ（SUP-9・OCI-6）。成功したスロットを CLI_OK へ入れる。
# - 1 回の上限は min(--timeout, 10) 秒。失敗・期限切れは呼び出し元の fallback に任せ、ここでは失敗にしない（REPAIR-5）
# - delete は委譲スコープの中で呼ぶ（外からは cgroup の検出に失敗しうる。crates/cli の run_delete の doc）
ln_cli() { # <stop|delete> <スロット番号>...
  local op="$1" i lim rc
  local -a jp=() js=() pre=()
  shift
  CLI_OK=()
  lim="$timeout_s"
  [ "$lim" -le 10 ] || lim=10
  for i in "$@"; do
    pre=()
    [ "$op" = stop ] || pre=("$systemd_run" --user --scope --quiet --collect "--unit=$(scope_unit "$i")-d" -p Delegate=yes --)
    (
      close_extra_fds
      build_demote
      exec timeout --kill-after=2 "$lim" "${DEM[@]}" "${pre[@]}" "$cli_bin" --root "$user_tmp/state" "$op" "${id_prefix}-${t}-$((i + 1))" </dev/null >/dev/null 2>&1
    ) &
    jp+=("$!")
    js+=("$i")
  done
  for i in "${!jp[@]}"; do
    # trap を置いたシグナルで wait は子の終了前に戻るため、子が残っていれば待ち直す
    while :; do
      rc=0
      wait "${jp[i]}" || rc=$?
      if [ "$rc" -eq 0 ]; then
        CLI_OK+=("${js[i]}")
        break
      fi
      if [ "$rc" -le 128 ] || ! kill -0 "${jp[i]}" 2>/dev/null; then break; fi
    done
  done
  printf 'info: cli-%s: %d/%d ok\n' "$op" "${#CLI_OK[@]}" "$#" >&2 || true
}

# 生存中の launcher へ CLI の stop を送り、受理されたものが自分から終わるのを <猶予> 秒まで待つ。終わったスロットを
# STOPPED（delete の対象）へ入れる。stop は 10 秒以下の期限で打ち切り、猶予後の SIGKILL の前に切れうるため、残ったものは
# 呼び出し元の照合つき SIGTERM・SIGKILL が回収する。
ln_cli_stop() { # <猶予秒>
  local i waited=0
  local -a live=()
  STOPPED=()
  for i in "${!pids[@]}"; do
    if ln_alive "$i"; then live+=("$i"); fi
  done
  [ "${#live[@]}" -gt 0 ] || return 0
  ln_cli stop "${live[@]}"
  while [ "$waited" -lt "$(($1 * 5))" ]; do
    live=()
    for i in "${CLI_OK[@]}"; do
      if ln_alive "$i"; then live+=("$i"); fi
    done
    [ "${#live[@]}" -gt 0 ] || break
    sleep "$POLL_INTERVAL"
    waited=$((waited + 1))
  done
  for i in "${CLI_OK[@]}"; do
    ln_alive "$i" || STOPPED+=("$i")
  done
}

# 全 launcher を停止・回収する（SIGTERM → 期限内に終了しなければ SIGKILL。launcher にも、launcher の
# 消滅後に残った子孫にも、起動時刻が一致するもの＝pid 再利用でないものにだけシグナルを送る）。
# 残存があれば 4 を返す。成功・失敗・シグナルのいずれでも呼ばれる（EXIT trap）。何度呼んでも安全。
# 実行中の TERM / INT / HUP は保留し、終わってから処理する（途中で exit すると再入した ln_stop が
# delete の回収と scopes_gone を飛ばすため）。
ln_stop() {
  local rc=0
  sig_hold
  ln_stop_body || rc=$?
  sig_release "$rc"
  return "$rc"
}

ln_stop_body() {
  local i pid grace desc waited ip cand residual=() del=()
  # launcher を 1 つも登録していなくても、先に起動した収集プロセスは必ず回収する（FIFO の作成失敗や、
  # 収集プロセスの起動中に受けたシグナルで終了する場合。FIFO の open 待ちのまま残さない）。
  # 起動区間へ入った後（need_sweep=1）は pids が空でも以降の処理を省略せず、所有トークンでの走査・
  # 回収・残存確認まで行う（配列は空なので launcher 向けのループは何もしない）。
  if [ "${#pids[@]}" -eq 0 ] && [ "$need_sweep" -eq 0 ]; then
    collectors_stop
    return 0
  fi
  grace="$timeout_s"
  [ "$grace" -le 10 ] || grace=10
  for i in "${!pids[@]}"; do
    # 失敗（根の消滅・上限超過）でも、見つかった分と生存中に記録した分を併せて後始末対象にする。
    ln_collect_pids "${pids[i]}" || true
    record_tree "$i"
    snaps[i]="${known[i]:-}"
    # コンテナの init（FCSUP1 OK で報告された pid）を、起動時刻つきで生存中に記録できていない。launcher の生存・
    # 一時的な中間プロセスの記録・FCSUP1 ERR 等の報告は、init の追跡も未生成も証明しない（最後の記録の後に init が
    # 生まれ、その直後に launcher を止める順序が成立する。実 supervisor の init は所有トークンも継承しない）。
    # 後段で init 自身のトークン観測による帰属も証明できなければ、追跡不能として終了コード 4・状態保持にする（SUP-5）。
    ip="$(ln_init_pid "$i")"
    if ! init_in_known "$i" "$ip"; then untracked_cand="${untracked_cand}${i}:${ip} "; fi
  done
  # 第 1 段は CLI の stop。止まった launcher は以降のシグナルの対象にならない（sig_same_proc が生存を照合する）。
  ln_cli_stop "$grace"
  for i in "${!pids[@]}"; do
    sig_same_proc TERM "${pids[i]}" "${pstart[i]:-}" "$$"
  done
  waited=0
  while [ "$waited" -lt "$((grace * 5))" ] && any_alive; do
    sleep "$POLL_INTERVAL"
    waited=$((waited + 1))
  done
  # FANDHE_CONCURRENT_MEMORY_SELFTEST_NOKILL は selftest が「回収不能」を模すための専用フック。
  if [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST:-}" != "1" ] || [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST_NOKILL:-}" != "1" ]; then
    for i in "${!pids[@]}"; do
      sig_same_proc KILL "${pids[i]}" "${pstart[i]:-}" "$$"
    done
    waited=0
    while [ "$waited" -lt 25 ] && any_alive; do
      sleep "$POLL_INTERVAL"
      waited=$((waited + 1))
    done
    for i in "${!pids[@]}"; do
      for desc in ${snaps[i]}; do
        sig_same_proc KILL "${desc%%:*}" "${desc#*:}"
      done
    done
    # launcher が先に死んで再親化された子孫は、環境変数トークンで所有プロセスとして列挙して回収する。
    owned_scan
    owned_kill
    waited=0
    while [ "$waited" -lt 25 ]; do
      owned_scan
      [ "${#OWNED[@]}" -gt 0 ] || break
      sleep "$POLL_INTERVAL"
      waited=$((waited + 1))
    done
    sleep "$POLL_INTERVAL"
  fi
  # launcher と子孫の停止後にログ収集プロセスを回収する（残存の判定には含めない。本スクリプトが
  # 起動時刻を照合して SIGKILL する直接の子で、計測対象のプロセスではない）。
  collectors_stop
  for i in "${!pids[@]}"; do
    pid="${pids[i]}"
    # 終了済みの launcher だけを wait で回収する。起動時刻を照合できないが本スクリプトの直接の子として
    # 生存しているものは、シグナルを送らずに残存として報告する（黙って残さない）。それ以外の生存
    # プロセス（再利用された pid）は本スクリプトの launcher ではないので、残存にも数えず wait もしない。
    if ln_alive "$i" || own_child_alive "$pid"; then
      case " ${residual[*]:-} " in
        *" pid=${pid} "*) ;;
        *) residual+=("pid=${pid}") ;;
      esac
    elif ! proc_alive "$pid"; then
      wait "$pid" 2>/dev/null || true
    fi
    for desc in ${snaps[i]}; do
      pid="${desc%%:*}"
      if same_proc_alive "$pid" "${desc#*:}"; then
        residual+=("pid=${pid}")
      fi
    done
  done
  owned_scan
  for desc in "${OWNED[@]}"; do
    pid="${desc%%:*}"
    case " ${residual[*]:-} " in
      *" pid=${pid} "*) ;;
      *) residual+=("pid=${pid}") ;;
    esac
  done
  # 追跡不能の確定は残存の有無に関わらず先に行う（残存で戻っても状態を残して手動回収へ進めるため）。
  # 解除できるのは、報告された init の pid そのものが所有トークンを継承していると観測できた場合だけ（別の pid・
  # 別スロットのトークンの観測は不在証明に使わない。init の追跡の証明にならない）。
  for cand in ${untracked_cand}; do
    ip="${cand#*:}"
    case "$owned_pids" in
      *" ${ip:-x} "*) ;;
      *) untracked=1 ;;
    esac
  done
  untracked_cand=" "
  owned_pids=" "
  del=("${STOPPED[@]}")
  STOPPED=()
  pids=()
  pstart=()
  snaps=()
  known=()
  need_sweep=0
  if [ "${#residual[@]}" -gt 0 ]; then
    if [ "$untracked" -eq 1 ]; then
      err "cleanup-failed" "processes still running: ${residual[*]}; a launcher exited before the container init was recorded (state kept at ${tmpdir:-<none>})"
    else
      err "cleanup-failed" "processes still running: ${residual[*]} (state kept at ${tmpdir:-<none>})"
    fi
    keep_tmpdir=1
    return 4
  fi
  if [ "$untracked" -eq 1 ]; then
    err "cleanup-failed" "a launcher exited before the container init was recorded; container-side processes cannot be tracked (state kept at ${tmpdir:-<none>})"
    keep_tmpdir=1
    return 4
  fi
  # 回収を確かめた後に、stop で自分から終わったスロットだけ delete する。失敗は後始末の失敗にしない
  # （状態は呼び出し元の降格した rm -rf が消し、スコープの残りは scopes_gone が見る）。
  [ "${#del[@]}" -eq 0 ] || ln_cli delete "${del[@]}"
  scopes_gone || return 4
  return 0
}

# 本スクリプトが作った systemd スコープ（fc-bench-<token>-*.scope）が cgroupfs に残っていないことを確かめる（own のみ。
# supervisor を回収した後に systemd が空のスコープを片付けるまでの猶予として最大 5 秒ポーリングする）。残っていれば識別子
# （スコープ名）つきで報告して 1。見つけるのは user@<uid>.service 配下に限る。
scopes_gone() {
  local base left waited=0
  [ "$mode" = "own" ] && [ -n "$unit_tok" ] && [ -n "$ra_uid" ] || return 0
  base="${cgroup_fs}/user.slice/user-${ra_uid}.slice/user@${ra_uid}.service"
  [ -d "$base" ] || return 0
  while :; do
    left="$(find -P "$base" -maxdepth 6 -type d -name "fc-bench-${unit_tok}-*.scope" -printf '%f ' 2>/dev/null || true)"
    [ -n "$left" ] || return 0
    [ "$waited" -lt 25 ] || break
    sleep "$POLL_INTERVAL"
    waited=$((waited + 1))
  done
  err "cleanup-failed" "scopes still present: $(sanitize "${left% }")"
  return 1
}

# 利用者所有の作業ディレクトリ（状態ルート・bundle の複製）を後始末する。削除前に root 所有のファイルが無いことを確かめ
# （あれば利用者の領域に root の痕跡を残したことになるので削除せず報告）、削除は降格した rm で行う（root が利用者の管理する
# 木を再帰削除しない）。残れば識別子（パス）つきで報告して 1。成功したら user_tmp を空にする。
user_cleanup() {
  [ -n "$user_tmp" ] || return 0
  [ -e "$user_tmp" ] || { user_tmp=""; return 0; }
  if [ -n "$(find -P "$user_tmp" -user "$root_uid" -print -quit 2>/dev/null)" ]; then
    err "cleanup-failed" "root-owned files remain under the user work directory (user state kept at ${user_tmp})"
    return 1
  fi
  run_demoted rm -rf -- "$user_tmp" </dev/null >/dev/null 2>&1 || true
  if [ -e "$user_tmp" ]; then
    err "cleanup-failed" "the user work directory could not be removed (user state kept at ${user_tmp})"
    return 1
  fi
  user_tmp=""
  return 0
}

# 失敗した試行のログを --failure-log へ写す（REPAIR-4）。成功した試行のログは試行ごとに削除済み。
# root が利用者の領域へ書かないよう、読むのは root、書くのは降格した dd（既存のパスには書かない）に分ける。
save_failure_log() {
  local logs=("$tmpdir"/*.log)
  [ -n "$failure_log" ] && [ -n "$tmpdir" ] && [ -e "${logs[0]}" ] || return 0
  tail -v -n +1 -- "${logs[@]}" 2>/dev/null |
    run_demoted timeout 30 dd "of=$failure_log" bs=64K conv=excl status=none 2>/dev/null ||
    err "output-failed" "cannot write --failure-log (it must be a new file that the --run-as user can create)"
}

# 終了時の後始末（EXIT trap）。後始末の途中で TERM / INT / HUP を再度受けても中断しないよう、最初に
# 3 つのシグナルを無処理（':'）へ切り替える（idle_memory_supervised.sh の cleanup と同じ方式。
# ln_stop は最大 1 分ほど待つため、Ctrl+C の連打や外側 timeout の再送で launcher を残さない）。
on_exit() {
  local rc=$?
  in_exit=1
  # 先にシグナルを無処理にしてから EXIT trap を外す（逆順だと、その間に届いたシグナルの exit で
  # 後始末を通らずに終了する）。
  trap ':' TERM INT HUP
  trap - EXIT
  ln_stop || rc=4
  # dk_stop は計測本体の手前で定義される。それより前（mktemp 失敗等）の exit でも終了コードを変えない。
  if declare -F dk_stop >/dev/null 2>&1; then dk_stop || rc=4; fi
  if [ -n "$out_tmp" ]; then rm -f "$out_tmp"; fi
  # 追跡不能のときは残存確認に必要な状態（ログ・状態ルート）を残し、手動回収へ進めるようにする。
  if [ -n "$user_tmp" ]; then
    if [ "$untracked" -eq 0 ] && [ "$keep_tmpdir" -eq 0 ]; then
      user_cleanup || rc=4
    else
      err "cleanup-failed" "user state kept at ${user_tmp}"
    fi
  fi
  if [ "$rc" -ne 0 ]; then save_failure_log; fi
  if [ -n "$tmpdir" ] && [ "$untracked" -eq 0 ] && [ "$keep_tmpdir" -eq 0 ]; then rm -rf "$tmpdir"; fi
  exit "$rc"
}
trap on_exit EXIT

# TERM / INT / HUP を受けたら 128+signal で exit し、EXIT trap の後始末を必ず通す。以降のシグナルは
# 無処理にして、後始末へ入るまでの間に 2 回目のシグナルで exit し直さないようにする。
# 子プロセスの起動から配列への登録までの間（in_spawn=1）に受けた場合は、記録だけして戻る。登録前に
# 後始末へ入ると、起動済みで未登録の子（launcher は exec 前で所有トークンも持たない）を回収できない。
# 記録したシグナルは登録の直後に spawn_section_end が処理する。
on_signal() { # <終了コード>
  if [ "$in_spawn" -eq 1 ]; then
    pending_sig="$1"
    return 0
  fi
  trap ':' TERM INT HUP
  err "interrupted" "received signal (exit $1); running cleanup"
  exit "$1"
}
trap 'on_signal 143' TERM
trap 'on_signal 130' INT
trap 'on_signal 129' HUP

# 起動〜登録の区間を閉じ、区間中に受けたシグナルがあれば処理する（後始末へ進む）。
spawn_section_end() {
  in_spawn=0
  if [ -n "$pending_sig" ]; then on_signal "$pending_sig"; fi
}

# 後始末（ln_stop・dk_stop）の間、TERM / INT / HUP を記録だけして保留する（held_sig）。
sig_hold() {
  held_sig=""
  trap 'held_sig=143' TERM
  trap 'held_sig=130' INT
  trap 'held_sig=129' HUP
}

# sig_hold を解く。on_exit の中では呼び出し元の無処理（':'）のまま残す。保留したシグナルは <rc> が 0 の
# ときだけ処理する（0 以外なら呼び出し元の exit 4 を優先する。シグナルで exit すると 4 が失われる）。
sig_release() { # <rc>
  [ "$in_exit" -eq 0 ] || return 0
  trap 'on_signal 143' TERM
  trap 'on_signal 130' INT
  trap 'on_signal 129' HUP
  if [ -n "$held_sig" ] && [ "$1" -eq 0 ]; then on_signal "$held_sig"; fi
}

# --- 降格（案 A。own モードだけ）。root で動くのは計測だけで、bundle の複製・create・systemd-run・supervisor の起動は --run-as の
# 利用者へ降格して実行する。呼び出し元は ln_prepare・ln_spawn・user_cleanup・降格のプローブ。降格した側が systemd-run --user を
# 呼ぶ（root が systemd-run -M を呼ぶと root 自身がスコープへ入り、supervisor も root のまま SEC-5 で拒否される）。 ---

# 呼び出したサブシェルの fd 3 以上を閉じる（root が開いた fd を降格後のプロセスへ漏らさない）。bash の `exec {fd}<>` で開いた
# fd は CLOEXEC が付かない。255 は bash が CLOEXEC 付きで持つ内部 fd なので閉じない。サブシェルの中でだけ呼ぶこと。
close_extra_fds() {
  local f n
  for f in "/proc/$BASHPID/fd"/*; do
    n="${f##*/}"
    [[ "$n" =~ ^[0-9]+$ ]] || continue
    [ "$n" -ge 3 ] && [ "$n" -ne 255 ] || continue
    exec {n}>&- 2>/dev/null || true
  done
}

# 降格した起動行の接頭辞（setpriv → env -i の許可リスト）を DEM へ入れる。引数は許可リストへ足す環境変数（NAME=値）。
# setpriv は reuid / regid / initgroups の後に inheritable・ambient capability を空にする。--no-new-privs と bounding-set の
# 全消去は付けない（rootless の user namespace の設定が setuid の newuidmap / newgidmap を使うため。計測条件を変えない）。
# 自己テスト（FANDHE_CONCURRENT_MEMORY_SELFTEST=1）のときだけ、名前が STUB_ で始まる変数と FAKE_PROC をスタブへ通す。
build_demote() { # <NAME=値...>
  local v
  DEM=("$setpriv_bin" "--reuid=${ra_uid}" "--regid=${ra_gid}" --init-groups --inh-caps=-all --ambient-caps=-all -- "$env_bin" -i
    "HOME=${ra_home}" "USER=${run_as}" "LOGNAME=${run_as}" "PATH=/usr/bin:/bin"
    "XDG_RUNTIME_DIR=${ra_rt}" "DBUS_SESSION_BUS_ADDRESS=unix:path=${ra_rt}/bus")
  if [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST:-}" = "1" ]; then
    for v in $(compgen -e); do
      case "$v" in STUB_* | FAKE_PROC) DEM+=("${v}=${!v}") ;; esac
    done
  fi
  DEM+=("$@")
}

# 降格してコマンドを実行する（サブシェルで fd を閉じてから exec。pid は変わらない）。標準入力・出力は呼び出し側で付け替える。
run_demoted() { # <コマンド...>
  (
    close_extra_fds
    build_demote
    exec "${DEM[@]}" "$@"
  )
}

# 降格の検証（起動前。fail-closed）: 降格した id が passwd の uid・gid・補助グループと一致すること。supervisor は 1 つも
# 起動しない。不一致・実行失敗は終了コード 3。
probe_demotion() {
  local u g gs
  u="$(run_demoted timeout 10 id -u 2>/dev/null </dev/null)" || u=""
  g="$(run_demoted timeout 10 id -g 2>/dev/null </dev/null)" || g=""
  gs="$(run_demoted timeout 10 id -G 2>/dev/null </dev/null)" || gs=""
  # shellcheck disable=SC2086 # id -G の出力は空白区切りの数値で、意図して単語分割する
  gs="$(printf '%s\n' $gs | sort -nu | tr '\n' ' ')"
  gs="${gs% }"
  if [ "$u" != "$ra_uid" ] || [ "$g" != "$ra_gid" ] || [ "$gs" != "$ra_groups" ]; then
    err "unsupported-os" "demotion-mismatch: the demoted process does not have the uid, gid and groups of --run-as (setpriv failed or is unusable)"
    exit 3
  fi
}

if [ "$mode" = "own" ]; then
  root_exe_is_safe "$setpriv_bin" || { err "invalid-argument" "--setpriv must be a regular root-owned executable that is not group/other writable"; exit 2; }
  root_exe_is_safe "$env_bin" || { err "unsupported-os" "$env_bin must be a regular root-owned executable that is not group/other writable"; exit 3; }
  if [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST:-}" = "1" ]; then
    [ -z "${FANDHE_CONCURRENT_MEMORY_SELFTEST_ROOT_UID:-}" ] || root_uid="$FANDHE_CONCURRENT_MEMORY_SELFTEST_ROOT_UID"
  fi
  # 対象の利用者の user マネージャが動いていること（systemd-run --user の接続先。linger なしでログアウト済みなら無い）。
  if [ -z "$(find -P "$ra_rt/bus" -maxdepth 0 -type s -user "$ra_uid" -print 2>/dev/null)" ]; then
    err "unsupported-os" "user manager bus for uid ${ra_uid} not found (is the user manager running? e.g. loginctl enable-linger)"
    exit 3
  fi
  probe_demotion
fi

if ! tmpdir="$(mktemp -d)"; then err "invalid-input" "cannot create a temporary directory"; exit 2; fi
# 所有プロセス追跡用の実行ごとの乱数トークン（mktemp が返す英数字のディレクトリ名を流用）。
owner_tok="owner-${tmpdir##*/}"
[[ "$owner_tok" =~ ^[A-Za-z0-9_.-]{1,64}$ ]] || { err "invalid-input" "cannot derive an owner token"; exit 2; }
# スコープ名（systemd の unit 名）に使う接尾辞。英数字以外は x に置き換える。
unit_tok="${tmpdir##*/}"
unit_tok="${unit_tok//[^A-Za-z0-9]/x}"
if [ "$mode" = "own" ]; then
  # 利用者所有の作業ディレクトリは降格した mktemp が作る（root は利用者の領域に書かない）。返ったパスは形式と所有者を検証する。
  if ! user_tmp="$(run_demoted mktemp -d /tmp/fandhe-concurrent-user.XXXXXX 2>/dev/null </dev/null)"; then
    user_tmp=""
    err "invalid-input" "cannot create the user work directory"
    exit 2
  fi
  # 検証に失敗しても、mktemp が作ったディレクトリを黙って残さない。形式が合わないパスは何を指すか信用できないため削除はせず
  # （降格した rm でも対象を取り違えうる）、表示できる文字だけならパスを報告する。形式は合うが所有者が違う場合は、
  # 利用者のものでないので削除せず、パスを報告する。どちらも手動で確認・回収する。
  if ! [[ "$user_tmp" =~ ^/tmp/fandhe-concurrent-user\.[A-Za-z0-9]{6}$ ]]; then
    if [[ "$user_tmp" =~ ^/[A-Za-z0-9._/-]{1,200}$ ]]; then
      err "invalid-input" "the user work directory has an unexpected path format; it was left in place and not removed (path: ${user_tmp})"
    else
      err "invalid-input" "the user work directory has an unexpected path format (unprintable); it was left in place and not removed"
    fi
    user_tmp=""
    exit 2
  fi
  # 自己テストだけ、所有者の検査対象 uid を差し替えられる（他人所有のディレクトリを自己テストでは作れないため）。
  chk_uid="$ra_uid"
  if [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST:-}" = "1" ] && [ -n "${FANDHE_CONCURRENT_MEMORY_SELFTEST_USER_TMP_OWNER_UID:-}" ]; then
    chk_uid="$FANDHE_CONCURRENT_MEMORY_SELFTEST_USER_TMP_OWNER_UID"
  fi
  if [ -z "$(find -P "$user_tmp" -maxdepth 0 -type d -user "$chk_uid" -print 2>/dev/null)" ]; then
    err "invalid-input" "the user work directory is not owned by --run-as user; it was left in place and not removed (path: ${user_tmp})"
    user_tmp=""
    exit 2
  fi
fi

# --- メモリ値の読み取り（読めない・数値でないものは 0 として足さず失敗にする） ---

# procfs のファイルを lseek せず一度に読み、PROC_TEXT へ入れる。read の行読みは lseek で戻るたびに中身が
# 作り直され、前の行（State・FDSize・Rss など）の桁が変わると行がずれて読めるため。$(<file) は使わない。
# bash 5.2 では、プロセスが終わって開けないときに set -e でスクリプトごと無言で終わるため。
read_proc() { # <file>
  PROC_TEXT=""
  { PROC_TEXT="$(cat -- "$1")"; } 2>/dev/null
}

# <file> <key> → 値を READ_KB へ。0 = 成功、1 = 読めない／キー無し、3 = 数値でない。
read_kb() {
  local line v
  READ_KB=""
  [ -r "$1" ] || return 1
  read_proc "$1" || return 1
  while IFS= read -r line; do
    case "$line" in
      "$2:"*)
        v="${line#*:}"
        v="${v//[[:space:]]/}"
        v="${v%kB}"
        [[ "$v" =~ $num_re ]] || return 3
        READ_KB="$v"
        return 0
        ;;
    esac
  done <<<"$PROC_TEXT" || return 1
  return 1
}

# コンテナ i のツリーを集計する。結果は m_pss・m_rss・m_n。0 = 成功、1 = 無効（m_reason に理由）。
measure_container() {
  local i="$1" attempt=0 pid rc vanished unreadable=0
  m_reason=""
  while [ "$attempt" -lt "$MAX_SCAN_ATTEMPTS" ]; do
    attempt=$((attempt + 1))
    m_pss=0
    m_rss=0
    m_n=0
    vanished=0
    rc=0
    ln_collect_pids "${pids[i]}" || rc=$?
    record_tree "$i"
    # 子プロセス一覧を読めない（4）のは、走査中のスレッド終了など一時的な場合があるのでやり直す。
    # 続く場合は試行回数の上限で process-tree-unreadable として失敗にする。
    if [ "$rc" -eq 4 ]; then unreadable=1; continue; fi
    unreadable=0
    if [ "$rc" -ne 0 ]; then m_reason="process-tree-unavailable"; return 1; fi
    # 計測時点でも起動条件（ツリーのプロセス数 >= --min-procs）を満たすこと。満たさなければ過少計上。
    if ! ln_alive "$i" || [ "${#tree_pids[@]}" -lt "$min_procs" ]; then
      m_reason="process-tree-too-small"
      return 1
    fi
    # 計測直前にも launcher の ready 状態を確認する（起動途中のプロセスを成功として公開しない）。
    if ! ln_ready "$tmpdir/${id_prefix}-${t}-$((i + 1)).log"; then
      m_reason="launcher-not-ready" # supervisor が FCSUP1 OK を出していない
      return 1
    fi
    # 計測の直前に、supervisor が対象の利用者へ降格済みで、その user マネージャの委譲スコープに入っていることを確かめる
    # （root のまま・別の利用者・スコープ外のプロセスの PSS を成功として公開しない）。m_reason は verify_demotion が設定する。
    verify_demotion "$i" || return 1
    for pid in "${tree_pids[@]}"; do
      # 後始末（記録済みの同一性・トークン照合）で回収できないプロセスを含む計測は成功にしない（所有権を追跡できない）。
      if ! tracked_pid "$i" "$pid"; then
        if [ ! -e "$proc/$pid" ]; then vanished=1; break; fi
        m_reason="untracked-process"
        return 1
      fi
      rc=0
      read_kb "$proc/$pid/smaps_rollup" Pss || rc=$?
      if [ "$rc" -eq 0 ]; then
        m_pss=$((m_pss + READ_KB))
        rc=0
        read_kb "$proc/$pid/status" VmRSS || rc=$?
        if [ "$rc" -eq 0 ]; then m_rss=$((m_rss + READ_KB)); fi
      fi
      if [ "$rc" -ne 0 ]; then
        if [ ! -e "$proc/$pid" ]; then vanished=1; break; fi
        m_reason="unreadable-memory-value"
        if [ "$rc" -eq 3 ]; then m_reason="non-numeric-memory-value"; fi
        return 1
      fi
      m_n=$((m_n + 1))
    done
    if [ "$vanished" -eq 0 ]; then return 0; fi
  done
  m_reason="process-tree-unstable"
  if [ "$unreadable" -eq 1 ]; then m_reason="process-tree-unreadable"; fi
  return 1
}

container_ok() { # <i>
  local rc=0
  ln_alive "$1" || return 1
  ln_ready "$tmpdir/${id_prefix}-${t}-$(($1 + 1)).log" || return 1
  ln_collect_pids "${pids[$1]}" || rc=$?
  record_tree "$1"
  [ "$rc" -eq 0 ] || return 1
  [ "${#tree_pids[@]}" -ge "$min_procs" ]
}

# --- アイドル時の CPU 使用量（--idle-window） ---

# 起動からの経過時間（10 ms 刻み）を UPTIME_USEC へ入れる。壁時計は時刻の補正で進み方が変わるため使わない。
read_uptime() {
  read_proc /proc/uptime || return 1
  [[ "$PROC_TEXT" =~ ^([0-9]{1,10})\.([0-9]{2})\  ]] || return 1
  UPTIME_USEC=$((10#${BASH_REMATCH[1]}${BASH_REMATCH[2]} * 10000))
}

# pid がいる cgroup を cpu_cgs へ集める。1 つでも読めない・ルート cgroup（他の処理も入る）なら 1。
cpu_find_cgroups() { # <pid>...
  local p
  cpu_cgs=()
  for p in "$@"; do
    read_proc "$proc/$p/cgroup" || return 1
    [[ "$PROC_TEXT" =~ (^|$'\n')0::(/[^$'\n']+) ]] || return 1
    cpu_cgs["${BASH_REMATCH[2]}"]=1
  done
}

# cpu_cgs の usage_usec の合計を CPU_USEC へ、足した件数を CPU_N へ入れる。cpu.stat は子孫の分を含むため、祖先も cpu_cgs にある cgroup は足さない。
cpu_read_cgroups() {
  local cg up
  CPU_USEC=0
  CPU_N=0
  for cg in "${!cpu_cgs[@]}"; do
    up="${cg%/*}"
    while [ -n "$up" ] && [ -z "${cpu_cgs["$up"]:-}" ]; do up="${up%/*}"; done
    [ -z "$up" ] || continue
    read_proc "${cgroup_fs}${cg}/cpu.stat" || return 1
    [[ "$PROC_TEXT" =~ (^|$'\n')usage_usec\ ([0-9]{1,15})($'\n'|$) ]] || return 1
    CPU_USEC=$((CPU_USEC + 10#${BASH_REMATCH[2]}))
    CPU_N=$((CPU_N + 1))
  done
}

# 常駐デーモンの utime + stime（tick）の合計を CPU_TICKS へ、起動時刻の並びを CPU_STARTS へ入れる。
cpu_read_daemons() { # <pid>...
  local p stat_f
  CPU_TICKS=0
  CPU_STARTS=""
  for p in "$@"; do
    read_proc "$proc/$p/stat" || return 1
    read -ra stat_f <<<"${PROC_TEXT##*) }"
    [[ "${stat_f[11]:-} ${stat_f[12]:-} ${stat_f[19]:-}" =~ ^[0-9]{1,15}\ [0-9]{1,15}\ [0-9]+$ ]] || return 1
    CPU_TICKS=$((CPU_TICKS + stat_f[11] + stat_f[12]))
    CPU_STARTS+=" ${stat_f[19]}"
  done
}

# 全コンテナを動かしたまま --idle-window 秒待ち、その間の CPU 使用量を IDLE_JSON（trial_results の追加フィールド）へ入れる。
# - 前提: cpu_pids に PSS を数えた全プロセスの pid。引数は、そのうち常駐デーモンの pid（内訳 daemon_usec に使う）
# - 戻り値: 読めない・cgroup が消えた・値が減った・デーモンが入れ替わったら 1。コンテナの生存は呼び出し元が続けて確かめる
measure_idle_cpu() { # [<daemon pid>...]
  local i t0 u0 k0 s0 elapsed usage ticks
  IDLE_JSON=""
  [ "$idle_window" -gt 0 ] || return 0
  cpu_find_cgroups "${cpu_pids[@]}" || return 1
  read_uptime || return 1
  t0="$UPTIME_USEC"
  cpu_read_cgroups || return 1
  cpu_read_daemons "$@" || return 1
  u0="$CPU_USEC" k0="$CPU_TICKS" s0="$CPU_STARTS"
  # 1 秒刻み（シグナル後の後始末を遅らせない）
  for ((i = 0; i < idle_window; i++)); do sleep 1; done
  read_uptime || return 1
  elapsed=$((UPTIME_USEC - t0))
  cpu_read_cgroups || return 1
  cpu_read_daemons "$@" || return 1
  usage=$((CPU_USEC - u0))
  ticks=$((CPU_TICKS - k0))
  [ "$CPU_STARTS" = "$s0" ] && [ "$elapsed" -gt 0 ] && [ "$usage" -ge 0 ] && [ "$ticks" -ge 0 ] || return 1
  IDLE_JSON=", \"idle_cpu\": {\"window_usec\": ${elapsed}, \"usage_usec\": ${usage}, \"daemon_usec\": $((ticks * 1000000 / $(getconf CLK_TCK))), \"cgroup_count\": ${CPU_N}, \"counted\": \"${IDLE_COUNTED}\"}"
}

mem_available() {
  if read_kb /proc/meminfo MemAvailable; then printf '%s' "$READ_KB"; else printf '0'; fi
}

# 起動数不足の詳細（未起動 ID とログ末尾。件数・行数上限つき）を stderr へ出す。
report_unstarted() { # <trial>
  local i shown=0 id line sz
  for i in "${!pids[@]}"; do
    [ "${ok_flags[i]}" = "1" ] && continue
    [ "$shown" -lt "$MAX_REPORT_IDS" ] || break
    shown=$((shown + 1))
    id="${id_prefix}-$1-$((i + 1))"
    err "unstarted" "id=${id}"
    if [ -r "$tmpdir/$id.log" ]; then
      # ログが上限に達していれば、それ以降の出力（`FCSUP1 OK` を含む）は記録されていないことを示す。
      sz="$(wc -c <"$tmpdir/$id.log" 2>/dev/null || true)"
      sz="${sz//[[:space:]]/}"
      if [[ "$sz" =~ $num_re ]] && [ "$sz" -ge "$((LOG_MAX_KIB * 1024))" ]; then
        err "unstarted-log-truncated" "id=${id} bytes=${sz} limit_kib=${LOG_MAX_KIB}"
      fi
      while IFS= read -r line; do
        err "unstarted-log" "${id}: $(sanitize "$line")"
      done < <(tail -n "$MAX_LOG_TAIL" "$tmpdir/$id.log" 2>/dev/null || true)
    fi
  done
}

# --- 結果の公開と report モード（TASK-50.2） ---

# 結果（out_buf）を公開する。全試行（report では両入力）の検証後に 1 回だけ呼ぶ（失敗した計測結果を正規の
# 成果物として残さない）。--output 指定時は ln -T、未指定時は標準出力。
publish_out() {
  if [ -n "$output" ]; then
    if ! out_tmp="$(mktemp "${output}.XXXXXX" 2>/dev/null)"; then err "output-failed" "cannot create temporary file next to the output"; exit 2; fi
    if ! printf '%s' "$out_buf" 2>/dev/null >"$out_tmp"; then err "output-failed" "cannot write temporary file"; exit 2; fi
    # ln -T（link(2)）で公開する（startup_latency.sh の publish_result と同じ方式）。出力先が種別を問わず
    # 既に存在すれば失敗し、symlink を辿らず、ディレクトリ内へも作らない。計測中に同名のファイルが
    # 作られていても上書きしない。一時ファイルは成功・失敗のどちらでも消す（失敗時は EXIT trap）。
    if ! ln -T -- "$out_tmp" "$output" 2>/dev/null; then
      err "output-failed" "cannot publish output (it may already exist, or hard links are unsupported)"
      exit 2
    fi
    rm -f -- "$out_tmp" || true
    out_tmp=""
  else
    if ! printf '%s' "$out_buf" 2>/dev/null; then err "output-failed" "cannot write to stdout"; exit 2; fi
  fi
}

readonly RESULT_MAX_BYTES=1048576

# report の入力（own・docker の結果ファイル）を非信頼 JSON として検証し、単一行の JSON を標準出力へ返す
# （違反は 2）。symlink・非通常ファイル・1 MiB 超を拒否し、mode と method は固定値で照合する（入力の自己申告で
# methods_differ を偽装させない）。N/N 起動・PSS 0 なし・中央値の再計算一致を要求する（CORE-9。無効な計測を
# 比較に混ぜない）。試行ごとの pss_total_kb は正の整数（kB）に限る。docker の結果は内訳（daemon_pss_kb・
# containers_pss_kb が非負の整数、daemon_process_count が正の整数）と、内訳の合計が pss_total_kb に一致する
# ことも要求する（内訳は #219 で人間が比較に使う値のため、矛盾した入力からレポートを作らない）。
# idle_cpu は、全試行にあって型と範囲が正しいか、どの試行にも無いかのどちらかに限る。daemon_usec <= usage_usec は
# 求めない（daemon_usec は 10 ms 刻みの別の数え方で、使用量が小さいと丸めで usage_usec を超えうる）。
load_result_file() { # <オプション名> <ファイル> <own|docker>
  local opt="$1" f="$2" want="$3" want_method size obj
  case "$want" in
    own) want_method="launcher-tree" ;;
    docker) want_method="docker-daemons-and-shim-trees" ;;
    *) err "invalid-result" "unsupported mode $want"; exit 2 ;;
  esac
  if [ -L "$f" ] || [ ! -f "$f" ]; then
    err "invalid-result" "$opt must be a regular file (symlink not allowed)"
    exit 2
  fi
  size="$(wc -c <"$f" 2>/dev/null)" || size=""
  size="${size//[[:space:]]/}"
  if ! [[ "$size" =~ $num_re ]] || [ "$size" -gt "$RESULT_MAX_BYTES" ]; then
    err "invalid-result" "$opt must be at most $RESULT_MAX_BYTES bytes"
    exit 2
  fi
  if ! obj="$(jq -cs --arg mode "$want" --arg method "$want_method" --arg counted "$IDLE_COUNTED" '
    def near($a; $b): (($a - $b) | if . < 0 then -. else . end) < 0.000001;
    def posint($x): ($x | type) == "number" and $x == ($x | floor) and $x >= 1;
    def nonnegint($x): ($x | type) == "number" and $x == ($x | floor) and $x >= 0;
    def breakdown_ok: if $mode == "docker"
      then nonnegint(.daemon_pss_kb) and nonnegint(.containers_pss_kb) and posint(.daemon_process_count)
        and (.daemon_pss_kb + .containers_pss_kb) == .pss_total_kb
      else true end;
    def idle_ok: (type == "object") and posint(.window_usec) and nonnegint(.usage_usec) and nonnegint(.daemon_usec)
      and posint(.cgroup_count) and .counted == $counted;
    if length == 1 then .[0] else error("not a single JSON value") end
    | if (type == "object" and .schema_version == 1 and .benchmark == "concurrent_memory"
        and .mode == $mode and .method == $method
        and posint(.count) and .count <= 1024 and posint(.trials) and .trials <= 20
        and .n_started_min == .count)
      then . else error("unexpected result schema") end
    | .count as $c
    | ("concurrent_\($c)_pss_median_kb") as $k
    | .trial_results as $tr
    | if ($tr | type) == "array" and ($tr | length) == .trials
        and ($tr | all(type == "object" and .n_expected == $c and .n_started == $c and .zero_pss_count == 0
          and posint(.pss_total_kb) and breakdown_ok))
        and (all($tr[]; has("idle_cpu") | not) or all($tr[]; .idle_cpu | idle_ok))
        and (.metrics[$k].unit == "kB") and (.metrics[$k].value | type) == "number" and .metrics[$k].value > 0
      then ([$tr[].pss_total_kb] | sort) as $t
        | ($t | length) as $n
        | (if $n % 2 == 1 then $t[($n - 1) / 2] else ($t[$n / 2 - 1] + $t[$n / 2]) / 2 end) as $med
        | if near(.metrics[$k].value; $med) then . else error("median does not match trial_results") end
      else error("trial_results inconsistent with count and trials") end' "$f" 2>/dev/null)"; then
    err "invalid-result" "$opt is not a valid concurrent_memory result with mode=$want method=$want_method (schema_version 1, n_started_min == count, all trials N/N started with no zero PSS, integer pss_total_kb, docker breakdown summing to pss_total_kb, valid idle_cpu in all trials or in none, median recomputed from trial_results)"
    exit 2
  fi
  printf '%s' "$obj"
}

# own・docker の結果を 1 つのレポートへまとめる（TASK-50.2・CORE-9・SUP-1）。分母を揃えるため count の不一致は
# 拒否する。SUP-1（80% 以下）の合否は出さない（#219 で人間が判定。REPAIR-3）。
run_report() {
  local own dk oc dc
  own="$(load_result_file --own-result "$own_result" own)" || exit $?
  dk="$(load_result_file --docker-result "$docker_result" docker)" || exit $?
  oc="$(jq -r '.count' <<<"$own")"
  dc="$(jq -r '.count' <<<"$dk")"
  if [ "$oc" != "$dc" ]; then
    err "invalid-result" "count differs between own ($oc) and docker ($dc); the comparison needs the same container count"
    exit 2
  fi
  if [ "$(jq '.trial_results[0] | has("idle_cpu")' <<<"$own")" != "$(jq '.trial_results[0] | has("idle_cpu")' <<<"$dk")" ]; then
    err "invalid-result" "idle_cpu is present in only one of own and docker; measure both with the same --idle-window"
    exit 2
  fi
  # 検証済みの 2 つの JSON は標準入力で jq へ渡す（printf は bash の組み込み）。--argjson でコマンドライン
  # 引数にすると、1 引数の長さ上限（Linux では 128 KiB）を超える入力で jq を起動できず、load_result_file が
  # 許容するサイズ（RESULT_MAX_BYTES）の結果を統合できない。
  if ! out_buf="$(printf '%s\n%s\n' "$own" "$dk" | jq -s '
    .[0] as $own | .[1] as $docker
    | $own.count as $c
    | ("concurrent_\($c)_pss_median_kb") as $k
    | $own.metrics[$k].value as $o
    | $docker.metrics[$k].value as $d
    | {
        schema_version: 1,
        benchmark: "concurrent_memory_report",
        behavior: ["CORE-9", "SUP-1"],
        task: "TASK-50",
        results: {own: $own, docker: $docker},
        comparison: {
          count: $c,
          own_pss_median_kb: $o,
          docker_pss_median_kb: $d,
          pss_ratio_own_to_docker: ($o / $d),
          pss_reduction_percent: ((1 - $o / $d) * 100),
          methods_differ: ($own.method != $docker.method)
        },
        notes: [
          "own and docker aggregate different process sets (see method); docker includes the dockerd and containerd daemons (see daemon_pss_kb).",
          "no pass/fail verdict is produced; the SUP-1 decision (own at or below 80% of docker) is made by a human (issue 219)."
        ]
      }' 2>/dev/null)"; then
    err "output-failed" "cannot build the report"
    exit 2
  fi
  out_buf+=$'\n'
  publish_out
  echo "concurrent_memory_report: count=${oc} own_pss_median_kb=$(jq -r '.comparison.own_pss_median_kb' <<<"$out_buf") docker_pss_median_kb=$(jq -r '.comparison.docker_pss_median_kb' <<<"$out_buf") ratio=$(jq -r '.comparison.pss_ratio_own_to_docker' <<<"$out_buf")" >&2
  echo "concurrent_memory_report: process sets differ between modes; no verdict is produced (human decision, issue 219)" >&2
}

# --- docker モード（TASK-50.2）。docker CLI・Docker のプロセス構成との接点は dk_* 関数群に隔離する ---
#
# 呼び出し元は計測本体の dk_trials（--mode docker）と、EXIT trap の on_exit（dk_stop）。own モードの
# ln_* 群（launcher の直接の子・FIFO ログの `FCSUP1 OK` 行・環境変数トークンに依存する）は、Docker のプロセスが
# それらを継承しないため再利用できない。共通で使うのは read_kb・ln_collect_pids（任意 pid を根とする
# 子孫の幅優先列挙）・median・出力部だけで、起動・起動完了の判定・集計対象・後始末を dk_* で独立させる。
# 所有の証明は cidfile の 64 桁 16 進 ID（本スクリプトが起動した docker run が書く）だけで、破壊的操作
# （docker rm -f）はこの ID にしか行わない（ラベルは残存確認にだけ使う）。

readonly DK_LABEL_KEY="fandhe.concurrent-memory.run"
readonly hex64_re='^[0-9a-f]{64}$'
DK_STATE=""
DK_PID=""
DK_DAEMONS=()
DK_DOCKERD_N=0
DK_N=0
DK_PENDING=0
dk_ok=()
dk_added=()
declare -A dk_seen=()
acc_pss=0
acc_rss=0
acc_n=0
dk_sleep=0

# docker CLI を timeout で包んで呼ぶ（REPAIR-5）。docker は絶対パスの引数だけを使う（PATH 探索しない）。
dk() { timeout --kill-after=5 "$timeout_s" "$docker" "$@"; }

dk_image_present() { dk image inspect "$image" >/dev/null 2>&1; }

# 稼働中のコンテナが 1 つもないこと。0 = なし、1 = ある、2 = docker の失敗。
dk_no_foreign() {
  local out
  out="$(dk ps -q 2>/dev/null)" || return 2
  [ -z "$out" ]
}

# 稼働中のコンテナのうち、今回の所有 ID（dk_ids。cidfile で検証済み）以外が 1 つもないこと。0 = なし、
# 1 = ある、2 = docker の失敗・不正な出力。dk_no_foreign は計測前の 1 回だけだったため、後続試行の開始時と
# 集計後にも呼び、計測中に別コンテナが起動した場合（その shim は集計対象外だがデーモン負荷には効く）に
# 結果を公開しないようにする（CORE-9・SUP-1）。
dk_check_foreign() {
  local out line own o found
  out="$(dk ps -q --no-trunc 2>/dev/null)" || return 2
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    [[ "$line" =~ $hex64_re ]] || return 2
    found=0
    for o in "${dk_ids[@]}"; do
      if [ "$o" = "$line" ]; then found=1; break; fi
    done
    [ "$found" -eq 1 ] || return 1
  done <<<"$out"
  return 0
}

# dk_check_foreign の結果を失敗終了へ変換する。<phase> は診断用（trial-start・after-measurement）。
dk_require_no_foreign() { # <trial> <phase>
  local rc=0
  dk_check_foreign || rc=$?
  case "$rc" in
    0) ;;
    1) err "foreign-containers-running" "trial=$1 phase=$2 containers other than this run's are running; refusing to publish a distorted aggregate"; exit 1 ;;
    *) err "docker-list-failed" "trial=$1 phase=$2 could not list running containers"; exit 1 ;;
  esac
}

# dockerd・containerd がそれぞれ 1 つだけであること。CLI の接続先デーモンの PID を CLI から特定する手段は
# ないため、複数あると無関係なデーモンの PSS が Docker 基準値へ混入する。一意に特定できない環境は拒否する
# （dind・複数デーモン・システム側と Docker 管理側の containerd 併存を含む。CORE-9・SUP-1）。
dk_require_single_daemons() {
  if [ "$DK_DOCKERD_N" -gt 1 ] || [ "$DK_CONTAINERD_N" -gt 1 ]; then
    err "docker-daemon-ambiguous" "found dockerd=${DK_DOCKERD_N} containerd=${DK_CONTAINERD_N} processes; cannot tell which daemon the docker CLI uses, so refusing to sum unrelated daemons"
    exit 1
  fi
}

# 今回の実行トークンのラベルを持つコンテナの ID（停止中を含む）を DK_LISTED へ入れる。失敗・不正な出力は 1。
dk_list_labeled() {
  local out line
  DK_LISTED=()
  out="$(dk ps -a -q --no-trunc --filter "label=${DK_LABEL_KEY}=${owner_tok}" 2>/dev/null)" || return 1
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    [[ "$line" =~ $hex64_re ]] || return 1
    DK_LISTED+=("$line")
  done <<<"$out"
}

# コンテナ 1 つの State.Status・State.Pid を DK_STATE・DK_PID へ入れる。出力が固定の形でなければ 1
# （docker の出力を検証してから使う）。id は cidfile で検証済みの 64 桁 16 進。
dk_inspect() { # <id>
  local out
  DK_STATE=""
  DK_PID=""
  out="$(dk inspect -f '{{.State.Status}} {{.State.Pid}}' "$1" 2>/dev/null)" || return 1
  if [[ "$out" =~ ^(created|running|paused|restarting|removing|exited|dead)\ (0|[1-9][0-9]{0,9})$ ]]; then
    DK_STATE="${BASH_REMATCH[1]}"
    DK_PID="${BASH_REMATCH[2]}"
    return 0
  fi
  return 1
}

# comm が完全一致で dockerd・containerd のプロセスを DK_DAEMONS へ入れる（PoC-17 の measure_docker と同じ
# 集合。pgrep ではなく $proc/*/comm を走査するので、疑似 /proc でも実 /proc でも同じ挙動になる）。
dk_scan_daemons() {
  local f comm p
  DK_DAEMONS=()
  DK_DOCKERD_N=0
  DK_CONTAINERD_N=0
  for f in "$proc"/[0-9]*/comm; do
    [ -e "$f" ] || continue
    comm=""
    { IFS= read -r comm <"$f"; } 2>/dev/null || true
    case "$comm" in dockerd | containerd) ;; *) continue ;; esac
    p="${f#"$proc"/}"
    p="${p%%/*}"
    [[ "$p" =~ $num_re ]] || continue
    DK_DAEMONS+=("$p")
    if [ "$comm" = "dockerd" ]; then DK_DOCKERD_N=$((DK_DOCKERD_N + 1)); fi
    if [ "$comm" = "containerd" ]; then DK_CONTAINERD_N=$((DK_CONTAINERD_N + 1)); fi
  done
}

# pid の親 pid（status の PPid）を READ_PPID へ入れる。読めない・数値でなければ 1。
read_ppid() {
  local line
  READ_PPID=""
  [ -r "$proc/$1/status" ] || return 1
  read_proc "$proc/$1/status" || return 1
  while IFS= read -r line; do
    case "$line" in
      PPid:*)
        line="${line#PPid:}"
        line="${line//[[:space:]]/}"
        [[ "$line" =~ $num_re ]] || return 1
        READ_PPID="$line"
        return 0
        ;;
    esac
  done <<<"$PROC_TEXT" || return 1
  return 1
}

# コンテナ N 個の docker run をバックグラウンドで同時に起動する（ずらさない。起動競合も計測条件）。
# 配列で直接 exec する（eval・sh -c を使わない）。--privileged・マウント・ポート公開は付けない。
# docker run -d は ID を cidfile へ書いて終了する（コンテナ自体は Docker 側で動き続ける）。
dk_spawn() { # <trial>
  local i=0 id
  dk_cpids=()
  dk_cstart=()
  dk_spawn_at=$SECONDS
  dk_active=1
  while [ "$i" -lt "$count" ]; do
    id="${id_prefix}-$1-$((i + 1))"
    in_spawn=1
    timeout --kill-after=5 "$timeout_s" "$docker" run -d --pull never --cidfile "$tmpdir/cid/$id.cid" \
      --label "${DK_LABEL_KEY}=${owner_tok}" "$image" sleep "$dk_sleep" </dev/null >/dev/null 2>"$tmpdir/cid/$id.err" &
    dk_cpids+=("$!")
    # 起動時刻は起動直後に控える（ln_spawn と同じ。以後のシグナルは起動時刻と親 pid の一致を条件にする）。
    ST=""
    read_starttime "$!" || true
    dk_cstart+=("$ST")
    spawn_section_end
    i=$((i + 1))
  done
}

# 期限で打ち切った docker run の原因を絞る記録を stderr へ出す（#5994・CORE-10）。合否は変えない。
# 作成・開始の時刻（docker 側の記録）と打ち切りの時刻を並べ、作成の前・開始の前・CLI の応答のどこで止まったかを読めるようにする。
# cid=no は作成の応答が無かった、inspect=failed は docker が 5 秒以内に答えなかったか想定外の出力。コンテナ ID は出さない。
dk_report_timeout() { # <id> <起動からの経過秒>
  local cid="" out="" st created started cf="$tmpdir/cid/$1.cid" state="cid=no"
  local re='^(created|running|paused|restarting|removing|exited|dead) [0-9TZ:.+-]+ [0-9TZ:.+-]+$'
  if [ -f "$cf" ] && [ ! -L "$cf" ]; then { IFS= read -r cid <"$cf"; } 2>/dev/null || true; fi
  if [[ "$cid" =~ $hex64_re ]]; then
    out="$(timeout --kill-after=1 5 "$docker" inspect -f '{{.State.Status}} {{.Created}} {{.State.StartedAt}}' "$cid" 2>/dev/null)" || out=""
    state="cid=yes inspect=failed"
    if [[ "$out" =~ $re ]]; then
      read -r st created started <<<"$out"
      state="cid=yes state=${st} created=${created} started=${started}"
    fi
  fi
  err "docker-run-timeout" "id=$1 elapsed_secs=$2 now=$(date -u +%Y-%m-%dT%H:%M:%SZ) ${state}"
}

# 期限切れがあった試行のホストの混み具合（負荷と、CPU・I/O・メモリ待ちの割合）を 1 行ずつ出す。無い項目は飛ばす。
dk_report_host_load() { # <trial>
  local f line
  for f in loadavg pressure/cpu pressure/io pressure/memory; do
    line=""
    { IFS= read -r line <"$proc/$f"; } 2>/dev/null || true
    [ -z "$line" ] || err "docker-run-timeout-host" "trial=$1 ${f}: $(sanitize "$line")"
  done
}

# docker run クライアントの終了を期限つきで待って回収する。期限を過ぎたものは TERM を送る（送信は
# sig_same_proc 経由で、起動時刻と親 pid が一致する場合だけ。timeout は TERM を docker CLI へ中継し、
# --kill-after 後に SIGKILL する）。失敗は件数と先頭数件の stderr 末尾（無害化）を報告する。
# ここで回収するのは timeout プロセスまでで、docker CLI を含む残りの終了確認は dk_stop が行う。
dk_wait_clients() { # <trial>
  local p i alive rc failed=0 shown=0 timed_out=0 expired id line deadline
  deadline=$((SECONDS + timeout_s))
  while :; do
    alive=0
    for p in "${dk_cpids[@]}"; do
      if proc_alive "$p"; then alive=1; break; fi
    done
    [ "$alive" -eq 1 ] || break
    [ "$SECONDS" -lt "$deadline" ] || break
    sleep "$POLL_INTERVAL"
  done
  for i in "${!dk_cpids[@]}"; do
    p="${dk_cpids[i]}"
    sig_same_proc TERM "$p" "${dk_cstart[i]:-}" "$$"
    # 起動時刻を照合できず TERM を送れなかった場合でも、この wait は止まらない。クライアントは
    # timeout --kill-after=5 で包んであり、起動から timeout_s + 5 秒以内に自身と docker CLI を終了させる。
    rc=0
    wait "$p" 2>/dev/null || rc=$?
    if [ "$rc" -ne 0 ]; then
      failed=$((failed + 1))
      # 124 = timeout の期限切れ、137 = --kill-after の SIGKILL、143 = 上の TERM。
      # 表示の上限より後ろの期限切れでもホストの負荷を残すため、上限の判定の外で数える（CORE-10）。
      expired=0
      case "$rc" in 124 | 137 | 143) expired=1 timed_out=1 ;; esac
      if [ "$shown" -lt "$MAX_REPORT_IDS" ]; then
        shown=$((shown + 1))
        id="${id_prefix}-$1-$((i + 1))"
        err "docker-run-failed" "id=${id} exit=${rc}"
        if [ "$expired" -eq 1 ]; then dk_report_timeout "$id" "$((SECONDS - dk_spawn_at))"; fi
        while IFS= read -r line; do
          err "docker-run-log" "${id}: $(sanitize "$line")"
        done < <(tail -n "$MAX_LOG_TAIL" "$tmpdir/cid/$id.err" 2>/dev/null || true)
      fi
    fi
  done
  if [ "$timed_out" -eq 1 ]; then dk_report_host_load "$1"; fi
  dk_cpids=()
  dk_cstart=()
  # 呼び出し元（dk_trials）が失敗試行を公開しないよう、失敗件数を DK_CLIENT_FAILED へ返す。
  DK_CLIENT_FAILED="$failed"
  if [ "$failed" -gt 0 ]; then err "docker-run-failed" "trial=$1 failed=${failed}/${count}"; fi
}

# cidfile から所有を証明できた ID を dk_ids へ入れる（コンテナ i の ID が dk_ids[i]。無効・欠如は空）。
# symlink・通常ファイルでないもの・64 桁小文字 16 進でない内容は証明にならない。
dk_read_cids() { # <trial>
  local i=0 cf v
  dk_ids=()
  while [ "$i" -lt "$count" ]; do
    cf="$tmpdir/cid/${id_prefix}-$1-$((i + 1)).cid"
    v=""
    if [ -f "$cf" ] && [ ! -L "$cf" ]; then
      { IFS= read -r v <"$cf"; } 2>/dev/null || true
    fi
    [[ "$v" =~ $hex64_re ]] || v=""
    dk_ids+=("$v")
    i=$((i + 1))
  done
}

# 全コンテナの状態を確認し、running かつ Pid が正でローカルの /proc に存在し、Pid が以前の確認と同じものの
# 数を DK_N へ、created・restarting（起動途中）が残っているかを DK_PENDING へ入れる。リモートのデーモン
# （Pid がローカルに無い）は起動済みに数えない。
dk_check_all() {
  local i n=0
  DK_PENDING=0
  for i in "${!dk_ids[@]}"; do
    dk_ok[i]=0
    [ -n "${dk_ids[i]}" ] || continue
    dk_inspect "${dk_ids[i]}" || continue
    case "$DK_STATE" in created | restarting) DK_PENDING=1; continue ;; esac
    [ "$DK_STATE" = "running" ] || continue
    [ "$DK_PID" != "0" ] || continue
    [ -d "$proc/$DK_PID" ] || continue
    if [ -n "${dk_pid[i]:-}" ] && [ "${dk_pid[i]}" != "$DK_PID" ]; then continue; fi
    dk_pid[i]="$DK_PID"
    dk_ok[i]=1
    n=$((n + 1))
  done
  DK_N="$n"
}

# 起動数不足の詳細（未起動の通し番号・件数上限つき）を stderr へ出す。コンテナ ID は出さない。
dk_report_unstarted() { # <trial>
  local i shown=0 id line
  for i in "${!dk_ids[@]}"; do
    [ "${dk_ok[i]:-0}" = "1" ] && continue
    [ "$shown" -lt "$MAX_REPORT_IDS" ] || break
    shown=$((shown + 1))
    id="${id_prefix}-$1-$((i + 1))"
    err "unstarted" "id=${id} state=$([ -n "${dk_ids[i]}" ] && echo not-running || echo no-cidfile)"
    while IFS= read -r line; do
      err "unstarted-log" "${id}: $(sanitize "$line")"
    done < <(tail -n "$MAX_LOG_TAIL" "$tmpdir/cid/$id.err" 2>/dev/null || true)
  done
}

# pid 1 つの Pss・VmRSS を acc_* へ加算する（同じ pid は二重に数えない）。0 = 成功、1 = 無効（m_reason）、
# 2 = 消滅（呼び出し側が走査をやり直す）。読めない・数値でない値を 0 として足さない（CORE-9）。
dk_add_pid() { # <pid>
  local rc=0 pss
  [ -z "${dk_seen[$1]:-}" ] || return 0
  read_kb "$proc/$1/smaps_rollup" Pss || rc=$?
  if [ "$rc" -eq 0 ]; then
    pss="$READ_KB"
    read_kb "$proc/$1/status" VmRSS || rc=$?
    if [ "$rc" -eq 0 ]; then
      acc_pss=$((acc_pss + pss))
      acc_rss=$((acc_rss + READ_KB))
      acc_n=$((acc_n + 1))
      dk_seen[$1]=1
      dk_added+=("$1")
      return 0
    fi
  fi
  if [ ! -e "$proc/$1" ]; then return 2; fi
  m_reason="unreadable-memory-value"
  if [ "$rc" -eq 3 ]; then m_reason="non-numeric-memory-value"; fi
  return 1
}

# コンテナ i（init pid = dk_pid[i]）の親を containerd-shim として検証し、shim を根とする子孫ツリー全体を
# acc_* へ加算する。shim が見つからない・comm が containerd-shim で始まらない・1 つの shim を複数コンテナが共有
# している・ツリーに init が含まれない・プロセス数が --min-procs 未満は無効（m_reason）。0 = 成功、1 = 無効。
dk_measure_container() { # <i>
  local i="$1" shim comm attempt=0 rc p unreadable=0 s_pss s_rss s_n
  m_reason=""
  if ! read_ppid "${dk_pid[i]}" || [ "$READ_PPID" -le 1 ]; then m_reason="shim-not-found"; return 1; fi
  shim="$READ_PPID"
  comm=""
  { IFS= read -r comm <"$proc/$shim/comm"; } 2>/dev/null || true
  case "$comm" in containerd-shim*) ;; *) m_reason="shim-comm-mismatch"; return 1 ;; esac
  if [ -n "${dk_seen[$shim]:-}" ]; then m_reason="shared-shim-unsupported"; return 1; fi
  while [ "$attempt" -lt "$MAX_SCAN_ATTEMPTS" ]; do
    attempt=$((attempt + 1))
    s_pss="$acc_pss"
    s_rss="$acc_rss"
    s_n="$acc_n"
    dk_added=()
    rc=0
    ln_collect_pids "$shim" || rc=$?
    # 子プロセス一覧を読めない（4）のは走査中のスレッド終了など一時的な場合があるのでやり直す。
    if [ "$rc" -eq 4 ]; then unreadable=1; continue; fi
    unreadable=0
    if [ "$rc" -ne 0 ]; then m_reason="process-tree-unavailable"; return 1; fi
    if [ "${#tree_pids[@]}" -lt "$min_procs" ]; then m_reason="process-tree-too-small"; return 1; fi
    rc=1
    for p in "${tree_pids[@]}"; do
      if [ "$p" = "${dk_pid[i]}" ]; then rc=0; break; fi
    done
    if [ "$rc" -ne 0 ]; then m_reason="container-not-under-shim"; return 1; fi
    rc=0
    for p in "${tree_pids[@]}"; do
      dk_add_pid "$p" || { rc=$?; break; }
    done
    if [ "$rc" -eq 0 ]; then return 0; fi
    if [ "$rc" -eq 1 ]; then return 1; fi
    # 走査中にプロセスが消えた: 加算を巻き戻して走査をやり直す。
    for p in "${dk_added[@]}"; do unset "dk_seen[$p]"; done
    acc_pss="$s_pss"
    acc_rss="$s_rss"
    acc_n="$s_n"
  done
  m_reason="process-tree-unstable"
  if [ "$unreadable" -eq 1 ]; then m_reason="process-tree-unreadable"; fi
  return 1
}

# docker run クライアント（本スクリプトの直接の子の timeout）に、起動時刻が一致して生存しているものがあるか。
dk_any_client_alive() {
  local j
  for j in "${!dk_cpids[@]}"; do
    if same_proc_alive "${dk_cpids[j]}" "${dk_cstart[j]:-}" "$$"; then return 0; fi
  done
  return 1
}

# 今回の試行のコンテナを止めて残存を確認する。docker run クライアント（timeout と docker CLI）の終了・回収を
# 確認してから cidfile を読み、所有を証明した ID だけを docker rm -f し、ラベルでの一覧が空になることを
# 確認する。クライアントの残存・コンテナの残存・確認不能は 4（ラベルが一致しても所有を証明できないコンテナには触れず、
# 件数だけ報告する）。何度呼んでも安全（EXIT trap からも呼ばれる）。
dk_stop() {
  local f v p i waited=0 alive owned=() rc=0 id o unowned=0 found desc kids="" residual=() nokill=0 noterm=0
  [ "$dk_active" -eq 1 ] || return 0
  # 後始末の途中で TERM / INT / HUP を受けると on_signal 経由の exit で on_exit が走り、dk_active=0 の
  # 状態では dk_stop が no-op になって cidfile・一時ディレクトリが消え、所有コンテナが残る。そのため
  # 後始末の間はシグナルを保留し（sig_hold）、dk_active は削除と残存確認が済むまで 1 のまま保つ。
  sig_hold
  # 起動中の docker run クライアントを先に終える（終了前の中断でコンテナが作られた後に ID を読むため）。
  # 手順は 1) 自然終了を待つ（作成途中の docker run に cidfile を書かせる）、2) 残ったものへ TERM
  # （timeout が docker CLI へ中継し、--kill-after=5 で SIGKILL する）、3) なお残るものは timeout と
  # その子（docker CLI）を起動時刻の照合つきで SIGKILL、4) timeout・docker CLI のどちらも残っていない
  # ことを確認してから cidfile を読む。timeout だけを終了させると docker CLI が孤児として動き続け、
  # cidfile の削除後にコンテナを作り得る。終了を確認できないクライアントは残存として 4 を返す。
  # 自然終了待ちは起動時刻を問わず「直接の子として生存しているか」で見る（シグナルを送らない段階なので、
  # 起動時刻を控えられなかったクライアントの終了も待つ）。
  while [ "$waited" -lt 50 ]; do
    alive=0
    for p in "${dk_cpids[@]}"; do
      if own_child_alive "$p"; then alive=1; break; fi
    done
    [ "$alive" -eq 1 ] || break
    sleep "$POLL_INTERVAL"
    waited=$((waited + 1))
  done
  # FANDHE_CONCURRENT_MEMORY_SELFTEST_NOKILL は selftest が「回収不能」を模すための専用フック（ln_stop と
  # 共通）。FANDHE_CONCURRENT_MEMORY_SELFTEST_DK_NO_TERM は TERM の段階だけを省き、SIGKILL の経路を照合する。
  if [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST:-}" = "1" ] && [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST_NOKILL:-}" = "1" ]; then nokill=1; fi
  if [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST:-}" = "1" ] && [ "${FANDHE_CONCURRENT_MEMORY_SELFTEST_DK_NO_TERM:-}" = "1" ]; then noterm=1; fi
  if [ "$nokill" -eq 0 ]; then
    if [ "$noterm" -eq 0 ] && dk_any_client_alive; then
      for i in "${!dk_cpids[@]}"; do
        sig_same_proc TERM "${dk_cpids[i]}" "${dk_cstart[i]:-}" "$$"
      done
      # timeout の --kill-after（5 秒）が効くまで待つ（余裕を含めて 7 秒）。
      waited=0
      while [ "$waited" -lt 35 ] && dk_any_client_alive; do
        sleep "$POLL_INTERVAL"
        waited=$((waited + 1))
      done
    fi
    for i in "${!dk_cpids[@]}"; do
      if same_proc_alive "${dk_cpids[i]}" "${dk_cstart[i]:-}" "$$"; then
        kill_child_with_kids "${dk_cpids[i]}" "${dk_cstart[i]}"
        kids+="$KILLED_KIDS"
      fi
    done
    waited=0
    while [ "$waited" -lt 25 ]; do
      alive=0
      if dk_any_client_alive; then alive=1; fi
      for desc in $kids; do
        if same_proc_alive "${desc%%:*}" "${desc#*:}"; then alive=1; break; fi
      done
      [ "$alive" -eq 1 ] || break
      sleep "$POLL_INTERVAL"
      waited=$((waited + 1))
    done
  fi
  for i in "${!dk_cpids[@]}"; do
    p="${dk_cpids[i]}"
    # 起動時刻が一致して生存しているもの・起動時刻を照合できないが直接の子として生存しているもの
    # （シグナルを送っていない）は残存として報告し、wait しない（終了を待つと後始末が止まる）。
    if same_proc_alive "$p" "${dk_cstart[i]:-}" "$$" || own_child_alive "$p"; then
      residual+=("pid=${p}")
    else
      wait "$p" 2>/dev/null || true
    fi
  done
  for desc in $kids; do
    if same_proc_alive "${desc%%:*}" "${desc#*:}"; then residual+=("pid=${desc%%:*}"); fi
  done
  dk_cpids=()
  dk_cstart=()
  if [ "${#residual[@]}" -gt 0 ]; then
    # クライアントが残っていると、この後にコンテナを作られても検出できない。残存として 4 を返す
    # （以降の削除と残存確認は、その時点で証明できる分について続ける）。
    err "cleanup-failed" "docker clients still running: ${residual[*]}"
    rc=4
  fi
  for f in "$tmpdir"/cid/*.cid; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    v=""
    { IFS= read -r v <"$f"; } 2>/dev/null || true
    if [[ "$v" =~ $hex64_re ]]; then owned+=("$v"); fi
  done
  if [ "${#owned[@]}" -gt 0 ]; then dk rm -f "${owned[@]}" >/dev/null 2>&1 || true; fi
  if ! dk_list_labeled; then
    err "cleanup-failed" "cannot confirm that all containers of this run were removed"
    rc=4
  elif [ "${#DK_LISTED[@]}" -gt 0 ]; then
    for id in "${DK_LISTED[@]}"; do
      found=0
      for o in "${owned[@]}"; do
        if [ "$o" = "$id" ]; then found=1; break; fi
      done
      if [ "$found" -eq 0 ]; then unowned=$((unowned + 1)); fi
    done
    err "cleanup-failed" "containers of this run still present: ${#DK_LISTED[@]} (not provable by cidfile, left untouched: ${unowned})"
    rc=4
  fi
  rm -f -- "$tmpdir"/cid/*.cid "$tmpdir"/cid/*.err 2>/dev/null || true
  dk_active=0
  # 後始末は完了済みなので、保留したシグナルで exit して on_exit の dk_stop が no-op でも残存しない。
  sig_release "$rc"
  return "$rc"
}

# docker モードの全試行を実行して trial_* 配列・n_started_min を埋める。失敗は結果を公開せず exit 1。
# 計測区間は own と同じ（N/N 起動 → --settle → 集計 → 再確認）で、集計対象だけが違う（デーモン＋各コンテナの
# shim ツリー）。n=0 のベースライン計測はしない（TASK-50.2 の最小構成。内訳は daemon と containers の 2 区分）。
dk_trials() {
  local t=1 i id mem_before mem_after deadline settled n_started rc pss_total rss_total zero_pss
  local d_pss d_n c_pss p c_before
  mkdir -m 700 "$tmpdir/cid" 2>/dev/null || { err "invalid-input" "cannot create the cidfile directory"; exit 1; }
  # コンテナは計測の全期間（起動完了待ち・settle・集計）より長く生きる。後始末は docker rm -f で行う。
  dk_sleep=$((timeout_s + settle + idle_window + 600))
  if ! dk_image_present; then
    err "image-not-present" "image $image is not available locally (or docker failed); run 'docker pull' yourself first"
    exit 1
  fi
  rc=0
  dk_no_foreign || rc=$?
  case "$rc" in
    0) ;;
    1) err "foreign-containers-running" "other containers are running; stop them first (their shims and daemon load would distort the aggregate)"; exit 1 ;;
    *) err "docker-list-failed" "could not list running containers"; exit 1 ;;
  esac
  if ! dk_list_labeled; then err "docker-list-failed" "could not list containers of this run before measuring"; exit 1; fi
  if [ "${#DK_LISTED[@]}" -ne 0 ]; then err "container-id-in-use" "containers of this run already exist; refusing to touch them"; exit 1; fi
  dk_scan_daemons
  if [ "$DK_DOCKERD_N" -lt 1 ]; then err "docker-daemon-not-local" "no dockerd process found locally (remote or rootless daemons are not supported)"; exit 1; fi
  if [ "$DK_CONTAINERD_N" -lt 1 ]; then err "docker-daemon-not-local" "no containerd process found locally (its PSS would be missing from the aggregate)"; exit 1; fi
  dk_require_single_daemons

  while [ "$t" -le "$trials" ]; do
    mem_before="$(mem_available)"
    dk_ids=()
    dk_pid=()
    dk_ok=()
    # 2 試行目以降は前試行の後始末後に別コンテナが起動していないことを確認してから起動する。
    if [ "$t" -gt 1 ]; then dk_require_no_foreign "$t" "trial-start"; fi
    dk_spawn "$t"
    dk_wait_clients "$t"
    if [ "$DK_CLIENT_FAILED" -gt 0 ]; then exit 1; fi
    dk_read_cids "$t"
    # 起動完了待ち（期限つき。REPAIR-5）。作成直後・再起動中のコンテナがなくなれば待たない。
    deadline=$((SECONDS + timeout_s))
    while :; do
      dk_check_all
      [ "$DK_PENDING" -eq 1 ] || break
      [ "$SECONDS" -lt "$deadline" ] || break
      sleep "$POLL_INTERVAL"
    done
    # settle 待機は 1 秒刻みにする（own と同じ。シグナル後の後始末を遅らせない）。
    settled=0
    while [ "$settled" -lt "$settle" ]; do
      sleep 1
      settled=$((settled + 1))
    done
    dk_check_all
    n_started="$DK_N"
    if [ "$n_started" -lt "$count" ]; then
      err "startup-incomplete" "trial=${t} started=${n_started}/${count}"
      dk_report_unstarted "$t"
      exit 1
    fi
    if [ "$n_started" -lt "$n_started_min" ]; then n_started_min="$n_started"; fi

    dk_scan_daemons
    if [ "$DK_DOCKERD_N" -lt 1 ]; then err "docker-daemon-not-local" "no dockerd process found locally"; exit 1; fi
    if [ "$DK_CONTAINERD_N" -lt 1 ]; then err "docker-daemon-not-local" "no containerd process found locally"; exit 1; fi
    dk_require_single_daemons
    dk_seen=()
    acc_pss=0
    acc_rss=0
    acc_n=0
    for p in "${DK_DAEMONS[@]}"; do
      rc=0
      dk_add_pid "$p" || rc=$?
      if [ "$rc" -ne 0 ]; then
        if [ "$rc" -eq 2 ]; then m_reason="daemon-vanished"; fi
        err "measurement-failed" "trial=${t} daemon reason=${m_reason}"
        exit 1
      fi
    done
    d_pss="$acc_pss"
    d_n="$acc_n"
    zero_pss=0
    for i in "${!dk_ids[@]}"; do
      c_before="$acc_pss"
      if ! dk_measure_container "$i"; then
        err "measurement-failed" "trial=${t} id=${id_prefix}-${t}-$((i + 1)) reason=${m_reason}"
        exit 1
      fi
      if [ "$((acc_pss - c_before))" -le 0 ]; then zero_pss=$((zero_pss + 1)); fi
    done
    if [ "$zero_pss" -gt 0 ]; then
      err "measurement-failed" "trial=${t} zero_pss_count=${zero_pss} (refusing to sum containers with PSS 0)"
      exit 1
    fi
    c_pss=$((acc_pss - d_pss))
    pss_total="$acc_pss"
    rss_total="$acc_rss"
    cpu_pids=("${!dk_seen[@]}")
    if ! measure_idle_cpu "${DK_DAEMONS[@]}"; then err "measurement-failed" "trial=${t} reason=idle-cpu-unavailable"; exit 1; fi
    # 集計は 1 コンテナずつ順に行うため、集計中に終了したコンテナがあれば「N 個同時稼働時の集約値」ではない。
    # 全件の再確認で 1 つでも欠けていれば失敗にする（CORE-9。過少計上を公開しない）。
    dk_check_all
    if [ "$DK_N" -lt "$count" ]; then
      err "measurement-failed" "trial=${t} running_after_measurement=${DK_N}/${count} reason=container-exited-during-measurement"
      dk_report_unstarted "$t"
      exit 1
    fi
    dk_require_no_foreign "$t" "after-measurement"
    mem_after="$(mem_available)"
    trial_pss+=("$pss_total")
    trial_rss+=("$rss_total")
    trial_json+=("$(printf '{"trial": %s, "n_expected": %s, "n_started": %s, "zero_pss_count": %s, "pss_total_kb": %s, "rss_total_kb": %s, "mem_available_delta_kb": %s, "process_count": %s, "daemon_pss_kb": %s, "containers_pss_kb": %s, "daemon_process_count": %s%s}' \
      "$t" "$count" "$n_started" "$zero_pss" "$pss_total" "$rss_total" "$((mem_before - mem_after))" "$acc_n" "$d_pss" "$c_pss" "$d_n" "$IDLE_JSON")")
    # 次の試行へ進む前に必ず後始末する（残存は 4 を最優先で返す）。
    dk_stop || exit 4
    t=$((t + 1))
  done
}

out_buf=""
if [ "$mode" = "report" ]; then
  run_report
  exit 0
fi

# --- 計測本体 ---
trial_pss=()
trial_rss=()
trial_json=()
n_started_min="$count"

# docker モードは dk_trials が全試行を実行する。以降の own の試行ループは own モードのときだけ回す
# （docker では 0 回。ループ本体は own 専用で、launcher・`FCSUP1 OK` 行・環境変数トークンに依存する）。
own_trials="$trials"
if [ "$mode" != "own" ]; then own_trials=0; fi
if [ "$mode" = "docker" ]; then dk_trials; fi

t=1
while [ "$t" -le "$own_trials" ]; do
  mem_before="$(mem_available)"
  pids=()
  pstart=()
  cpids=()
  cstart=()
  known=()
  ok_flags=()
  # bundle の複製と create を全コンテナ分、supervisor の起動前に済ませる（同時起動の間に挟まない）。
  i=0
  while [ "$i" -lt "$count" ]; do
    ln_prepare "${id_prefix}-${t}-$((i + 1))"
    i=$((i + 1))
  done
  # ログ収集プロセスを全コンテナ分、launcher より先に起動する（launcher の同時起動の間に挟まない）。
  i=0
  while [ "$i" -lt "$count" ]; do
    id="${id_prefix}-${t}-$((i + 1))"
    in_spawn=1
    if ! log_collector_start "$tmpdir/$id.log"; then
      in_spawn=0
      err "measurement-failed" "trial=${t} id=${id} reason=cannot-create-log-fifo"
      exit 1
    fi
    cpids+=("$LAST_CPID")
    cstart+=("$LAST_CSTART")
    spawn_section_end
    i=$((i + 1))
  done
  i=0
  need_sweep=1
  # 起動をずらさず、できるだけ同時に起動する（起動競合も計測条件に含める）。
  while [ "$i" -lt "$count" ]; do
    id="${id_prefix}-${t}-$((i + 1))"
    in_spawn=1
    ln_spawn "$id" "$tmpdir/$id.log"
    pids+=("$LAST_PID")
    pstart+=("$LAST_START")
    ok_flags+=(0)
    spawn_section_end
    i=$((i + 1))
  done

  # 起動完了待ち（期限つき。REPAIR-5）。全コンテナが ready か終了済みになれば待たない。
  deadline=$((SECONDS + timeout_s))
  while :; do
    pending=0
    for i in "${!pids[@]}"; do
      [ "${ok_flags[i]}" = "1" ] && continue
      if container_ok "$i"; then
        ok_flags[i]=1
      elif ln_alive "$i"; then
        pending=1
      fi
    done
    [ "$pending" -eq 1 ] || break
    [ "$SECONDS" -lt "$deadline" ] || break
    sleep "$POLL_INTERVAL"
  done

  # settle 待機は 1 秒刻みにする（bash は実行中の sleep が終わるまで trap を動かさないため、長い sleep
  # 1 回だと TERM / INT / HUP を受けてから後始末を始めるまでが settle 秒だけ遅れる）。
  settled=0
  while [ "$settled" -lt "$settle" ]; do
    sleep 1
    settled=$((settled + 1))
  done
  n_started=0
  for i in "${!pids[@]}"; do
    if [ "${ok_flags[i]}" = "1" ] && container_ok "$i"; then
      n_started=$((n_started + 1))
    else
      ok_flags[i]=0
    fi
  done
  if [ "$n_started" -lt "$count" ]; then
    err "startup-incomplete" "trial=${t} started=${n_started}/${count}"
    report_unstarted "$t"
    exit 1
  fi
  if [ "$n_started" -lt "$n_started_min" ]; then n_started_min="$n_started"; fi

  pss_total=0
  rss_total=0
  zero_pss=0
  proc_count=0
  cpu_pids=()
  for i in "${!pids[@]}"; do
    if ! measure_container "$i"; then
      err "measurement-failed" "trial=${t} id=${id_prefix}-${t}-$((i + 1)) reason=${m_reason}"
      exit 1
    fi
    if [ "$m_pss" -le 0 ]; then zero_pss=$((zero_pss + 1)); fi
    pss_total=$((pss_total + m_pss))
    rss_total=$((rss_total + m_rss))
    proc_count=$((proc_count + m_n))
    cpu_pids+=("${tree_pids[@]}")
  done
  if [ "$zero_pss" -gt 0 ]; then
    err "measurement-failed" "trial=${t} zero_pss_count=${zero_pss} (refusing to sum containers with PSS 0)"
    exit 1
  fi
  if ! measure_idle_cpu; then err "measurement-failed" "trial=${t} reason=idle-cpu-unavailable"; exit 1; fi
  # 集計は 1 コンテナずつ順に行うため、先に集計したコンテナが後続の集計中に終了し得る。全コンテナの
  # 集計後に起動条件（launcher の生存・`FCSUP1 OK`・プロセス数 >= --min-procs）を全件で再確認し、1 つでも
  # 欠けていれば「N 個同時稼働時の集約値」ではないので失敗にする（CORE-9。過少計上を公開しない）。
  n_started=0
  for i in "${!pids[@]}"; do
    if container_ok "$i"; then
      n_started=$((n_started + 1))
    else
      ok_flags[i]=0
    fi
  done
  if [ "$n_started" -lt "$count" ]; then
    err "measurement-failed" "trial=${t} running_after_measurement=${n_started}/${count} reason=container-exited-during-measurement"
    report_unstarted "$t"
    exit 1
  fi
  mem_after="$(mem_available)"
  trial_pss+=("$pss_total")
  trial_rss+=("$rss_total")
  trial_json+=("$(printf '{"trial": %s, "n_expected": %s, "n_started": %s, "zero_pss_count": %s, "pss_total_kb": %s, "rss_total_kb": %s, "mem_available_delta_kb": %s, "process_count": %s%s}' \
    "$t" "$count" "$n_started" "$zero_pss" "$pss_total" "$rss_total" "$((mem_before - mem_after))" "$proc_count" "$IDLE_JSON")")

  # 次の試行へ進む前に必ず後始末する（残存は 4 を最優先で返す）。
  ln_stop || exit 4
  # 成功した試行のログと FIFO は次の試行へ進む前に削除する（失敗時の診断にしか使わない。残すとディスク
  # 消費が「起動数 × 試行回数 × LOG_MAX_KIB KiB」まで増える）。失敗した試行はここへ来ずに終了し、
  # 診断の出力後に EXIT trap が一時ディレクトリごと削除する。
  if ! run_demoted rm -rf -- "$user_tmp/bundles/${id_prefix}-${t}-"* "$user_tmp/state/${id_prefix}-${t}-"* </dev/null >/dev/null 2>&1 ||
    ! rm -f -- "$tmpdir/${id_prefix}-${t}-"*.log "$tmpdir/${id_prefix}-${t}-"*.fifo; then
    err "measurement-failed" "trial=${t} reason=cannot-remove-trial-logs"
    exit 1
  fi
  t=$((t + 1))
done

# 中央値（偶数個は中央 2 値の平均を小数 1 桁。整数除算の丸めを避ける）。
median() {
  local sorted n sum
  mapfile -t sorted < <(printf '%s\n' "$@" | sort -n)
  n="${#sorted[@]}"
  if [ $((n % 2)) -eq 1 ]; then
    printf '%s' "${sorted[n / 2]}"
  else
    sum=$((sorted[n / 2 - 1] + sorted[n / 2]))
    printf '%s.%s' "$((sum / 2))" "$((sum % 2 * 5))"
  fi
}
pss_median="$(median "${trial_pss[@]}")"
rss_median="$(median "${trial_rss[@]}")"

if ! ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)" || ! kernel="$(uname -r)" || ! arch="$(uname -m)"; then
  err "measurement-failed" "cannot determine timestamp, kernel or arch"
  exit 1
fi
kernel="${kernel//[^A-Za-z0-9._+-]/}"
arch="${arch//[^A-Za-z0-9._-]/}"

# JSON へ埋め込む文字列は検証済み（target・mode・image）か上で安全な文字だけに絞った値のみ。
method="launcher-tree"
if [ "$mode" = "docker" ]; then method="docker-daemons-and-shim-trees"; fi
out_buf=""
if [ "$format" = "json" ]; then
  out_buf+='{'$'\n'
  out_buf+='  "schema_version": 1,'$'\n'
  out_buf+='  "benchmark": "concurrent_memory",'$'\n'
  out_buf+='  "behavior": ["CORE-9", "SUP-1"],'$'\n'
  out_buf+='  "task": "TASK-50",'$'\n'
  out_buf+="  \"mode\": \"${mode}\","$'\n'
  out_buf+="  \"method\": \"${method}\","$'\n'
  out_buf+="  \"target\": \"${target_name}\","$'\n'
  out_buf+="  \"timestamp\": \"${ts}\","$'\n'
  out_buf+="  \"kernel\": \"${kernel}\","$'\n'
  out_buf+="  \"arch\": \"${arch}\","$'\n'
  out_buf+="  \"count\": ${count},"$'\n'
  out_buf+="  \"trials\": ${trials},"$'\n'
  if [ "$mode" = "docker" ]; then out_buf+="  \"params\": {\"image\": \"${image}\"},"$'\n'; fi
  out_buf+="  \"n_started_min\": ${n_started_min},"$'\n'
  out_buf+='  "metrics": {'$'\n'
  out_buf+="    \"concurrent_${count}_pss_median_kb\": {\"value\": ${pss_median}, \"unit\": \"kB\"},"$'\n'
  out_buf+="    \"concurrent_${count}_rss_median_kb\": {\"value\": ${rss_median}, \"unit\": \"kB\"}"$'\n'
  out_buf+='  },'$'\n'
  out_buf+='  "trial_results": ['$'\n'
  for i in "${!trial_json[@]}"; do
    sep=","
    if [ "$i" -eq "$((${#trial_json[@]} - 1))" ]; then sep=""; fi
    out_buf+="    ${trial_json[i]}${sep}"$'\n'
  done
  out_buf+='  ]'$'\n'
  out_buf+='}'$'\n'
else
  out_buf+="started=${n_started_min}/${count}"$'\n'
  out_buf+="trials=${trials}"$'\n'
  out_buf+="pss_median_kb=${pss_median}"$'\n'
  out_buf+="rss_median_kb=${rss_median}"$'\n'
fi

# 公開より前に利用者の作業ディレクトリを回収する（SUP-2・CORE-9）。root 所有のファイルが残った・削除に失敗した場合は
# 終了コード 4 で、成功形式の結果を公開しない（EXIT trap の後始末は user_tmp が残っていれば再度試みるが、公開済みは残さない）。
user_cleanup || exit 4

publish_out
exit 0
