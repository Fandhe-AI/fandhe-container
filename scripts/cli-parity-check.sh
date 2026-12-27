#!/usr/bin/env bash
# CLI のライフサイクル系コマンド(create / start / stop / kill / delete / list / logs / exec / inspect / state。stop --signal・create --cap-drop・create --read-only・create --network / --add-host / --dns の構文を含む)の 3 OS 同一構文・挙動の比較スクリプト（TASK-125.1・CLI-1・MS-6）。
#
# 役割: fandhe-container の create / start / stop / kill / delete / list / logs / exec / inspect / state を固定のケース表で
# 実行し、終了コード・stderr の `code`・stdout の形を正規化して 1 ケース 1 行で記録する（capture）。
# 別 OS で取った記録同士を突き合わせる（compare）。期待値は「Linux ネイティブ実行と同一」で、
# 比較の基準は Linux で取った capture ファイルとする。実機での実行・結果の記録・CLI-1 の合否判定は
# #661（TASK-125.h1・人間担当）が行う。本スクリプトは準備物であり、compare の終了コード 1 は機械照合の
# 事実の報告にとどまる。
#
# ケースの層（docs/verification/cli-cross-platform-parity.md のチェックリストと ID を一致させる）:
#   A 層: 構文・使い方エラー。OS 非依存の引数解析だけで決まる。3 OS で今すぐ比較できる。
#   D 層: logs のオプション（--tail・--stream・--follow）。ここで自動収集するのは、速く決定的に終わる
#         使い方エラーと不在 ID だけ（#2605）。書き手のレコードが要る・--follow が期限まで終わらない
#         ケースは手動のまま（docs/verification/cli-cross-platform-parity.md の D 層）。
#   B 層: 挙動（Linux は core 直接、macOS / Windows は plugin 発見機構経由）。非 Linux の plugin 起動と
#         RPC は未配線（#1869 の設計〔docs/design/plugin-backend-wiring.md。承認と実装 issue の起票は #2232〕。REPAIR-3）のため、現時点で非 Linux の B 層は Linux と一致しない。
#         不一致は「前提未達」の事実であり、合格に見せてはならない。
#
# 呼び出し元: Makefile の `cli-parity`（操作者が明示実行。make ci には含めない）。自己テストは
# scripts/cli-parity-check-selftest.sh（`make cli-parity-selftest`。CI の platform-ci ジョブ）。
# 本スクリプトは sudo を呼ばない。状態ルートは毎回 mktemp -d の専用ディレクトリで、全ケースで --root を
# 明示する（既定の状態ルートやホスト設定に触れない）。
#
# 記録の内容（情報漏えい防止）: 正規化済みの固定語彙だけを書く。生の stderr 文言・パス・ホスト名・
# ユーザー名・環境変数は書かない。list の PID 列は <pid> に置換し、想定外の出力は内容を写さず
# <unexpected>:行数 とする。inspect の 1 行 JSON は bundle（絶対パス）を記録せず、PID は <pid>、
# cgroup は <set>、idMapping は model と extent 件数、auditCoverage は reason を落とし、capabilities は
# 件数だけ、rootReadonly は true / false / - にし、exitedAtNanos は値を記録せず有無（<set> / -）だけにする
# （CLI-1・#2826・#4057。exited= を足したため、旧版で取った capture とは compare できない。基準と候補を同じ版で取り直す）。state の 1 行 JSON（OCI の state。種別 o）は
# キーの集合と status・ociVersion だけを `state:<id>,<status>,ver=<版>,keys=<キー名>,ann=<set|->` で記録し、
# pid の値・bundle（絶対パス）・annotations の中身は記録しない（CLI-1・#1904）。kill は成功時の stdout が
# 空で、stderr の code（不在は NOT_FOUND・実行中でなければ FAILED_PRECONDITION・構文は INVALID_ARGUMENT）だけを比べる。
#
# start 済みの state・kill（B31〜B34。種別 p / q。#3098・CLI-1）: B21 の後に実行中の c2 へ state（B31。pid キーあり）、
# kill c2 TERM（B32。成功は 0・stdout 空）、再度 state（B33）を取る。c2 の PID 1（sleep）は pid namespace 内で
# SIGTERM を受けず、kill は送るだけで状態を変えないため、B33 は running のまま（停止は B22 の stop --signal KILL が担う）。
# 停止後の state（B34。種別 q）は B23 の後に置き、running でなくなるまで期限つきで繰り返す（stopped・pid キーなし）。
# start が成功しない環境では B31・B33・B34 は <start-failed>（NOT_STARTED）、B32 は 5 / FAILED_PRECONDITION の実データになる。
# kill による停止と停止後の kill の拒否（B35〜B42。#3350・CLI-1・SUP-11）: B25 の後に別コンテナ c3 の連鎖を通す。
# start（B36）→ state（B37。running）→ kill c3 KILL（B38。SIGKILL は pid namespace の init も止める。kill は明示 stop の
# 意図を立てず restart 方針は既定 no）→ state（B39。種別 q。stopped になるまで期限つきで繰り返す）→ 停止後の kill c3 TERM
# （B40。5 / FAILED_PRECONDITION で拒否）→ delete（B41）→ list（B42）。start が成功しない環境では B37・B39 は
# <start-failed>、B38・B40 は 5 / FAILED_PRECONDITION の実データになる（B40 の非 Linux の 5 は plugin 解決失敗との偶然の一致）。
#
# exec（B43〜B53。種別 x。#2712・SUP-6・CLI-1）: 稼働中の c2 で実行し、標準出力の中継・--cwd・--user・-i・コマンドの
# 終了コードと、拒否（created・停止後・不在 ID・不在の cwd・相対の --cwd・名前の --user）を比べる。出力は固定ファイル
# /etc/parity の中身だけを `exec:parity-ok` と記録する。start が成功しない環境では 5 / FAILED_PRECONDITION の実データになる。
# 相対の --cwd と名前の --user を A 層に置かないのは、検証が引数解析の後で、非 Linux は plugin 解決の失敗が先になるため。
#
# start 済みの inspect（B18〜B25・種別 s / w。#2891・SEC-1・CLI-1）: B18 で `--read-only --cap-drop NET_RAW` つきの
# コンテナ c2 を起動用 bundle（Linux だけホストの sleep と依存ライブラリを集めた最小 rootfs を持つ）で作り、
# start → inspect → stop --signal KILL → 終了待ちの inspect → delete → list と連鎖する。start が成功した
# ときだけ `started:<id>,<status>,pid,sup,cg,health,audit,idmap,stop,caps=<件数>,ro=,exited=` を記録する
# （revision・exitCode・restartCount は時機で変わるため、audit・idmap はホスト・カーネルで中身が変わるため
# 有無だけにする）。start が成功しない環境（supervisor 未配置・委譲 scope が作れない・非 Linux 等）では
# `<start-failed>` の印だけを残し、compare は NOT_STARTED として扱って終了コードを 1 にする（合格に見せない）。
# start を通すには、操作者が capture 全体を `systemd-run --user --scope -p Delegate=yes` で包み、CLI と同じ
# ディレクトリに fandhe-container-supervisor を置く（特権ランチャーは置かない）。本スクリプトは sudo も
# systemd-run も呼ばない。連鎖の途中で中断・期限切れになったときは stop --signal KILL と delete を best effort で
# 試みるが、回収できない supervisor・委譲 scope は残りうる（手順書の「後始末の限界」を参照）。
#
# 使い方:
#   cli-parity-check.sh capture --cli <絶対パス> --output <新規ファイル> [--timeout SECS（既定 20。1〜600）]
#   cli-parity-check.sh compare --baseline <capture> --candidate <capture>
#
# 終了コード: 0 = 全ケース一致（capture は全ケース実行完了）/ 1 = 不一致・欠落・タイムアウト /
#   2 = 引数・入力・出力先エラー / 3 = 前提欠如（CLI 不在・実行不可・未対応 OS、compare の基準が
#   Linux の capture でない・候補が基準と同じ OS。0 で合格に見せない）。
#
# 後始末の限界: タイムアウト・中断時の回収は CLI を起動したプロセスグループ単位で行う。CLI の子孫が
# setsid 等で別セッション / 別グループへ出た場合は回収できない（追跡手段が無い。REPAIR-5 の範囲外として残る）。
# Windows（Git Bash）のネイティブ exe の子は POSIX の pgid を持たないため、未回収の CLI に限り
# taskkill /T でツリーごと回収する（kill_win_tree。#1548）。CLI の正常終了後に残った子孫と、期限前に
# 親が死んで孤児になった子孫は辿れない。CI での確認は scripts/cli-parity-native-reclaim-check.sh。
# taskkill と run_cli の wait には wall clock の上限が無い（kill が届かないと塞がる。#1688）。CI では
# reclaim-check 側の全体期限（既定 150 秒）で外から止めている。
#
# 動作環境: bash 3.2 以上（macOS 標準）。GNU / BSD 双方のツールで動く書き方にしている。
# Windows は Git Bash で実行する。自己テスト（スタブ CLI）は CI の windows runner でも実行するが、
# 製品バイナリ（ネイティブ exe）に対する動作は実機確認（#661）の範囲で、CI では確かめていない。
# Git Bash はプロセス生成が遅いため、判定は可能な限り bash の組み込みで行い外部コマンドを減らしている。
set -euo pipefail

# 文字クラス・範囲・文字列長（${#var} はバイト数になる）の解釈を実行環境のロケールに依存させない
# （OS 間で判定が変わるのを防ぐ）。検査対象の CLI も同じ LC_ALL=C で実行する（CLI-1）。製品 CLI は
# setlocale を呼ばず出力は英語固定のため、ホストのロケールを渡しても比較の情報は増えない。一方、無効な
# LC_ALL を bash 製スタブへ渡すと子の bash が setlocale 警告を stderr に足し、code の判定を壊す。
# 残る限界: 本スクリプト自身の起動時に bash が出す setlocale 警告（スクリプトの stderr）は抑えられないが、
# 記録内容と終了コードには影響しない。
export LC_ALL=C

# Git Bash（MSYS2）か。ネイティブ exe の子孫回収（kill_win_tree）を Windows でだけ行うために使う。
case "${OSTYPE:-}" in msys* | cygwin*) readonly IS_WINDOWS_HOST=1 ;; *) readonly IS_WINDOWS_HOST=0 ;; esac
# exec に渡すコンテナ内のパスを、Git Bash がネイティブ exe の引数として Windows のパスへ変換しないようにする。
export MSYS2_ARG_CONV_EXCL='/bin/;/etc'

readonly FORMAT_HEADER='# fandhe-container-cli-parity v1'
readonly COLUMNS_LINE=$'case\tlayer\texit\tcode\tstdout'
readonly MAX_LINES=200
readonly MAX_LINE_LEN=512
readonly TAB=$'\t'
# 起動用 rootfs の /etc/parity の中身（種別 x の exec が読む）。
readonly EXEC_TEXT='parity-ok'

err() {
  local LC_ALL=C msg
  msg="error: $1: $2"
  msg="${msg//[^[:print:]]/?}"
  printf '%s\n' "$msg" >&2 || true
}

usage() {
  sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

# --------------------------------------------------
# ケース表: ID|層|種別|argv（空白区切り。@R@ = 状態ルート、@B@ = バンドル、@S@ = 起動用バンドル、@M@ = 存在しない状態ルート）
# 種別 l = stdout が list 形式、n = 成功時の stdout は空であるべき、
# i = stdout が inspect の 1 行 JSON（固定語彙の 1 欄へ正規化して記録する。norm_inspect）、
# o = stdout が state の 1 行 JSON（OCI の state。キーの集合と status を固定語彙で記録する。norm_state）、
# s = start 済みコンテナの inspect（直前の start が成功したときだけ中身を記録し、失敗したときは
#     <start-failed> の印にする）、w = s と同じ形で、状態が running でなくなるまで期限つきで繰り返す。
# p = start 済みコンテナの state（o と同じ正規化。直前の start が失敗したときは <start-failed>）、
# q = p と同じ形で、状態が running でなくなるまで期限つきで繰り返す。
# x = 稼働中のコンテナの /etc/parity を読む exec。成功時の stdout が中身と全バイト一致のときだけ exec:parity-ok と記録する。
# kill c2 TERM は PID 1 が SIGTERM を受けず止まらないため、停止は B22 が担い、停止後の state（q）は B23 の後に置く。
# kill による停止は c3 の kill c3 KILL（B38）で観測する。
# B 層は上から順に実行する（状態遷移を観測する）。ID・層はドキュメントのチェックリストと一致させる。
# --------------------------------------------------
CASES=(
  'A01|A|n|--root @R@'
  'A02|A|n|--root @R@ bogus'
  'A03|A|n|--root @R@ create'
  'A04|A|n|--root @R@ create c1'
  'A05|A|n|--root @R@ create --bundle @B@'
  'A06|A|n|--root @R@ create --bundle @B@ c1 c2'
  'A07|A|n|--root @R@ start'
  'A08|A|n|--root @R@ start c1 c2'
  'A09|A|n|--root @R@ stop'
  'A10|A|n|--root @R@ delete'
  'A11|A|n|--root @R@ delete --force --force c1'
  'A12|A|l|--root @R@ list extra'
  'A13|A|n|--root @R@ logs'
  'A14|A|n|--root @R@ start a/b'
  'A15|A|n|--root @R@ --root @R@ list'
  'A16|A|n|--plugin-path-search --plugin-path-search --root @R@ list'
  'A17|A|n|--root'
  'A18|A|n|--root @R@ start --bogus c1'
  'A19|A|n|--root @R@ stop --signal'
  'A20|A|n|--root @R@ stop --signal BOGUS c1'
  'A21|A|n|--root @R@ stop --signal 65 c1'
  'A22|A|n|--root @R@ create --bundle @B@ c1 --cap-drop'
  'A23|A|n|--root @R@ create --cap-drop CAP_BOGUS --bundle @B@ c1'
  'A24|A|n|--root @R@ inspect'
  'A25|A|n|--root @R@ inspect c1 c2'
  'A26|A|n|--root @R@ create --read-only --read-only --bundle @B@ c1'
  'A27|A|n|--root @R@ create --read-only true --bundle @B@ c1'
  'A28|A|n|--root @R@ state'
  'A29|A|n|--root @R@ state c1 c2'
  'A30|A|n|--root @R@ state a/b'
  'A31|A|n|--root @R@ state --bogus c1'
  'A32|A|n|--root @R@ kill'
  'A33|A|n|--root @R@ kill c1 KILL extra'
  'A34|A|n|--root @R@ kill a/b'
  'A35|A|n|--root @R@ kill c1 BOGUS'
  'A36|A|n|--root @R@ kill c1 65'
  'A37|A|n|--root @R@ kill c1 term'
  'A38|A|n|--root @R@ kill -9 c1'
  'A39|A|n|--root @R@ create --bundle @B@ c1 --add-host'
  'A40|A|n|--root @R@ create --network none --network host --bundle @B@ c1'
  'A41|A|n|--root @R@ create --network bridge --bundle @B@ c1'
  'A42|A|n|--root @R@ create --add-host web:999.1.1.1 --bundle @B@ c1'
  'A43|A|n|--root @R@ create --network none --dns 192.0.2.1 --bundle @B@ c1'
  'A44|A|n|--root @R@ exec'
  'A45|A|n|--root @R@ exec c1'
  'A46|A|n|--root @R@ exec --bogus c1 /bin/false'
  'A47|A|n|--root @R@ exec -i --interactive c1 /bin/false'
  'A48|A|n|--root @R@ exec -it -t c1 /bin/false'
  'A49|A|n|--root @R@ exec --cwd'
  'A50|A|n|--root @R@ exec --cwd / --cwd / c1 /bin/false'
  'A51|A|n|--root @R@ exec --user'
  'A52|A|n|--root @R@ exec --user 0 --user 0 c1 /bin/false'
  'A53|A|n|--root @R@ exec --timeout 0 c1 /bin/false'
  'A54|A|n|--root @R@ exec --env KEY c1 /bin/false'
  'B01|B|l|--root @R@ list'
  'B02|B|n|--root @R@ create --bundle @B@ c1'
  'B03|B|l|--root @R@ list'
  'B17|B|i|--root @R@ inspect c1'
  'B26|B|o|--root @R@ state c1'
  'B27|B|n|--root @R@ kill c1'
  'B28|B|n|--root @R@ kill c1 KILL'
  'B43|B|n|--root @R@ exec c1 /bin/false'
  'B04|B|n|--root @R@ create --bundle @B@ c1'
  'B05|B|n|--root @R@ start c1'
  'B06|B|l|--root @R@ list'
  'B07|B|n|--root @R@ logs c1'
  'B08|B|n|--root @R@ stop c1'
  'B09|B|n|--root @R@ delete c1'
  'B10|B|l|--root @R@ list'
  'B11|B|n|--root @R@ start nonexist'
  'B12|B|n|--root @R@ stop nonexist'
  'B13|B|n|--root @R@ delete nonexist'
  'B14|B|n|--root @R@ logs nonexist'
  'B15|B|l|--root @M@ list'
  'B16|B|n|--root @R@ inspect nonexist'
  'B29|B|n|--root @R@ state nonexist'
  'B30|B|n|--root @R@ kill nonexist'
  'B44|B|n|--root @R@ exec nonexist /bin/false'
  'B18|B|n|--root @R@ create --read-only --cap-drop NET_RAW --bundle @S@ c2'
  'B19|B|i|--root @R@ inspect c2'
  'B20|B|n|--root @R@ start c2'
  'B21|B|s|--root @R@ inspect c2'
  'B31|B|p|--root @R@ state c2'
  'B32|B|n|--root @R@ kill c2 TERM'
  'B33|B|p|--root @R@ state c2'
  'B45|B|x|--root @R@ exec c2 /bin/cat /etc/parity'
  'B46|B|x|--root @R@ exec --cwd /etc c2 /bin/cat parity'
  'B47|B|x|--root @R@ exec --user 0:0 c2 /bin/cat /etc/parity'
  'B48|B|x|--root @R@ exec -i c2 /bin/cat /etc/parity'
  'B49|B|n|--root @R@ exec c2 /bin/false'
  'B50|B|n|--root @R@ exec --cwd /etc/nope c2 /bin/false'
  'B51|B|n|--root @R@ exec --cwd etc c2 /bin/false'
  'B52|B|n|--root @R@ exec --user root c2 /bin/false'
  'B22|B|n|--root @R@ stop --signal KILL c2'
  'B23|B|w|--root @R@ inspect c2'
  'B34|B|q|--root @R@ state c2'
  'B53|B|x|--root @R@ exec c2 /bin/cat /etc/parity'
  'B24|B|n|--root @R@ delete c2'
  'B25|B|l|--root @R@ list'
  'B35|B|n|--root @R@ create --bundle @S@ c3'
  'B36|B|n|--root @R@ start c3'
  'B37|B|p|--root @R@ state c3'
  'B38|B|n|--root @R@ kill c3 KILL'
  'B39|B|q|--root @R@ state c3'
  'B40|B|n|--root @R@ kill c3 TERM'
  'B41|B|n|--root @R@ delete c3'
  'B42|B|l|--root @R@ list'
  'D01|D|n|--root @R@ logs --tail'
  'D02|D|n|--root @R@ logs --tail x c1'
  'D03|D|n|--root @R@ logs --tail 1000001 c1'
  'D04|D|n|--root @R@ logs --stream bogus c1'
  'D05|D|n|--root @R@ logs --follow --follow c1'
  'D06|D|n|--root @R@ logs -f c1'
  'D24|D|n|--root @R@ logs --follow nonexist'
)

# --------------------------------------------------
# capture
# --------------------------------------------------
tmp_dir=""
watchdog_pid=""
run_pid=""
# プロセスグループ（pgid = $1）ごと TERM → KILL し、最大 5 秒（0.1 秒 x 50）で全員の消滅を確かめる。
# CLI を set -m の別グループで起動しているため、子孫（スタブの sleep 等）も同時に回収できる（REPAIR-5）。
#
# シグナルはグループ宛て（負の pid）だけに送り、送る前に毎回グループの生存を確かめる。グループに
# 生存メンバーがいる間、その pgid は別プロセスの pid として再利用されない。メンバーが居なくなれば
# 生存確認が失敗して何も送らないため、回収済みの pid が再利用されていても無関係なプロセスを撃たない。
# リーダー（pid = pgid）もグループ宛てのシグナルに含まれるので、pid 単体へは送らない。
kill_group() {
  local pg="$1" w=0
  kill -0 -- "-$pg" 2>/dev/null || return 0
  kill -TERM -- "-$pg" 2>/dev/null || true
  while kill -0 -- "-$pg" 2>/dev/null && [ "$w" -lt 5 ]; do
    sleep 0.1
    w=$((w + 1))
  done
  if kill -0 -- "-$pg" 2>/dev/null; then
    kill -KILL -- "-$pg" 2>/dev/null || true
  fi
  w=0
  while kill -0 -- "-$pg" 2>/dev/null && [ "$w" -lt 50 ]; do
    sleep 0.1
    w=$((w + 1))
  done
}

# Windows のネイティブ exe の子孫を taskkill /T でツリーごと回収する（REPAIR-5）。Git Bash では
# ネイティブ exe の子が POSIX の pgid を持たず kill_group が届かない。Windows の PID は /proc/<pid>/winpid
# から数字だけ読み、検証してから渡す（インジェクション防止）。呼んでよいのは CLI が未回収の間だけ
# （回収済みの pid の winpid を使わない）。先に親が死ぬと /T が辿れないので kill_group より前に呼ぶ。
kill_win_tree() {
  [ "$IS_WINDOWS_HOST" -eq 1 ] || return 0
  local w=""
  [ -r "/proc/$1/winpid" ] || return 0
  IFS= read -r w <"/proc/$1/winpid" || true
  case "$w" in '' | *[!0-9]* | ???????????*) return 0 ;; esac
  taskkill //F //T //PID "$w" >/dev/null 2>&1 || true
}

# 未回収（まだ wait していない）の子 $1 が、グループ宛ての回収の後も生きている場合に限り pid 単体へ
# KILL を送る。set -m が効かずプロセスグループが分かれなかった環境で、ハングした CLI を残さないための
# 保険。呼び出してよいのは親が wait する前だけ（未回収の子の pid は再利用されない）。
kill_unreaped_child() {
  if kill -0 "$1" 2>/dev/null; then
    kill -KILL "$1" 2>/dev/null || true
  fi
}

# start 済みの連鎖（c2: B20〜B24、c3: B36〜B41）の後始末に使う CLI と状態ルート、生きている連鎖のコンテナ ID
# （空白区切り。start の呼び出し前に追加し、delete 成功の確認後に取り除く。bash 3.2 互換の文字列操作）。
# 中断・タイムアウトで連鎖の途中に居るときに、コンテナを残さないために使う（REPAIR-5）。
chain_cli=""
chain_state=""
chain_ids=""
# 回収に失敗して状態ルートを残すと決めたか。シグナル trap の cleanup の後に EXIT trap が cleanup を再実行しても
# 保持の判断を維持する（再入で rm -rf に到達させない。REPAIR-5）。
keep_state=0

cleanup() {
  if [ -n "$watchdog_pid" ]; then
    kill -KILL "$watchdog_pid" 2>/dev/null || true
    watchdog_pid=""
  fi
  # 中断時に実行中の CLI とその子孫を残さない。グループごと回収を待ってから一時ディレクトリを消す。
  # run_pid は run_cli が wait を終えた直後に空にするので、ここへ来る時点では未回収である。
  if [ -n "$run_pid" ]; then
    kill_win_tree "$run_pid"
    kill_group "$run_pid"
    kill_unreaped_child "$run_pid"
    wait "$run_pid" 2>/dev/null || true
    run_pid=""
  fi
  # start 済みのコンテナを best effort で止めて消す（各呼び出しは 10 秒の期限つき。失敗は握る）。
  # supervisor・委譲 scope が残る場合の限界は docs/verification/cli-cross-platform-parity.md に書く。
  if [ -n "$chain_ids" ] && [ -n "$chain_cli" ] && [ -d "$tmp_dir" ]; then
    local cid pending="$chain_ids"
    chain_ids=""
    # 回収の開始前に保持を立てる。stop / delete / 不在確認の途中で TERM・INT・HUP を受けて trap から再入しても、
    # chain_ids が空かつ keep_state=0 で rm -rf に到達しないようにする。全 ID の不在を確認できた後だけ下で解除する
    # （REPAIR-5）。
    keep_state=1
    local all_reclaimed=1
    for cid in $pending; do
      run_cli "$chain_cli" 10 --root "$chain_state" stop --signal KILL "$cid" || true
      sleep 0.5
      run_cli "$chain_cli" 10 --root "$chain_state" delete "$cid" || true
      # delete が成功しなかった（状態が残る可能性がある）なら、手動回収に必要な状態ルートを消さずに残す。
      # 消してよいのは、delete が成功したとき、または inspect が構造化エラー code=NOT_FOUND で終わり
      # 当該 ID の不在を確認できたときだけである。inspect が成功（残存）・NOT_FOUND 以外の失敗・期限切れ・
      # 取得不能は、不在を確認できていないので inspect の結果で delete の失敗を上書きせず状態ルートを保持する
      # （REPAIR-5）。
      if [ "$run_timed_out" -ne 0 ] || [ "$run_exit" != "0" ]; then
        run_cli "$chain_cli" 10 --root "$chain_state" inspect "$cid" || true
        if [ "$run_timed_out" -eq 0 ] && [ "$run_exit" != "0" ] && [ "$run_exit" != "" ] \
          && grep -q '"code":"NOT_FOUND"' "$tmp_dir/err" 2>/dev/null; then
          run_exit=0
          run_timed_out=0
        else
          run_exit=1
        fi
      fi
      if [ "$run_timed_out" -ne 0 ] || [ "$run_exit" != "0" ]; then
        err warning "container $cid could not be reclaimed; keeping state root for manual cleanup: $tmp_dir"
        all_reclaimed=0
      fi
    done
    if [ "$all_reclaimed" -eq 0 ]; then
      return 0
    fi
    keep_state=0
  fi
  if [ "$keep_state" -eq 1 ]; then
    return 0
  fi
  if [ -n "$tmp_dir" ] && [ -d "$tmp_dir" ]; then
    rm -rf -- "$tmp_dir"
  fi
}

detect_os() {
  case "$(uname -s 2>/dev/null)" in
    Linux) printf 'linux' ;;
    Darwin) printf 'macos' ;;
    MINGW* | MSYS* | CYGWIN*) printf 'windows' ;;
    *) return 1 ;;
  esac
}

# CLI を 1 回実行する。結果は run_exit（終了コード）・run_timed_out（1 = 期限切れで強制終了）に入れ、
# 標準出力・標準エラーは $tmp_dir/out・$tmp_dir/err へ書く。出力ファイルは ulimit -f で肥大化を抑える。
# タイムアウトは timeout / gtimeout の有無に依存しないよう、バックグラウンド実行 + 監視 kill で実装する
# （macOS に timeout が標準で無いため。黙って無期限待ちにしない。REPAIR-5）。
run_exit=0
run_timed_out=0
run_seq=0
run_cli() {
  local cli="$1" limit="$2"
  shift 2
  local pid ticks i marker
  : >"$tmp_dir/out"
  : >"$tmp_dir/err"
  # 期限切れの印は実行ごとに別名にする（前回の印を消す外部コマンドを不要にする）。
  run_seq=$((run_seq + 1))
  marker="$tmp_dir/timed_out.$run_seq"
  # set -m でバックグラウンドジョブを独立したプロセスグループ（pgid = pid）にする。setsid が無い
  # macOS でも使える。タイムアウト・中断時はグループ単位で子孫ごと回収する。
  set -m
  (
    ulimit -f 256 2>/dev/null || true
    exec "$cli" "$@" </dev/null >"$tmp_dir/out" 2>"$tmp_dir/err"
  ) &
  pid=$!
  set +m
  run_pid="$pid"
  ticks=$((limit * 10))
  (
    i=0
    while [ "$i" -lt "$ticks" ]; do
      kill -0 "$pid" 2>/dev/null || exit 0
      sleep 0.1
      i=$((i + 1))
    done
    # 期限切れ。親はまだ wait 中で CLI は未回収なので、pid は CLI 自身を指している。親が wait を
    # 終えていたら（done の印）何もしない（回収済みの pid を調べない・撃たない）。
    if [ ! -e "$marker.done" ] && kill -0 "$pid" 2>/dev/null; then
      : >"$marker"
      kill_win_tree "$pid"
      kill_group "$pid"
      [ -e "$marker.done" ] || kill_unreaped_child "$pid"
    fi
  ) &
  watchdog_pid=$!
  run_exit=0
  wait "$pid" || run_exit=$?
  # ここから先、pid は回収済みで再利用され得る。pid 単体へは何も送らない。
  run_pid=""
  : >"$marker.done"
  # 正常終了後に残った子孫（バックグラウンド起動の残り等）をグループごと回収する。kill_group は
  # グループに生存メンバーがいる場合だけシグナルを送る。
  kill_group "$pid"
  # 監視サブシェルは KILL で止める。TERM だと、fork 直後でまだ親の trap を引き継いだままの監視
  # サブシェルが「cleanup; exit 143」を実行し、実行中の一時ディレクトリを消してしまう（CLI が即座に
  # 終わる場合に高負荷で起きる競合）。KILL は trap を通らない。監視が残す子は sleep 0.1 だけである。
  kill -KILL "$watchdog_pid" 2>/dev/null || true
  wait "$watchdog_pid" 2>/dev/null || true
  watchdog_pid=""
  if [ -e "$marker" ]; then
    run_timed_out=1
  else
    run_timed_out=0
  fi
}

# stderr から機械可読な code だけを取り出す（文言・パス・op は写さない）。
#
# 受理する形は製品 CLI が出す次の 2 つだけで、どちらも 1 行・LF 終端・空白なし・キー順固定（ERR-1・ERR-2）:
#   固定文言: {"level":"error","event":"cli_error","code":"X","message":"..."}
#              （CliError::write_stderr。共通ログ型 LogLine 経由。使い方エラー・未実装・状態ルート不在など）
#   core 由来: {"level":"error","event":"oci_runtime_error","op":"O","code":"X","message":"..."}
#              （OciRuntimeError::write_json_line。共通ログ型 LogLine 経由。O は create / start / kill / delete。
#              stop は kill になる）
# どちらも message を切り詰めたときだけ末尾に ,"truncated":true が付く（ERR-4）。
# level / event の無い形式 {"code":..,"message":..} と {"op":..,"code":..,"message":..} は <unparsed> にする（形式の後退を検出）。
# op と truncated の有無・値は記録・比較の対象にしない（機械可読契約は code）。
# キーの追加など形式が変わった場合は両正規表現を追従させる（追従前は <unparsed> になり合格に見えない）。
#
# message は JSON 文字列として検証する: 未エスケープの `"`・`\`・制御文字（U+0000〜U+001F）を拒否し、
# エスケープは \" \\ \/ \b \f \n \r \t \uXXXX だけを受理する。非 ASCII バイトは UTF-8 として妥当な
# ときだけ受理する（iconv で検証。iconv が無ければ検証できないので受理しない）。
# 検証できない出力（上限超過・NUL・LF が行末の 1 個でない・キーの欠落 / 追加 / 順序違い・不正な文字列）は、
# code らしき文字列を含んでいても一致扱いにせず <unparsed> とする。
#
# 上限 MAX_ERR_BYTES は core の message 上限（OCI_ERROR_MESSAGE_MAX_BYTES = 4096 バイト）が全バイト
# 2 バイトへエスケープされた場合（8192）と外枠（level / event / op / truncated を含む）を収める値にしている
# （正規の出力を上限で落とさない）。
readonly MAX_ERR_BYTES=16384
readonly JSON_STR_BODY='([^"\\[:cntrl:]]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*'
readonly CLI_ERR_LINE_RE='^\{"level":"error","event":"cli_error","code":"([A-Z_]{1,40})","message":"'"$JSON_STR_BODY"'"(,"truncated":true)?\}$'
readonly OCI_ERR_LINE_RE='^\{"level":"error","event":"oci_runtime_error","op":"[a-z_]{1,32}","code":"([A-Z_]{1,40})","message":"'"$JSON_STR_BODY"'"(,"truncated":true)?\}$'
# 結果は norm_code_out に入れる（コマンド置換のサブシェルを作らない。Git Bash はプロセス生成が遅い）。
norm_code_out=""
norm_code() {
  local e rest size
  if [ ! -s "$tmp_dir/err" ]; then
    norm_code_out='-'
    return 0
  fi
  norm_code_out='<unparsed>'
  # wc の出力は実装により前後に空白が付く。算術展開で数値だけにする。
  size=$(($(wc -c <"$tmp_dir/err")))
  [ "$size" -le "$MAX_ERR_BYTES" ] || return 0
  # 1 行目を組み込みの read で読む。read の成功は LF 終端を意味する。read は NUL を黙って落とすので、
  # 「読めたバイト数 + LF 1 個 = ファイルのバイト数」の一致で、NUL が無いこと・LF が行末の 1 個だけで
  # あること・2 行目が無いことをまとめて確かめる（LC_ALL=C なので ${#e} はバイト数）。
  e=""
  IFS= read -r e <"$tmp_dir/err" || return 0
  [ $((${#e} + 1)) -eq "$size" ] || return 0
  # 印字可能 ASCII（0x20〜0x7E）以外のバイトを含む場合だけ外部コマンドで検証する（製品の固定文言は
  # ASCII のみなので通常は通らない）。
  rest="${e//[ -~]/}"
  if [ -n "$rest" ]; then
    # U+0001〜U+001F の制御文字（CR を含む）は JSON 文字列に生では書けない。先に拒否する。
    case "$e" in
      *[$'\001'-$'\037']*) return 0 ;;
    esac
    command -v iconv >/dev/null 2>&1 || return 0
    iconv -f UTF-8 -t UTF-8 <"$tmp_dir/err" >/dev/null 2>&1 || return 0
    # 残るのは DEL と非 ASCII バイト（上で UTF-8 として検証済み）で、JSON 文字列内にそのまま書ける。
    # 照合前に ASCII の 1 文字へ写し、正規表現が ASCII だけを見るようにする（OS ごとの正規表現実装の
    # 高位バイトの扱いの差を避ける）。写像先は `~` にする: op（[a-z_]）・code（[A-Z_]）・キー名・
    # 構造文字のどれにも含まれず、message の文字列本体でだけ受理される。これで非 ASCII を含む op や
    # code は写像後も字句の正規表現に合わず拒否される。
    # 写像は read 済みの値に対して組み込みで行う。ファイルをコマンド置換で読み直してはならない
    # （Git Bash の bash はコマンド置換の結果から CR を落とすため、CRLF 終端の出力が LF 終端と
    # 区別できなくなる。自己テストの CRLF fixture が windows runner で検出した）。
    e="${e//[! -~]/~}"
  fi
  # code は両正規表現とも最初の捕捉群（JSON_STR_BODY の群より前）。
  if [[ $e =~ $CLI_ERR_LINE_RE ]] || [[ $e =~ $OCI_ERR_LINE_RE ]]; then
    norm_code_out="${BASH_REMATCH[1]}"
  fi
  return 0
}

# inspect の 1 行 JSON（supervisor::inspect::InspectReport::to_json。キー順固定・LF 終端 1 行）を固定語彙の
# 1 欄へ畳む（種別 i。CLI-1）。OS・実行ごとに変わる値（PID・cgroup・bundle のパス・hostId）は記録しない。
# 合わない形は 1 を返す（呼び出し側が <unexpected>:行数 にする。一致扱いにしない）。結果は norm_stdout_out。
# 値はコマンド・パスへ連結せず、bash の組み込みの正規表現と文字列操作だけで扱う（eval を使わない）。
readonly MAX_INSPECT_BYTES=65536
norm_started_out=""
norm_inspect() {
  local e size rest id status pid exitc rev cg sup health restarts audit idmap stop caps
  local pol skm llm rec model ul gl un gn cl tmp audit_set idmap_set
  local str='"'"$JSON_STR_BODY"'"'
  # JSON の整数構文（先頭ゼロ不可。042 のような不正な数値を受理して正規化で潰さない）。括弧なしの選択肢で群番号を変えない。
  local ji='0|[1-9][0-9]{0,9}'
  local jn='-?0|-?[1-9][0-9]{0,9}'
  size=$(($(wc -c <"$tmp_dir/out")))
  [ "$size" -le "$MAX_INSPECT_BYTES" ] || return 1
  e=""
  IFS= read -r e <"$tmp_dir/out" || return 1
  [ $((${#e} + 1)) -eq "$size" ] || return 1
  if [ -n "${e//[ -~]/}" ]; then
    case "$e" in
      *[$'\001'-$'\037']*) return 1 ;;
    esac
    command -v iconv >/dev/null 2>&1 || return 1
    iconv -f UTF-8 -t UTF-8 <"$tmp_dir/out" >/dev/null 2>&1 || return 1
    e="${e//[! -~]/~}"
  fi
  # 先頭: id〜revision。bundle は検証だけして記録しない（絶対パス・ユーザー名の漏えい防止）。
  [[ $e =~ ^\{\"id\":\"([A-Za-z0-9_-]{1,64})\",\"status\":\"([a-z_]{1,16})\",\"pid\":($ji|null),\"exitCode\":($jn|null),\"bundle\":$str,\"revision\":($ji),(.*)$ ]] || return 1
  id="${BASH_REMATCH[1]}"
  status="${BASH_REMATCH[2]}"
  pid="${BASH_REMATCH[3]}"
  exitc="${BASH_REMATCH[4]}"
  rev="${BASH_REMATCH[6]}"
  rest="${BASH_REMATCH[${#BASH_REMATCH[@]}-1]}"
  if [ "$pid" = "null" ]; then pid='-'; else pid='<pid>'; fi
  if [ "$exitc" = "null" ]; then exitc='-'; fi
  # cgroup・supervisorPid・health・restartCount
  [[ $rest =~ ^\"cgroupScope\":(null|$str),\"cgroupInstance\":(null|$ji),\"supervisorPid\":(null|$ji),\"health\":(null|\"[a-z_]{1,16}\"),\"restartCount\":($ji),(.*)$ ]] || return 1
  cg='<set>'
  if [ "${BASH_REMATCH[1]}" = "null" ] && [ "${BASH_REMATCH[3]}" = "null" ]; then cg='-'; fi
  sup="${BASH_REMATCH[4]}"
  if [ "$sup" = "null" ]; then sup='-'; else sup='<pid>'; fi
  health="${BASH_REMATCH[5]}"
  health="${health//\"/}"
  if [ "$health" = "null" ]; then health='-'; fi
  restarts="${BASH_REMATCH[6]}"
  rest="${BASH_REMATCH[${#BASH_REMATCH[@]}-1]}"
  # auditCoverage: policy・両 layer の mode・record だけ。reason（カーネル版数に依る詳細）は落とす。
  if [[ $rest =~ ^\"auditCoverage\":null,(.*)$ ]]; then
    audit='-'
  elif [[ $rest =~ ^\"auditCoverage\":\{\"policy\":\"([a-z_-]{1,24})\",\"seccompKill\":\{\"mode\":\"([a-z_]{1,24})\",\"reason\":(null|\"[^\"\\[:cntrl:]]*\")\},\"landlock\":\{\"mode\":\"([a-z_]{1,24})\",\"reason\":(null|\"[^\"\\[:cntrl:]]*\")\},\"record\":(null|\"[a-z_]{1,16}\")\},(.*)$ ]]; then
    pol="${BASH_REMATCH[1]}"
    skm="${BASH_REMATCH[2]}"
    llm="${BASH_REMATCH[4]}"
    rec="${BASH_REMATCH[6]}"
    rec="${rec//\"/}"
    if [ "$rec" = "null" ]; then rec='-'; fi
    audit="${pol}/${skm}/${llm}/${rec}"
  else
    return 1
  fi
  rest="${BASH_REMATCH[${#BASH_REMATCH[@]}-1]}"
  # idMapping: model と extent 件数だけ（hostId はホストの subuid 設定のため記録しない）。
  local ext='\{"containerId":('"$ji"'),"hostId":('"$ji"'),"size":('"$ji"')\}'
  local idm_re='^"idMapping":\{"model":"([a-z_]{1,24})","uid":\[([^]]*)\],"gid":\[([^]]*)\]\},(.*)$'
  if [[ $rest =~ ^\"idMapping\":null,(.*)$ ]]; then
    idmap='-'
  elif [[ $rest =~ $idm_re ]]; then
    model="${BASH_REMATCH[1]}"
    ul="${BASH_REMATCH[2]}"
    gl="${BASH_REMATCH[3]}"
    rest="${BASH_REMATCH[4]}"
    [[ $ul =~ ^($ext(,$ext)*)?$ ]] || return 1
    [[ $gl =~ ^($ext(,$ext)*)?$ ]] || return 1
    tmp="${ul//\"containerId\"/}"
    un=$(((${#ul} - ${#tmp}) / 13))
    tmp="${gl//\"containerId\"/}"
    gn=$(((${#gl} - ${#tmp}) / 13))
    idmap="${model}:${un}:${gn}"
  else
    return 1
  fi
  if [ "$idmap" = "-" ]; then
    rest="${BASH_REMATCH[${#BASH_REMATCH[@]}-1]}"
  fi
  # explicitStop・capabilities・rootReadonly（true / false / null。末尾に必ず出る）。
  # capability の名前は検証して件数だけ記録する（最大 41 件の名前は 1 欄の上限を超える）。
  [[ $rest =~ ^\"explicitStop\":\"([a-z_]{1,16})\",\"capabilities\":(null|\{\"bounding\":\[([^]]*)\]\}),\"rootReadonly\":(null|true|false),\"exitedAtNanos\":(null|[1-9][0-9]{0,18})\}$ ]] || return 1
  stop="${BASH_REMATCH[1]}"
  ro="${BASH_REMATCH[4]}"
  # exitedAtNanos は時機で変わる値のため記録せず、有無だけにする。
  exited='<set>'
  [ "${BASH_REMATCH[5]}" = "null" ] && exited='-'
  if [ "${BASH_REMATCH[2]}" = "null" ]; then
    caps='-'
  else
    cl="${BASH_REMATCH[3]}"
    local cap='"CAP_[A-Z_]{1,32}"'
    [[ $cl =~ ^($cap(,$cap)*)?$ ]] || return 1
    tmp="${cl//\"CAP_/}"
    caps=$(((${#cl} - ${#tmp}) / 5))
  fi
  [ "$ro" = "null" ] && ro='-'
  # start 済みの比較（種別 s / w）用の形。時機で変わる値（revision・exitCode・restartCount）は落とし、
  # ホスト・カーネルで変わる audit と idMapping は有無だけにする。
  if [ "$audit" = "-" ]; then audit_set='-'; else audit_set='<set>'; fi
  if [ "$idmap" = "-" ]; then idmap_set='-'; else idmap_set='<set>'; fi
  norm_started_out="started:${id},${status},pid=${pid},sup=${sup},cg=${cg},health=${health},audit=${audit_set},idmap=${idmap_set},stop=${stop},caps=${caps},ro=${ro},exited=${exited}"
  norm_stdout_out="inspect:${id},${status},pid=${pid},exit=${exitc},rev=${rev},cg=${cg},sup=${sup},health=${health},rst=${restarts},audit=${audit},idmap=${idmap},stop=${stop},caps=${caps},ro=${ro},exited=${exited}"
  return 0
}

# state の 1 行 JSON（supervisor::inspect::InspectReport::write_oci_state_json。キー順固定・LF 終端 1 行）を
# 固定語彙の 1 欄へ畳む（種別 o。CLI-1）。キーの集合（pid は記録があるときだけ出る）・id・status・
# ociVersion を記録し、pid の値・bundle（絶対パス）・annotations の中身（config 由来の任意の文字列）は
# 記録しない（情報漏えい防止）。id と ociVersion は固定のケース表・ランタイムの定数でホストに依らないため、
# OS 間の差を検出できるよう値を記録する。合わない形は 1 を返す（呼び出し側が <unexpected>:行数 にする）。
# 作法は norm_inspect と同じ（ファイルから直接 1 行読み、LF 終端 1 個・NUL 無し・2 行目無しを確かめる）。
norm_state() {
  local e size id status ver keys ann body
  local str='"'"$JSON_STR_BODY"'"'
  size=$(($(wc -c <"$tmp_dir/out")))
  [ "$size" -le "$MAX_INSPECT_BYTES" ] || return 1
  e=""
  IFS= read -r e <"$tmp_dir/out" || return 1
  [ $((${#e} + 1)) -eq "$size" ] || return 1
  if [ -n "${e//[ -~]/}" ]; then
    case "$e" in
      *[$'\001'-$'\037']*) return 1 ;;
    esac
    command -v iconv >/dev/null 2>&1 || return 1
    iconv -f UTF-8 -t UTF-8 <"$tmp_dir/out" >/dev/null 2>&1 || return 1
    e="${e//[! -~]/~}"
  fi
  [[ $e =~ ^\{\"ociVersion\":\"([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\",\"id\":\"([A-Za-z0-9_-]{1,64})\",\"status\":\"([a-z_]{1,16})\",(\"pid\":(0|[1-9][0-9]{0,9}),)?\"bundle\":$str,\"annotations\":\{(.*)\}\}$ ]] || return 1
  ver="${BASH_REMATCH[1]}"
  id="${BASH_REMATCH[2]}"
  status="${BASH_REMATCH[3]}"
  keys='ociVersion+id+status+bundle+annotations'
  if [ -n "${BASH_REMATCH[4]}" ]; then keys='ociVersion+id+status+pid+bundle+annotations'; fi
  body="${BASH_REMATCH[${#BASH_REMATCH[@]}-1]}"
  [[ $body =~ ^($str:$str(,$str:$str)*)?$ ]] || return 1
  ann='-'
  if [ -n "$body" ]; then ann='<set>'; fi
  norm_stdout_out="state:${id},${status},ver=${ver},keys=${keys},ann=${ann}"
  return 0
}

# stdout を正規化する。種別 l は list 形式（ヘッダ + 行）を厳格に検査し PID 列を <pid> へ置換する。
# 結果は norm_stdout_out に入れる。
norm_stdout_out=""
# 直前の start の終了コード。1 = まだ成功していない（種別 s / w の判定に使う）。
last_start_exit=1
norm_stdout() {
  local kind="$1" line header_expected row_re joined first ok raw stripped pidcol
  # start が成功していない環境では inspect の中身を比べる意味が無い。出力を解析せず固定の印を残し、
  # compare が NOT_STARTED として扱う（合格に見せない）。
  if { [ "$kind" = "s" ] || [ "$kind" = "w" ] || [ "$kind" = "p" ] || [ "$kind" = "q" ]; } && [ "$last_start_exit" != "0" ]; then
    norm_stdout_out='<start-failed>'
    return 0
  fi
  # 空判定は元ファイルのバイト数で行う（改行のみ・NUL 含みの出力が空出力と同じ '-' になるのを防ぐ）。
  # 内容は写さず異常として記録する。
  if [ ! -s "$tmp_dir/out" ]; then
    norm_stdout_out='-'
    # 成功（終了コード 0）した inspect が何も出さないのは異常。失敗時の空出力は許容する。
    if { [ "$kind" = "i" ] || [ "$kind" = "o" ] || [ "$kind" = "s" ] || [ "$kind" = "w" ] || [ "$kind" = "p" ] || [ "$kind" = "q" ] || [ "$kind" = "x" ]; } && [ "$run_exit" = "0" ]; then norm_stdout_out='<unexpected>:0'; fi
    return 0
  fi
  raw=$(($(wc -c <"$tmp_dir/out")))
  stripped=$(($(tr -d '\000' <"$tmp_dir/out" | wc -c)))
  if [ "$stripped" -ne "$raw" ]; then
    norm_stdout_out='<unexpected>:nul'
    return 0
  fi
  # 検査上限を超える出力は先頭が正常でも後続を検査できないため、一致扱いにせず異常として記録する。
  if [ "$raw" -gt 65536 ]; then
    norm_stdout_out='<unexpected>:big'
    return 0
  fi
  if [ "$kind" = "x" ]; then
    line=""
    if [ "$raw" -eq $((${#EXEC_TEXT} + 1)) ] && IFS= read -r line <"$tmp_dir/out" && [ "$line" = "$EXEC_TEXT" ]; then
      norm_stdout_out="exec:$EXEC_TEXT"
    else
      norm_stdout_out="<unexpected>:$(($(wc -l <"$tmp_dir/out")))"
    fi
    return 0
  fi
  if [ "$kind" = "o" ] || [ "$kind" = "p" ] || [ "$kind" = "q" ]; then
    if norm_state; then return 0; fi
    norm_stdout_out="<unexpected>:$(($(wc -l <"$tmp_dir/out")))"
    return 0
  fi
  if [ "$kind" = "i" ] || [ "$kind" = "s" ] || [ "$kind" = "w" ]; then
    if norm_inspect; then
      if [ "$kind" != "i" ]; then norm_stdout_out="$norm_started_out"; fi
      return 0
    fi
    norm_stdout_out="<unexpected>:$(($(wc -l <"$tmp_dir/out")))"
    return 0
  fi
  ok=0
  joined=""
  if [ "$kind" = "l" ]; then
    # 行単位検査は元ファイルから直接読む（コマンド置換は末尾の空行を落とし、余分な空行を見逃すため）。
    header_expected="ID${TAB}STATUS${TAB}PID"
    row_re="^([A-Za-z0-9_-]{1,64})${TAB}([a-z]{1,16})${TAB}([0-9]{1,10}|-)$"
    first=1
    ok=1
    line=""
    # read は LF で終わらない最終行を「失敗 + 非空の line」で返す。それを行として扱うと、LF 終端の
    # 無い出力が正規の出力と同じ記録になるため、ループでは LF 終端の行だけを処理し、残りは下で異常にする。
    while IFS= read -r line; do
      if [ "$first" -eq 1 ]; then
        first=0
        if [ "$line" != "$header_expected" ]; then
          ok=0
          break
        fi
        joined="H"
      elif [[ $line =~ $row_re ]]; then
        pidcol="${BASH_REMATCH[3]}"
        [ "$pidcol" = "-" ] || pidcol="<pid>"
        joined="${joined};${BASH_REMATCH[1]},${BASH_REMATCH[2]},${pidcol}"
      else
        ok=0
        break
      fi
    done <"$tmp_dir/out"
    # 最終行が LF で終わっていない（出力の改行は LF 固定。CLI-1）、またはヘッダ行が無い。
    if [ -n "$line" ] || [ "$first" -eq 1 ]; then
      ok=0
    fi
  fi
  if [ "$ok" -eq 1 ]; then
    norm_stdout_out="list:${joined}"
  else
    norm_stdout_out="<unexpected>:$(($(wc -l <"$tmp_dir/out")))"
  fi
  return 0
}

# 直前の inspect / state の出力（$tmp_dir/out、どちらも 1 行 JSON）の status が running か。
# 種別 w（inspect）と q（state）の繰り返しの判定に使う。
status_is_running() {
  local e=""
  IFS= read -r e <"$tmp_dir/out" || true
  [[ $e == *'"status":"running"'* ]]
}

# start 済みのケース（B18〜B24）用の最小 rootfs を $1 に組み立てる（Linux のみ）。
# crates/cli/tests/start_stop_delete_real.rs の make_bundle と同じ方式で、ホストの sleep・cat・false（後の 2 つは exec 用）と
# ELF インタプリタ・依存ライブラリを rootfs 内の同じ絶対パスへコピーする。実行ファイルは固定の候補だけを使い PATH を探索しない。
# 依存は ldd の出力のうち絶対パスの正規表現に合う語だけを使い、eval しない。成功すると標準の変数
# build_ld にライブラリのディレクトリ（: 区切り）を入れる。失敗は 1 を返す（呼び出し側は注意を出して続行し、
# start が失敗して B21 / B23 が <start-failed> になる）。
# 不完全な rootfs で start を成功させないため、3 つのコマンドと依存を全て調べ終えるまで $1 に何も置かず、
# コピーでは config の起動対象の sleep を最後に置く（途中で失敗すれば sleep が無く、start は成功しない）。
build_ld=""
build_start_rootfs() {
  local rootfs="$1" exe name cand w lib dir line ldd_bin ld="" exes=() libs=()
  # ldd の実行は run_cli の監視下（既定 10 秒。CLI_PARITY_LDD_LIMIT_SECS で 1..60 に変更可）に置く。ローダーが止まっても
  # capture が無期限に待たないため（REPAIR-5）。期限切れ・異常終了は組み立て失敗（return 1）として扱う。
  local ldd_limit="${CLI_PARITY_LDD_LIMIT_SECS:-10}"
  [[ $ldd_limit =~ ^[1-9][0-9]?$ ]] && [ "$ldd_limit" -le 60 ] || ldd_limit=10
  local path_re='^/[A-Za-z0-9._/+-]+$'
  build_ld=""
  ldd_bin="$(command -v ldd 2>/dev/null)" || return 1
  [ -n "$ldd_bin" ] || return 1
  for name in cat false sleep; do
    exe=""
    for cand in "/bin/$name" "/usr/bin/$name"; do
      if [ -f "$cand" ] && [ -x "$cand" ]; then
        exe="$cand"
        break
      fi
    done
    [ -n "$exe" ] || return 1
    exes+=("$exe")
    run_cli "$ldd_bin" "$ldd_limit" "$exe"
    if [ "$run_timed_out" -ne 0 ] || [ "$run_exit" != "0" ]; then
      return 1
    fi
    while IFS= read -r line; do
      for w in $line; do
        [[ $w =~ $path_re ]] || continue
        [ -f "$w" ] || continue
        libs+=("$w")
      done
    done <"$tmp_dir/out"
  done
  mkdir -p -- "$rootfs/bin" "$rootfs/proc" "$rootfs/dev" "$rootfs/tmp" "$rootfs/etc" || return 1
  printf '%s\n' "$EXEC_TEXT" >"$rootfs/etc/parity" || return 1
  # 空配列の展開は bash 3.2 の set -u で落ちるため、要素があるときだけ展開する。
  for lib in ${libs[@]+"${libs[@]}"}; do
    dir="${lib%/*}"
    mkdir -p -- "$rootfs$dir" || return 1
    cp -- "$lib" "$rootfs$lib" || return 1
    chmod 755 "$rootfs$lib" || return 1
    case ":$ld:" in *":$dir:"*) ;; *) ld="${ld:+$ld:}$dir" ;; esac
  done
  for exe in "${exes[@]}"; do
    cp -- "$exe" "$rootfs/bin/${exe##*/}" || return 1
    chmod 755 "$rootfs/bin/${exe##*/}" || return 1
  done
  build_ld="$ld"
  return 0
}

do_capture() {
  local cli="" output="" limit=20
  while [ $# -gt 0 ]; do
    case "$1" in
      --cli) [ $# -ge 2 ] || { err invalid-argument "--cli requires a value"; exit 2; }; cli="$2"; shift 2 ;;
      --output) [ $# -ge 2 ] || { err invalid-argument "--output requires a value"; exit 2; }; output="$2"; shift 2 ;;
      --timeout) [ $# -ge 2 ] || { err invalid-argument "--timeout requires a value"; exit 2; }; limit="$2"; shift 2 ;;
      *) err invalid-argument "unknown option for capture"; exit 2 ;;
    esac
  done
  [ -n "$cli" ] || { err invalid-argument "--cli is required"; exit 2; }
  [ -n "$output" ] || { err invalid-argument "--output is required"; exit 2; }
  [[ $limit =~ ^[1-9][0-9]{0,2}$ ]] && [ "$limit" -le 600 ] || { err invalid-argument "--timeout must be 1..600"; exit 2; }
  case "$cli" in
    /*) ;;
    [A-Za-z]:[/\\]*) ;;
    *) err invalid-argument "--cli must be an absolute path"; exit 2 ;;
  esac
  # 出力は新規ファイルのみ（既存ファイル・symlink 先を上書きしない）。親ディレクトリは存在が必要。
  if [ -e "$output" ] || [ -L "$output" ]; then
    err invalid-argument "--output already exists"
    exit 2
  fi
  local out_dir
  out_dir="$(dirname -- "$output")"
  [ -d "$out_dir" ] || { err invalid-argument "--output parent directory does not exist"; exit 2; }

  local os_kind
  os_kind="$(detect_os)" || { err unsupported-os "only linux, macos and windows (Git Bash) are supported"; exit 3; }
  if [ ! -f "$cli" ] || [ ! -x "$cli" ]; then
    err missing-prerequisite "CLI is not an executable file"
    exit 3
  fi

  # テンプレートを明示して TMPDIR 配下に作る。引数なしの mktemp -d は macOS（BSD）では TMPDIR を見ず
  # ユーザー専用の一時領域へ作るため、TMPDIR を専用にした自己テストが状態ルートを数えられない。
  tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/fandhe-cli-parity.XXXXXX")"
  trap cleanup EXIT
  trap 'cleanup; exit 130' INT
  trap 'cleanup; exit 143' TERM
  trap 'cleanup; exit 129' HUP

  local state="$tmp_dir/state" bundle="$tmp_dir/bundle" missing="$tmp_dir/nope/missing"
  mkdir -p -- "$state" "$bundle/rootfs"
  chmod 700 "$state"
  local fixture
  fixture="$(cd "$(dirname -- "$0")" && pwd)/testdata/cli-parity/config.json"
  [ -f "$fixture" ] || { err missing-prerequisite "fixture config.json not found"; exit 3; }
  cp -- "$fixture" "$bundle/config.json"
  # 起動用 bundle（B18〜B24）。長寿命の sleep を動かす config と、Linux だけ最小 rootfs を持つ。非 Linux は
  # plugin の解決が bundle を読む前に失敗するため rootfs は空のまま（結果は変わらない）。組み立てに失敗しても
  # capture は止めず、start が失敗して B21 / B23 が <start-failed> になる（合格に見せない）。
  local sbundle="$tmp_dir/sbundle" sfixture cfg
  mkdir -p -- "$sbundle/rootfs"
  sfixture="$(cd "$(dirname -- "$0")" && pwd)/testdata/cli-parity/config-start.json"
  [ -f "$sfixture" ] || { err missing-prerequisite "fixture config-start.json not found"; exit 3; }
  build_ld=""
  if [ "$os_kind" = "linux" ]; then
    build_start_rootfs "$sbundle/rootfs" || err warning "start rootfs was not assembled; start cases will be recorded as not started"
  fi
  cfg="$(cat -- "$sfixture")"
  cfg="${cfg//@LD@/$build_ld}"
  printf '%s\n' "$cfg" >"$sbundle/config.json"
  chain_cli="$cli"
  chain_state="$state"

  local lines=() entry id layer kind argstr tok mapped any_timeout=0 deadline
  lines+=("$FORMAT_HEADER" "# os=${os_kind}" "$COLUMNS_LINE")
  for entry in "${CASES[@]}"; do
    IFS='|' read -r id layer kind argstr <<<"$entry"
    local argv=()
    for tok in $argstr; do
      case "$tok" in
        @R@) mapped="$state" ;;
        @B@) mapped="$bundle" ;;
        @S@) mapped="$sbundle" ;;
        @M@) mapped="$missing" ;;
        *) mapped="$tok" ;;
      esac
      argv+=("$mapped")
    done
    # B20 の start は結果が返る前に supervisor が別プロセスグループで起動を続けるため、呼び出しの前から
    # 後始末の対象にする（待機中の TERM / HUP でコンテナを残さない。起動結果が不明なため）。
    if [ "$id" = "B20" ]; then chain_ids="$chain_ids c2"; fi
    if [ "$id" = "B36" ]; then chain_ids="$chain_ids c3"; fi
    run_cli "$cli" "$limit" "${argv[@]}"
    # w は状態が running でなくなるまで期限つきで繰り返す（stop 直後の delete が Running で失敗する競合を避ける）。
    # start が成功していなければ待っても変わらないので 1 回で済ませる。
    if { [ "$kind" = "w" ] || [ "$kind" = "q" ]; } && [ "$last_start_exit" = "0" ] && [ "$run_timed_out" -eq 0 ] && [ "$run_exit" = "0" ]; then
      deadline=$((SECONDS + limit))
      while status_is_running && [ "$SECONDS" -lt "$deadline" ]; do
        sleep 0.2
        run_cli "$cli" "$limit" "${argv[@]}"
        [ "$run_timed_out" -eq 0 ] && [ "$run_exit" = "0" ] || break
      done
      if [ "$run_timed_out" -eq 0 ] && [ "$run_exit" = "0" ] && status_is_running; then
        run_timed_out=1
      fi
    fi
    # start の結果を種別 s / w の判定に使う。連鎖（成功後〜delete まで）の間は中断時の後始末の対象にする。
    case " $argstr " in
      *" start "*)
        if [ "$run_timed_out" -eq 1 ]; then last_start_exit=1; else last_start_exit="$run_exit"; fi
        ;;
    esac
    # start が失敗・期限切れでも対象は維持する。CLI 自身の受信期限切れ（非 0 終了）は結果不明で supervisor は
    # 止まらないため、起動していないと断定しない。解除は B24 の delete 成功の確認後だけにする（REPAIR-5）。
    if [ "$run_timed_out" -eq 1 ]; then
      any_timeout=1
      lines+=("${id}${TAB}${layer}${TAB}${run_exit}${TAB}<timeout>${TAB}<timeout>")
      continue
    fi
    norm_code
    norm_stdout "$kind"
    if [ "$id" = "B24" ] && [ "$run_exit" = "0" ]; then chain_ids=" ${chain_ids} "; chain_ids="${chain_ids// c2 / }"; fi
    if [ "$id" = "B41" ] && [ "$run_exit" = "0" ]; then chain_ids=" ${chain_ids} "; chain_ids="${chain_ids// c3 / }"; fi
    lines+=("${id}${TAB}${layer}${TAB}${run_exit}${TAB}${norm_code_out}${TAB}${norm_stdout_out}")
  done

  (
    set -o noclobber
    printf '%s\n' "${lines[@]}" >"$output"
  ) || { err invalid-argument "failed to create --output"; exit 2; }
  printf 'captured %s cases (os=%s)\n' "${#CASES[@]}" "$os_kind"
  if [ "$any_timeout" -eq 1 ]; then
    err timeout "at least one case exceeded the time limit"
    exit 1
  fi
  exit 0
}

# --------------------------------------------------
# compare
# --------------------------------------------------
# capture ファイルを書式検証して読み込む。変数 <prefix>_<ID> に "exit<TAB>code<TAB>stdout" を入れ、
# 順序つき ID 一覧を <prefix>_ids に、OS 種別を <prefix>_os に入れる（bash 3.2 は連想配列が無いため間接参照）。
load_capture() {
  local prefix="$1" file="$2" n=0 line id layer ex code so os_line
  local ids=()
  # 結果を入れる変数を先に消す。同名の変数が環境から渡っていると（例: base_B05）、ファイルに無い
  # ケースを「読み込んだ」と誤認し、欠落を MATCH にしてしまう。ID の書式（[ABD][0-9]{2}）が取り得る
  # 300 個すべてを対象にする（想定外 ID の重複判定も環境の値に影響されないようにする）。
  local u_layer u_n
  unset "${prefix}_os" "${prefix}_ids"
  for u_layer in A B D; do
    u_n=0
    while [ "$u_n" -lt 100 ]; do
      if [ "$u_n" -lt 10 ]; then
        unset "${prefix}_${u_layer}0${u_n}"
      else
        unset "${prefix}_${u_layer}${u_n}"
      fi
      u_n=$((u_n + 1))
    done
  done
  [ -f "$file" ] && [ ! -L "$file" ] || { err invalid-input "capture file is not a regular file"; exit 2; }
  local size
  size=$(($(wc -c <"$file")))
  [ "$size" -le $((MAX_LINES * MAX_LINE_LEN)) ] || { err invalid-input "capture file is too large"; exit 2; }
  # bash の read は NUL を黙って落とすため、行単位の検証の前に元のバイト列で NUL を拒否する。
  [ "$(($(LC_ALL=C tr -d '\000' <"$file" | wc -c)))" -eq "$size" ] || { err invalid-input "capture file contains NUL"; exit 2; }
  local id_re='^[ABD][0-9]{2}$' ex_re='^[0-9]{1,3}$' code_re='^([A-Z_]{1,40}|-|<unparsed>|<timeout>)$'
  local so_unexp_re='^<unexpected>:(nul|big|[0-9]{1,10})$'
  local so_started_re='^started:[A-Za-z0-9_-]{1,64},[a-z_]{1,16},pid=(<pid>|-),sup=(<pid>|-),cg=(<set>|-),health=([a-z_]{1,16}|-),audit=(<set>|-),idmap=(<set>|-),stop=[a-z_]{1,16},caps=(-|[0-9]{1,3}),ro=(true|false|-),exited=(<set>|-)$'
  # 種別 o（state の 1 行 JSON の正規化形式。norm_state と対応させる）。
  local so_state_re='^state:[A-Za-z0-9_-]{1,64},[a-z_]{1,16},ver=[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3},keys=ociVersion\+id\+status(\+pid)?\+bundle\+annotations,ann=(<set>|-)$'
  local so_list_re='^list:H(;[A-Za-z0-9_-]{1,64},[a-z]{1,16},(<pid>|-))*$'
  # 種別 i（inspect の 1 行 JSON の正規化形式。norm_inspect と対応させる）。
  local so_inspect_re='^inspect:[A-Za-z0-9_-]{1,64},[a-z_]{1,16},pid=(<pid>|-),exit=(-?[0-9]{1,10}|-),rev=[0-9]{1,10},cg=(<set>|-),sup=(<pid>|-),health=([a-z_]{1,16}|-),rst=[0-9]{1,10},audit=(-|[a-z_-]{1,24}/[a-z_]{1,24}/[a-z_]{1,24}/([a-z_]{1,16}|-)),idmap=(-|[a-z_]{1,24}:[0-9]{1,3}:[0-9]{1,3}),stop=[a-z_]{1,16},caps=(-|[0-9]{1,3}),ro=(true|false|-),exited=(<set>|-)$'
  local k entry_id so_ok
  line=""
  while IFS= read -r line; do
    n=$((n + 1))
    [ "$n" -le "$MAX_LINES" ] || { err invalid-input "capture file has too many lines"; exit 2; }
    [ "${#line}" -le "$MAX_LINE_LEN" ] || { err invalid-input "capture line is too long"; exit 2; }
    case "$n" in
      1) [ "$line" = "$FORMAT_HEADER" ] || { err invalid-input "unsupported capture format"; exit 2; } ;;
      2)
        [[ $line =~ ^'# os='(linux|macos|windows)$ ]] || { err invalid-input "invalid os line"; exit 2; }
        os_line="${BASH_REMATCH[1]}"
        printf -v "${prefix}_os" '%s' "$os_line"
        ;;
      3) [ "$line" = "$COLUMNS_LINE" ] || { err invalid-input "invalid columns line"; exit 2; } ;;
      *)
        IFS="$TAB" read -r id layer ex code so <<<"$line"
        [[ $id =~ $id_re ]] && [ "$layer" = "${id:0:1}" ] && [[ $ex =~ $ex_re ]] && [ "$((10#$ex))" -le 255 ] \
          && [[ $code =~ $code_re ]] || { err invalid-input "malformed case line $n"; exit 2; }
        # タブを IFS にした read は連続するタブ・先頭や末尾のタブを 1 個の区切りとして畳む。分解した
        # 5 欄をタブ 1 個ずつで組み直した結果が元の行と一致することを確かめ、余分な空欄を持つ行を拒否する。
        [ "$line" = "${id}${TAB}${layer}${TAB}${ex}${TAB}${code}${TAB}${so}" ] \
          || { err invalid-input "malformed case line $n"; exit 2; }
        # stdout 欄は固定の正規化形式（空 / 異常マーカー / list:H とレコード列）だけを受理し、
        # 種別 n（成功時は空出力）のケースの list 形式は拒否する。種別は固定ケース表から引く。
        k=""
        for entry_id in "${CASES[@]}"; do
          if [ "${entry_id%%|*}" = "$id" ]; then
            k="${entry_id#*|*|}"
            k="${k%%|*}"
            break
          fi
        done
        so_ok=0
        if [ "${#so}" -le 300 ]; then
          if [ "$so" = "-" ] || [ "$so" = "<timeout>" ] || [[ $so =~ $so_unexp_re ]]; then
            so_ok=1
          elif [ "$k" = "l" ] && [[ $so =~ $so_list_re ]]; then
            so_ok=1
          elif [ "$k" = "i" ] && [[ $so =~ $so_inspect_re ]]; then
            so_ok=1
          elif [ "$k" = "o" ] && [[ $so =~ $so_state_re ]]; then
            so_ok=1
          elif [ "$k" = "x" ] && [ "$so" = "exec:$EXEC_TEXT" ]; then
            so_ok=1
          elif { [ "$k" = "p" ] || [ "$k" = "q" ]; } && { [ "$so" = "<start-failed>" ] || [[ $so =~ $so_state_re ]]; }; then
            so_ok=1
          elif { [ "$k" = "s" ] || [ "$k" = "w" ]; } && { [ "$so" = "<start-failed>" ] || [[ $so =~ $so_started_re ]]; }; then
            so_ok=1
          fi
        fi
        [ "$so_ok" -eq 1 ] || { err invalid-input "malformed case line $n"; exit 2; }
        local var="${prefix}_${id}"
        [ -z "${!var+x}" ] || { err invalid-input "duplicate case id"; exit 2; }
        printf -v "$var" '%s' "${ex}/${code}/${so}"
        ids+=("$id")
        ;;
    esac
  done <"$file"
  # read が LF 終端の無い最終行を残した場合（capture は全行を LF 終端で書く）。
  [ -z "$line" ] || { err invalid-input "capture file does not end with a newline"; exit 2; }
  [ "$n" -ge 4 ] || { err invalid-input "capture file has no cases"; exit 2; }
  printf -v "${prefix}_ids" '%s' "${ids[*]}"
}

do_compare() {
  local base="" cand=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --baseline) [ $# -ge 2 ] || { err invalid-argument "--baseline requires a value"; exit 2; }; base="$2"; shift 2 ;;
      --candidate) [ $# -ge 2 ] || { err invalid-argument "--candidate requires a value"; exit 2; }; cand="$2"; shift 2 ;;
      *) err invalid-argument "unknown option for compare"; exit 2 ;;
    esac
  done
  [ -n "$base" ] && [ -n "$cand" ] || { err invalid-argument "--baseline and --candidate are required"; exit 2; }
  load_capture base "$base"
  load_capture cand "$cand"
  # 期待値は「Linux ネイティブ実行と同一」なので、基準は Linux の capture、候補は別 OS の capture で
  # なければ比較が成立しない。同じ OS 同士・非 Linux 基準の全一致を合格に見せない（前提欠如）。
  # shellcheck disable=SC2154 # base_os / cand_os は load_capture が printf -v で間接代入する
  if [ "$base_os" != "linux" ]; then
    err missing-prerequisite "--baseline must be a capture taken on linux"
    exit 3
  fi
  if [ "$cand_os" = "$base_os" ]; then
    err missing-prerequisite "--candidate must be a capture taken on an OS other than linux"
    exit 3
  fi

  local all_ids id bv cv bvar cvar layer entry
  local ns_count=0 a_match=0 a_mis=0 a_miss=0 b_match=0 b_mis=0 b_miss=0 d_match=0 d_mis=0 d_miss=0
  # 比較対象は CASES から作る期待 ID 集合（固定ケース表）を基準とし、双方に無いケースも MISSING にする。
  # 入力にだけある想定外 ID は末尾に足す（こちらも片側欠落として MISSING になる）。
  all_ids=""
  for entry in "${CASES[@]}"; do
    all_ids="${all_ids:+$all_ids }${entry%%|*}"
  done
  for id in $base_ids $cand_ids; do
    case " $all_ids " in *" $id "*) ;; *) all_ids="$all_ids $id" ;; esac
  done
  printf 'baseline os=%s candidate os=%s\n' "$base_os" "$cand_os"
  for id in $all_ids; do
    layer="${id:0:1}"
    bvar="base_${id}"
    cvar="cand_${id}"
    bv="${!bvar-}"
    cv="${!cvar-}"
    local verdict
    if [ -z "${!bvar+x}" ] || [ -z "${!cvar+x}" ]; then
      verdict="MISSING"
      printf '%s MISSING (baseline=%s candidate=%s)\n' "$id" "${bv:-absent}" "${cv:-absent}"
    elif [[ $bv == *'<timeout>'* || $cv == *'<timeout>'* ]]; then
      # タイムアウト記録は値が一致しても成功にしない（ハングした事実を合格に見せない。REPAIR-5）。
      verdict="MISMATCH"
      printf '%s TIMEOUT (baseline=%s candidate=%s)\n' "$id" "$bv" "$cv"
    elif [[ $bv == *'<unexpected>'* || $cv == *'<unexpected>'* || $bv == *'<unparsed>'* || $cv == *'<unparsed>'* ]]; then
      # 解析不能マーカーは内容を記録しないため、同形でも同一性を確認できていない。一致扱いにしない。
      verdict="MISMATCH"
      printf '%s UNVERIFIED (baseline=%s candidate=%s)\n' "$id" "$bv" "$cv"
    elif [[ $bv == *'<start-failed>'* || $cv == *'<start-failed>'* ]]; then
      # start が成功しなかった側がある。start 済みの inspect を比べられていないので一致扱いにしない。
      verdict="NOTSTART"
      ns_count=$((ns_count + 1))
      printf '%s NOT_STARTED (baseline=%s candidate=%s)\n' "$id" "$bv" "$cv"
    elif [ "$bv" = "$cv" ]; then
      verdict="MATCH"
      printf '%s MATCH\n' "$id"
    else
      verdict="MISMATCH"
      printf '%s MISMATCH (baseline=%s candidate=%s)\n' "$id" "$bv" "$cv"
    fi
    case "${layer}:${verdict}" in
      A:MATCH) a_match=$((a_match + 1)) ;;
      A:MISMATCH) a_mis=$((a_mis + 1)) ;;
      A:MISSING) a_miss=$((a_miss + 1)) ;;
      B:MATCH) b_match=$((b_match + 1)) ;;
      B:MISMATCH) b_mis=$((b_mis + 1)) ;;
      B:MISSING) b_miss=$((b_miss + 1)) ;;
      D:MATCH) d_match=$((d_match + 1)) ;;
      D:MISMATCH) d_mis=$((d_mis + 1)) ;;
      D:MISSING) d_miss=$((d_miss + 1)) ;;
    esac
  done
  printf 'layer A (syntax): match=%s mismatch=%s missing=%s\n' "$a_match" "$a_mis" "$a_miss"
  printf 'layer B (behavior): match=%s mismatch=%s missing=%s\n' "$b_match" "$b_mis" "$b_miss"
  printf 'layer D (logs options): match=%s mismatch=%s missing=%s\n' "$d_match" "$d_mis" "$d_miss"
  printf 'not started (start precondition unmet): %s\n' "$ns_count"
  if [ $((a_mis + a_miss + b_mis + b_miss + d_mis + d_miss + ns_count)) -eq 0 ]; then
    exit 0
  fi
  exit 1
}

# --------------------------------------------------
# エントリ
# --------------------------------------------------
# 直接実行したときだけ振り分ける。source されたときは何も実行しない（自己テストが norm_stdout を
# 関数境界で呼び、inspect / state の fixture を capture 抜きで照合するため。CLI-1・REPAIR-12）。
# 直接実行時の挙動は変えない。
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  if [ $# -lt 1 ]; then
    usage >&2
    exit 2
  fi
  sub="$1"
  shift
  case "$sub" in
    capture) do_capture "$@" ;;
    compare) do_compare "$@" ;;
    --help | -h) usage ;;
    *) err invalid-argument "unknown subcommand"; exit 2 ;;
  esac
fi
