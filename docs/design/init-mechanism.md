# init 相当機構（ゾンビ回収・シグナル転送・孤児の re-adopt / 終了）の方式（設計記録）

TASK-165.1・#510・SUP-8・SUP-5・SUP-9・CORE-1・SEC-1・PoC-17（発見事項 3・5）。

> **位置づけ**: **判断記録（オーナー承認待ち）**。本書は方式の比較と Agent の推奨で、決定ではない。#511 以降の実装は
> 承認の後に着手する。新しい依存を要する案（C）を採る場合は依存の承認事項になる（dependency-policy）。
> 監視プロセス独立性の実機実証（#499）は未了で、本書はその結果を前提にしない。実機で確かめる点は末尾に挙げる。

## 今の main にあるもの・無いもの

| 項目 | 現状 | 箇所 |
| ---- | ---- | ---- |
| コンテナの PID 1 | 中間プロセスが `unshare(CLONE_NEWPID)` の後に fork した子が、段を終えてエントリポイントを直接 exec する。間に init は無い | `crates/core/src/exec/launch_intermediate.rs` |
| ゾンビ回収 | supervisor は child subreaper で、回収するのはコンテナの PID 1 だけ。コンテナ内の孤児は PID 1 の責務 | `crates/core/src/exec/subreaper.rs` |
| シグナル | `kill` / `stop` は制御チャネルで supervisor へ渡し、supervisor が PID 1 へ送る。転送の層は無い | `crates/supervisor/src/control/target.rs` |
| 猶予停止 | 明示 stop の意図の記録は済み（#2568）。猶予後の SIGKILL は無い | `crates/cli/src/commands/stop_delete.rs`（#1545・#517） |
| 再開の判定 | 純粋関数 `evaluate_resume` は済み。呼ぶ側（re-adopt 本体）は無い | `crates/supervisor/src/restart.rs` |
| 孤児の検知 | 無い。制御ソケットに繋がらないとき CLI は `Unavailable` で拒否する（exec は縮退しない） | `crates/supervisor/src/control/client.rs` |
| 孤児の間の exec | 拒否を保つ。pidfd の取り直しの方式は判断待ち | `docs/design/exec-without-supervisor.md`（#2688） |

## 方式を縛るカーネルの事実

1. **孤児の再親付け先**: PID namespace の中で親を失ったプロセスは、その namespace の init（PID 1）へ再親付けされる。
   祖先の namespace にいる child subreaper へは行かない（pid_namespaces(7)・`kernel/exit.c` の `find_new_reaper` は
   subreaper を同じ namespace の階層の中でだけ探す）。よって **ホスト側の supervisor はコンテナ内のゾンビを回収できない**。
2. **PID 1 へのシグナル**: namespace の init には、ハンドラを設定したシグナルだけが届く。祖先の namespace から送る場合も
   同じで、例外は `SIGKILL` / `SIGSTOP` だけ（pid_namespaces(7)）。PoC-17 発見事項 5 はこの再現である。
3. **親でないプロセスの終了コード**: `waitid` / `waitpid` は自分の子にしか使えない。pidfd の poll で終了は分かるが、
   終了コードは得られない。supervisor が死ぬと PID 1 は別の親（祖先の subreaper かホストの init）へ移るため、
   **後から re-adopt した supervisor は終了コードを知り得ない**。
4. **出力 pipe の読み手**: コンテナの stdout / stderr は supervisor が読む pipe である。supervisor が死ぬと読み手が閉じ、
   コンテナは次の書き込みで `SIGPIPE` を受ける（`crates/supervisor/src/log_pipeline.rs` の契約）。出力のあるワークロードは
   孤児化の後に止まる見込みが高く、SUP-5 の「稼働は継続する」が出力しないワークロードに限られる可能性がある（実機で確かめる）。
   新しい supervisor は pipe の読み手を取り戻せない（受け渡す元が無い）。

## 候補方式

| 案 | 内容 | ゾンビ回収 | TERM の到達 | 孤児の扱い |
| -- | ---- | ---------- | ----------- | ---------- |
| A | supervisor 内蔵（ホスト側で完結）。subreaper・制御チャネル・cgroup で扱う | 不可（事実 1） | 不可（事実 2）。猶予後の SIGKILL は可 | 可（検知・終了・re-adopt） |
| B | 自前の最小 init を PID 1 に置く（tini 型）。PID 1 が exec せずに残り、ワークロードを子として fork する | 可 | 可（PID 1 が受けて子へ転送） | 対象外（A と組む） |
| C | 外部の init（tini・catatonit 等）の静的バイナリを rootfs へ bind し PID 1 にする | 可 | 可 | 対象外（A と組む） |
| D | 何もしない。init はイメージ側に任せる（Docker・runc の既定と同じ） | イメージ次第 | イメージ次第。SUP-9 の SIGKILL で止まる | 対象外（A と組む） |

### 利点・欠点・実装コスト

| 案 | 利点 | 欠点 | 実装コスト | 新しい依存 |
| -- | ---- | ---- | ---------- | ---------- |
| A | 既存の部品（subreaper・制御チャネル・`evaluate_resume`・cgroup の scope）の延長。コンテナ内に何も足さない | ゾンビ回収とハンドラなしの PID 1 への TERM は原理的にできない。re-adopt 後は終了コードとログを失う（事実 3・4） | 検知 0.5 人日・終了ポリシー 0.5 人日・re-adopt 1 人日以上（同一性の証跡は #2688 の判断次第） | なし |
| B | ゾンビ回収と TERM の転送を両方満たす。fork 後の PID 1 がそのまま残るため rootfs にファイルを注入しない。exec で入ったプロセスの孤児も回収される | PID 1 が 1 つ常駐する（PSS の増分は CORE-7・SUP-2 の目標に載る）。ワークロードが PID 1 でなくなる（systemd 等を PID 1 に置くイメージと合わない）。シグナル死を `128 + n` の終了で返すため restart の分類（SUP-3 の `Signaled`）が変わる。PID 1 は supervisor のメモリの写しを持つので、dumpable にしない・seccomp / Landlock を同じく掛けるなどの封じ込めの点検が要る | 回収ループ 0.5 人日・転送 0.5 人日・core の段の組み替え（seccomp listener の受け渡し・状態 pipe の `R`/`E` を子の側へ移す）0.5〜1 人日 | なし |
| C | 実績のある実装をそのまま使える | バイナリの配布・版の固定・ライセンス（catatonit は GPL-3.0）・署名と更新の運用が増える。rootfs への bind はマウントの検査（SEC-1）の対象が増える。フルスクラッチ方針（`docs/design/from-scratch-policy.md`）と合わない | 配線 0.5 人日＋配布の運用 | 要る（承認事項） |
| D | 実装なし。Docker の既定と同じ挙動 | ゾンビが溜まるイメージを救えない。ハンドラなしの PID 1 は猶予の全時間を待ってから SIGKILL で止まる | なし（SUP-9 は別に要る） | なし |

## 採用案（Agent の推奨。決定ではない）

- **A ＋ B（B は opt-in）** を推す。孤児の検知と終了・re-adopt、猶予停止（SUP-9）は supervisor 側（A）が担い、
  ゾンビ回収と TERM の転送は B を `--init` 相当の指定で有効にする
  - 理由 1: A だけではゾンビ回収と TERM の到達がカーネルの仕様上できず（事実 1・2）、SUP-8 の「init 相当の機構」を満たせない
  - 理由 2: B は新しい依存なしで A に欠ける 2 点を埋められ、C の配布・ライセンスの運用を持ち込まない
  - 理由 3: B を既定で有効にすると PID 1 を前提とするイメージと終了コードの分類が変わる。Docker・runc と同じく既定は D の挙動に保つ
- **孤児の既定ポリシーは「終了」** を推す。re-adopt しても終了コードとログを取り戻せず（事実 3・4）、restart の判定
  （`on-failure`）と SUP-7 のログ捕捉が成り立たないため。終了は記録済みの cgroup の scope を検証してから `cgroup.kill` で行う
  （記録 pid へ `kill(2)` を送らない。SEC-1）
- **re-adopt は後回し**にし、`always` / `unless-stopped` に限って `evaluate_resume` で判定する。PID 1 の同一性の証跡は
  `docs/design/exec-without-supervisor.md` の案 (iii) の判断に従う。終了コードが分からない終了は「異常終了」として扱う案を
  たたき台にする
- C は採らない。オーナーが C を選ぶ場合は依存の承認事項として別に起票する

### B の動き（たたき台）

1. PID 1 は段（namespace・rootfs・capability）を終えた後に fork する。子は残りの段（Landlock・seccomp・listener の受け渡し）を
   通してエントリポイントを exec する
2. PID 1 はシグナルをブロックし、期限つきの待ちで受ける。`SIGCHLD` なら `waitpid(-1, WNOHANG)` を尽きるまで回す（namespace の
   init なので回収の対象はコンテナ内の子孫だけ）。それ以外のシグナルは子のプロセスグループへ転送する
3. 子が終われば、その終了コード（シグナル死は `128 + n`）で PID 1 も終わる。supervisor 側の分類はこの写像を前提に直す
4. PID 1 自身にも子と同じ seccomp / Landlock を掛け、non-dumpable にする（掛けられる syscall の一覧は実装時に照合する）

## 決めてほしいこと

| # | 論点 | Agent の推奨 |
| - | ---- | ------------ |
| D1 | 方式 | A ＋ B（C は採らない） |
| D2 | B の既定 | 無効（opt-in。Docker・runc と同じ） |
| D3 | 孤児の既定ポリシー | 終了（re-adopt は D4 と #2688 の判断の後） |
| D4 | re-adopt 後の終了コード不明の扱い | 異常終了として `evaluate_resume` に渡す |

## 実機で確かめること（#499 と合わせて）

- supervisor を kill した後、stdout へ書き続けるワークロードが `SIGPIPE` で止まるか（事実 4。SUP-5 の前提に関わる）
- `systemd-run --user --scope` の下で supervisor が死んだとき、PID 1 がどのプロセスへ再親付けされるか（事実 3）
- ハンドラなしの PID 1 に祖先の namespace から `SIGTERM` を送っても止まらないこと（PoC-17 発見事項 5 の再現）と、B で止まること
- B の PID 1 の常駐 PSS（CORE-7・SUP-2 の目標との比較）
- B の PID 1 へコンテナ内から ptrace・`/proc/1/mem` の読み取りができないこと（SEC-1）

## 実装の分け方（承認後。#511 以降）

各本は目安 +300 行前後。B の本体は core（`crates/core/src/exec/`）に入り、issue の「主な対象ファイル」
（`crates/supervisor/src/init.rs`）とは異なる。

| 順 | issue | 中身 | 見込み |
| -- | ----- | ---- | ------ |
| 1 | #517 | 猶予停止（stop-signal → 猶予 → SIGKILL）。B と独立で、A の上で先に進められる | supervisor ＋ 試験で 1 本 |
| 2 | #513 | 孤児の検知（制御ソケットの不在と記録の照合。CLI の `state` 等で判定し、状態を書き換えない） | 1 本 |
| 3 | #514 | 終了ポリシー（scope の検証と `cgroup.kill`）。re-adopt は D3・D4・#2688 の後の別の本 | 1 本＋re-adopt 1〜2 本 |
| 4 | #511 | B の回収ループ（`--init` の受け付けと PID 1 の fork・回収） | core で 1〜2 本 |
| 5 | #512 | B のシグナル転送と終了コードの写像（supervisor の分類の更新を含む） | 1 本 |
| 6 | #515・#518 | 結合試験（孤児化からの終了・re-adopt、猶予停止と restart） | 各 1 本。一部は実機前提 |
