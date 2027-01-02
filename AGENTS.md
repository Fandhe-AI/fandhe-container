# AGENTS.md

## 本書の用途

本書は `.github/workflows/ai-review.yml`（`Fandhe-AI/actions` の `ai-review-multi.yml` を呼ぶ wrapper。必須チェックは集約ジョブの check 名 `ai-review / ai-review-gate`）が codex・antigravity ほかによる PR 自動レビューの基準として読む、リポジトリ固有のレビュー観点集である。

- Codex の既定 prompt は **PR の base コミットの本書** を読む。そのため本書への変更は、当該 PR のレビューには反映されず、**マージ後の次の PR から実効** になる
- 本書は日本語で記述する。プログラムの出力文字列（エラーメッセージ・ログ・CLI 出力）や識別子・コマンドは原語（英語）のままでよい
- `docs/spec`（`fandhe-container-spec` submodule）は private であり、レビュー実行環境からは読めない前提とする。レビューでは spec 本文との一致を判定材料にせず、**ビヘイビア ID（`<PREFIX>-<N>`）・TASK-n・MS-n の併記があるか** という、diff だけで確認できる観点に限定する。ID が欠けた spec 由来の変更は「spec 参照規約」観点（P1）として指摘する
- 本書が挙げる spec ビヘイビア ID には現時点でステータス「検討中」のものを含む。検討中の ID は「対応する設計判断・実装方針が spec 側で確定していない」ことを意味し、本書の各観点自体は `.claude/rules/` に定めるリポジトリの現行方針として扱う（ID は SSOT への参照であり、確定扱いの根拠ではない）
- AI レビューが読めるのは、PR の diff・変更ファイル一覧・base の本書・作業ツリーのファイル（`.claude/`・`.agents/` と private の `docs/spec` を除く）と、git の読み取りで得る base 側の `.claude/rules/`・`CLAUDE.md`（`git show <base>:<path>`）と対象範囲のコミットメッセージ（`git log <merge-base>..<head>`）である。本書に無い規約は base 側の `.claude/rules/`・`CLAUDE.md` を根拠にしてよく、PR 側の版は根拠にしない。本書とそれらが食い違うときは本書を正とする。PR のタイトル・本文・AI の指摘スレッドへの返信・issue の中身・private の `docs/spec` は届かないため、それらでしか確かめられない事項は、「レビュー観点」の行に「マージする担当が確かめる」と書いたものを除いて「誰も確かめない」とし、AI レビューはその記載の有無を指摘しない（確かめる人を置かず、自動開発〔implement-issue-tree の autoMerge〕を優先してリスクを受容する。オーナー判断 2026-12-08）
- 本書から移した一覧（[test-checklist](docs/verification/test-checklist.md)・[regression-commands](docs/verification/regression-commands.md)）は、レビューのときも照合に使う。全体は読まず、差分が関わるカテゴリ・コマンドの行を作業ツリーで検索して読み、PR がその一覧を変えていれば変更を差分で確かめる（#6157）
- `unsafe` の新規追加のユーザー承認の記録（issue・PR 本文・承認コメント）は、AI レビューの入力では確かめられない。記録が本物か・リンク先の承認者と承認の中身が当該変更と合うか・非公開の `docs/spec` と合うかは、誰も確かめない（自動開発を優先し、確かめる人を置かないリスクを受容する。オーナー判断 2026-12-08）。AI レビューは同じ項目のうち diff と base 側のファイルで確かめられる条件（事前承認の範囲〔`sys` の薄いラッパー〕に当たるか、`// SAFETY:` コメントと事前承認の範囲外の `unsafe` の承認リンクがあるか、`unsafe fn` を `sys` の外へ公開していないか）を従来どおり判定する。指摘を控えるのは、承認コメントの中身を取得できないことだけを理由にする場合に限り、差分上で必須の `// SAFETY:` コメントの承認リンクが欠けていれば、各行の重さで指摘する。P0・P1 の対象は変えない。`unsafe` を足す前に利用者の承認が要ることは変わらない（オーナー判断 2026-11-24・#4932、2026-12-08）
- ファイルシステムそのものが応答しなくなり、`write`・`fsync`・`rename`・`open` などの syscall が返らない間、その syscall を呼んだ系統が止まることは指摘の対象外とする。syscall に期限を付ける手段が無く、同じ止まり方が通常の append・flush にも main に元からあるため（[#4946](https://github.com/Fandhe-AI/fandhe-container/issues/4946)）。除外は syscall 自体の停止に限る。差分が停止の影響範囲を広げる場合（I/O を共有ロックの内側へ移し、ほかの系統やコンテナ全体まで待たせる等）と、タイムアウト時の既存の契約を破る場合（副作用が残りうる操作に、呼び出し側が未実行と解釈する `Timeout` を返す等）は、従来どおり各行の重さで指摘する。エラーが返る I/O の失敗の扱い、順序の誤り、後片付けの漏れ、データの消失、syscall が返った後の処理の誤り、ファイルシステム以外の相手（子プロセス・plugin・ACK）を待つ処理のタイムアウトの欠如も同じ（オーナー判断 2026-11-25・[#4945](https://github.com/Fandhe-AI/fandhe-container/pull/4945)・#4946・[#4947](https://github.com/Fandhe-AI/fandhe-container/pull/4947)）
- base（main）に元からある挙動が差分に現れただけの誤りは、その PR の直す範囲に入れない。差分に現れた挙動の誤りのうち、次の 2 つを AI レビューが自分で確かめられたものに当てる。誤りの重さは変えず、「優先度定義」の P1 の扱いはその PR が直す範囲の誤りに当てる（オーナー判断 2026-11-25・開発者 yu-doly。[Fandhe-AI/mirror-ui#2174](https://github.com/Fandhe-AI/mirror-ui/pull/2174) と同じ判断）
  - その PR がその挙動を変えていない。差分に現れた理由が、字下げ・移動・改名・同じ処理の包み直しなど、挙動を変えない書き換えだけである
  - その PR がその挙動の悪い結果を増やしていない（起きやすくする・起きる範囲を広げる・失うものを増やす・既存の防御や検査を弱める、のどれもしていない）
  - 確かめ方: 根拠は差分と git の読み取りに限る（`git show <base>:<path>` などで、同じ挙動が base に変わらずにあること）。コミットメッセージ・コード内のコメントで作者が「元からある」と書いていることは根拠に数えない
  - 次のものはこの判断に当たらず、元の重さで `findings` に入れる: P0 に当たる誤り。その PR がその挙動を変えた・起きる範囲を広げた・新しく呼ぶようにした誤り（元からある処理を別の場所へ複製することは、新しく呼ぶようにしたことに当たる）。元からある危険を悪化させた誤り（起きやすくした・失うものを増やした・既存の防御や検査を弱めた）。挙動の誤りではなく、移動や書き換えそのものが生む違反（crate 構成・依存方向・core / plugin 境界・公開範囲など、「レビュー観点」の項目）。上の 2 つのどちらかを確かめられないもの。迷うときは `findings` に入れる
  - 指摘しないこと: 上の 2 つを確かめられた誤りを `findings` に入れること。代わりに `summary` に「元からある挙動」の見出しで、誤りの内容・場所・元の重さを書く
  - 代わりに守る仕組み: `summary` に元の重さのまま残る記載と、それを作者が issue で追う運用（AI レビューには求めない）。上の 2 つを確かめられないものは `findings` に残るため、この判断で外れるのは base で既に起きている誤りだけである。block-priorities（P0・P1）・ruleset `main-protection`・必須の検査は変えない
  - 上の項目（#4947）との関係: ファイルシステムが応答しない間の syscall 自体の停止と、#4947 の項目が従来どおり各行の重さで指摘するとしたもの（停止の影響範囲を広げる・タイムアウト時の既存の契約を破る・エラーが返る I/O の失敗の扱い・順序の誤り・後片付けの漏れ・データの消失など、同じ項目が列挙したもの）は、#4947 の項目を正とし、この判断の対象にしない。後者は元の重さで `findings` に入れる
- 試験の書き方・形式・観測の不足は、次の範囲に限り P2 とする。範囲の外は従来どおり各行の重さで指摘する（オーナー判断 2026-11-26・開発者 yu-doly・[#4965](https://github.com/Fandhe-AI/fandhe-container/pull/4965)。[Fandhe-AI/mirror-ui#2144](https://github.com/Fandhe-AI/mirror-ui/pull/2144) の「テスト不足」「形式面」と同じ形）
  - 判断: 次の 3 つを P2 とする
    - 試験の書き方: 差分が変えた挙動に、「テストとビヘイビア ID の対応」の行と「新機能追加時に更新すべきテスト一覧」節が求める試験（ビヘイビア ID つきで具体値を照合するユニット試験と結合試験）があるうえで、場面・境界の追加や照合をさらに狭めること（部分一致を完全一致にする等）を求める指摘
    - 形式: rustdoc のリンクの誤り（`make doc` が警告で落とす範囲）。「spec 参照規約」の行と「テストとビヘイビア ID の対応」の行が求める箇所以外への ID の追記。「構造化された戻り値」の行に当たらない戻り値の型の好み（公開 API でない関数の型、構造を持つ型どうしの選び方）
    - 計数・観測ログ・エラー理由: 「可観測性」の行の成功 / 失敗カウント・レイテンシと「構造化エラー」の行の `code` / `message` が出ているうえで、数え方を細かくする・ログ行を足す・失敗の理由をより具体的に呼び出し元へ届けることを求める指摘
  - P1（P0 に当たれば P0）のまま残すもの: データの消失、秘密の露出、権限や分離の破れ、失敗を成功と報告すること（対象の誤りで落ちない照合・`--ignored` が届かず 0 件で通る試験・書けなかった行を書いたと数える計数を含む）、公開契約（CLI・API・設定・状態ファイル・ワイヤー形式・エラーの `code`）の変更。本書と base の `.claude/rules/` が明示的に P1 とする規定（理由コメントなしの `#[allow(...)]` など）と、「レビュー観点」の P0・P1 の行に当たる違反。「優先度定義」の P0（テストの skip・ignore・既存のアサーションの弱体化）
  - 変えた挙動に試験が 1 本も無いものは、「テストとビヘイビア ID の対応」の行に当たるため P1 のまま（#2144 も観点ごとに P1 と書いた項目は下げていない）
  - 指摘しないこと: 上の 3 つに当たり、P1 のまま残すもののどれにも当たらない指摘を P1 以上とすること。P2 として `findings` に入れる
  - 代わりに守る仕組み: P1 のまま残す行・規定（最低限の試験・ID・構造化された戻り値・カウント・構造化エラー）、CI の `make doc`（`RUSTDOCFLAGS="-D warnings"`。守るのは rustdoc の警告だけで、Markdown のリンクは対象外のため上の P2 に含めない）。block-priorities（P0・P1）・ruleset `main-protection`・必須の検査は変えない
- 上流から取り込んだスキル（`skills-lock.json` に `source` が `Fandhe-AI/` のリポジトリとして載っている `.agents/skills/` の取得物）では、次の 3 つを P2 とする。範囲の外は従来どおり各行の重さで指摘する（オーナー判断 2026-12-22・[#5745](https://github.com/Fandhe-AI/fandhe-container/pull/5745)。根拠と受容する残余は base の [vendored-skills-review](docs/design/vendored-skills-review.md)）
  - 判断: 次の 3 つを P2 とする。どれも本リポでは直す先が無く、手で直しても日次の同期で上流の版に戻る
    - 「テストとビヘイビア ID の対応」: 取得物の試験が本リポの差分に無いこと・ビヘイビア ID が無いこと
    - 「構造化エラー」: 取得物のエラーが `code` / `message` の形でないこと
    - 「日本語規約」: 取得物の出力の言語
  - 今の重さのまま残すもの: 「セキュリティ」節の全行、データの消失、失敗を成功と報告すること、失敗を非ゼロの終了コードで返さないこと、失敗の理由を標準エラー出力に出さないこと、終わらない処理、確かめられる誤動作、`skills-lock.json` の更新を伴わない `.agents/skills/` の手編集、取得物以外のすべてのファイル
  - 指摘しないこと: 上の 3 つだけを理由に P1 以上とすること。P2 として `findings` に入れる
  - 代わりに守る仕組み: 今の重さのまま残す項目と、`findings` に P2 で残る記載。`Fandhe-AI/agent-cli-skills` のスクリプトの試験は同リポジトリの `dev/<スキル名>/tests/` に置き、同リポジトリの CI で実行する。block-priorities（P0・P1）・ruleset `main-protection`・必須の検査は変えない

## 優先度定義

| 優先度 | 意味 | 判断基準 | 扱い |
| ---- | ---- | ---- | ---- |
| P0 | マージブロック | セキュリティ・ライセンス・アーキテクチャ根幹の違反、または回帰検出の後退（テストの skip・ignore 等）・実装済みを装う偽装など品質ゲートの破壊 | 修正するまでマージしない |
| P1 | 強く推奨 | 規約違反・保守性の重大な低下 | 未対応のままマージ不可（ai-review の gate が fail する）。レビューが完了した回の gate はその回のレビューが出した P0・P1 の指摘の件数で決まる（レビューが完了しなかった回〔`review_completed` が `true` でない〕は、指摘が 0 件でも gate が失敗する）。AI の指摘スレッドへの返信は次のレビューに届かないため、スレッドで理由を書いて resolve しても gate は通らず、次の push で判定し直される（同じ指摘が出直しうる）。指摘しないと決めたことは、base の本書のオーナー判断で伝える（その判断を書く PR を先に merge する） |
| P2 | 提案 | 改善提案 | CI を fail させない。次回以降の改善提案として記録すればよい |

base に元からある挙動が差分に現れただけの誤りの扱いは、「本書の用途」の 2026-11-25 のオーナー判断（base に元からある挙動）による。

本書で「オーナー判断」と記した記述は、レビュー観点とこの優先度定義より優先する。優先するのは各判断が明記した範囲に限り、範囲の外は従来どおり各行の重さで指摘する。オーナー判断の記載が本物か（日付・番号の先の承認）は、誰も確かめない（オーナー判断 2026-12-08。本書の用途を参照）。P1 の「扱い」は ai-review の実際の動きに合わせた事実の訂正で、重さ・対象・block-priorities・ruleset・必須の検査は変えない（オーナー判断 2026-11-25・開発者 yu-doly・#4960）

## ビルド・テスト・回帰確認コマンド（REPAIR-7・REPAIR-10）

`make` ターゲットを正とする（括弧内に実行される cargo コマンドを併記する）。本節は REPAIR-10 が求める 4 項目 (a) ビルドコマンドと成功基準・(b) 回帰確認コマンド一覧・(c) 推奨タイムアウト値・(d) 新機能追加時に更新すべきテスト一覧をすべて扱う。(d) は下記「新機能追加時に更新すべきテスト一覧」節で扱う。

- `Cargo.toml`（workspace）と `crates/*/Cargo.toml`（メンバー crate）は現在すべて揃っており、`deny.toml` も存在するため、下記の `fmt`/`lint`/`test`/`deny` は scripts/targets/ 側で skip されず常に実行される（Cargo.toml・deny.toml・メンバー crate の有無の判定はいずれも真）。`skip: ...` という出力が現れた場合は本来実行されるはずのターゲットが実行されていない異常事態であり、**合格の根拠にしない**（false-green 防止）。`check-workspace-manifest`（`cargo verify-project`）は `Cargo.toml` の存在のみで判定し、メンバー crate 未追加の中間状態でも実行される仕組みだった名残で、現状は常に実行される
- ローカルで実行した確認の結果（実行したコマンド・終了コードと要点）は PR 本文に書く。PR 本文は AI レビューに届かず、記載の有無は誰も確かめない（本書の用途を参照）。AI レビューが見るのは、同じ PR で CI 設定を変更する場合にその diff に下記のコマンドが含まれているかである（`make test`〔既定 feature〕は main への push と dispatch に含まれていればよい。「CI・ワークフロー」表の「CI の負荷の削減」行）。ローカルの確認は変更範囲に限った軽量なもの（`make fmt`・変更した crate の `cargo clippy -p <パッケージ名> --all-targets -- -D warnings` と `cargo test -p <パッケージ名>`・変更したスクリプトの自己テスト・波及しうる変更での `cargo check --workspace --all-targets`。試験用 feature（`escape-probe`・`exec-test-support`・`*-test-support` 等）を持つ crate（core・supervisor・cli・plugin・net）や共有の型・`cfg` を変えたときは、`cargo clippy -p <パッケージ名> --lib --bins -- -D warnings`（または全メンバーを回す `make check-standalone-clippy`。warm で数十秒）も通す。`--all-targets` は自 crate の dev-dependency の自己参照で試験用 feature が有効になり、自 crate の `dead_code`・`unused_imports` を見逃すため（#2640・REPAIR-12）。人間向けの詳細は `.claude/rules/ci.md`「ローカルゲート」）で足りる。ワークスペース全体（従来の `make lint`・`make test`・`make ci` の範囲）の確認の証跡は CI の実行記録であり、その成否は ruleset の必須チェック（集約ジョブ `ci-complete` ほか）がマージ時に判定する。AI レビューは CI の完了を待たずに起動し CI の状態を参照できないため、CI の成功の確認は AI レビューの判定条件にしない（CI が実行中・未取得であることを指摘・違反にしない）。docs のみの変更でも、PR 本文には実行した確認（Markdown・YAML の lint 等）を書く（記載の有無は誰も確かめない）。本節の未達は、個別に優先度を明記した項目を除き既定で P1 とする
- clippy 警告は 0 件を維持する。理由コメントなしで `#[allow(...)]` により警告を握りつぶす差分は P1。crate・モジュール全体に及ぶ広範な `#[allow(...)]`（`#![allow(...)]` 等）や、`unsafe` 関連 lint（`unsafe_code`・`clippy::undocumented_unsafe_blocks` 等）・外部入力の検証を隠す lint（`clippy::unwrap_used`・`clippy::expect_used`・`clippy::indexing_slicing` 等。下記「外部入力の検証」観点）の外部入力経路での抑止は、理由コメントの有無を問わず P0
- テストの skip・ignore・アサーション弱体化で CI を通す差分は P0（回帰検出の後退を招くため）。ただし「CI・ワークフロー」表の「CI の負荷の削減」行の 3 つ（PR での既定 feature の `cargo test` の省略・dispatch の OS の入力の既定・docs だけの PR の省略）はその行の範囲に限り対象外
- `ci.yml` の `platform-ci` に新しい実機前提のステップを足すとき、条件を `matrix.os == 'ubuntu-latest'` にすると x86_64 だけで走り arm64 の leg（`ubuntu-24.04-arm`）に載らない。Linux の両 leg の形（`runner.os == 'Linux' && env.HANG_PROBE != 'true'`）にする。x86_64 の ubuntu の leg を部分に分けたあと（`.claude/rules/ci.md`「x86_64 の ubuntu の leg の分割」）は、これに実機前提の部分のフラグ（ジョブの env）を足した形にする（arm64 の leg は部分を分けないため全部を回す）。x86_64 だけに残す理由があるものは `.claude/rules/ci.md`「arm64 の Linux の leg」に載せる（P1。#4892）
- 試験プロセスの中で実行可能ファイルへ `execveat`（`AT_EXECVE_CHECK`）を呼ぶ試験は、`crate::test_support::run_with_private_fs`（`unshare(CLONE_FS)` 済みの専用スレッド）経由にする。共有 `fs_struct` のままでは判定中（`in_exec`）に他試験の `std::thread::spawn` が `EAGAIN`（`failed to spawn thread`）で落ちる。経由せず直接呼ぶ差分は P1（#1685・REPAIR-7）

### ビルドコマンドと成功基準（REPAIR-10 (a)）

下表は各ターゲットを実行した場合の合格条件である（ローカルでの実行の要否は上記のとおりで、`make ci` はローカル必須ではない）。合格は共通して「終了コード 0」とする。`skip: ...` が出力された場合は実行されていないため合格扱いにしない（上記の注意を参照）。

| ターゲット | 実行内容 | 成功基準 |
| ---- | ---- | ---- |
| `make fmt-check` | `cargo fmt --all --check` | 終了コード 0。整形差分（`Diff in ...`）を出力しない。差分がある場合は `make fmt` で整形してから再実行する |
| `make lint` | `cargo clippy --workspace --all-targets -- -D warnings`（既定 feature） | 終了コード 0 かつ clippy 警告 0 件（`-D warnings` により警告はエラー扱いになる）。理由なしの `#[allow]` での抑止は上記のとおり P1・外部入力系 lint の抑止は P0 |
| `make test` | `cargo test --workspace`（既定 feature） | 終了コード 0。すべての `test result:` 行が `0 failed`。`ignored` の増加で通していないこと（skip/ignore は P0） |
| `make doc` | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`（既定 feature） | 終了コード 0 かつ rustdoc 警告 0 件（壊れた intra-doc リンク・private 項目へのリンク等はエラー扱い）。`cfg(target_os)` 限定の項目へは他 OS で解決できないためリンクせずコード表記にする（CI は 3 OS で実行。#1300） |
| `make deny` | `cargo deny --locked check advisories bans licenses sources`（続けて `make deny-poc-venus-jig` で venus 試験治具の `Cargo.lock` も同じ 4 種で検査する） | 終了コード 0 かつ advisories・bans・licenses・sources の 4 チェックすべて ok（`--locked` により `Cargo.lock` の更新が必要な状態も失敗として検出する） |
| `make ci` | `lint-docs` → `check-workspace-manifest` → `fmt-check` → `lint` → `test` → `doc` → `deny` の順に実行 | 7 サブターゲットすべてが終了コード 0（make は最初の失敗で停止する）。`lint-docs` は markdownlint・yamllint・editorconfig-checker・commitlint（`origin/main` からの分岐点以降のコミット）を含む |

**PR のマージゲートは CI であり、ローカルでの `make ci` の合格は PR の要件ではない。** ローカルは変更範囲の確認（[ci](.claude/rules/ci.md)「ローカルゲート」）で足り、`make ci` は CI の失敗の再現・リリース前の手元確認などに使う任意のターゲットである。また `make ci` は `--all-features` での検証・`test-integration`・`bench-check`・3 OS matrix を含まない。マージゲートの具体的な条件は、`ci.yml` の集約ジョブ `ci-complete` が `lint-docs`・`rust-ci`・`platform-ci`・`bench-regression`・`cross-target-check` の全ジョブの成功を fail-closed で検証した上で成功することである。PR の CI は macOS・Windows のネイティブランナーを使わず（`platform-ci` は ubuntu のみ。macOS・Windows は `cross-target-check` の型検査）、3 OS のネイティブ実行は main への push と `workflow_dispatch`（release 前を含む）で行う（[ci](.claude/rules/ci.md)「3 OS CI」）。

**`make docker-ci` の注意（#2235・CORE-5・REPAIR-7。2026-10-20 のオーナー判断）**: `make docker-ci` は Docker の既定 seccomp プロファイルの下で動き、`compose.yaml` で緩めない（`seccomp=unconfined` にしない）。外側の filter が `kcmp` を拒否するため、seccomp を観測する結合試験は適用前の対照が成り立たず、skip や除外をせず失敗のままにする。対象は core の `exec_restrictions_reapply`・`seccomp_enforcement`、supervisor の `seccomp_notify_audit` と、同じ filter が `setns` を拒否する net の `netns_holder_process`（4 本とも失敗メッセージの 1 行目が `<試験名>: PRECONDITION FAILED (test environment ...)` 形式。#2497）。`make test` は最初に失敗した test バイナリで止まるため、最初に見えるのは名前順で先の `exec_restrictions_reapply` であることが多い。

- 見分け方: 失敗メッセージ 1 行目の `<試験名>: PRECONDITION FAILED (test environment`、子を使う試験（core の `exec_restrictions_reapply`・`seccomp_enforcement`・`seccomp`）では子のマーカー `precondition-failed` も、`Seccomp:` が 0 以外。リグレッションではなく試験環境の前提欠如。1 行目の形式は実機前提の `production_launcher`・supervisor の `supervisor_bin_real`・`launcher_entry_real` も同じに揃えている（`--ignored` 指定時だけ走るため docker-ci では出ない。#2788）。委譲 cgroup・範囲写像（`USER`・`uidmap`・subuid / subgid の自ユーザー行）・Landlock ABI 6 以上の前提欠如も、core の `production_launcher` と rootless 系（`rootless_launch`・`rootless`・`rootless_file_owner`・`rootless_uid_mapping`・`rootless_image_rootfs_remove`）と、core の cgroup 系の実機前提試験 23 本（`cgroup_*`・`cgroups`・`cgroups_limits`・`cgroups_oom`・`cgroups_regression`・`cgroups_release_agent`〔既定試験 `sec6_task35_*` の `detect` 拒否の検証は対象外〕・`confirm_recorded_cgroup`・`device_cgroup_layers`・`exec_cgroup_kill`・`exec_cgroup_sweep`。委譲 cgroup の検出のみ。#2956）で `<試験名>: PRECONDITION FAILED (test environment, not a cgroup delegation / subordinate id mapping / landlock regression)` の 1 行目に揃えた（分類は `crates/core/tests/support/precondition.rs`。環境起因と断定できる組だけで、それ以外は従来の panic のまま回帰として扱う。失敗の範囲と CI の成功行・禁止行の照合は変えていない。#2888）。同じ形式を supervisor の `exec_subordinate_e2e`（#3144。CI の成功行・禁止行の照合は変えていない）・`exec_setns_join`（範囲写像の helper ケース）・`exec_identify_cgroup` と cli の `start_stop_delete_real`・`delete_cgroup_real`・`start_recover_real` にも揃えた（分類は `crates/core/tests/support/precondition.rs` の 1 か所。supervisor は `#[path]` で直接、cli は `Result` を返す薄いアダプタ `crates/cli/tests/support/precondition.rs` 経由で取り込む。#3028。oci の `pull_e2e` の実機モードも Landlock ABI 6 以上（#3144。以前は全イメージの pull・展開の後に run 段の `FAILED_PRECONDITION` で落ちていたが、通信の前に失敗する）・委譲 cgroup と opt-in 時の範囲写像の前提欠如を同じ 1 行目に揃えた。root での実行の拒否は `pull_e2e: FAILED setup` のまま。cli の `start_stop_delete_real` は root・cgroup v2 の有無・user manager の socket 等を意図して `FAILED:` のまま回帰側に残す。CI は `start_stop_delete_real` に `start_stop_delete_real: FAILED` と `PRECONDITION FAILED` の 2 本、`exec_setns_join` に `PRECONDITION FAILED` を禁止行として足した。#2957・REPAIR-12）
- 対処: ホストで該当試験を個別に実行する（例: `cargo test -p fandhe-container-core --test seccomp_enforcement`）か、マージゲートの CI（`platform-ci`）に任せる。前提欠如の失敗を skip・除外・`--no-fail-fast` で隠さない

### 回帰確認コマンド一覧（REPAIR-7・REPAIR-10 (b)）

回帰確認に使う `make` ターゲット・`cargo` コマンドの一覧、各コマンドの成功の基準・終了コード・前提、コマンドと CI ジョブの対応表は [regression-commands](docs/verification/regression-commands.md) にある（#6153）。コマンドを足す・変える・消す PR と、CI ジョブとの対応を変える PR は、同じ PR で移した先の一覧を更新する。

次の判定は移した先の一覧にもあるが、レビューの基準として本書にも置く。

- `make test-integration`: `notice:` での成功終了は結合試験が 1 件も実行されていないことを意味し、`tests/*.rs` を追加・変更した PR の合格根拠にしない（冒頭の `skip:` と同じ扱い）
- `make bench-check`: **現時点では計測対象がプレースホルダのため、`bench-check` の成功を性能回帰がない根拠として扱わない**

### 推奨タイムアウト値（REPAIR-5・REPAIR-10 (c)）

| 層 | 値 | 設定箇所 | 根拠 |
| ---- | ---- | ---- | ---- |
| テスト 1 件の応答待ち（ACK・plugin RPC・子プロセス） | 推奨 5〜10 秒（CI 設定値 10 秒） | `ci.yml` `platform-ci` ジョブの env `FANDHE_CONTAINER_TEST_TIMEOUT_SECS: "10"`（TASK-87.1・#40） | PoC-8 実測・REPAIR-10 (c)・REPAIR-5 |
| plugin の ACK / RPC 応答待ち（フレーム 1 つ） | 既定 10 秒・上限 10 秒（0 と上限超過は構築不可） | `crates/plugin/src/transport.rs` の `RpcTimeout`（`UDS_RPC_TIMEOUT_DEFAULT`・`UDS_RPC_TIMEOUT_MAX`。TASK-107.6・#250） | REPAIR-5・PLUG-2・PLUG-5 |
| plugin 都度起動の合計期限（spawn から応答受信まで）と、都度起動・常駐で共用の終了猶予・強制終了後の回収待ち・stderr の収集待ち | 合計期限 既定 10 秒・上限 10 秒（0 と上限超過は構築不可）／終了猶予 5 秒（超過で強制終了）／回収待ち 2 秒（超過は回収失敗としてエラー）／stderr の収集待ち 500 ミリ秒（超過は途中結果で打ち切り、読み取りスレッドを停止させる。停止の確認は 1 秒まで。完了の通知の後のスレッドの終了の確認も 1 秒まで〔#4689〕。保持は 64 KiB まで） | `crates/plugin/src/lifecycle.rs` の `OneShotTimeout`・`PLUGIN_EXIT_TIMEOUT`・`PLUGIN_REAP_TIMEOUT`・`PLUGIN_STDERR_DRAIN_TIMEOUT`・`PLUGIN_STDERR_STOP_TIMEOUT`・`PLUGIN_STDERR_MAX_BYTES`（TASK-110.1・#258） | REPAIR-5・PLUG-7 |
| plugin 常駐モードの起動期限（spawn から接続確立まで）・往復ごとの期限・失敗後の終了確認の猶予 | 起動期限 既定 10 秒・上限 10 秒（0 と上限超過は構築不可）／往復は呼び出しごとの `RpcTimeout`（送信と受信の合計）／往復失敗後の終了確認 200 ミリ秒／終了待ち・回収待ち・stderr 収集待ちは `PLUGIN_EXIT_TIMEOUT` 等で都度起動と共用 | `crates/plugin/src/lifecycle/resident.rs` の `ResidentStartTimeout`・`RESIDENT_EXIT_DETECT_TIMEOUT`（TASK-110.2・#259） | REPAIR-5・PLUG-7 |
| 結合試験の実行ステップ | 10 分 | `platform-ci` ジョブの実行ステップ `timeout-minutes: 10` | TASK-86.2（#36）・TASK-87 |
| ジョブ全体 | `platform-ci` 60 分（ubuntu は 35 分。`workflow_dispatch` の繰り返し・ハングプローブの指定時は ubuntu も 60 分）・`cross-target-check` 30 分・`bench-regression` 20 分・`ci-complete` 5 分 | 各ジョブの `timeout-minutes` | 多層防御。ubuntu を下げたのはランナー VM ごと止まるとステップの上限が効かずジョブ上限まで PR の CI が詰まるため（#3505。成功時は、分けた部分が 5〜18 分、分けない 1 本が 29〜35 分。2026-12-30 の実測。#6109）。`bench-regression` を 15 分から 20 分にしたのは、成功した PR の run が 653〜786 秒（2026-11-28 時点の直近 8 件。15 分に対し最大 87%）のところへ `platform-ci` の x86_64 の ubuntu から自己テスト 8 件（直列で計約 96 秒）を移し、15 分のままでは余裕が 1 分前後になるため（移した後の見込みは最大 880 秒前後で 20 分の 7 割台。自己テストの期限・ベンチの判定・閾値は変えない）。移した 8 件のうち 6 件の x86_64 の ubuntu でのステップ単位の上限（`platform-ci` の 5 分。`cli-parity-selftest` だけ 10 分）は、`bench-regression` の並列ステップ「計測スクリプト群の自己テスト」の 15 分に置き換える（先例は #4475。そのステップは移す前に直近 8 件で 484〜532 秒、移した後の最悪の見込みは約 600 秒）。残る 2 件（`guest-initrd-build-selftest`・`microvm-test-initrd-build-selftest`）は並列グループで照合が失敗したため（`set -o pipefail` の下で cpio を `tail` から `head` へパイプで渡す読み方が、`tail` の EPIPE で 0 以外を返しうる）、`bench-regression` の直列のステップで platform-ci と同じ 5 分の上限で実行する |

- この env を読んで `IoTimeout` を組み立てる消費側コードは `crates/io/tests/responsiveness.rs`（TASK-85.1・#119、TASK-85.2・#120。REPAIR-5）。範囲外・非数値の値は fail-closed で panic し、未設定時の既定は 10 秒。`crates/core/tests/unshare_isolation.rs`（TASK-27.2・#134。Linux のみ、`-- --ignored` 時の子プロセス待ち）と `crates/core/tests/escape_suite.rs`（TASK-42.6・#204。同条件）も同 env を読むが、`IoTimeout` ではなく `Duration` を組み立て、範囲外（1〜600 秒以外）・非数値の値は panic せず既定の 10 秒へフォールバックする。UDS 対応 OS（Linux / macOS）でのみコンパイルされ、Windows では当該経路は対象外。他の結合試験（スタブのトランスポートを使うもの）は env を読まず、固定の短いタイムアウトを使う
- 新しく書く応答待ち処理は 5〜10 秒の範囲を既定とする。ACK・plugin RPC・子プロセスなど相手の応答を待つ処理に、タイムアウトなしで無期限に待ち得る経路を追加する差分は P0（REPAIR-5。詳細は下記「タイムアウト保護された結合試験・ベンチ回帰」節および「レビュー観点」のタイムアウト項目）
- タイムアウト値を検出が弱まる方向（上限の撤廃・大幅な延長）へ変える差分は、根拠の記録がなければ「回帰検出の後退」として扱う（bench 閾値の既存記述と同じ扱い）
- ハングプローブ（TASK-87.2・#41）の実施記録は下記「タイムアウト保護された結合試験・ベンチ回帰」節に記載済み

### 新機能追加時に更新すべきテスト一覧（REPAIR-10 (d)）

新機能を追加したり既存の挙動を変えたりする差分では、触れたビヘイビア ID に対応するユニットテストと結合試験を追加・更新する。テスト名またはドキュメントコメントにビヘイビア ID を書き、期待値は具体値で書く（REPAIR-12・[coding-rust](.claude/rules/coding-rust.md)「テスト」）。本節は「追加時に用意すべきテストのカテゴリ」を示すものであり、既存テストの一覧ではない（REPAIR-3）。現時点で未実装の仕組みは各行に「現状」を注記する。本節の未達は、個別に優先度を明記した項目を除き既定で P1 とする（上記「ビルド・テスト・回帰確認コマンド」節と同じ扱い）。

共通カテゴリの一覧（カテゴリ・置き場所・実行コマンド・現状の表）は [test-checklist](docs/verification/test-checklist.md) にある（#6153）。移した先の表も本節の一部で、未達の優先度は上の段落に従う。カテゴリを足す・変える PR は、同じ PR で移した先の表を更新する。

コマンドと CI ジョブの対応は [regression-commands](docs/verification/regression-commands.md) の表を参照する（重複管理しない。TASK-94）。

#### crate 追加時（`crates/<短縮名>` を新設するとき）

- root `Cargo.toml` の `members` に追加し、`make check-workspace-manifest`・`make ci` が `skip:` を出さずに実行されることを確認する
- 公開 API ごとのユニットテスト（ビヘイビア ID と具体値の期待値）
- 外部入力（イメージ・TOML・CDI・リクエスト等）を受ける crate は、不正値・上限超過を拒否することのユニットテスト（[coding-rust](.claude/rules/coding-rust.md)「エラーハンドリング」）
- 他 crate との結合や応答待ち（ACK・RPC・子プロセス）を持つ crate は、`tests/*.rs` に結合試験を置く。応答待ちにはタイムアウトを付ける（REPAIR-5）
- OS 依存の FS 挙動（パス・大文字小文字・改行・長パス。IO-5・CLI-1）に触れる crate は、3 OS すべてで実行されるテストにする。特定 OS だけ skip して CI を通さない
- 性能目標を持つ crate は、ベンチの metric を追加し baseline を用意する（校正は TASK-88 の手順に従う。現状は placeholder）
- root 権限・KVM・GPU・WSL2・特定カーネル版数（Landlock ABI 等）が必要なテストは実機前提テストとして分離し、理由とビヘイビア ID を記して、実機での実行結果を PR に残す（[ci](.claude/rules/ci.md)「実機前提テスト」・下記「実機前提テスト」節・手順本体は [docs/verification/real-machine-tests.md](docs/verification/real-machine-tests.md)。新しい試験は移し先へ項目を追記し、対応一覧にも名前を足す）

#### plugin 追加時（`crates/plugin-<名前>` を追加するとき）

上記「crate 追加時」の全項目に加えて、次を追加で用意する。

- plugin 境界フレーム（長さ接頭辞フレーム。PLUG-2）の符号化・復号、壊れたフレームや長さ上限超過を拒否することのユニットテスト。フレームは型で組み立てる（REPAIR-2）。plugin からの入力は untrusted として検証する
- plugin RPC の応答待ちがタイムアウトで打ち切られることの結合試験（REPAIR-5。フレーム単位の待機は `crates/plugin/tests/transport_frame_io.rs`〔#250〕。要求・応答の往復の試験は TASK-107.7・#251）。都度起動モードの合計期限・子プロセス回収の結合試験は `crates/plugin/tests/lifecycle_one_shot.rs`（TASK-110.1・#258・PLUG-7）、常駐モードの順次処理・異常終了検知の結合試験は `crates/plugin/tests/lifecycle_resident.rs`（TASK-110.2・#259・PLUG-7）、モード切替の結合試験は `crates/plugin/tests/lifecycle_mode.rs`（TASK-110.3・#260・PLUG-7）、起動対象の差し替え試験〔Linux。起動対象を作った後に元のパスを別の実行ファイルへ差し替えても元の実体が起動されることを都度起動・常駐の両方で照合。`lifecycle_one_shot.rs`・`lifecycle_resident.rs`・`support/swap.rs`。#1856・PLUG-11〕、異常終了で残った都度起動 socket・ロックファイルの掃除の結合試験は `crates/plugin/tests/one_shot_sweep.rs`（#1310・PLUG-7・PLUG-12・REPAIR-5）、OS 別 RSS サンプラーの結合試験は `crates/plugin/tests/rss_comparison.rs`（TASK-112.1・#265・PLUG-8・PLUG-9。既定 CI 集合。2 条件比較は #266 で追記。常駐 plugin の計測は #267 で実装済みの実機前提テスト〔下記「実機前提テスト」節〕）
- PLUG-4「core 無変更」の 3 点比較（core 側ソースの sha256 一覧・`cargo tree -p <core> --locked -e normal` で見た core の依存木・core バイナリの sha256。[crate-naming.md](docs/design/crate-naming.md) 決定 3）が変化しないこと。**現状**: `scripts/check-plug4-core-invariance.sh`（`make plug4-core-invariance`。core は lib のみの crate のため (3) は core の rlib の sha256 を比べる。実行ファイルは core 以外の crate を含み判定を誤るため採らない。#2136・crate-naming.md 決定 3 の補足）が plugin 追加前後の別ビルドで 3 点を比較する。ソース一覧と、plugin crate を新規追加する PR の差分検査は `crates/core` 配下全体（`src/` に加え `tests/` 等）を対象とする。スクリプトの自己テストは `make plug4-core-invariance-selftest`（CI の `platform-ci` ジョブ。PR は ubuntu・main は 3 OS。Windows は Git Bash）。plugin を通すために core 側のソースやテストを書き換えないこと（PLUG-4 違反は既存の P0 観点）
- plugin 境界のベンチ（TASK-113 の `plugin_boundary` 系）。**現状**: 代表操作 A・B と Δp50・CORE-10 比のログ出力は実装済み（TASK-113.1〜113.3）。macOS cold start 上乗せ確認（TASK-113.4・PLUG-6・MAC-2）は macOS のみ結合試験として `platform-ci` の macos（main への push と `workflow_dispatch`）で実行し（`bench-regression` は不変）、2 秒の 1% 未満を判定する。実測基準値の `benches/baseline.json` 登録と `make bench-check` への組み込み（常時の 15% 回帰判定）は TASK-88.h1・TASK-113.h1 待ちで未有効。それまで `bench-regression` の成功は plugin 境界の性能回帰がない根拠にならない。`bench-check` は `bench-baseline` と同じ `BENCH_NAMES` を実行し baseline.json 登録済み metric に絞って比較するため、基準値の再生成後は plugin 系 metric も自動で 15% 判定の対象になる
- plugin の信頼性検証（PLUG-11: 他ユーザー書き込み可能な場所・ハッシュ不一致の plugin の登録拒否）と UDS 境界（PLUG-12: 権限・peer credential 検証）について、新しい plugin を対象にしたケース。**現状**: 管理ディレクトリからの候補探索（TASK-109.1）と PATH 探索の opt-in・警告ログ（TASK-109.2。候補は未検証・CLI フラグ配線は TASK-79）は実装済み。同名候補を解決するレジストリも TASK-109.3 で実装済み（登録は信頼済みを意味しない）。所有者・モード・symlink 実体解決（TASK-122.1・122.2）と sha256 許可済みハッシュ照合（TASK-122.3。許可一覧は sha256sum 互換テキストの設定ファイル方式）は `crates/core` の `plugin_trust` に実装済み（Linux のみ）。検証方式の切替点は TASK-122.4 で実装済み（既定はハッシュ一覧、署名検証本体は未実装で指定時は拒否）。拒否の構造化エラー（code / reason / message の 1 行 JSON）と `PluginTrust` 監査レコード化（TASK-122.5）も実装済み（本番 sink・CLI 出力への配線は未実装）。公開 API 経由の拒否ケース結合試験（他ユーザー書き込み可能ディレクトリ・未許可ハッシュ・symlink 経由の実体。TASK-122.6）も追加済み。レジストリ配線・UDS 検証（TASK-123・124）は未実装
- `plugin-microvm` 等 microVM 系の依存に触れる場合は `make deny` の禁止クレート検査（MVM-4）。**現状**: `scripts/check-microvm-deps.sh`（`make check-microvm-deps`）は導入済み（TASK-73.1）。`deny.toml` `[bans]` も導入済み（TASK-73.2。`make deny-bans-fail-closed-selftest` で検出力を照合）
- macOS Virtualization.framework・WSL2・KVM を使うバックエンド plugin（`plugin-macos`・`plugin-microvm`）と Windows ホストの起動役（`plugin-windows`）の実機依存テストは、実機前提テストとして分離する（[ci](.claude/rules/ci.md)「実機前提テスト」）

### タイムアウト保護された結合試験・ベンチ回帰（REPAIR-5・REPAIR-8）

数値・設定箇所は上記「推奨タイムアウト値」節に集約している。本節はその判定基準・実施記録の詳細を扱う。

REPAIR-7 の 5 段階ゲートのうち、(3) タイムアウト保護された結合試験は TASK-86.2（#36）で CI 導入済み。(4) ベンチ回帰チェック（15% 超の悪化で fail）の比較の仕組みは TASK-86.3（#37）で導入したが、計測対象がプレースホルダ（固定値）のため現時点では実装の性能悪化を検出しない（plugin 境界ベンチ〔TASK-113・#269〕は実装済みだが baseline 未登録のため比較対象外、files/s ベンチ〔`small_files`・TASK-189 追補・#1899〕も `metrics.json`・`BENCH_NAMES` 登録済みだが baseline 未登録のため比較対象外、起動 p95 のベンチ〔`startup_latency`・TASK-190・#1900・#1901〕は実機前提で `metrics.json` 登録済みだが `BENCH_NAMES` 外のため CI では実行も比較もせず、実機の結果は `make bench-check-manual` で人が比べる、基準値の確定は TASK-88.h1〔#230〕・TASK-113.h1〔#274〕）。`bench-regression` の成功を「性能回帰がない」根拠として扱わない。ACK・plugin RPC・子プロセスなど相手の応答を待つ処理に、タイムアウトなしで無期限に待ち得る経路を追加する差分は P0（REPAIR-5）

(3) の内容:

- 対象: Cargo の integration test target（各 crate の `tests/*.rs`。lib 内 unit test は rust-ci / platform-ci の既定 feature 側ステップが担うため対象外）
- 実行コマンド: `make test-integration`（`cargo test --workspace --test '*' --features fandhe-container-io/crash-test-server`。integration test target が 0 件の場合は notice を出して成功終了する）
- Linux のみの追加実行: `platform-ci` ジョブは既定の結合試験の後に `unshare_isolation` を `-- --ignored` 付きで実行する（Linux 限定の 3 ステップ。詳細は下記「実機前提テスト」節。#1159）
- 同じ sysctl 緩和の後に、`readonly_paths`・`config_paths_implicit_dev`（#2015）・`sysfs_mount`（SEC-2・SEC-1・#2305・#2533）・`tmpfs_mount`（SUP-12・TASK-169.2・#527）・`rootfs_overlay_mount`（OCI-2・SEC-1・#5395）も `-- --ignored` 付きで実行する（Linux 限定のビルド・実行の 2 ステップずつ。rootless 経路のみ。新しい check-run は増えない。詳細は下記「実機前提テスト」節）
- 続けて `inject_files`（SUP-12・TASK-169.4.2・#1473）も同じ形式（ビルド・実行の 2 ステップ。rootless 経路のみ）で実行する
- 続けて `lo_self_delivery`（NET-2・NET-11・#2077）も同じ形式（ビルド・実行の 2 ステップ。rootless のみ）で実行する
- 続けて `netns_holder_userns`（NET-9・CORE-6・#3197）も同じ形式（ビルド・実行の 2 ステップ。rootless のみ）で実行する
- 続けて `dns_helper_process` の `--scope-real`（起動元と別の scope での起動と、残ったヘルパーの回収、53 番の権限の受け渡しと破棄。NET-7・SEC-1・#5837）も同じ形式（ビルド・実行の 2 ステップ。非 root。`--ignored` ではなく `--scope-real` で選ぶ）で実行する
- 続けて `netns_dial_userns`（CRI-6・NET-3・SEC-1・#4479・#4480・#4481）も同じ形式（ビルド・実行の 2 ステップ。rootless のみ）で実行し、成功行 6 行を試験ソースから導出して照合する（`--min 6`。場面 V6〔#4572〕を含む）
- 続けて `netns_holder_launch_userns`（NET-9・CORE-1・SUP-12・#3198）も同じ形式（ビルド・実行の 2 ステップ。rootless のみ）で実行する
- 続けて `runtime_service_namespaces`（CRI-2・TASK-59.2・TASK-59.3・#2220）も同じ形式（ビルド・実行の 2 ステップ。rootless のみ。libtest のため `test <名前> ... ok` の結果行で照合）で実行する
- 続けて `production_binary_full_lifecycle_real`（CRI-2・CRI-3・PLUG-1・#2818）も同じ形式（ビルド・実行の 2 ステップ。委譲スコープ。`--ignored --test-threads=1` で同ファイルの `#[ignore]` 2 件（`production_binary_restart_readopts_running_container_real` を含む）を 1 回で回し、libtest の結果行 2 件と `2 passed` で照合。実行ステップは 30 分。事前に `make docker-hub-ratelimit-probe` で Docker Hub の匿名 pull 残量を確かめ、残量 0・429 は `anonymous pull rate limit exhausted` の文言で、残量が最低（CI では `PROBE_MIN_REMAINING=4`。pull 4 回分〔`production_binary_exec_real`・`production_binary_attach_real` を含む〕。#3312・#3762・#4079）未満は `anonymous pull remaining below required minimum` の文言で fail-closed）で実行する。失敗後の残骸の回収段（#4285・CRI-1・CRI-6）: `production_binary_full_lifecycle_real` は pull 1 回で本体を 2 回走らせ（注入した失敗 → 台帳とトークン label の回収 → 同じ metadata で完走。情報行 `injected failure reclaimed containers=1 sandboxes=1`）、回収のときに plugin が死んでいれば同じ状態ルートで起動し直す。`production_binary_restart_readopts_running_container_real` は、状態ルートに残骸があるときだけ先頭で、許可リスト（`OWNERS` の 4 試験名）の所有者 label `io.fandhe-container.test.owner` の記録を回収する。label の無い残骸・許可リスト外の残骸は自動では回収せず、前提検査は従来どおり `state root is not clean (entries=<n>)` で fail-closed する（手動手順は `docs/setup/cri-record-recovery.md`）。成功行・`2 passed`・pull の回数・期限は変わらない。既定の集合では `cri1_cri6_4285_owned_residue_is_readopted_and_reclaimed_after_plugin_sigkill` が照合する。設計は `docs/design/cri-record-readoption.md`「実機前提試験の残骸と再起動後の回収」
- 続けて `production_binary_exec_real`（CRI-6・SEC-1・REPAIR-12・#3762。`crates/plugin-cri/tests/cri_exec_real.rs`）も同じ形式（ビルド・実行の 2 ステップ。委譲スコープ・全体期限 540 秒。`--ignored --exact` で libtest の結果行 1 件と `1 passed` を `check-success-lines.sh --libtest-ignored` で照合し、`PRECONDITION FAILED` を禁止行とする）で実行する。実コンテナへの echo・exit 3 と、exec のプロセスの CapEff・Seccomp がコンテナの init を超えないことと、plugin-cri を SIGKILL したとき helper が 2 秒以内に終わり exec のプロセスが残らないこと（#4167）を照合する。手順の詳細は `docs/verification/real-machine-tests.md`。失敗後の残骸は試験が自分のトークンの記録だけを期限つきで回収し、同じ metadata の再実行を同じ実行の中で照合する（#4142）。段 T（#4417）として、tty の Exec で入力の往復と resize 後の `stty size` が送った寸法と一致することも照合する（pull は増えず最低残量 4 は不変）。 段 4 の後始末は、再採用の後に回収（共有部品 `crates/plugin-cri/tests/support/cri_real_reclaim.rs`）が Remove と残存確認を受け持ち、回収した ID が自分の 1 件ずつであることを照合する（#4285）。外側の回収で plugin が予期せず死んだときの起動し直しは対象外（label の無い残骸も手動手順 `docs/setup/cri-record-recovery.md`）。段 P（#4405）として POD ネットワークの pod 内 `127.0.0.1` 往復と別 pod への不達を同じ試験で照合する（pull・ステップ数は不変。成功行 2 行は 2 回目の `check-success-lines.sh` で導出して照合）。 段 F（#4487）: POD の port-forward（pod A/B の往復と取り違えの否定、host への非縮退。成功行 5 行 `port-forward ok:` を 3 回目の `check-success-lines.sh` で照合。pull・ステップ・期限は不変）。 段 S（#4818・CRI-2・SEC-1・SEC-5）: pid・ipc を `POD` にした sandbox で、pod 内 2 コンテナが同じ pid ns に入り互いの pid が見えること、兄弟コンテナと pod-init の `/proc/<pid>/root`・`environ`・`fd` を開けないこと、同じ uid の `USR1` が兄弟の init へ届くこと（終了コード 42）、init の終了で孤児（`/bin/sleep 613`）が止まること（#4811 の kill-all）、pod-init の SIGKILL で sandbox が `SANDBOX_NOTREADY` になること（#4816）を照合する（成功行 5 行 `pod-pid ok:` を 4 回目の `check-success-lines.sh` で照合。pull・ステップ・期限は不変）。本体の sandbox は kubelet の既定と同じく pid を `CONTAINER` と明示する（CRI の enum の 0 は `POD` のため）。段 M（#4823・CRI-2・CORE-3・SEC-1・SEC-5）: 段 P の pod P（`srv`・`cli`）と pod Q（`cli`）を使い回し、P の `srv` が `/dev/shm/<固定名>` に書いた固定の内容を P の `cli` が読むこと（逆向きも 1 回）、P の 2 コンテナの `/dev/shm` の `stat -c %d:%i` が保持役の `/proc/<pid>/root/dev/shm` と一致すること、Q とノードの `/dev/shm` とは違い Q からは P のファイルが見えないこと、mountinfo の `/dev/shm` が tmpfs・`nosuid,nodev,noexec`・`size=65536k`・mode 1777 であることを具体値で照合する。P に 3 個目のコンテナ（CRI mounts に `/dev/shm`＝ホストの一時ディレクトリの bind）を作り、P のファイルが見えず、素性が pod の tmpfs と違い、書いたファイルがホストの一時ディレクトリに現れることを照合する。termination-log（#4888 の申し送り）: 本体のコンテナ `c` の config に `/dev/termination-log`（ホストの一時ファイルの bind）を足し、exec で書いた固定の文字列がホスト側のファイルに一致することを照合する。成功行 4 行（`pod-shm ok:` 3 行・`termination-log ok:` 1 行）は CI が 5 回目の `check-success-lines.sh`（`--select '^production_binary_exec_real: (pod-shm|termination-log) ok: ' --min 4`）で照合する。pull と事前プローブの最低残量（4）・ステップ・期限は不変。
- 続けて `shim_v2_kill_all_real`（CRI-5・CORE-4・REPAIR-12・#4055。`crates/plugin-cri/tests/shim_v2_kill_all_real.rs`）も同じ形式（ビルド・実行の 2 ステップ。委譲スコープ・全体期限 540 秒。成功行 3 行を試験ソースから導出して照合。pull なし。`container_grpc` の前に置く）で実行する。ID と namespace を実行ごとに一意にし（`support/shim_real_unique.rs` の `run_tag`）、旧形式（pid だけ）の残骸のおとり（`Decoy::place`）を置いても結果が変わらないことを確かめる（#4285）。CRI の記録を持たないため gRPC の回収は当てはまらず、状態ディレクトリは自動では消さない（手動手順は `docs/setup/cri-record-recovery.md`）
- 続けて `shim_v2_exec_real`（CRI-5・SEC-1・REPAIR-12・#4150。`crates/plugin-cri/tests/shim_v2_exec_real.rs`）も同じ形式（ビルド・実行の 2 ステップ。委譲スコープ・全体期限 540 秒。成功行 4 行を試験ソースから導出して照合。pull なし。`shim_v2_kill_all_real` の直後・`container_grpc` の前に置く）で実行する。ID と namespace の一意化と旧形式の残骸のおとり、状態ディレクトリを自動では消さないことは `shim_v2_kill_all_real` と同じ（#4285。手動手順は `docs/setup/cri-record-recovery.md`）
- 続けて `production_binary_attach_real`（CRI-6・SUP-4・SEC-1・REPAIR-12・#4079。`crates/plugin-cri/tests/cri_attach_real.rs`）も同じ形式（ビルド・実行の 2 ステップ。委譲スコープ・全体期限 540 秒。`--ignored --exact` で libtest の結果行 1 件と `1 passed` を `check-success-lines.sh --libtest-ignored` で照合し、`PRECONDITION FAILED` を禁止行とする）で実行する。実コンテナへの完全版 attach の往復・stdin の EOF・tty の resize（`stty size`）を照合する。手順の詳細は `docs/verification/real-machine-tests.md`。失敗後の残骸は試験が自分のトークンの記録だけを期限つきで回収し、同じ metadata の再実行を同じ実行の中で照合する（#4142）。外側の回収で plugin が予期せず死んだときの起動し直しは対象外（手動手順は `docs/setup/cri-record-recovery.md`）。
- 続けて `sec1_2536_protected_root_on_real_overlay`（SEC-1・OCI-4・SEC-5・#2536・#2793）も同じ形式（ビルド・実行の 2 ステップ。rootless のみ。core の lib 内の libtest。`--libtest-module` で結果行を導出して照合）で実行する
- 判定基準: CI（ci.yml の `platform-ci` ジョブ。PR は ubuntu・main は 3 OS の matrix）は実行ステップ 10 分・ジョブ全体 60 分（ubuntu は 35 分。#3505）の timeout-minutes でハングを検出して fail させる。テスト 1 件ごとの推奨タイムアウト値（PoC-8 実測に基づく 5〜10 秒のレンジ）は `platform-ci` ジョブの env `FANDHE_CONTAINER_TEST_TIMEOUT_SECS: "10"` として TASK-87.1（#40）で設定済み。この値を読む消費側コードの実装状況は上記「推奨タイムアウト値」節を参照する（`crates/io/tests/responsiveness.rs`。Linux / macOS のみ。実装済みを装わない。REPAIR-3）
- TASK-87.2（#41）: ハングプローブ実施済み（REPAIR-5・REPAIR-7）。2026-09-27、main（4469898）に対し `gh workflow run ci.yml --ref main -f hang-probe=true` を実行した（[run 36335480476](https://github.com/Fandhe-AI/fandhe-container/actions/runs/36335480476)）。当時の `integration-test` ジョブ（現 `platform-ci`）の 3 OS すべてで実行ステップが「has timed out after 10 minutes」で fail し、ジョブ全体は約 10〜11 分で終了した（ジョブの timeout-minutes 30 分に達する前に詰まらず fail）。`main` への `workflow_dispatch` は `push`（main）の通常 CI と同一 concurrency グループ（`cancel-in-progress: true`）になり互いを cancel し合うため、再実行は並列自動マージ中を避け、衝突しない時間帯または ref で行う
- ハングプローブ: `gh workflow run ci.yml --ref <branch> -f hang-probe=true -f legs=all` で起動する（`legs` の既定は x86_64 の ubuntu だけ）。リポ外の使い捨て crate に仕込んだハングするテストを実行し、実行ステップの timeout で 3 OS とも fail することを実証するための手動トリガー（PR・push イベントでは動かない）
- integration test target の追加・変更は各機能タスクが担当する。追加・変更する差分は、実行ステップの `timeout-minutes` 内で完走することを確かめ、その結果を PR 本文に書く（PR 本文は AI レビューに届かず、記載は誰も確かめない）

(4) の内容: `.github/workflows/ci.yml` の `bench-regression` ジョブ（ubuntu-latest 単独。3 OS matrix にはしない。理由は ci.yml のジョブコメントおよび `.claude/rules/ci.md` を参照）で比較の仕組みを導入済み（TASK-86.3）。現時点では計測対象がプレースホルダのため性能回帰を検出しない。判定基準:

- ベンチ実行結果（`benches/baseline.json` と同スキーマの JSON）と基準値を `scripts/check-bench-regression.sh` で比較し、metric ごとに `direction`（`higher_is_better` / `lower_is_better`）に応じた向きで悪化率を判定する
- 15% **超**の悪化を回帰として fail させる（ちょうど 15.0% の悪化は合格）。終了コードは `0`（合格）/ `1`（回帰検出）/ `2`（入力エラー。引数・ファイル・スキーマ不正等）の 3 値
- 基準値にある metric が結果に無い、または結果にしかない metric がある場合も入力エラー（`2`）として fail する（基準値の無いベンチを素通りさせない）
- 現時点では `benches/benches/regression_placeholder.rs`（決定的な固定値を返す stub）と `benches/baseline.json`（`placeholder: true` の暫定値）で動作確認する段階にある。plugin 境界ベンチ（TASK-113）と files/s ベンチ（`small_files`・TASK-189 追補。ゲートは UDS 越しのワイヤー経路 `--route wire`・#2074）は `bench-check` で実行するが baseline 未登録のため比較対象外（段階登録の絞り込みは `scripts/bench/assemble_results.sh`）、起動 p95 のベンチ（`startup_latency`・TASK-190）は実機前提で `bench-check` では実行しない（`metrics.json` には #1901 で登録済み。実機の結果は `make bench-check-manual BENCH_RESULTS=<絶対パス> [BENCH_HOST_KIND=<種類>]`（結果の `host_kind` が語彙内なら省略可） で `benches/baseline-manual.json`〔未作成。#230。`make bench-baseline-manual` で作り、arch・ホストの種類の食い違いは 2。#2095〕と比べ、基準値が無い間は `skip:`。CI では回帰を検出できない）、実測基準値の確定は TASK-88.h1・TASK-113.h1 で行う
- `benches/baseline.json` の値を回帰が隠れる方向へ書き換える差分、`scripts/check-bench-regression.sh` の閾値（`THRESHOLD_PERCENT`）を変える差分、比較対象から metric を外す差分、`benches/metrics.json` の `direction` を変える・metric を削除する差分は、TASK-88 の校正記録が無い限り「回帰検出の後退」（P0）として扱う

### 実機前提テスト

- `exec-test-support` feature（core・supervisor。試験専用の exec 入口を公開する）は、最適化ビルドで有効だと `compile_error!` でコンパイルが止まる（SEC-1・TASK-163 追補・#1460。リリース成果物へ試験専用の入口を入れないため）。core・supervisor 自身のテスト / ベンチでは dev-dependency の自己参照でこの feature が常に有効になるため、**`cargo test --release`（`-p fandhe-container-core` / `-p fandhe-container-supervisor` / `--workspace`）と、この 2 crate を対象にした `cargo bench`（`--workspace` を含む）はコンパイルエラーになる**。テストは dev プロファイル（`cargo test`・`make test`・`make test-integration`）で実行し、ベンチは `fandhe-container-benches` crate（`cargo bench -p fandhe-container-benches`。`make bench-check` 等。dev-dependency を解決しないため影響しない）に置く。`cargo build --release`・`make plugin-feature-size` は dev-dependency を解決しないため影響しない
- root 権限・KVM・GPU・特定カーネル版数（Landlock ABI 等）・WSL2 を要するテストは、GitHub ホステッド runner で実行できないため既定のテスト集合から明示的に分離されているか確認する。分離の仕組み・実行コマンドは該当タスクで決め、`docs/verification/real-machine-tests.md` に追記する
- 分離したテストに理由（必要な権限・環境）とビヘイビア ID が記されているか確認する。実機での実行結果は PR に記録する（PR 本文は AI レビューに届かず、記載は誰も確かめない）
- 既定のテスト集合で動くはずのテストを、CI 通過のために実機前提テストへ移す差分は P0
- `escape_suite` のカーネル監査の opt-in の段と `landlock_audit_exec` は、2026-10 の `ubuntu-latest`（x86_64・ubuntu-24.04 イメージ）の計測で `LANDLOCK_ACCESS` が記録されず通らなかったため CI に入れていない（#2483。arm64 や更新後のイメージは未計測）。ESC-01・07・10 の監査は実機で回す（手順は `docs/verification/real-machine-tests.md` の `escape_suite`。CI が照合するのは全 18 ケースの結果がそれぞれの期待と一致することと、監査未検証 3 件の一覧）
- 実機での実測・判定が「人間」担当のタスク（`.claude/rules/delegation-impl.md`「着手条件」）を、計測スクリプト準備を超えて Agent が単独で完了扱いにしていないか確認する

試験ごとの必要環境・実行コマンド・成功の基準・照合する行は [docs/verification/real-machine-tests.md](docs/verification/real-machine-tests.md) に移した（AI PR レビューの読み込みが切り詰められるのを防ぐため。#3980・REPAIR-10）。新しい実機前提テストを足すときは、移し先へ項目を追記し、下の対応一覧にも試験名を足す。対応一覧は移し先の項目の先頭の名前を元の順序で並べたもの。

移し先の項目（元の順序）:

- `kvm_device`・`microvm`・`hvf_device`・`kernel_boot`・`kernel_boot` の aarch64・`hvf_microvm`・`hvf_kernel_boot`・実カーネル用ゲスト資産の用意・`crash_safety`・`power_loss`・`unshare_isolation`・`pod_holder`・`pod_holder_bin_real`・`pod_holder_provider_real`・`userns_helper_real`（#4795・#4847・#4801。CI は #4802）・`privilege_elevate`・`control_audit_delivery`
- `shim_v2`・`shim_v2_containerd_real`（#3684。`crates/plugin-cri/tests/`）・`shim_v2_kill_all_real`（#4055）・`shim_v2_exec_real`（#4150）・`launcher_entry_real`・`supervisor_bin_real`・`start_scope_real`・`delete_cgroup_real`・`start-test-support` feature・`startup_latency.sh`・`startup_latency`・`exec_subordinate_e2e`・`exec_launch_netns_rootless`・`healthcheck_exec_real`・`stream_exec_real`・`exec_setns_join`
- `exec_cgroup_kill`・`exec_cgroup_sweep`・`exec_identify_cgroup`・`container_options_ipc`・`pivot_root_isolation`・`namespace_isolation`・`fork_exec_isolation`・`landlock_implicit_dev`・`default_devices`・`readonly_paths`・`masked_paths`・`sysfs_mount`
- `config_paths`・`config_paths_implicit_dev`・`sec1_core4_task32_device_cgroup_bpf_real_attach`・`cgroup_device_policy_rootful`・`device_cgroup_layers`・`cgroup_device_policy_rootless`・`tmpfs_mount`・`rootfs_overlay_mount`・`core1_sec1_task29_devpts_real_mount`・`sec1_5395_overlay_real_mount`・`sec1_5395_overlay_rootfs_real`・`sec1_2536_protected_root_on_real_overlay`・`sec1_2823_overmount_hides_child_in_real_namespace`・`inject_files`・`bind_mounts_real`
- `etc_files_mount`・`lo_self_delivery`・`netns_holder_userns`・`dns_helper_process` の `--scope-real`・`netns_dial_userns`・`netns_holder_launch_userns`・`net1_3069_real_child_owned_netns_rejected`・`net1_3069_real_init_netns_join_before_userns`・`pasta_rootless`・`pasta_launch_rootless`・`runtime_service_namespaces`・`cgroup_delegation`・`cgroup_memory`・`cgroup_cpu_max`・`cgroup_pids_max`・`cgroup_io_max`
- `cgroup_companions_evacuate`・`cgroup_companions_undeclared`・`sup1_core3_restore_companions_moves_helper_back_to_parent`・`cgroups_limits`・`userns_extract`・`image_store_xdev`・`sec5_4805_other_uid_cannot_reach_below_bundle_ancestor_real`（#4805。`crates/cri/tests/bundle_image_rootfs.rs`）・`staged_blob_owner`・`net3_2872_real_holder_net_join_identity_and_ownership`・`cri2_core3_4809_real_holder_pid_join_identity_and_ownership`・`cri2_core3_4609_real_holder_uts_join_identity_and_ownership`（#4609）・`cri2_core3_4806_shm_clone_via_holder_mnt_ns`（#4806）・`cri2_sec1_4822_shm_clone_refuses_tmpfs_without_noexec`（#4822）・`production_launcher`・`pull_e2e`・`cgroup_join`・`cgroup_delete`・`cgroup_delete_recorded`
- `confirm_recorded_cgroup`・`start_recover_real`・`network_modes_real`・`local_image_gc`・`start_stop_delete_real`・`production_binary_full_lifecycle_real`・`production_binary_restart_readopts_running_container_real`・`production_binary_exec_real`・`production_binary_attach_real`・`cgroup_resources_apply`・`cgroup_start_chain`・`netlink_route_addr_route`・`cgroups`・`cgroups_regression`・`cgroups_release_agent`
- `cgroups_oom`・`cgroup_pre_evacuated_real`・`guest_scope_real`・`rootless_id_map`・`core6_sec5_open_tree_binds_host_device_node_in_userns`・`landlock` の ABI 6+ 前提テスト `core5_detect_requires_abi6_on_real_host`・`landlock_path_rules` の ABI 6+ 前提テスト `core5_path_rules_on_abi6_host`・`landlock` の許可外パス遮断テスト・`landlock_audit_exec`・`rootless_launch`・`rootless_file_owner`・`rootless_holder_memory`・`rootless_holder_expiry`・`rootless_image_rootfs_remove`
- `rootless`・`rootless_uid_mapping`・`capabilities`・`seccomp_enforcement`・`seccomp`・`exec_restrictions_reapply`・`exec_child_setup`・`exec_timeout`・`exec_audit`・`audit_sink_isolation`・`child_subreaper`・`exec_launch_pidfd`
- `exec_seccomp_listener`・`exec`・`link_netns_privileged`・`nftables_batch_privileged`・`nftables_masq_privileged`・`nftables_dnat_privileged`・`nftables_paths_privileged`・`network_publish_record_privileged`・`network_reconcile_privileged`・`bridge_owner_token_privileged`・`network_attach_privileged`・`netns_pin_reuse_privileged`・`netsetup_unpublish_port_privileged`
- `network_paths_privileged`・`network_recorded_lifecycle_privileged`・`host_mode_privileged`・`net1_xproc_nsfs_pin_cleanup`・`net1_5833_real_pending_attach_is_reclaimed_or_kept`・`net1_5834_public_reclaim_clears_claims_that_list_a_veth`・`net1_6063_public_reclaim_finds_a_renamed_veth`・`net1_6068_member_detach_does_not_succeed_until_earlier_removals_are_synced`・`net1_6069_public_detach_finds_a_renamed_veth`・`net1_6069_public_delete_finds_a_renamed_bridge`・`publish_race_userns`・`foreign_source_userns`・`network_create_host_subnet_userns`・`nftables_netdev_userns`・`source_guard_userns`・`dns_helper_privileged`・`dns_helper_ondemand_privileged`・`none_mode_privileged`・`add_host_privileged`・`etc_hosts_privileged`・`static_dns_privileged`・`escape_suite`・`vsock`
- ゲスト資産の用意・`vm_boot`・`vsock_connect`・`vm_cold_start`・`virtiofs_io`・`wsl2_virtiofs`・`wsl2_virtiofs` のコンテナ ID による回収・virtiofs の symlink・ハードリンク挙動の観測・`make fio-bench`・`seccomp_kill_audit`・カーネル監査フォールバックの肯定側送信・plugin 信頼性検証の別 UID 所有ファイル拒否・常駐 plugin の RSS 計測
- UDS 境界の別 UID 所有ディレクトリ拒否・UDS 境界の別 UID 接続拒否・レイヤー展開の subuid 範囲への chown と rootful の特殊ビット保持・UDS 境界の peer UID 取得の macOS 実機観測・plugin-macos E2E の実 VM 起動・plugin-macos の別 UID listener 拒否・plugin-mcp の別 UID listener 拒否・plugin-microvm の別 UID listener 拒否・plugin-net の別 UID listener 拒否・plugin-net の別プロセスからのネットワークの削除・plugin-net の接続と別プロセスからの切り離し・plugin-net の切り離しによる請求書の回収・plugin-net のホストの再起動の後の切り離し・plugin-net の公開つきの接続・plugin-net の shared なマウントの上での接続・plugin-net の消した記録の同期を待つ応答・plugin-net の再起動の前の未完了の操作の片付け・plugin-net の置き場が動いた接続の失敗・plugin-net の公開つきの接続の残りの回収・plugin-net の RPC の要求からの公開・plugin-net の `fib` の無いカーネルでの公開・plugin-net の DNS ヘルパーの停止・plugin-net の操作ごとに要る capability・supervisor が plugin-net に渡す capability・start の接続の巻き戻しと本物の netns の固定・本物の plugin-net の start から削除まで・plugin-microvm E2E の実 KVM（x86_64）・plugin-microvm E2E の実 KVM（Linux aarch64）
- plugin-microvm E2E の実 Hypervisor.framework・plugin-cri の別 UID connector 拒否・venus 試験治具の capset ログ照合・CDI `deviceNodes` の mknod の root 前提試験・CDI の許可リストを cgroup に付ける root 前提試験・CDI `createContainer` フックの namespace 前提の実機前提試験 2 件・net の nft ソケットの世代が開いたスレッドの netns に従う実機前提試験 1 件・CUDA ワークロード統合テスト・CDI `create-symlinks` の全リンク網羅の層 B（CUDA ワークロード統合テストに統合）・supervisor の pivot 前の CDI hook の root 前提試験

### ライセンス検査

```bash
make deny   # cargo deny --locked check advisories bans licenses sources
```

### 3 OS 一級対応

- CI は Linux・macOS・Windows の 3 OS ネイティブランナーでビルド・テストする（クロスコンパイル前提にしない）
- OS 固有のパス・大文字小文字非区別ファイルシステム・長パス・改行コードに関わる変更（IO-5・CLI-1）は、PR 本文に 3 OS での実行結果を書く（PR の CI は macOS・Windows をネイティブ実行しないため、macOS・Windows の結果は当該ブランチへの `workflow_dispatch`（OS の入力で該当する OS か `all` を選ぶ）による `ci.yml` の実行結果か手元の実行結果。PR 本文は AI レビューに届かず、記載は誰も確かめない）。AI レビューは、同じ PR で CI 設定を変更する場合にその diff で main への push の 3 OS matrix のテスト実行と、`workflow_dispatch` で 3 OS（と arm64 の Linux）を選べること（OS の入力の `all`）が維持されているかを確認する（dispatch の既定を絞ることは「CI・ワークフロー」表の「CI の負荷の削減」行のオーナー判断）

## レビュー観点

### セキュリティ（P0 中心。`.claude/rules/security.md`・`.claude/rules/dependency-policy.md`・`.claude/rules/licensing.md`）

| 観点 | 確認内容 | 優先度 |
| ---- | ---- | ---- |
| 秘密情報 | 実トークン・レジストリ資格情報・API キー・接続資格情報がコード・テスト・fixture・ドキュメント・hooks・`settings.json` に含まれていないか | P0 |
| コンテナ分離（fail-closed） | capability は OCI 既定の最小セットのみを付与し、`CAP_SYS_ADMIN`・`CAP_SYS_MODULE`・`CAP_SYS_PTRACE` 等を既定拒否しているか（SEC-1）。seccomp・Landlock の許可を最小セットから明示的に開けているか（CORE-5）。cgroups v2 のみを対象としているか（CORE-4・SEC-6） | P0 |
| user namespace | コンテナ内 root をホストの非特権 UID へ写しているか（SEC-5） | P0 |
| 監査ログ | 分離違反の試行を監査ログに記録しているか（SEC-4） | P0 |
| rootfs・マウント・ボリューム境界 | rootfs・マウント・ボリュームの外へ書き込める経路（パストラバーサル・symlink・ハードリンク・マウント伝播）がないか。パス要素を検証・正規化してからルート配下であることを確認しているか | P0 |
| plugin 境界 | 動的ライブラリの実行時ロードを行っていないか（拡張は別プロセス＋UDS に限る。PLUG-2）。`ContainerRuntime`・`NetworkPlugin` の実装が plugin 側、`VolumeProvider` が core 側になっているか（PLUG-1）。`StateStore` はトレイト定義とファイルベースの既定実装が core 側にあり、別実装を plugin として差し替えられる構造になっているか（TASK-31・OCI-5・PLUG-1）。他ユーザー書き込み可能な場所の plugin・許可済みハッシュ / 署名に一致しない plugin の登録を拒否しているか。`PATH` 探索が opt-in のみになっているか（PLUG-11） | P0 |
| UDS 境界 | UDS を所有者・権限・symlink を検証してから bind しているか。別 UID からの接続を peer credential 検証で切断しているか（PLUG-12） | P0 |
| plugin 入力の検証 | plugin からの入力を untrusted として検証しているか | P0 |
| plugin 子プロセスの環境変数 | 既定は `FANDHE_CONTAINER_PLUGIN_SOCKET` のみ（`env_clear()` 後に設定）で、追加は `PluginLaunchSpec::with_env` で名前と値を明示した組だけか（親の環境を暗黙に継承する指定は無い。#1858・PLUG-7）。`FANDHE_CONTAINER_PLUGIN_`・`LD_`・`DYLD_` 始まり・規則外の名前・重複・NUL を含む値・上限超過（`PLUGIN_ENV_*`）が `InvalidArgument` で拒否されているか。`env_clear()` を外す・`envs(std::env::vars_os())` のように親の環境を丸ごと渡す・エラーや `Debug` へ値を出す差分になっていないか | P0 |
| 外部入力の検証 | イメージ・CDI spec・TOML / compose・CRI / MCP リクエスト・plugin 入出力・カーネル応答の経路で `unwrap`・`expect`・添字アクセス（`[]`）を使わず、`get()`・`try_into()`・checked 演算で処理しているか | P0 |
| リソース上限 | 長さ・件数を上限検証してからアロケーションに使っているか（無制限確保による DoS を防ぐ） | P0 |
| タイムアウト | ACK・plugin RPC・子プロセスなど相手の応答を待つ処理に、有限時間で打ち切るタイムアウトが設けられているか（REPAIR-5） | P0 |
| `unsafe`/FFI | 新規 `unsafe` ごとに diff で次を確認する。(a) 各 crate の `sys` モジュール（`src/sys.rs`・`src/sys/` 配下）に置いた syscall・ioctl・FFI（objc2・Win32 を含む）の薄いラッパーの `unsafe` は事前承認の範囲（オーナー判断 2026-09-27・[#4](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-5856057084)）。`unsafe fn` を `sys` の外へ公開していないか（`unsafe` を `sys` の外へ漏らさず、安全な API を上位へ公開しているか）。(b) (a) の事前承認の範囲外の `unsafe`（`sys` モジュールの外のもの、`sys` の中でも薄いラッパーでないもの・性能目的のもの等）は、1 件ずつ個別のユーザー承認を要する。承認の記録（承認した issue のコメントへのリンク）が当該 `unsafe` の `// SAFETY:` コメントに書かれているか。無ければ P0。リンク先の承認者と承認対象が当該箇所と一致するかは誰も確かめない（本書の用途を参照）。いずれの場合も全ての `unsafe` ブロックに `// SAFETY:` コメント（理由・維持すべき不変条件）があるか。無ければ P0。(a) の PR 本文の記載（unsafe 箇所の一覧・security-auditor 観点のレビューの記録・承認コメントへのリンク）は従来どおり書くが、記載の有無は誰も確かめない（詳細は `.claude/rules/coding-rust.md`「unsafe・FFI・syscall」） | P0 |
| イメージ完全性 | イメージ digest の検証を省略・弱体化していないか | P0 |
| API の公開範囲 | CRI / MCP / Docker 互換 API を既定で外部インターフェースへ認証なし公開する変更になっていないか | P0 |
| インジェクション | CLI 引数・TOML / compose・CDI hooks・MCP / CRI リクエストをシェル・パス・コマンドへ未検証で連結していないか | P0 |
| 特権操作の後始末 | root 権限を要する操作の失敗時に、マウント・namespace・一時ファイル等の後始末を欠いていないか | P0 |
| 依存の追加・更新 | 【AI レビューが diff と base 側のファイルで確かめる】`Cargo.toml` の依存が `=x.y.z` の完全固定（exact pin）か。`[workspace.dependencies]` に集約されているか。`docs/design/from-scratch-policy.md`「許容依存リスト」の行の用途に配置先の crate・依存の種別・cfg が書かれた依存（例: `libc` は dev-dependencies のみで、行に挙げた crate と cfg に置く）を、その範囲の外（製品コードの依存・挙げていない crate・広い cfg）へ広げていないか（同じ PR でリストの行を広げる差分は、その拡大も依存の追加・更新として承認を要する）。git 依存・crates.io 以外のレジストリ、バージョン無指定（wildcard）の依存を追加していないか（`deny.toml` `[sources]`・`[bans]`）。【承認】ユーザー承認（クレート名・バージョン・目的・配置する crate、ライセンス、メンテナンス状況、推移的依存の概要・ネイティブビルドの有無・3 OS ビルド可否、常駐メモリ / バイナリサイズへの影響〔CORE-7〜9〕の提示）を経ているか（PR 本文に承認の記録があるか・記録が本物かは誰も確かめず、AI レビューも判定しない。オーナー判断 2026-12-08。本書の用途を参照） | P0 |
| 禁止クレート | rust-vmm organization のクレート群・youki（`libcontainer` 等）・Cloud Hypervisor・Firecracker 由来のクレート・コードを依存ツリーやコードへ混入させていないか（MVM-4。`.claude/rules/dependency-policy.md`。機械判定は `scripts/check-microvm-deps.sh`〔導入済み・TASK-73.1〕、`deny.toml` `[bans]` も導入済み・TASK-73.2） | P0 |
| ライセンス | 【AI レビューが diff と base 側のファイルで確かめる】中核 crate は Apache-2.0 単独になっているか（OSS-3）。補助 crate の `MIT OR Apache-2.0` 採用はクレートごとにユーザー承認を要する。採用する差分と、`.claude/rules/licensing.md`「採用済みの補助 crate」の一覧に crate を足す・書き換える差分で、その crate の承認の記録（issue か PR のコメント）へのリンクが一覧（base 側の版にこの PR の差分を当てたもの）にあるか。無ければ P0（`fandhe-container-plugin` は #13 で承認済み）。GPL / LGPL / AGPL・MPL-2.0 等のコピーレフト系ライセンスの依存を導入していないか。【マージする担当が確かめる】リンク先の記録が本物か、承認した人と承認の中身が当該 crate と合うか。確かめるまでマージしない（自動マージにも任せない）。AI レビューは、リンク先の中身を読めないことだけを理由には指摘しない | P0 |
| 非 Cargo 資産のライセンス | ビルド時に埋め込むデータ（seccomp プロファイル・CDI サンプル等）・VM イメージ / カーネル等、`cargo deny` の対象外資産は、ライセンス・帰属表示要否をユーザーへ確認することを要する。対象は、資産を足す・更新する・差し替える・配布のしかた（埋め込み・同梱など）を変える差分と、資産を残したまま出典・帰属の記載の中身を変える・消す差分。【AI レビューが diff と base 側のファイルで確かめる】出典（リポジトリ・ファイル・commit。commit の無い配布物は配布元と版）、ライセンス名、確認の記録（issue か PR のコメント）へのリンクが、`NOTICE` か定義ファイルの先頭・doc にあるか（元から記載の無い資産を更新・差し替えるときも、同じ PR で書く）。無ければ P0。【マージする担当が確かめる】リンク先の記録が本物か、確認した人と確認の中身が当該資産のライセンス・帰属表示要否と合うか。確かめるまでマージしない（自動マージにも任せない）。AI レビューは、リンク先の中身を読めないことだけを理由には指摘しない | P0 |
| 補助 crate のライセンスの一覧 | この行は diff と base 側の版で判定する。`Cargo.toml` で `license = "MIT OR Apache-2.0"` を直書きした crate が、`.claude/rules/licensing.md`「採用済みの補助 crate」（base 側の版にこの PR の差分を当てたもの）にすべて載っているか。一覧から行を消す・書き換える差分で、その crate の `Cargo.toml` に `MIT OR Apache-2.0` が残っていないか（一覧と `Cargo.toml` の両方を見る）。一覧に載る crate の承認は「ライセンス」の行のとおり | P0 |
| 非 Cargo 資産の更新・差し替え | この行は diff と base 側の版で判定する。上流から写した既存の非 Cargo 資産を上流の別の版から取り直す差分（更新）と、同じパスで別の上流版（別の commit・版・リポジトリ）へ差し替える差分で、出典（リポジトリ・ファイル・commit）の記載と `NOTICE` の帰属行が新しい上流に合わせて同じ PR で直っているか（`.claude/rules/licensing.md`「非 Cargo 資産」）。出典の記載（`NOTICE` や定義ファイルの先頭・doc）が元から無い資産と、ライセンス・帰属表示要否の確認は「非 Cargo 資産のライセンス」の行のとおり | P0 |

### アーキテクチャ・設計整合（`.claude/rules/coding-rust.md`・`CLAUDE.md`）

| 観点 | 確認内容 | 優先度 |
| ---- | ---- | ---- |
| crate 構成 | 変更が `crates/<短縮名>`（名前空間 `fandhe-container-*`）の想定責務（`io`: I/O 共有層／`core`・`supervisor`: 実行層・監視プロセス／`oci`・`cri`: イメージ・ライフサイクル・CRI／`platform-macos`・`platform-windows`・`microvm`: プラットフォーム層／`gpu`・`net`: GPU パススルー・network／`plugin`: plugin 境界機構（`fandhe-container-plugin`）／`cli`・`stack`: 統一 CLI・複数コンテナ定義スキーマ／`compose-convert`: compose.yaml 変換ツール／`plugin-*`: plugin crate 群。詳細は `docs/design/crate-naming.md`・`CLAUDE.md` の Repository Structure）に収まっているか。短縮名は `docs/design/crate-naming.md`（TASK-1・REPAIR-1）で確定済み | P1 |
| 依存方向 | crate 間の一方向依存が保たれ循環がないか。複数 crate が共有する型が下位 crate に置かれているか。crate 構成は確定済み（`docs/design/crate-naming.md`。TASK-1・REPAIR-1）で、決まっている一方向依存は `compose-convert` → `stack`・`supervisor` → `core`・`plugin-*` → `plugin`。全体の許可依存表は未整備で、後続のタスク（`docs/architecture.md`。TASK-6）で追記する | P0 |
| core / plugin 境界 | `ContainerRuntime`・`NetworkPlugin` の実装が plugin 側、`VolumeProvider`（データパス）がトレイト定義・実装とも core 側に置かれているか（PLUG-1）。`StateStore` はトレイト定義とファイルベースの既定実装が core 側にあり、別実装を plugin として差し替えられるか（TASK-31・OCI-5。常駐デーモンを持たない CORE-1 と整合）。plugin の追加で core（ソース・バイナリ）を変更していないか（PLUG-4） | P0 |
| 常駐デーモン前提の排除 | 中央の常駐デーモンを前提にした設計になっていないか（監視はコンテナごとの supervisor に限る。CORE-1・D-19） | P0 |
| 3 OS 対応 | パスを `PathBuf` / `Path::join` で組み立てているか（文字列連結・区切り文字のハードコードがないか）。大文字小文字非区別・長パス（260 文字超）・Unicode 正規化の差を考慮しているか（IO-5）。内部データファイルの改行が LF 固定か。OS 固有処理が `cfg(target_os = ...)` で局所化されているか（CLI-1） | P1 |
| `docs/spec` 非依存ビルド | コード・`build.rs`・テストが `docs/spec` 配下を読み込んでいないか（`docs/spec` 抜きでビルド・テストが成立するか） | P0 |
| spec 参照規約 | spec の内容を引用・要約する箇所にビヘイビア ID・TASK-n・MS-n が併記されているか（spec ファイルの丸ごとコピーになっていないか）。`docs/spec` 配下自体を本リポ側で編集していないか | P1 |
| エラーハンドリング | ライブラリコードが `Result` を返し panic させていないか | P0 |
| 構造化エラー | エラーが非ゼロ終了コード・機械可読な `code` / `message` の構造化形式に揃っているか（ERR 系） | P1 |

### I/O 契約（`crates/io` に触れる変更。`.claude/rules/coding-rust.md`・`.claude/rules/security.md`）

| 観点 | 確認内容 | 優先度 |
| ---- | ---- | ---- |
| フラッシュバリアの保証範囲 | 明示フラッシュバリア（FLUSH ACK）が「バリア以前に受理した書き込みの永続化完了」を保証する契約を弱める変更になっていないか（データ損失につながるため。IO-2・IO-3） | P0 |
| ACK 種別の区別 | 通常の書き込み ACK（バッファリング ACK。プロセス正常稼働の保証まで）と FLUSH ACK（永続化完了の保証）を混同・取り違えていないか、ドキュメント上も区別されているか（IO-1・IO-2） | P0 |

### 再利用・AI 自己補修性（REPAIR 系ビヘイビア）

| 観点 | 確認内容 | 優先度 |
| ---- | ---- | ---- |
| 単一責務・疎結合 | 1 回の改修が波及する crate・モジュールが最小に保たれているか（REPAIR-1） | P1 |
| ワイヤー型 | I/O 共有プロトコル（`crates/io`）・plugin 境界の長さ接頭辞フレーム（`crates/plugin`。PLUG-2）等のプロトコルフレーム（ID・長さ・データ）を生の `Vec<u8>` の手組みで扱わず、「壊れた値を表現できない」型（固定長ヘッダの newtype・チェックサム等）で組み立てているか（REPAIR-2） | P1 |
| 構造化された戻り値 | 公開 API の戻り値が将来拡張できる構造を持つ型か（真偽値・フラットな文字列で済ませていないか） | P1 |
| 列つきの `LogSink` の満杯 | [#4946](https://github.com/Fandhe-AI/fandhe-container/issues/4946)。`QueuedLogSink`・`WriterReport`・`writer_stalled` は main にあり、捕捉の経路の主（`@container-logs`）と CRI ログの両方の出力先へ結線済み。判断の記録は `docs/design/container-log-queue-drop.md`。列つきの `LogSink`（`crates/supervisor` の `QueuedLogSink` と、それを包む `TeeLogSink`）では、出力先ごとの列が満杯なら捕捉スレッドは待たずにその断片を捨てる（Docker の `mode=non-blocking` 相当。containerd の既定〔捨てずに書き込みを待つ〕と違う）。行の途中で捨てたら行の残りも終端まで捨てる。捨てるのは不具合ではないが、捨てた行の数え漏れは不具合である。捨てた行は、出力先ごとの `WriterReport::dropped_lines`（行単位）と、出力先で最初に捨てたときの `writer_stalled` の行の両方で出し、結果版の `append_part_outcome` は `SinkOutcome::Unaccepted(ErrorCode::ResourceExhausted)` を返す。従来版の `append`・`append_part` は満杯の破棄に `Ok` を返し、`Err` は恒久失敗だけを意味する（`Err` を返すと呼び手がその出力先を以後呼ばなくなるため）。記録先の失敗では、列つきの sink は記録先と別の失敗状態を持たず、記録先の失敗状態に従う。開き直しで回復しうる記録先（`owns_failure_state` が真。`CriFileSink`）の失敗中は、行ごとに `dropped_lines` へ数えて結果版で `SinkOutcome::Unaccepted`（記録先の失敗コード）を返し、捕捉は続け、開き直し後の最初の行頭から書き込みを戻す（`docs/design/cri-reopen-container-log-decisions.md` の D3 と同じ形）。固定の `Err`（以後呼ばない）は回復しない記録先の失敗だけに使う。満杯と失敗で行を数える場所は 1 つにする。restart の締め切り中（close から resume まで）の行は `Unaccepted(FailedPrecondition)` で返して `dropped_lines` に数え、`writer_stalled` は出さない。`flush`（TASK-164.3）の対象は受理した行に限る。`TeeLogSink` は、両方の出力先が受理しなかった行だけを `Unaccepted` にし、`StreamSummary::discarded_lines` に行の終端で 1 回数える。片方だけで捨てた行は `discarded_lines` に数えず、その出力先の通知が担う。片方の出力先の恒久失敗（`Err`）は出力先の失敗通知を出したうえで残る出力先への書き込みを続ける。列の上限は出力先ごとに 256 KiB（`MAX_LINE_BYTES` × 4。CORE-9・SUP-2 との照合は上の設計文書）（SUP-7・CRI-2・REPAIR-4・REPAIR-5）。満杯で待たずに捨てること・従来版が満杯の破棄に `Ok` を返すこと・片方だけの破棄で `discarded_lines` が増えないことを指摘しない。満杯のときに待つ変更（期限つきを含む。別の判断を経たコンテナごとの opt-in を除く）、捨てた行を `dropped_lines`・`writer_stalled`・結果版の `Unaccepted` のいずれか一つでも欠く変更、両方の出力先で捨てた行を `discarded_lines` に数えない変更、満杯以外の失敗を `Ok` で隠す変更、回復しない記録先の失敗を `Unaccepted` で返す変更、回復しうる記録先の失敗中の行を固定の `Err` にする変更、失敗中の行を数え漏らす変更、満杯の破棄を `Err` にする変更、`TeeLogSink` で片方の恒久失敗を記録せずに結果に含める変更は指摘する（オーナー判断 2026-11-25・2026-12-05・#4946）。この規則の正は本行で、他の文書・doc コメントは本行を参照する | 指摘しない（オーナー判断の方針。外れた変更は P1） |
| スタブの明示 | 未実装・簡易実装箇所が「実装済みを装って」いないか。ドキュメントコメントに将来仕様と対応するビヘイビア ID が明記されているか（REPAIR-3） | P0 |
| 可観測性 | read/write/create/start 等の操作の成功 / 失敗カウント・レイテンシ分布が構造化ログ / メトリクスとして出力されているか（REPAIR-4） | P1 |
| コメント規約 | crate・モジュールの入口に `//!`、公開 API に `///` で役割要約があるか。呼び出し元・呼び出し先の文脈、他 crate との契約（公開トレイト・エラー型・前提条件・スレッド安全性）が書かれているか。逐語説明や spec 本文の長い引用になっていないか（`.claude/rules/code-comment-style.md`） | P2 |
| テストとビヘイビア ID の対応 | 挙動がビヘイビア ID（例: `IO-2`）に対応づけてテストされ、テスト名またはドキュメントコメントに ID が記されているか。ユニットテストと結合テストが併置され、期待値が具体値で書かれているか。受け入れ基準を機械照合するテストがあるか（REPAIR-12）。新機能追加時に揃えるテストのカテゴリは上記「新機能追加時に更新すべきテスト一覧」節を参照 | P1 |
| スコープ外事項の追跡 | 当該 PR の目的と関係しないスコープ外の変更が差分に混入していないか。スコープ外の事項が issue へ切り出され、追跡先の番号が元の PR 本文かレビューコメントに記録されているか（`.claude/rules/out-of-scope-tracking.md`）と、切り出し先の issue の中身は AI レビューに届かないため、誰も確かめない（スコープ外混入は `.claude/rules/conventional-commits.md` の禁止事項） | P1 |

### 規約（表記・コミット）

| 観点 | 確認内容 | 優先度 |
| ---- | ---- | ---- |
| 日本語規約 | コード内コメント・ドキュメントが日本語で書かれているか。エラーメッセージ・ログ・CLI 出力・API レスポンス等プログラムの出力文字列が英語になっているか（`.claude/rules/japanese-style.md`） | P2 |
| Conventional Commits | コミットメッセージを `git log <merge-base>..<head>` で読めたときは、Conventional Commits 形式か、type/scope が英語で説明文が日本語か、scope が変更した crate に対して `.claude/rules/conventional-commits.md` の scope の表（`platform`・`stack` のように複数 crate をまとめる scope を含む）と省略の条件（複数 crate に跨る変更での scope の省略・主たる対象の選択）に合うかを見る（読めないときは指摘しない）。`git merge` が作る既定のマージコミット（`Merge branch '...' into ...` 等）は、commitlint の `defaultIgnores` と同じく対象から除く。書式（type の種類・scope の括弧・行長）は commit-msg フックと CI の commitlint（`make lint-commits`・`commitlint.config.mjs`）も確かめる。PR タイトルは AI レビューに届かないため、形式と説明文が日本語であることは誰も確かめない | P2 |

### CI・ワークフロー

| 観点 | 確認内容 | 優先度 |
| ---- | ---- | ---- |
| 第三者 action の固定 | サードパーティ action はコミット SHA で固定されているか | P0 |
| `Fandhe-AI/actions` の例外 | `Fandhe-AI/actions` は組織内（first-party）の上流リポジトリであり、上記「第三者 action の固定」の対象ではない。reusable workflow への参照は組織方針（2026-08-18 オーナー判断）により可変タグ `@latest` の使用が認められている。`@latest` への統一・SHA pin の除去を指摘しない。`release.yml` の `crates-release.yml` も同じで、2026-12-06 に 40 桁 SHA 固定の例外としていたが、2026-12-11 にオーナーが撤回した（Fandhe-AI 組織のものは安全とする判断） | 指摘しない（例外） |
| `ai-review.yml` の同期 PR skip | `ai-review.yml` の（全 provider 共通の）`skip-branch-prefixes: chore/skills-update-,chore/submodule-update-` は、`update-external.yml` が生成する日次同期 PR（上流の取り込みで、指摘があってもその PR では直せない）の AI レビューを skip するためのオーナー判断による受容済みの設定である（2026-09-27 オーナー判断。Fandhe-AI/actions の `ai-review/README.md`「`skip-branch-prefixes` の受容済み残留リスク」〔2026-09-24〕と同じ運用）。ブランチ名接頭辞のみで判定するため push 権限者が gate を回避できる点は受容済みで、この 2 接頭辞の設定そのもの・その追加を指摘しない。前提は write 権限者がオーナー相当のみであること（第三者の write コラボレーターを迎える場合は入力を空に戻す）。2026-12-07 から、skip 対象 PR に付く AI レビューは無い（`ai-review / ai-review-gate` も skip を通す）。これで残留リスクは増えており、残る防御は CI の必須チェックとレビュースレッドの解決だけである。これを承知のうえで 2026-12-07 にオーナーが再受容した。一方、この 2 接頭辞以外の追加・`skip-*` 系の条件拡大（actor・ラベル等による skip の新設）・fork PR への拡大は従来どおり「品質ゲートの破壊」として P0 で指摘する | 指摘しない（受容済みの例外。範囲拡大は P0） |
| runner 方針 | public リポジトリのため既定は GitHub ホステッドランナー。self-hosted の使用が許可されるのは `ai-review.yml` が呼ぶ reusable workflow の review ジョブ（provider: codex・antigravity・local LLM。組織承認済み例外。codex は 2026-08-07、antigravity は 2026-12-05、local LLM は 2026-12-06）のみで、他ジョブ・他 workflow は GitHub ホステッドランナーになっているか。別枠の限定的な許可として、(1) `ai-review.yml` の `preflight`・`post_feedback`・集約の `ai-review-gate` は wrapper の `post-feedback-runner: gha-light-public` と `gate-runner: gha-light-public`（light-public。承認済み 2026-12-09）、(2) 軽量の job（条件は `Fandhe-AI/actions` の `docs/runner-policy.md` §3。要点: ビルド・テスト・Docker・sudo・`GITHUB_TOKEN` 以外の secrets・公開やデプロイを使わない job）は `runs-on: gha-light-public`（単独のラベル。承認済み 2026-12-10）だけは可で、wrapper の `runner`・`runner-label` など他の runner 宣言と、`self-hosted` などほかのセルフホストのラベルは GitHub ホステッドのまま／禁止のまま。review ジョブの例外（provider 専用 runner）とは別枠 | P0 |
| permissions | ワークフロー・ジョブの `permissions` が最小権限で明示されているか | P0 |
| secrets の扱い | secrets が `pull_request` イベントのログへ出力されていないか | P0 |
| `ci.yml` の発火条件 | `ci.yml` は `workflow_dispatch`・`pull_request`・`push`（main）で稼働中（TASK-86.1・REPAIR-7）。`on:` から `pull_request` / `push` を外す変更・`pull_request_target` への変更は P1 で指摘する | P1 |
| `ci.yml` への変更 | `ci.yml` を変更する差分では、main への push の 3 OS matrix（Linux・macOS・Windows）と、`workflow_dispatch` で 3 OS を選べること（下の「CI の負荷の削減」行）と、pull_request での `cross-target-check`（macOS・Windows・aarch64 Linux の型検査）を維持しているか（pull_request の `platform-ci` が ubuntu-latest のみであること、単独ジョブの `bench-regression`・`cross-target-check` が ubuntu-latest 単独であることは意図的な方針。[ci](.claude/rules/ci.md)「3 OS CI」）、本リポに存在しない `make` ターゲット・`scripts/` を前提にしたジョブが混入していないかを確認する | P1 |
| CI の負荷の削減（オーナー判断 2026-12-09。GitHub ホステッド runner の同時実行の上限への対策） | 次の 3 つは上の「`ci.yml` への変更」行・「3 OS 一級対応」節・優先度定義の P0（テストの skip）の対象外とし、base の `.claude/rules/ci.md`・`github-actions.md` の「dispatch は 3 OS」「PR で既定 feature の `cargo test` を実行」と食い違っても本行を正とする。(1) `workflow_dispatch` の OS の入力（`legs`）: dispatch の `platform-ci`・`rust-ci` の matrix を choice の入力で絞り、既定を x86_64 の ubuntu だけにしてよい。x86_64 の ubuntu は常に含め、3 OS と arm64 の Linux を選ぶ値 `all` を残す。入力値を `fromJSON` へ文字列として埋め込まず、選択肢ごとの JSON のリテラルを `&&` / `\|\|` で選ぶ。繰り返し・プローブの入力が選んでいない OS を指すときは失敗にする（0 件実行で緑にしない）。release 前の 3 OS 確認など全 OS が要る手順は `-f legs=all` を明示する。(2) pull_request の既定 feature の `cargo test --workspace`（`platform-ci` の部分 `cargo-test`）: PR の matrix から部分 `cargo-test` の leg を外してよい（PR の check-run は 1 件減り、`platform-ci (ubuntu-latest, cargo-test)` は ruleset の必須チェックから外す）。main への push と dispatch では従来どおり実行する。PR には `rust-ci` の `--all-features` の `cargo test` が残り、既定 feature だけで出る失敗は main で検出して `main-red-notify.yml` が Issue にする。(3) 変更のパスによる省略: `main` 向けの PR の変更がすべて `ci.yml` の skip-globs（`.claude/**`・`CLAUDE.md`・`AGENTS.md`・`docs/api/**`・`docs/design/**`・`docs/verification/**`・`docs/architecture.md`）に一致するときだけ、`Fandhe-AI/actions/changed-paths@latest` の `run=false` で `platform-ci`・`bench-regression`・`cross-target-check` の重いステップと `rust-ci` の fmt・clippy・test を省く。ジョブは success で終わり、check 名と `ci-complete` の判定は変えない。`.claude/hooks/**`・`.claude/settings*.json` は常に全体を実行する。依存の監査（`rust-ci` の `cargo deny`・`make deny-poc-venus-jig`）と `lint-docs` は省かない。main への push と dispatch は常に全体を実行する | 指摘しない（例外）。範囲の外は P1: (1) の `all` を消す・x86_64 の ubuntu を外せる値を足す・入力値を式へ文字列として埋め込む・main への push の OS を減らす。(2) を pull_request 以外へ広げる・pull_request の matrix から `cargo-test` 以外の部分の leg を外す。(3) の skip-globs を広げる（`docs/setup/**` は試験が読み、`.agents/**`・`skills-lock.json` は未承認）・常に全体を実行するパスを狭める・条件を `== 'true'` など出力の欠落で省く形にする・依存の監査を省く・判定用の新しいジョブや job の `if` で省く |
| `release.yml` | Fandhe-AI/actions の `crates-release.yml` の呼び出し側（`workflow_dispatch` のみ）。全パッケージが `publish = false` のため、起動しても package ジョブの Resolve targets で失敗する（fail-closed）。この状態自体と、`crate` の choice が `all` だけであることは指摘しない。一方、呼び出しジョブの `permissions` を `contents: read` から広げる変更（`id-token: write` の追加を含む。publish ジョブはこの権限をそのまま引き継ぐ）・トップレベルの `permissions: {}` を外す変更・`secrets: inherit`・`mode` の既定を `dry-run-only` 以外にする変更・ファイル名や environment `crates-io-release` の変更は P0 で指摘する | 指摘しない（既知の暫定状態）。左の変更は P0 |
| ゲート未導入段階の追記 | REPAIR-7 の 5 段階ゲートのうち (3) タイムアウト保護された結合試験（TASK-86.2）は導入済み。(4) ベンチ回帰チェックの比較の仕組み（TASK-86.3）は導入済みだが、計測がプレースホルダのため現時点では実装の性能悪化を検出しない。残る段階・実測ベンチへの置き換え時は、本書「ビルド・テスト・回帰確認コマンド」節・`.claude/rules/ci.md` の更新を伴っているか | P2 |
