---
paths:
  - ".github/workflows/**"
---

# GitHub Actions 編集規約（リポ固有）

CI の構成・段階ゲート・3 OS 方針・実機前提テストの扱いは [ci](ci.md)、フックとの役割分担は [git-hooks](git-hooks.md)、Makefile・scripts の規約は [makefile](makefile.md) を参照する。本書はワークフロー（`ci.yml`・`ai-review.yml`・`update-external.yml`・`release.yml`・`linux-env-probe.yml`・`main-red-notify.yml`・`bench-fio-docker.yml`）を編集するときの規約。

## runner 方針

本リポジトリは **public**。public は GitHub ホステッド runner を使う（組織方針: Fandhe-AI/actions の `docs/runner-policy.md`）。ただし軽量の job は `runs-on: gha-light-public` 可（下記の別枠。承認済み 2026-12-10）。private リポジトリは self-hosted が正だが、本リポジトリには該当しない。

| ワークフロー | runner | 理由・備考 |
| ------------ | ------ | ---------- |
| `ci.yml` | `ubuntu-latest`。集約の `ci-complete` だけは `gha-light-public`（jq のみの軽量処理。別枠の軽量の job。承認済み 2026-12-10）（`platform-ci` の x86_64 の ubuntu は pull_request と main への push で複数の leg に分けてよい〔[ci](ci.md)「x86_64 の ubuntu の leg の分割」〕。`platform-ci` は main への push で `macos-latest`・`windows-latest`・`ubuntu-24.04-arm` も。`rust-ci` は同じイベントで `ubuntu-24.04-arm` も。`workflow_dispatch` は入力 `legs` で選んだものだけ〔既定は x86_64 の ubuntu だけ。[ci](ci.md)「3 OS CI」〕〔[ci](ci.md)「arm64 の `--all-features` の分離」〕） | macOS・Windows のネイティブ実行は OS 要件（[ci](ci.md)「3 OS CI」）。PR では使わない（macOS の同時実行枠待ちで CI が詰まったため）。`ubuntu-24.04-arm` は aarch64 Linux の実行時の確認（実機前提のステップを含む。#4807・#4892）で、public リポでは標準の GitHub ホステッド runner として無料 |
| `update-external.yml`・`release.yml` | `ubuntu-latest` | |
| `bench-fio-docker.yml` | `ubuntu-latest` | fio（#5056・IO-8）と 50 コンテナ同時起動の集約 PSS（#5057・CORE-9・SUP-1）の Docker 比の参考計測。`workflow_dispatch` のみで必須チェックではない |
| `main-red-notify.yml` | `gha-light-public`（別枠の軽量の job。承認済み 2026-12-10） | Issue の起票・更新・close だけの軽量処理で、GitHub ホステッドの同時実行の枠を空けるため。監視する `ci.yml` の runner とは揃えなくてよい。必要なのは `gh` と bash だけ（Fandhe-AI/actions の `main-red-issue/README.md` の runner の節）。ホステッドへ戻すときは `ubuntu-latest` |
| `linux-env-probe.yml` | `ubuntu-24.04`・`ubuntu-22.04`・`ubuntu-24.04-arm`（`escape-suite-probe` ジョブは `ubuntu-latest`） | ホステッド runner の KVM・sudo 可否の実測が目的（OS 要件）。`escape-suite-probe` は ESC スイートの実機ケースの実行可否の計測（#2022・SEC-2。必須チェックではない）。`id-mapping-probe` は範囲写像（production_launcher のシナリオ I）の前提〔uidmap・subuid・委譲 cgroup〕の計測（#2244・CORE-6。必須チェックではない。この実測を受けて #2376 で `platform-ci` へ組み込んだ） |
| `ai-review.yml`（`ai-review-multi.yml` の review ジョブ） | self-hosted（provider ごとの専用 runner。ラベルは provider 名、local LLM は `llm`。呼び出し先 reusable の既定値） | 例外。資格情報を扱うため専用 runner を使う（非 root・sudo なし・docker.sock なし・PAT なし・1 ランナー 1 provider）。fork PR は reusable 側が fail-closed で拒否する。`preflight`・`post_feedback`・集約の `ai-review-gate` は `ubuntu-latest`（下記の限定的な許可により、wrapper が `post-feedback-runner: gha-light-public` と `gate-runner: gha-light-public` を明示してよい） |

- **public リポジトリで self-hosted を使うと、fork PR 経由で任意コードが self-hosted 上で実行されるリスクがある**。新たに self-hosted を使うジョブを足さない（下記の別枠の `gha-light-public` を除く。`self-hosted` ラベルそのものと、それ以外のセルフホストのラベルは禁止のまま）。`pull_request_target` も使わない（fork からの secrets 露出を防ぐ）
- 例外の範囲は ai-review の reusable workflow の review ジョブ（provider: codex・antigravity・local LLM）で、承認は codex が 2026-08-07、antigravity が 2026-12-05、local LLM が 2026-12-06（ユーザー承認済み）。適用条件・例外が及ばない範囲は `Fandhe-AI/actions` の `ai-review/docs/runner-exception.md` に従い、ここへ書き写さない。provider の追加や例外の変更では、fork PR を拒否するガードが維持されていること（同 `ai-review/README.md`）を確認し、ユーザー判断を仰ぐ
- **別枠の限定的な許可（ユーザー承認済み 2026-12-09。軽量の job への拡張は 2026-12-10）**: 上の例外（review ジョブの provider 専用 runner）とは別に、light-public（`gha-light-public`。資格情報を持たない軽量の self-hosted runner の public 用ラベル）で動かしてよいのは次の 2 つ。(1) ai-review の `preflight`・`post_feedback`・集約の `ai-review-gate`（wrapper〔`ai-review.yml`〕に書いてよい値は `post-feedback-runner: gha-light-public` と `gate-runner: gha-light-public` だけ）。(2) 軽量の job（条件は `Fandhe-AI/actions` の `docs/runner-policy.md` §3。ビルド・テスト・Docker・sudo・`GITHUB_TOKEN` 以外の secrets・公開やデプロイを使わない job）の `runs-on: gha-light-public`（単独のラベルで書く。`[self-hosted, gha-light-public]` や配列は不可）。この許可は review ジョブの例外を広げるものではなく、上の例外の範囲（review ジョブ）も変わらない。wrapper の `runner`・`runner-label` など他の runner 宣言は従来どおり GitHub ホステッドのまま。条件・対象範囲は §3 に従い、ここへ書き写さない
- runner の種別・ラベルや Actions 設定の変更はリポジトリ設定の変更でありオーナー作業

## 必須チェック（ruleset `main-protection`）と集約ジョブ

必須チェック（2026-10-11 時点。`gh api repos/Fandhe-AI/fandhe-container/rulesets/<id>` の `required_status_checks`。branch protection は未設定）:

- `ci-complete`（集約ジョブ）・`bench-regression`・`platform-ci (ubuntu-latest)`・`cross-target-check`
- `lint-docs / commitlint`・`lint-docs / editorconfig-checker`・`lint-docs / lint-docs-complete`・`lint-docs / markdownlint`・`lint-docs / yamllint`
- `rust-ci (ubuntu-latest) / cargo clippy`・`... / cargo deny check`・`... / cargo fmt --check`・`... / cargo test`・`... / rust-base-ci-complete`
- `ai-review / ai-review-gate`（`ai-review.yml` が呼ぶ `ai-review-multi.yml` の集約ジョブ。ruleset では App ID 15368 に束縛）。外部 App の必須チェックは無い

- ジョブ ID・`name:`・matrix の値を変えると check-run 名が変わる。**改名・追加・削除は ruleset の更新が必要**（リポジトリ設定のためオーナー作業）。旧名が必須のまま残ると新しい check-run が報告されず全 PR がマージ不能になり、新しいジョブが未登録だと implement-issue-tree の自動マージ前ゲート（PR 上の全 check-run が必須チェックに含まれること）で止まる
- **ai-review の必須は集約ジョブ `ai-review / ai-review-gate`（integration_id 15368）1 本だけ**（オーナー決定 2026-12-06・12-07）。
  provider ごとの `ai-review / codex / *`・`ai-review / antigravity / *`・`ai-review / local-llm / *` は必須に入れない
  （provider の追加・削除は `Fandhe-AI/actions` 側の変更だけで起き、列挙すると追随のたびに ruleset の PUT が要るため。gate は、codex・antigravity のどちらかが通らないとき、または local LLM が完走して P0/P1 を出したときに落ちる。local LLM の未完了・失敗・時間切れ等は未実施として通す）。
  自動マージ前ゲートが求める「PR 上の全 check-run を必須に含める」ことの例外はこの provider 別だけで、implement-issue-tree の args `coveredChecks` で
  「gate が代表するチェック」として宣言し G0 の判定から外す（Fandhe-AI/agent-cli-skills#1126）。それ以外のジョブを `coveredChecks` で外さない
  - autoMerge で実行するときの宣言: `"externalChecks": []` と `"coveredChecks": [{"gate": {"app": "github-actions", "context": "ai-review / ai-review-gate"}, "covers": ["ai-review / codex / *", "ai-review / antigravity / *", "ai-review / local-llm / *"]}]`
  - 除外が効く条件: gate が必須に App ID 束縛で載り、HEAD で success し、PR が `.github` を変えていないとき。どれかを満たさなければ従来どおり辞退する（fail-closed）。
    宣言の無い実行と、`coveredChecks` を持たない版の implement-issue-tree でも止まる（スキルは `update-external.yml` の「エージェントスキルを最新に更新」PR で入る）
  - 除外の根拠は人の判断: gate は codex・antigravity を `needs` で集約し、local LLM は `needs` に入れず gate のステップが同じ run の結果を最大 30 分ポーリングで読む（2026-12-08 オーナー決定）。
    local LLM が最後まで完走して P0/P1 を出したときだけ gate を落とし、時間切れ・接続不可・未完了・失敗・取り消し・skipped・入力 `local-llm: false`・結果が読めない・codex と antigravity の終了後 30 分以内に結果が出ない場合は「未実施」として gate を通す
    （30 分を過ぎて出た P0/P1 は止めない）。local LLM の `ai-review / local-llm / *` を required に足さず、`covers` から外さないのはこのため。
    gate の `needs` の中身は呼び出し先（`ai-review-multi.yml@latest`）の版で変わり G0 は検出できない。その変更は Fandhe-AI/actions 側のレビューと `multi-gate.test.mjs` で扱う
- このため **新しいジョブ・ワークフローを増やさず、既存ジョブのステップとして足す**のが既定（`ci.yml` の各ステップのコメントにも同じ理由がある）。例外として、PR のクリティカルパスを縮めるために `platform-ci` の x86_64 の ubuntu の leg を同じジョブの matrix の要素として分けてよい（[ci](ci.md)「x86_64 の ubuntu の leg の分割」。従来の `platform-ci (ubuntu-latest)` の名前を残し、増えた leg の名前は main の run で一度成功してから ruleset に足す）。main への push と `workflow_dispatch` だけで出る matrix の要素（`platform-ci` の `macos-latest`・`windows-latest`・`ubuntu-24.04-arm`、`rust-ci` の `ubuntu-24.04-arm`）は PR の check-run を増やさないため、ruleset に登録しない
- 例外: `main-red-notify.yml`（`workflow_run`）は check-run が既定ブランチの commit（main の push の head）に付き、PR の HEAD には付かないため、ruleset と自動マージ前ゲートに影響しない。品質ゲートではない通知のため必須チェックに登録しない
- `ci-complete` は `lint-docs`・`rust-ci`・`platform-ci`・`bench-regression`・`cross-target-check` の `needs` 結果を fail-closed で検証する。ジョブを足したら `needs` にも追加する（漏れると失敗が反映されない）。`platform-ci` の matrix の要素を足すだけなら `needs` は変わらない（`needs.platform-ci.result` が全要素を集約する）。skipped を許容するジョブは `allow_skipped` に明示する（現状は空）

## 発火条件

- `ci.yml`: `pull_request`・`push`（main のみ）・`workflow_dispatch`。push を default ブランチのみにして、PR ブランチの push と `pull_request` の二重実行を避ける（新しいワークフローも同じ）
- `ci.yml` の `concurrency` は、group を pull_request では `ci-<workflow>-pr-<PR 番号>`、push では `ci-<workflow>-<ref>`、それ以外（`workflow_dispatch`）では `ci-<workflow>-run-<run_id>` にし、`cancel-in-progress` は pull_request だけ真にする（式は `ci.yml` の `concurrency`）。PR 番号を含めるのは fork 間の同名ブランチの別 PR が互いを cancel しないため。main への push は新しい push が実行中の run を取り消さず、実行 1 本＋最新 1 本の待ちにする（連続マージでも実行中の commit の macOS・Windows の結果を Actions の run に残す。`main-red-notify.yml` が Issue にするのは main の最新の push の run の失敗だけで、追い越された run の失敗は run の結果を手で確かめる。2026-12-08 の利用者の決定。[ci](ci.md)「3 OS CI」）。`workflow_dispatch`（release 前の 3 OS 確認・繰り返し・ハングプローブ）は run ごとの group で取り消さない（main へ向けた dispatch が push と同じ group だと、互いに実行の終わりを待たされ、待ちの run が後から来た run に置き換えられて取り消される〔dispatch の 3 OS 実行や main の push の run が実行されずに終わる〕ため）。`linux-env-probe.yml` は `group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}` と `cancel-in-progress: true` のまま。cancel してはいけない実行（release 等）は `cancel-in-progress: false` にする（`update-external.yml`・`release.yml`）
- **`paths` / `paths-ignore` を、必須チェックを含むワークフローに付けない**。ワークフローが起動しないと必須チェックが pending のままになり、永久にマージできない。docs だけの変更で重い CI を省くのは、ジョブの中のステップで行う（下の「変更のパスによる省略」。判定用の新しいジョブ・job の `if:`・`needs` では省かない）。必須チェックを含まないワークフロー（`linux-env-probe.yml` は `paths` で自身の変更時のみ）は `paths` を使ってよい
- **変更のパスによる省略**（2026-12-09 のオーナー判断。GitHub ホステッド runner の同時実行の上限への対策）: `main` 向けの PR の変更がすべて `ci.yml` のワークフロー全体の env `CI_SKIP_GLOBS` に一致したときだけ（`Fandhe-AI/actions/changed-paths@latest` の `run=false`）、重いステップを省く。ジョブは success で終わり、check-run 名・`ci-complete`・必須チェックは変わらない
  - 形: `platform-ci`・`bench-regression`・`cross-target-check` は checkout（main 向けの PR だけ `fetch-depth: 2`）の直後に changed-paths を置き（`if: github.event_name == 'pull_request' && github.base_ref == 'main'`・`timeout-minutes: 2`。main への push・`workflow_dispatch`・main 以外を base にする PR は動かさず常に全体実行）、後続のステップを `steps.paths.outputs.run != 'false'` で省く。`platform-ci` は部分のフラグ（`PART_*`）を「部分のフラグの決定」ステップ（`scripts/platform-ci-part-flags.sh`）が GITHUB_ENV に書き、省略ではすべて false にする（`scripts/check-platform-ci-parts.sh` が `PLATFORM_CI_PATHS_SKIP=true` は pull_request の部分の leg だけ・フラグはすべて false であることを確かめる）。`rust-ci` は reusable の `skip-globs`・`always-run-globs` 入力で fmt・clippy・test を省く（with: では env を使えないため同じ一覧を直書きし、同じスクリプトが一致を確かめる。`skip-globs` は `github.base_ref == 'main'` のときだけ渡す）
  - 消費側は必ず `!= 'false'`（出力が欠けたら全体実行）。`== 'true'` で省く形にしない
  - 省かないもの: 依存の監査（`rust-ci` の `cargo deny`〔reusable が省かない〕と `platform-ci` の checks の leg の `make deny-poc-venus-jig` とそのキャッシュ復元。条件は `matrix.part == 'checks'` も見る）・`lint-docs`・部分の指定の検証・ステージ 5 の前提ファイルの検証
  - skip-globs: `.claude/**`・`CLAUDE.md`・`AGENTS.md`・`docs/api/**`・`docs/design/**`・`docs/verification/**`・`docs/architecture.md`。常に全体実行: `.claude/hooks/**`・`.claude/settings*.json`（と changed-paths 組み込みの `.github/**` など）。足してよいのは、テスト・ビルド・スクリプトが読まないパスだけで、足す前に `git grep` で読み手が無いことを確かめる（`docs/setup/**` は `crates/cli/src/setup.rs` の試験が読み、`docs/spec` は submodule のため入れない。`.agents/**`・`skills-lock.json` は未承認）。`.claude/skills/*` などのリンクは配下ごと `.claude/**` に覆われるため省略を妨げない
  - 残余のリスク: ruleset の strict（base への追従の必須化）は無効のため、省略した PR の後で base に入った変更（skip 対象のファイルを読む試験の追加など）との組み合わせは PR では検査されない。main への push の全体実行（新しい push に追い越されたときは main の先端の run）で拾い、失敗は `main-red-notify.yml` が Issue にする前提で受容する
  - 確かめ方: 省略した PR のジョブのログに `::notice::<ジョブ名>: changed paths match skip-globs only (reason=all-skip)` が出る。`.github/**` を変える PR は `reason=always-run-path` で全体実行になる
- draft PR をスキップする場合は `pull_request` の `types` に `ready_for_review` を含める。ただし draft のとき `ci-complete` が skipped になり必須チェックを満たさなくなる点に注意（本リポジトリは draft を除外していない）
- `schedule` は必要最小限の頻度にする（現状は `update-external.yml` の日次 1 回のみ）。手動のみのもの（`release.yml`・`linux-env-probe.yml`）に `schedule` を足さない
- `main-red-notify.yml`: `workflow_run`（`ci.yml` の `CI` の `completed`・`branches: [main]`）。main の CI が赤（success 以外）で終わったら Issue を起票し、緑に戻ったら close する（Fandhe-AI/actions の `main-red-issue`。判定は CI の main への push の最新の run で行い、新しい push に取り消された run は通知しない）。main の push だけで動く macOS・Windows・arm64 の leg の失敗を見落とさないための通知。ジョブの `if` と `workflow-id` に `ci.yml` の workflow ID を固定で書く。`ci.yml` を作り直して ID が変わったら両方を、`ci.yml` の `name:` を変えたら `workflows:` と `workflow-name` を同時に直す（名前で購読しているため、直さないと黙って起動しなくなる）。`ci.yml` の `on.push` はブランチだけで絞り、`tags` を指定しない（main-red-issue の前提条件）。concurrency は付けない（待機枠の置き換えで完了通知を取りこぼすため）
- `${{ }}` は `run:` に直接埋め込まず `env:` 経由で渡す（スクリプトインジェクション対策）。`permissions` は最小（`contents: read`）にする。例外は `main-red-notify.yml` で、最上位を `permissions: {}`、ジョブを `actions: read`（監視する workflow の最新の run の取得）・`contents: read`（main の ref の読み取り）・`issues: write`（Issue とラベルの作成・更新・close）にする（`github.token` だけを使い、checkout しない）

## ジョブ・ステップを追加するときのチェックリスト

1. 既存ワークフローの既存ジョブにステップとして足せないか（ワークフロー数・check-run 名を増やさない）。足すなら ruleset と `ci-complete` の `needs` への影響を確認する
2. ロジックを YAML に書かず、`make <target>` か `scripts/` のスクリプトを呼ぶ（ローカルと CI で同じコマンドにする。[makefile](makefile.md)）。CI 専用のロジックが要る場合も複数行 `run:` を避けてスクリプトへ
3. フック（lefthook）と同じ検査を CI に重複させない／逆にフックへ CI の検査を移さない（[git-hooks](git-hooks.md)）
4. 直列の `needs` チェーンを作らない。独立なステップは並列にする。1 ジョブ内の独立した重い自己テストは `scripts/run-parallel.sh <並列数> <make-target>...` で並列化できる（経過秒を照合するテストがあるため並列数は 3 程度に絞る）。逆に、セットアップ（checkout・toolchain・キャッシュ復元）が支配的な小さいジョブは分けずに統合する
5. キャッシュ: 下の「キャッシュ方針」に従う。ソースビルドで導入するツールは `actions/cache` でバイナリを引き継ぐ（`platform-ci` の cargo-deny・cargo-about。key は `scripts/versions.sh` のハッシュ）。`platform-ci` などの `target/` のキャッシュは未導入（導入するなら prune と容量を確認し、別途判断する）。`fetch-depth` は既定の 1 を維持し、履歴が要るステップだけ fetch する（`plug4-core-invariance` の例。例外は changed-paths を置くジョブの PR だけの 2。「発火条件」の「変更のパスによる省略」）。重いステップを足したら、変更のパスによる省略の `if:` を付けるか（依存の監査以外は付ける）を同節の区分で決める
6. action は **SHA 固定＋バージョンコメント**（`uses: owner/repo@<40 桁 SHA> # vX.Y.Z`）。`@latest` が許されるのは `Fandhe-AI/actions` のみ（ただし `release.yml` の `crates-release.yml` は 40 桁 SHA で固定する。理由は `release.yml` の冒頭）。新しい action は信頼できる配布元（GitHub 公式・組織内）に限り、既存と同じ版を使う。action の版の更新は本規約の範囲外
7. `timeout-minutes` を必ず付ける（ハング時の多層防御。NFR-10）。reusable workflow を呼ぶジョブには付けられないので上流の契約に任せる
8. 変更後は `actionlint .github/workflows/*.yml`（無ければ YAML の構文確認）と `yamllint` を通す。PR 上で CI を走らせ、変更前後の所要時間とジョブ数を PR 本文に書く
9. `platform-ci` に実機前提のステップを足すときの条件は Linux の両 leg の形（`runner.os == 'Linux' && env.HANG_PROBE != 'true'`）にする。x86_64 の ubuntu の leg を部分に分けたあと（[ci](ci.md)「x86_64 の ubuntu の leg の分割」）は、これに実機前提の部分のフラグを足す。ほかのステップも、どの部分で実行するかのフラグを付ける（付けないと全部の leg で重複して走る）。x86_64 だけに残すもの（依存監査・委譲スコープのハングプローブ `scope-hang-probe` 等）は [ci](ci.md)「arm64 の Linux の leg」に理由を載せる（#4892）
10. 所要時間の目安（2026-10-11 実測の PR 中央値）を超えて遅くしない: 下表

## 計測方法と実測値

```bash
gh run list --workflow ci.yml --limit 30 --json databaseId,conclusion,createdAt,updatedAt,event
gh run view <run-id> --json jobs --jq '.jobs[] | "\(.name)\t\((.completedAt|fromdate)-(.startedAt|fromdate))s"'
```

`createdAt`〜`updatedAt` は待ち行列を含む wall-clock。ジョブ単位は `jobs[].startedAt/completedAt`、ステップ単位は `jobs[].steps[]`。

2026-10-11 の棚卸し結果（直近 30 件、成功・失敗のみ。変更前）:

| ワークフロー | トリガー | wall-clock 中央値（最大） | 備考 |
| ------------ | -------- | ------------------------- | ---- |
| `ci.yml` | pull_request（18 件） | 585 秒（723 秒） | 最長は `platform-ci (ubuntu-latest)` 約 700 秒、次に `bench-regression` 約 325 秒 |
| `ci.yml` | push main（4 件） | 710 秒（738 秒） | `platform-ci` が macOS 約 595 秒・Windows 約 556 秒を含む |
| `ai-review.yml` | pull_request（30 件） | 115 秒（167 秒） | 失敗 8 件は指摘による |
| `update-external.yml` | schedule（16 件） | 113 秒（141 秒） | |
| `linux-env-probe.yml` | pull_request（4 件） | 36 秒（39 秒） | 自身の変更時のみ |
| `release.yml` | 手動のみ | 実績 0 件 | |

変更前の `platform-ci (ubuntu-latest)` の長いステップ: `cargo test`（既定 feature）162 秒・venus 治具の cargo deny 111 秒（cargo-deny のソースビルド）・cargo about 107 秒（同）・結合試験 84 秒・cli 期限・回収の自己テスト 89 秒。`bench-regression` は自己テスト合計約 250 秒（concurrent-memory 125 秒・supervisor-independence 52 秒・startup-latency 40 秒）。変更後の実測は PR 本文を参照。

reusable workflow の `rust-ci (ubuntu-latest) / cargo deny check`（約 120 秒）は `Fandhe-AI/actions` 側が cargo-deny をソースビルドしている。短縮は上流側の変更になる。

## キャッシュ方針

Actions のキャッシュはリポジトリあたり **10 GB** が上限（Org 設定も 10 GB）で、超えると最終アクセスの古いものから追い出され（LRU）、7 日間アクセスの無いものは削除される。Org の Actions の予算は **$0（超過不可）** のため、10 GB を超える上限は使えない（上げても 10 GB を超えた時点でキャッシュが読み取り専用になる）。**10 GB の中でヒット率を保つ**ことを目的にする。上限・予算の変更はユーザー判断。

現状（2026-10-11、macOS の blob の削除後）: 約 4.8 GB・111 件。使っているのは下表の 3 種（すべて GitHub ホステッドの ubuntu runner）。

| キャッシュ | 場所 | key | 中身・サイズ（2026-10-11） |
| ---------- | ---- | --- | -------------------------- |
| `fandhe-container-<os>-clippy-v4-*`・`-test-v4-*` | `rust-ci`（reusable `rust-base-ci` の `cache: true`） | `-v4-<rustc の release>-<commit-hash 先頭 12 桁>-<ルート Cargo.lock のハッシュ>`（[#165](https://github.com/Fandhe-AI/actions/pull/165) で `-v3-<Cargo.lock のハッシュ>` から変更。`v3` は移行期間の `restore-keys` のみ）。`Cargo.toml` は含まない。`restore-keys` は前方一致 | `~/.cargo/registry`・`target`（workspace メンバーの成果物は保存前に prune）。各 105〜145 MB |
| `fandhe-container-<os>-deny-*` | 同上の deny ジョブ | `-deny-<ルート Cargo.lock のハッシュ>`（rustc の版は含まない） | `~/.cargo/registry` のみ。30〜41 MB |
| `cargo-tools-Linux-*` | `platform-ci`（ubuntu のみ） | `scripts/versions.sh` のハッシュ | cargo-deny・cargo-about のバイナリ。10 MB |

- **保存は main の push だけにし、PR は restore のみにする**（大きい blob が対象）。PR の cache は `refs/pull/<N>/merge` スコープに保存され、他の PR・main からは読めない。`Cargo.lock` を変えた PR や、main の保存より先に走った PR が main と同内容の blob を PR ごとに重複保存し、容量を消費する。`rust-ci` は reusable の `cache-save` 入力（`Fandhe-AI/actions` [#165](https://github.com/Fandhe-AI/actions/pull/165) で追加。`ci.yml` の `rust-ci` は `cache-save: ${{ github.ref == 'refs/heads/main' }}` を渡し済み）、自前の `actions/cache` は `actions/cache/restore` と、main だけで走る `actions/cache/save` に分ける。トレードオフ: PR は 2 回目以降の push でも自分の保存を使えず、main の blob からの部分復元になる。main への push が続くと古い実行は concurrency で取り消されて保存されないが、最後の実行が保存するため PR はその blob を読む
- **入れる前・残す前に効果を測る**。キャッシュは復元にも時間がかかる。ジョブログで依存の再ビルド数（`Compiling` / `Checking` 行）・`downloaded` 件数・復元の秒数を見て、節約が復元時間を上回ることを確かめる。self-hosted runner ではツールチェーン・パッケージストア・`CARGO_TARGET_DIR` がジョブをまたいで残り、GitHub のキャッシュが無意味になることがある（他リポジトリの実例: mirror-ui は pnpm キャッシュの復元に 1 ジョブ平均 75 秒かけて `downloaded 0` だったため撤去、team-hub は `Swatinem/rust-cache` が保存する `./target` と runner の `CARGO_TARGET_DIR` が食い違い registry しか保存されていなかったため撤去）。本リポジトリで self-hosted を使う `codex / review` にはキャッシュを付けない
- 自前の `actions/cache` で保存を main に限る書き方: restore は全イベントで `actions/cache/restore`（`id: <id>`）、保存は `actions/cache/save` に `if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.<id>.outputs.cache-hit != 'true'` と `key: ${{ steps.<id>.outputs.cache-primary-key }}` を付ける。`actions/setup-node` の `cache:` のような一体型は PR でも保存する点に注意する
- 例外: 版だけで決まる小さいツールのバイナリ（`cargo-tools-Linux-*`）は既定の保存のままでよい。PR に重複が出るのは `scripts/versions.sh` を変えた PR だけで、main の `platform-ci` は concurrency の取り消しで保存まで届かないことがあるため、PR 側で保存できるほうが再ビルド（約 220 秒）を避けられる
- **key には中身を決める入力だけを入れる**。SHA・`run_id`・日付など毎回変わる値を入れない（再利用されない blob が溜まる）。ハッシュの入力は必要なファイルに絞る（`**/Cargo.lock` は `.agents/skills/make/samples/**`（`.claude/skills` の symlink 経由も）や `poc/venus-decoder/jig` の `Cargo.lock` の変更でもキーを変える。#1758 でスキルのサンプルが入っただけで clippy・test・deny のキーが変わった。reusable は [#165](https://github.com/Fandhe-AI/actions/pull/165) でルートの `Cargo.lock` だけにした）。`target/` のようにコンパイラの版で中身が変わるものは key に rustc の版（`rustc -vV` の release・commit-hash）を入れる。`rust-toolchain.toml` は stable 追従のため runner イメージの更新で rustc が変わり、key に無いと旧 rustc の blob に exact hit し続けて依存を毎回全再ビルドし、exact hit のため保存もされない（#165 で対応）
- **`rust-ci` の key は `Cargo.toml` を含まない**（reusable 側の設計で、本リポジトリからは変えない）。ルート `Cargo.toml` の `[profile]`（例: `[profile.dev.package."*"]` の debuginfo）のように、`Cargo.lock` を変えずに依存の成果物を変える変更をマージしたら、main の `fandhe-container-Linux-{clippy,test}-v4-*` を `gh cache delete` で削除する。残すと既存 blob に exact hit したまま依存を毎回再ビルドし、exact hit のため保存し直されない（次に rustc か `Cargo.lock` が変わるまで続く）。マージ前に消すと main の push が旧内容で保存し直すため、必ずマージ後に消す
- `restore-keys` で前方一致の部分復元を必ず効かせる（key が変わっても cold にしない）。追い出しが起きても、最新の main の blob は毎回アクセスされるため LRU の最後まで残り、ヒットは続く
- `rust-ci` の arm64 の要素（`ubuntu-24.04-arm`。main・dispatch のみ）は `cache: false` にする。reusable の key は `runner.os` を含み arch を含まないため、x86_64 と同じ key になる（[ci](ci.md)「arm64 の `--all-features` の分離」）。arm64 にキャッシュを付けるなら、`cache-key-prefix` を分けたうえで上の容量の見積もりを行う
- OS・ジョブをまたいで中身が同じなら key を共有する。中身が OS で変わるものは `runner.os` を入れる。使わなくなった key（2026-10-10 のジョブ再構成で `rust-ci` が ubuntu のみになった後の `fandhe-container-macOS-*`）は 7 日で消えるのを待つか、`gh cache delete` で消す（読むジョブが無いことを `ci.yml` で確かめてから消す）
- **サイズを抑える**: 1 世代の合計が 10 GB に余裕をもって収まるようにする。`rust-ci` は reusable 側が `CARGO_INCREMENTAL=0` と保存前の workspace メンバー成果物の prune を行う。自前で `target/` を cache するなら同じことを行い、CI 限定の `CARGO_PROFILE_DEV_DEBUG=line-tables-only` なども検討する
- 新しいキャッシュを足すときは、blob サイズ × 種別 × OS × key が変わる頻度（1 日あたり）× 7 日 で容量を見積もり、他のキャッシュと合わせて 10 GB に収まることを確かめる。復元時間が節約時間より長いジョブにはキャッシュを付けない
- ワークフローにキャッシュを追加・変更する PR では、効果の計測・保存を main に限ったこと・key の設計・サイズの見積もりを確認したことを PR 本文に書く

計測方法:

```bash
gh api repos/Fandhe-AI/fandhe-container/actions/cache/usage
gh cache list -R Fandhe-AI/fandhe-container -L 100   # key・サイズ・ref
gh api --paginate "repos/Fandhe-AI/fandhe-container/actions/caches?per_page=100" \
  --jq '.actions_caches[] | [.key, .ref, .size_in_bytes, .created_at, .last_accessed_at] | @tsv'
# ジョブごとのヒット（exact は "Cache hit occurred on the primary key"、部分復元は
# "Cache restored from key" が primary key と異なる、miss は "Cache not found"）と保存の有無
gh api repos/Fandhe-AI/fandhe-container/actions/jobs/<job-id>/logs \
  | grep -E "Cache (restored from key|not found|saved with key|hit occurred)|Cache Size"
# 不要になったキャッシュの削除（共有状態のため、読むジョブが無いことを確かめてから）
gh cache delete <id> -R Fandhe-AI/fandhe-container
```

2026-10-11 の実測（変更前。main の push 5 件・PR 14 件の `rust-ci` の clippy・test・deny 57 ステップ）:

- 使用量 5.4 GB・177 件（上限の約半分）。最古の blob は 7 日前で、追い出しは起きていない。miss は 0 件（exact hit 39・部分復元 18）。部分復元は `Cargo.lock` を変えた PR と、main の保存前に走った PR
- 件数が多い原因は、`Cargo.lock` が 8 日で 14 回変わり（workspace 内の依存追加でも変わる）、そのたびに main と PR の両方で新しい key を保存していたこと。PR スコープの blob が約 3.1 GB（約 6 割）で、同じ key の blob が main と PR 3 件で 4 重に保存された例がある（#1759 のマージ直後）。macOS の blob（約 1.4 GB）は 2026-10-10 以降どのジョブも読まないため、2026-10-11 に `gh cache delete` で削除した（`fandhe-container-macOS-*` の 63 件・約 1.39 GB）
- #1759（gRPC のコード生成）以降、blob は clippy 30→105 MB・test 45→120 MB に増えた。この増え方で key が 1 日 2 回変わり PR の重複も続くと、7 日分で 10 GB に近づく
- `cargo-tools-Linux-*`（#1756）は main の保存（run 38119539753）以降の PR がすべて exact hit し、`platform-ci (ubuntu-latest)` は約 590〜700 秒から約 360〜430 秒になった
- `rust-ci / cargo deny check`（約 100〜130 秒）の大半（84 秒）は cargo-deny のソースビルド。[#165](https://github.com/Fandhe-AI/actions/pull/165) で reusable がバイナリを cache するようにし、検証用 PR（#1763）で約 93 秒 → 10 秒になった
