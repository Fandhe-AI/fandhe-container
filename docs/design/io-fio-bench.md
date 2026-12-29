# fio 4K ランダム write ベンチスクリプト

`scripts/fio-randwrite-4k.sh`（DB 書き込み相当の 4K ランダム write ワークロードを fio 経由で計測し、IOPS・レイテンシを機械可読形式で出力するスクリプト）の前提条件・使い方・パラメータ・出力スキーマ・終了コードを記録する。

- 対象ビヘイビア: IO-8（fio 4K ランダム write ベンチ実施・目標値設定。DB 書き込み相当のワークロードを I/O 共有プロトコル経由で実行し、Docker ベースライン比で IOPS を計測する）
- 関連タスク: TASK-25.1（#112。本スクリプトの実装）・TASK-25.2（#113。Docker ベースライン比の計測手順・比率算出・目標値案。人間共同。実測は人間実施待ち）・TASK-25.h1（#114。目標値の妥当性判断。人間担当）
- 対象マイルストーン: MS-1 Phase 2
- ステータス: 本ドキュメントは TASK-25.1 で確定したスクリプトの契約（前提条件・パラメータ・出力スキーマ・終了コード）に加え、TASK-25.2 が Docker ベースラインの計測 runbook・比率算出手段（`scripts/fio-baseline-ratio.sh`）・実測レポートの枠・目標値案を追記した。**実測値（IOPS・レイテンシ・倍率）はまだ記入されていない**（下記「実測レポート」参照。fandhe 経路が未公開かつ実機実測は人間担当のため）

## 現状の制約（実装済みを装わない。REPAIR-3）

fandhe-container の I/O 共有プロトコル経由の共有マウントはまだ公開されていない（クライアント側 UDS・ディスクへの書き込み・共有ファイルシステムとしてのマウントは TASK-13.2.2 以降）。そのため本スクリプトは書き込み先を `--target-dir` で受け取る汎用の形にし、`--label` で計測対象（Docker の bind mount / named volume のパスか、将来公開される fandhe 経路か）を出力に記録する契約とする。**fandhe 経路の実測は、共有マウントを公開する後続 TASK を待つ（IO-8）。** 本 PR（TASK-25.1）ではスクリプト本体と自己テストのみを実装し、Docker ベースライン比の実測・目標値の判断は行わない（TASK-25.2・TASK-25.h1）。

## 前提条件

- **run モード**（実際に fio を実行する）: fio 3.x 以上（`lat_ns`/`clat_ns` 等の `*_ns` キーを出力する版）・GNU coreutils の `timeout`・`jq`。**Linux ホストのみ対象**（GNU `timeout` が無い macOS 標準環境・Windows は対象外。VM ゲスト経由の経路は後続 TASK で扱う）
- **`--from-json` モード**（既存の fio JSON 出力を変換するだけ）: `jq`（fio・`timeout` は不要）。bash と jq だけで動くため、fio 未導入の CI・ローカル環境でも自己テストが完結する
- **全モード共通**: `grep`・`dirname`・`basename`・`wc`・`tr`・`mktemp`・`find`・`ln`・`head`・`sleep`・`id`（欠如時は終了コード 3。欠如したまま進むと別の終了コードへ誤分類されるため事前に検出する）
- **root 権限・`/dev/kvm` は不要**（親 #111 の受入基準）

### 移植性の前提

- `--from-json` モードは GNU（Linux）と BSD（macOS）の両方のユーザーランドで動く前提で書く。外部コマンドのオプションは POSIX にあるもの、または GNU と BSD（FreeBSD・macOS の man page の記述）の両方にあるものに限る。run モードは GNU coreutils の `timeout` を要するため Linux ホストのみ対象
- bash は macOS 標準の 3.2 でも動く書き方にする（連想配列・`mapfile`・`${var,,}` 等の bash 4 以降の機能を使わない。空配列の `"${arr[@]}"` は bash 4.4 未満で `set -u` に引っかかるため `${arr[@]+"${arr[@]}"}` で展開する）
- jq は 1.6 以降（`IN` を使うため）。正規表現系（`test`・`capture`）を使うため、正規表現ライブラリ（Oniguruma）付きでビルドされた jq が必要。数値の文字列表現は版で異なる（1.6 は `1000.0` を `1000`、1.7 以降はリテラルのまま）ため、比較は JSON の値として行う
- 自己テスト（`make fio-bench-selftest`）を CI で実行するのは ubuntu（GNU）のみで、macOS（BSD）での実行は CI 外（手動確認の対象。現時点で未実施）。自己テスト自体は `timeout`・`find -mindepth`/`-maxdepth` 等を使い、Linux（GNU coreutils）前提
- 使用する外部コマンドとオプションの一覧（POSIX・GNU・BSD の有無）は PR #1129 のレビュー返信に記録した。POSIX に無く GNU・BSD の両方にあるもの: `head -c`・`mktemp -d <template>`・`ln -n`・`/dev/fd/N`。GNU のみ: `timeout`（run モード専用）

## 使い方

### run モード（Docker ベースラインの計測例）

```bash
# Docker の bind mount パスを直接 --target-dir に渡す（例: docker run -v /path/to/bind:/data ...）
bash scripts/fio-randwrite-4k.sh --target-dir /path/to/docker/bind-mount --label docker_bind_mount

# Docker の named volume の実体パス（docker volume inspect の Mountpoint）も同様に渡せる
bash scripts/fio-randwrite-4k.sh --target-dir "$(docker volume inspect my-volume --format '{{.Mountpoint}}')" --label docker_named_volume

# Makefile 経由（TARGET_DIR・LABEL は必須。RUNTIME 省略時は 30 秒）
make fio-bench TARGET_DIR=/path/to/docker/bind-mount LABEL=docker_bind_mount RUNTIME=30
```

fandhe 経路（共有マウント）の計測は、共有マウントが公開されてから同じスクリプトで `--target-dir` にそのマウントポイントを渡す（上記「現状の制約」を参照）。

上記の例はホストの fio がバインドマウントの実体パス（またはボリュームの実体パス）を直接測っており、Docker の I/O 経路を通さない。**Docker ベースラインとして測るときは、下記「Docker ベースラインの計測手順」のとおりコンテナの中で fio を実行する**（PoC linux-real-machine の方法論と同じ）。

### `--from-json` モード（既存の fio 出力を変換するだけ）

```bash
fio --name=fandhe-fio-randwrite-4k --directory=/path/to/target \
    --filename=fandhe-fio-randwrite-4k.dat --rw=randwrite --bs=4k --ioengine=psync \
    --direct=1 --size=256m --runtime=30 --iodepth=1 --numjobs=1 \
    --end_fsync=1 --group_reporting=1 --output-format=json --output=/tmp/fio-out.json
bash scripts/fio-randwrite-4k.sh --from-json /tmp/fio-out.json --label docker_bind_mount
```

`--from-json` は run モードと同じ条件で実行された fio JSON だけを受け付ける（IO-8: `fio_randwrite_4k_*` の名前で出す結果は 4K ランダム write の条件で計測されたものに限る）。照合内容は次のとおりで、1 つでも満たさなければ終了コード 2 で拒否する。

- `jobs` はちょうど 1 件（`--group_reporting=1` を付け、ジョブセクションは 1 つ）、`jobname` は `fandhe-fio-randwrite-4k`、`error` は 0
- `global options` と `jobs[0]["job options"]` を合わせた（job 側を優先した）fio オプションは、run モードが渡すもの（`name`・`directory`・`filename`・`rw`・`bs`・`ioengine`・`direct`・`size`・`runtime`・`iodepth`・`numjobs`・`end_fsync`・`group_reporting`）に限る。これ以外のオプション（`time_based`・`rate_iops`・`fsync`・`percentile_list` 等）が 1 つでもあれば拒否する（`time_based` は下記「総書き込み量と runtime」のとおり総書き込み量の上限を無効にするため）。`job options` が無い JSON も拒否する
- 上記 13 項目はすべて必須で、1 つでも欠ければ拒否する（値があるときだけ照合する項目は置かない）。`global options` は fio が空のとき出力しないため省略可だが、存在する場合はオブジェクトでなければ拒否する
- 固定値: `name=fandhe-fio-randwrite-4k`・`rw=randwrite`・`bs=4k`（`4k`/`4K`/`4096`）・`ioengine=psync`・`filename=fandhe-fio-randwrite-4k.dat`・`end_fsync=1`・`group_reporting` は値つき `--group_reporting=1`（`job options` に `"1"` が出る。値なしの `--group_reporting` は実 fio 3.36 が `job options` に出さないため拒否する）
- `directory`: 空でない絶対パス（`/` で始まる）で、コロン（`:`。fio がディレクトリ・ファイル名リストの区切り文字として解釈する）を含まないこと（run モードの `--target-dir` と同じ制約。Windows 版 fio のドライブレター形式は受け付けない）。run モードではさらに、本スクリプトが作った専用サブディレクトリ（下記「書き込み先の安全性」）と完全一致することを要求する。`--from-json` では元の実行先を知り得ないため形式のみを照合し、値は出力の `params` に含めない
- 本スクリプトの同名オプション（既定値を含む）との一致: `direct`・`iodepth`・`numjobs`（文字列として一致）、`size`（`k`/`m`/`g` の大文字小文字・単位なしのバイト数を正規化して一致）、`runtime`（秒。末尾 `s` は可）。元の fio 実行が既定値と異なる条件なら、変換時に同じ値を `--size`・`--runtime`・`--iodepth`・`--numjobs`・`--direct` へ渡す

fio の JSON 上のオプション表現（`job options`/`global options` は正規オプション名→入力文字列の組）は、実 fio 3.36 の出力で確認した（#1825 のコメントの実測）。値なしフラグは `job options` に出ない。`global options` は空のとき `null` になる。空文字列で記録する版の fio は一次情報が無いため受け付けない。run モードの `make fio-bench` の実 fio での確認は #1825 の受け入れ条件 3 で行う（未実施）。

### オプション

`--target-dir` は run モード専用で、`--from-json` と併用すると終了コード 2 で拒否する（黙って無視すると、呼び出し元が実測したと誤認するため）。`--direct`・`--size`・`--runtime`・`--iodepth`・`--numjobs` は、run モードでは fio へ渡す条件、`--from-json` モードでは fio JSON に記録された条件と照合する期待値になる。

| オプション | 既定値 | 説明 |
| ---- | ---- | ---- |
| `--target-dir <dir>` | （run モード必須） | fio の書き込み先ディレクトリ。symlink 拒否・書き込み可能なディレクトリであることを検証してから、`cd` と `pwd -P` で symlink を解決した実体のパスへ正規化する（以後は正規化後のパスだけを使う）。正規化後のパスに `:` を含む場合も拒否する（fio が `--directory`/`--filename` の `:` をディレクトリ・ファイル名リストの区切り文字として解釈するため）。ルートからの全パス要素が下記「ディレクトリの権限確認」を満たさなければ拒否する。データファイルは下記「書き込み先の安全性」のとおり、このディレクトリ内に実行ごとに作る専用サブディレクトリへ書く |
| `--from-json <path>` | （from-json モード必須） | 既存の fio `--output-format=json` 出力へのパス。symlink・通常ファイル以外を拒否し、サイズ上限（4 MiB）あり。下記「変換対象 JSON の読み取り」のとおり 1 回だけ読んだコピーを判定・変換に使う |
| `--label <label>` | 必須 | `^[a-z0-9_-]{1,64}$`。出力 JSON にそのまま記録し、計測対象（Docker ベースラインか fandhe 経路か等）を表す |
| `--output <path>` | （出力しない） | 指定時、結果 JSON をこのパスにも書く。symlink 拒否・既存ファイルへの上書きは拒否する。親ディレクトリの存在・書き込み可否も事前検証する（未検証のまま書き込みに失敗すると、呼び出し元が終了コード 1「fio 実行失敗」と誤認するため）。親ディレクトリが下記「ディレクトリの権限確認」を満たさなければ拒否する。書き込みは下記「`--output` の排他作成」の手順で行い、検証後に何かを置かれた場合も既存のエントリやリンク先を開かない |
| `--direct 0\|1` | `1` | fio `--direct`。tmpfs・FUSE 系の共有 FS では O_DIRECT が失敗しうるため変更できる |
| `--size <NkNmNg>` | `256m` | fio `--size`（ジョブごとの値）。`^[1-9][0-9]{0,5}[kmg]$`（先頭ゼロ不可。単位は必須で、単位なしのバイト数は受け付けない）。バイト数へ変換した値が 4 KiB（`--bs`）以上かつ 4 KiB の倍数であること（例: `4k`・`8k`・`256m` は可、`1k`・`6k` は不可。`m`・`g` は常に満たす）。満たさなければ終了コード 2（総量の上限判定より先に行う）。4 KiB 未満では 1 ブロックも書けず、端数があると「4K ブロックを重複なく 1 巡する」計測の前提が崩れるため。`--from-json` では fio JSON の `size` をバイト数へ正規化してこの値と一致することを要求するため、同じ条件が及ぶ。DoS 防止の上限は総量で課し、`--size` × `--numjobs` が 10 GiB 以下（例: `10g`×1・`5g`×2 は可、`5g`×3 は不可）。`--time_based` を使わないため、これが fio の総書き込み量の上限になる（下記「総書き込み量と runtime」）。全ジョブが同じ `--filename` を共有するためディスク上のファイルは 1 つ（`--size`）になる |
| `--runtime <1-600>` | `30` | fio `--runtime`（秒）。実行時間の上限として働き、`--size` 分を書き終えればそれより早く終わる（`--time_based` は使わない）。`^[1-9][0-9]{0,3}$`（先頭ゼロ不可） |
| `--iodepth <1-64>` | `1` | fio `--iodepth`（`ioengine=psync` では実質 1。記録用）。`^[1-9][0-9]{0,2}$`（先頭ゼロ不可） |
| `--numjobs <1-16>` | `1` | fio `--numjobs`。`^[1-9][0-9]{0,2}$`（先頭ゼロ不可） |

先頭ゼロを拒否する理由: 先頭ゼロを許すとシェル側の算術評価が 8 進数として解釈してしまい（例: `08` は無効な 8 進数リテラルとしてエラーになる）、入力エラーであるべきケースが「fio 実行失敗」等の別の終了コードに化ける、または無効な JSON 数値として渡ってしまうため。

`--rw`（`randwrite` 固定）・`--bs`（`4k` 固定）・`--ioengine`（`psync` 固定。libaio は Linux 専用のため移植性を優先）・`--end_fsync`（`1` 固定。write-back とフラッシュの意味論〔IO-2〕を含めて測るため）・`--group_reporting=1`（有効固定）は変更できない。有効値はすべて出力 JSON の `params` に記録する。run モードの fio 出力にも `--from-json` と同じ実行条件の照合をかけるため、`params` はどちらのモードでも fio JSON に記録された実行条件と一致する。

### 書き込み先の安全性（symlink 経由のボリューム外書き込み対策）

fio はデータファイルを `O_CREAT`（`O_EXCL` なし）で開き symlink をたどるため、`--target-dir` 直下の固定パスへ書かせると、事前に同名の symlink を置かれた場合にリンク先（ボリューム外の任意ファイル）を `--size` 分上書きしてしまう（security.md のパストラバーサル・symlink 対策）。そこで run モードは実行ごとに `mktemp -d` で `--target-dir` 内へ一意な名前の専用サブディレクトリ（`fandhe-fio-randwrite-4k.XXXXXXXXXX`・0700）を新規作成し、fio にはその中の固定ファイル名 `fandhe-fio-randwrite-4k.dat` だけを渡す。後始末はそのサブディレクトリを `rm -rf` で消すだけで、symlink をたどらない。

「symlink・既存ファイルなら拒否する」事前検査を採らないのは、検査から fio の open までの競合（TOCTOU）を原理的に塞げないため。`--target-dir` 直下に置かれた同名 symlink はそのまま残り、リンク先も変更されない（自己テストで照合する）。

### `--output` の排他作成

保証範囲: `--output` のパスが（検証後に置かれたものも含め）何らかの形で存在すれば、通常ファイル・ディレクトリ・FIFO・デバイス・それらを指す symlink・dangling symlink のいずれでも、書き込まずに終了コード 2 で止め、既存のエントリやリンク先を開かない・変更しない。事前検査（symlink・既存パスの拒否）は早期に分かりやすいエラーを返すためのもので、安全性は次の書き込み手順が担う。

1. 出力先と同じディレクトリに `mktemp` で新しい通常ファイル（`.fandhe-fio-output.XXXXXXXXXX`・0600。`O_CREAT|O_EXCL` で作られ既存の symlink をたどらない）を作り、結果を書く
2. `ln -n` で `--output` のパスへハードリンクを張る。link(2) は宛先が既に存在すれば（symlink を含む）失敗し、宛先の symlink をたどらない。`-n` は宛先がディレクトリを指す symlink のときにその中へ作らないためのもので、GNU・BSD（macOS）共通のオプションを使う（GNU 専用の `mv -T`/`ln -T` には依存しない。`--from-json` モードは macOS でも動く前提のため）
3. 検証後に実ディレクトリを置かれると `ln` はその中へリンクを作るため、`--output` のパスが一時ファイルと同一 inode の通常ファイル（symlink でない）であることを確かめ、違えば終了コード 2（この場合、置かれたディレクトリの中に一時ファイル名のハードリンクが残るが、既存のエントリは変更しない）
4. 一時ファイル名を消す（成否に関わらず EXIT 時の後始末でも消す）

一時ファイルをパス名で開き直して書くため、親ディレクトリが下記「ディレクトリの権限確認」を満たさない場合は拒否する（他ユーザーが一時ファイルを symlink へ差し替えられないようにするため）。親ディレクトリは `cd --` と `pwd -P` で解決した実体のパスに固定し、以後の一時ファイル作成・リンク作成はその解決済みパスで行う（`-` で始まる相対パスもオプションとして解釈されない）。制約として、ハードリンク非対応のファイルシステム（FAT 系等）では手順 2 が失敗して終了コード 2 になる。出力ファイルの権限は 0600 になる。

### ディレクトリの権限確認

本スクリプトがエントリを作るディレクトリ（`--target-dir`・`--output` の親ディレクトリ・一時ディレクトリ〔`TMPDIR` 配下〕・専用サブディレクトリ）は、`cd` と `pwd -P` で symlink を解決した実体のパスについて、ルート（`/`）から最終ディレクトリまでの全パス要素が次をすべて満たさなければ終了コード 2 で拒否する（OpenSSH の StrictModes と同じ考え方）。

- symlink でないディレクトリである
- 所有者が実行ユーザーまたは root
- group・other に書き込み権限が無い。ただし sticky bit 付き（`/tmp` 等の 1777）は許す

保証範囲と根拠: ディレクトリのエントリを rename・削除・作成できるのは、そのディレクトリへの書き込み権限を持つ者に限られ、sticky bit 付きならさらにエントリの所有者・ディレクトリの所有者・root に限られる。上の条件を満たす要素の直下のエントリは実行ユーザーと root 以外には差し替えられないため、全要素が条件を満たせば、検証から書き込みまでの間に祖先ディレクトリを symlink 等へ差し替えられることは原理的に起きない。以後の処理は解決済みのパスだけを使い、利用者が渡したパス（途中に symlink を含みうる）を解決し直さない。sticky bit 付きディレクトリの直下に `mktemp` で作った 0700 のディレクトリは実行ユーザーの所有になるため、以降も同じ理由で安全になる。sticky bit 付きのディレクトリは所有者が root の場合に加え、所有者が実行ユーザーの場合も許す（sticky bit により他ユーザーは自分のエントリしか rename・削除できず、ディレクトリの所有者は実行ユーザー自身のため）。

制約: グループ書き込み可（775 等。umask 002 で作ったディレクトリ）は、同じグループのメンバーが差し替えられるため、祖先を含めて拒否する。他の一般ユーザーが所有するディレクトリ（共有ディレクトリ等）も拒否する。root は対象外（root はすべてを差し替えられるため信頼する）。`--from-json` の入力ファイルは読み取りのみで書き込まないため、この検証の対象外（下記「変換対象 JSON の読み取り」の手順で 1 回だけ読む）。

判定には POSIX の `find` の primary だけを使う（`-maxdepth` は POSIX に無いため、始点だけを評価するために `-prune` を使う。所有者は `-user <数値 UID>`・`-user 0`）。判定は要素ごとに fail-closed で、`find` が条件を満たすと判定して終了コード 0 かつ出力がその判定結果と完全一致したときだけ通す。`find` の失敗・エラー出力・空出力はすべて拒否になる（空出力を合格とみなす判定は `find` の失敗時に素通りするため採らない）。

### 総書き込み量と runtime

fio に `--time_based` を渡さない。`--time_based` があると fio はファイルを書き終えても runtime いっぱいまで同じワークロードを繰り返すため、書き込み量が `--size` × `--numjobs` の上限を超えて runtime に比例して増える（DoS 防止の上限が効かない）。fio の `runtime` は「設定した I/O を終えるか、この時間に達するかの早い方で終わる」上限であり、`--time_based` なしでは各ジョブが `--size` 分（4K ブロックを重複なく 1 巡。fio の既定の random map）を書いた時点か `--runtime` に達した時点で止まる。したがって総書き込み量は `--size` × `--numjobs` 以下、実行時間は `--runtime`（＋起動・終了の余裕。`timeout` で保護）以下になる。

`--io_size` で総量を制限する案（`--time_based` と併用）は、両者を併用したときに上限が効くことを fio の文書から確認できなかったため採らない。`runtime`・`time_based`・`io_size` の挙動は fio 本体（axboe/fio master）の `HOWTO.rst` の各オプションの記述で確認した（実 fio での確認は未実施）。

計測への影響（IO-8）: IOPS は「`--size` のファイルを 4K ランダム write で 1 巡する区間」（または `--runtime` までの区間）の平均になる。`--time_based` で同じファイルを何巡もする計測と比べ、2 巡目以降の上書き（ファイルシステム・ストレージのキャッシュや割り当て済み領域の影響を受ける）の区間が含まれない。1 巡目は割り当て済みでない領域への書き込みを含むため、定常状態の IOPS を測るには `--size` を十分大きく（例: 数 GiB）し、`--runtime` を打ち切りとして使う。Docker ベースラインと fandhe 経路は同じ `--size`・`--runtime` で比べる（TASK-25.2 の計測条件として記録する）。

### 変換対象 JSON の読み取り

`--from-json` の入力と run モードの fio 出力は、検証と使用の間にパスを差し替えられても判定済みの内容と変換する内容がずれないよう、次の手順で 1 回だけ読む（TOCTOU 対策・DoS 防止）。

1. 本スクリプト専用の一時ディレクトリ（`mktemp -d`・0700）に `mktemp` でコピー先（0600）を作る
2. 元のパスを 1 回だけ open し、その fd が通常ファイルであることを確かめてから `head -c`（上限 +1 バイト）でコピーする。FIFO・デバイス等へ差し替えられた場合は終了コード 2。open が FIFO で止まる場合に備え、10 秒で打ち切る（`timeout` は macOS 標準環境に無いため `sleep` と `kill` の見張りで実装）
3. コピーのサイズを数値であることを確かめてから上限（4 MiB）と比較し、超えたら終了コード 2（`wc` の出力が非数値のときに比較が偽になって素通りするのを防ぐ）
4. 以後のサイズ判定・`jq` による変換はこのコピーだけを入力にする

検証後に元のパスを通常ファイルへの symlink に差し替えられた場合はリンク先を読む（読み取りのみで書き込みはしない。内容は untrusted として変換時にすべて検証する）。事前検査（symlink・存在・通常ファイルの確認）は分かりやすいエラーを早く返すためのもの。

### 後始末と終了コード

一時ディレクトリ・専用サブディレクトリ・`--output` 用の一時ファイルは EXIT 時に必ず消す。削除できたかどうかは `rm` の終了コードに加え、削除後にパスが残っていないこと（存在しない・symlink でもない）で判定する。削除失敗の扱いは対象の大きさで分ける。

| 対象 | 大きさ | 削除できなかったとき |
| ---- | ---- | ---- |
| run モードの専用サブディレクトリ（計測データ） | 最大 `--size`（既定 256 MiB・上限 10 GiB） | `error: cleanup-failed: could not remove benchmark data ...` と残ったパスを stderr に出し、本来の終了コードより優先して終了コード 4 で終わる（本来の終了コードが非ゼロなら、それも stderr に出す）。大容量のデータが黙って残るのを防ぐ |
| 一時ディレクトリ（JSON のスナップショット・fio の JSON 出力） | 各 4 MiB 以下 | `warning: cleanup-failed: ...` と残ったパスを stderr に出し、本来の終了コードを保つ |
| `--output` 用の一時ファイル名（結果 JSON と同じ inode の別名） | 結果 JSON と同じ | 同上。成功時の削除に失敗しても結果は `--output` に書けているため、後始末でもう一度消し、それでも残れば警告にする |

`set -e` 下の EXIT trap で失敗したコマンドがあると終了コードがその失敗の値に変わるため、後始末の入口で本来の終了コードを保存し、最後に明示的に終わる。

### 一時ディレクトリの作成

一時ディレクトリは「解決 → 検証 → 作成 → 返り値をそのまま使う」の順で作る。`TMPDIR`（未設定なら `/tmp`）を `cd` と `pwd -P` で実体のパスへ解決し、その全パス要素を上記「ディレクトリの権限確認」で検証してから、解決済みの実体パスを基点に `mktemp -d`（`fandhe-fio-bench.XXXXXXXXXX`・0700）する。`mktemp` が返したパスはそのまま使い、以後は解決し直さない（作成後に解決し直すと、その間に差し替えられたパスを採用してしまうため）。run モードの専用サブディレクトリも、検証済みの `--target-dir` の実体パスを基点に `mktemp -d` し、返り値をそのまま使う。`--output` 用の一時ファイルも、検証済みの親ディレクトリの実体パスを基点に `mktemp` する。

## 出力スキーマ

`schema_version: 1`・`metrics.<name>.{value, unit}` は `scripts/check-bench-regression.sh` の results.json スキーマと互換で、そのまま回帰比較にかけられる（TASK-88・TASK-113 で再利用するかどうかはそれぞれの TASK の判断事項であり、本 PR では組み込まない）。

```json
{
  "schema_version": 1,
  "benchmark": "fio_randwrite_4k",
  "label": "docker_bind_mount",
  "fio_version": "fio-3.35",
  "target_kind": "run",
  "params": {
    "rw": "randwrite", "bs": "4k", "ioengine": "psync", "direct": 1,
    "size": "256m", "runtime": 30, "iodepth": 1, "numjobs": 1,
    "end_fsync": 1, "group_reporting": true, "filename": "fandhe-fio-randwrite-4k.dat"
  },
  "metrics": {
    "fio_randwrite_4k_iops": { "value": 1000.0, "unit": "ops/s" },
    "fio_randwrite_4k_lat_mean_us": { "value": 500, "unit": "us" },
    "fio_randwrite_4k_clat_p50_us": { "value": 400, "unit": "us" },
    "fio_randwrite_4k_clat_p95_us": { "value": 900, "unit": "us" },
    "fio_randwrite_4k_clat_p99_us": { "value": 1300, "unit": "us" }
  }
}
```

- `target_kind` は実行経路を表す（`run`: fio を実際に実行した、`from_json`: 既存出力の変換のみで実測を伴わない）。Docker ベースラインか fandhe 経路かの区別は `--label` で表現する契約
- `target_kind: from_json` は「このスクリプト自身は fio を実行していない」という意味に過ぎない。変換元の fio をどの経路（Docker コンテナ内・ホスト直接等）でどう実行したかは、本スクリプトの出力には残らないため、下記「Docker ベースラインの計測手順」の runbook 側に記録する
- `params` は run・`--from-json` のどちらのモードでも、fio JSON に記録された実行条件と照合済みの値である（照合内容は上記「`--from-json` モード」節。不一致なら出力せず終了コード 2）
- IOPS・レイテンシが 0 以下・欠落・非有限のときは出力せず、終了コード 2 で止める（fail-closed）
- fio 2.x 系の `lat`/`clat`（usec 単位・キー名も異なる）は非対応。`"fio version"` の major が 3 未満、または `lat_ns`/`clat_ns` キーが無い場合は終了コード 2 で拒否する
- 人が読む進捗・サマリーは stderr に出し、stdout は JSON のみ。`--output` を指定した場合はファイルを先に書き、その書き込みに失敗したときは stdout に何も出さず終了コード 2 で止める（呼び出し元は終了コード 0 のときだけ stdout を結果として読む）

## 終了コード

| コード | 意味 |
| ---- | ---- |
| 0 | 成功 |
| 1 | fio の実行失敗（exit 0 でも出力 JSON を書かなかった場合を含む）またはタイムアウト（`timeout` が保護する。SIGTERM で止まらない場合は 10 秒後に SIGKILL する。REPAIR-5） |
| 2 | 入力エラー（引数の検証失敗、fio JSON のスキーマ不正・実行条件の不一致、値が 0 以下、ファイルサイズ・総書き込み量の上限超過、symlink 等） |
| 3 | 前提ツールが無い（run モードでの fio・timeout。全モード共通で jq・grep・dirname・basename・wc・tr・mktemp・find・ln・head・sleep・id） |
| 4 | 計測データ（run モードの専用サブディレクトリ）を後始末で削除できなかった。残ったパスを stderr に出す。本来の終了コードより優先する（上記「後始末と終了コード」） |

## 自己テスト（`scripts/fio-randwrite-4k-selftest.sh`）

`--from-json` モードと `scripts/testdata/fio-bench/` の固定 fixture、および最小の fio スタブ（受け取ったオプションを fio と同じ形で `job options` に記録した固定 JSON を書き出す）を使い、実 fio なしで終了コード・出力値・`check-bench-regression.sh` との round-trip 互換性、実行条件の照合（負例 fixture は照合を通る `job options` を持たせたうえで 1 点だけ壊し、拒否理由をメッセージで照合する。必須 13 項目は 1 つずつ欠落させた JSON を selftest 内で生成して照合する）、総書き込み量の上限の境界、および symlink・競合に対する書き込み先の安全性（上記「書き込み先の安全性」・「`--output` の排他作成」。検証後に通常ファイル・FIFO・ディレクトリを指す symlink や実ディレクトリを置く競合をスタブで再現する）を機械照合する（REPAIR-12）。`make fio-bench-selftest` から実行し、CI の `bench-regression` ジョブにも組み込む。run モードの実 fio を使った実行確認は「実機での確認」節を参照。

間欠失敗の調査（Issue #2002・IO-8・REPAIR-12）: 入力サイズ判定が `could not determine the size` で落ちた原因は、見張りの停止に送った SIGTERM を fork 直後の子が親の EXIT trap として受け、一時ディレクトリ（スナップショット）を消す競合だった。#2083 で SIGKILL に変え、回帰ケース `from-json-snapshot-watchdog-race` を置いた。サイズ判定の失敗メッセージには `wc -c` の終了コード・出力と、スナップショット・一時ディレクトリの有無を含める。自己テストの一時ディレクトリは `TMPDIR` を作業ルート内へ向けて閉じ、末尾で残りが無いことを照合する。

`scripts/fio-baseline-ratio.sh`（IOPS・レイテンシの倍率算出。TASK-25.2）の自己テストは `scripts/fio-baseline-ratio-selftest.sh`・`scripts/testdata/fio-baseline/` に分離しており、`make fio-baseline-ratio-selftest` から実行する（同じく実 fio 不要。CI の `bench-regression` ジョブに組み込み済み）。

## Docker ベースラインの計測手順（TASK-25.2・IO-8・人間実施）

Docker ベースラインは **fio をコンテナの中で実行して**計測する（PoC linux-real-machine の方法論と同じ）。ホストの fio でバインドマウントの実体パス（またはボリュームの実体パス）を直接測ると、Docker の overlay/bind・named volume の I/O 経路を通らず、Docker 経路の計測にならない（上記「run モード」節の注記）。

### コマンド例

```bash
# 1) bind mount（<host-dir> はホスト側の空ディレクトリ、<out-dir> は結果 JSON の出力先）
timeout -k 10 90 docker run --rm --name fandhe-fio-bench --user "$(id -u):$(id -g)" \
  -v <host-dir>:/data -v <out-dir>:/out \
  <fio 入りイメージ> \
  fio --name=fandhe-fio-randwrite-4k --directory=/data \
      --filename=fandhe-fio-randwrite-4k.dat --rw=randwrite --bs=4k --ioengine=psync \
      --direct=1 --size=256m --runtime=30 --iodepth=1 --numjobs=1 \
      --end_fsync=1 --group_reporting=1 --output-format=json --output=/out/fio-bind.json

# 2) named volume（<volume> は事前に作成した docker volume 名。実体パスは root しか
#    読み書きできないため、コンテナ内 fio 経由でしか --user 実行できない。下記「注意点」参照）
timeout -k 10 90 docker run --rm --name fandhe-fio-bench --user "$(id -u):$(id -g)" \
  -v <volume>:/data -v <out-dir>:/out \
  <fio 入りイメージ> \
  fio --name=fandhe-fio-randwrite-4k --directory=/data \
      --filename=fandhe-fio-randwrite-4k.dat --rw=randwrite --bs=4k --ioengine=psync \
      --direct=1 --size=256m --runtime=30 --iodepth=1 --numjobs=1 \
      --end_fsync=1 --group_reporting=1 --output-format=json --output=/out/fio-volume.json

# 3) fio JSON を results.json 形式へ変換する。計測ごとに出力ファイルを分けてあるため、
#    それぞれを対応する label で変換する（同じ fio.json に上書きすると bind mount の結果が
#    named volume の結果で消え、label と実測値が食い違う）。
#    --output で変換結果をファイルへ保存する（指定しないと stdout に出すだけで、
#    手順 4 の比較用ファイルが手元に残らない）
bash scripts/fio-randwrite-4k.sh --from-json <out-dir>/fio-bind.json --label docker_bind_mount \
    --output <docker-bind-results.json>
bash scripts/fio-randwrite-4k.sh --from-json <out-dir>/fio-volume.json --label docker_named_volume \
    --output <docker-volume-results.json>

# 4) 倍率の算出（BASELINE=Docker、CANDIDATE=fandhe 経路。共有マウント公開後）
make fio-baseline-ratio BASELINE=<docker-bind-results.json または docker-volume-results.json> CANDIDATE=<fandhe-results.json>
```

fio コマンドに渡す job options は「`--from-json` モード」節の許可リスト 13 項目に限る（`--output-format`・`--output` は fio のコマンドラインオプションであり job options には含まれない）。それ以外を付けると `fio-randwrite-4k.sh --from-json` が終了コード 2 で拒否する。

fio 入りイメージは特定のサードパーティイメージへ固定せず、実施者が選ぶ（fio 3.x 以上で `*_ns` キーと `job options` を出力するものに限る。ライセンスは `.claude/rules/licensing.md`「非 Cargo 資産」に従い実施者が確認する）。

REPAIR-5（相手の応答を待つ処理にはタイムアウトを設ける）に合わせ、上記の例は `docker run` を `timeout -k 10 <runtime+60>`（`--runtime=30` なので 90 秒）で包み、コンテナに `--name` を付けている。`timeout` が発火するとクライアントプロセスだけが止まりコンテナが残り得るため、失敗・タイムアウト後は `docker rm -f fandhe-fio-bench` で片付ける（コンテナ名が無い場合は `docker ps` で残存を確認する）。`--runtime` を変えたときは `timeout` の秒数も `runtime+60` に合わせる。

記録する項目: 計測環境（OS・カーネル・ファイルシステム・デバイス種別。ホスト名は書かない。spec-reference.md）、fio の版、試行回数（5 試行の中央値を推奨）。

### 注意点

- コンテナの root で書き込むと、bind mount 側にホストから見て root 所有のファイルが残る（PoC linux-real-machine で実際に後片付けが必要になった）。`--user "$(id -u):$(id -g)"` を指定するか、コンテナ内で明示的に後片付けする
- named volume の実体（`/var/lib/docker/volumes/...`）はホスト側では root しか読み書きできない。`--user` で書けるようにするには、volume 内の所有権を事前に調整するか、root で実行してから `docker volume rm` で作り直す
- 実 fio の JSON を初めて照合するのがこの計測になる（`--from-json` の実行条件照合は fio 本体のソースコードから導いたもので、実 fio 出力での確認は本 runbook が最初）。`unexpected fio options` や `jobs[0]["job options"] is missing` 等で拒否されたら回避せず、fio の版と出力 JSON を添えて #114（TASK-25.h1）に報告する
- tmpfs・FUSE 環境で `--direct=1` が失敗する場合は `--direct=0` の行を別に取る。`fio-baseline-ratio.sh` は params が完全一致した組み合わせしか比較しないため、`direct` の値ごとに baseline/candidate を揃えて比較する

## 実測レポート（IO-8）

**未計測。** fandhe 経路は I/O 共有プロトコル経由の共有マウントが未公開（上記「現状の制約」）、Docker ベースラインは実機実測が人間担当（`.claude/rules/ci.md`「実機前提テスト」）のため、Claude Code の実装（本 TASK-25.2）では数値を計測していない（REPAIR-3: 実装済みを装わない）。以下は上記「Docker ベースラインの計測手順」を実施した後に埋める表の枠と、算出手段（`make fio-baseline-ratio` / `scripts/fio-baseline-ratio.sh`）である。

| label | target_kind | IOPS | lat_mean (us) | p50 (us) | p95 (us) | p99 (us) |
| ---- | ---- | ---- | ---- | ---- | ---- | ---- |
| `docker_bind_mount` | from_json | 未計測 | 未計測 | 未計測 | 未計測 | 未計測 |
| `docker_named_volume` | from_json | 未計測 | 未計測 | 未計測 | 未計測 | 未計測 |
| `fandhe_shared_mount` | run | 未計測（共有マウント公開待ち） | 未計測 | 未計測 | 未計測 | 未計測 |

Docker 2 行の `target_kind` は、コンテナ内で実行した fio の出力を `fio-randwrite-4k.sh --from-json` で変換するため `from_json` になる（コンテナ内で fio を実行した経路は `target_kind` ではなく `--label`（`docker_bind_mount`・`docker_named_volume`）と上記「Docker ベースラインの計測手順」で示す）。`fandhe_shared_mount` 行は、共有マウント上で `fio-randwrite-4k.sh` を run モードで直接実行する想定のため `run` のままとする。

IOPS 倍率（candidate ÷ baseline。`make fio-baseline-ratio` の `ratios.iops.value`）: **未計測（fandhe 経路の公開と実機実測を待つ）**。

### CI の仮想機での参考計測（#5056）

`.github/workflows/bench-fio-docker.yml`（`workflow_dispatch` のみ）が `scripts/bench/fio_bind_compare.sh` で、ubuntu の GitHub ホステッド runner 上の `docker_bind_mount` と `fandhe_bind_mount`（rootless の CLI で起動したコンテナのカーネルの bind mount）を `direct=1`・`direct=0` で 2 巡測り（1 巡目は Docker、2 巡目は fandhe が先）、巡ごとと平均の IOPS・Docker 比を Step Summary に、fio の生の JSON も含めて artifact に出す。両側とも runner の同じ fio のバイナリを rootfs に入れて使う。fandhe 側は I/O 共有プロトコル（IO-1）を通らないため、上の表の `fandhe_shared_mount` 行は埋めない。仮想機での値は参考値で、合否・目標値の判定には使わない。

`direct=0` の `size` は 2 GiB で、上記の契約の既定（256 MiB）と違う（#6032）。256 MiB では AWS の runner で書き込みと `end_fsync` が 0.1〜0.9 秒で終わり、IOPS がディスクの短い山で決まる。4k 書き込みの遅延の合計は両側とも約 85 ms で同じだが、後に測る側の残りの時間（`end_fsync` を含む）が 2.5〜7.8 倍かかる。順番を逆にすると遅い側も入れ替わり、コンテナを使わないホスト直の fio を続けても 2 回目以降が遅くなるため、fandhe の差ではなく計測の条件の差である。2 GiB では 1 回が 6〜9 秒になり、順番を変えても fandhe ÷ Docker は AWS で 1.03〜1.10 に収まった（run 52492186267）。

- 測る直前に `sync` して 5 秒待つ。測ったデータは最後まで消さない（空いたブロックの使い回しが次の計測の速さを変えうるため）。使う容量は計約 9 GiB
- `direct=1` は 256 MiB のまま、測る直前にファイル全体へ 1 度書く（#6036）。runner のディスクは初めて書くブロックが遅く、IOPS は AWS で約 1.3 万と約 3 万、Azure で約 0.9 万と約 1.7 万（別の台では約 0.5 万と約 0.7 万）の 2 段に分かれる。AWS の `/` は dm-snapshot で、初めてのブロックには割り当ての記録も書くため NVMe への書き込みが 2 回になる。消したファイルのブロックが使い回されると 2 段が混ざり、fandhe ÷ Docker が 0.66〜1.25 と動いた。コンテナを使わないホスト直の fio でも同じで、1 GiB にしても CPU を固定しても変わらない。先に書くと 6 台で 0.96〜1.03 に収まる（run 52501518390）。Azure で遅い仕組みはゲストからは確かめられていない
- `direct=1` の比は 1 回では判断せず、幅で読む（run 52507288793。何も測っていない台で 3 回続けた、2 巡の平均）。AWS 2 台は 0.97〜1.01、Azure の centralus は 0.95〜0.97。Azure の eastus2 は 0.96〜1.20（巡ごとでは 0.84〜1.25）と揃わず、`direct=0` も 0.84〜1.10 と動いた。この台は遅延の中央値が両側とも 58〜70 µs なのに、1 回の中に 29〜162 ms 止まる書き込みが両側にある（最大は AWS で約 1 ms、centralus で約 6 ms）。先書きでは消えない台のディスクの揺れとみて、生の JSON の `clat_ns.max` が数十 ms の回は比の根拠にしない
- #6036 の直しより前の `direct=1` の値（初めてのブロックを含む）とは比べられない
- #6032 の直しより前の `direct=0` の値（256 MiB・Docker が先の 1 回）とは比べられない

### 参考値（条件が違うため比較できない）

PoC（Linux 実機。PoC linux-real-machine）で得られた fio 値を参考として記録するが、計測条件（`--direct=0`・`--size=64m`・`--runtime=15`・`--name=randwrite`）が本スクリプトの契約（`direct=1`・`size=256m`・`runtime=30`・`end_fsync=1`・`ioengine=psync`）と異なるため、上記の倍率の分母には使わない。

| label | IOPS（参考） | 出典 |
| ---- | ---- | ---- |
| bind mount | 約 376,000 | PoC linux-real-machine |
| named volume | 約 319,000 | PoC linux-real-machine |

## 目標値案（IO-8。最終判断は #114・TASK-25.h1）

以下はすべて **案**であり、確定した目標値ではない。最終判断は人間担当の TASK-25.h1（#114）で行う。

根拠 1（IO-6 の判定構造）: IO-6 は「Docker ベースライン比で IOPS 1.5 倍以上、または壁時計時間 20% 以上の短縮」という判定構造を採る。

根拠 2（PoC linux-real-machine の知見）: Linux では計測されたマウント方式間の差が 8% 以内で、Docker bind mount はほぼネイティブファイルシステム相当だった。IO-6 で観測された改善の実体は起動時間であり、FS 操作だけで比べると約 0.77 倍（劣化）だった。

これらから、**Linux で UDS を介する I/O 共有経路に「Docker ベースライン比で IOPS 1.5 倍」を求めるのは物理的に達成の見込みが薄い**と整理する。UDS を挟む経路がネイティブ FS 直叩きの Docker bind mount を上回るには、ネイティブ FS 自体にない最適化（バッチ write-back 等。IO-1・IO-2）が必要になるためである。

- **案 A（Linux）**: Docker bind mount 比の劣化許容幅で定める。例として IO-6 の 20% を対称に当てた「Docker bind mount 比 0.8 倍以上」を候補に挙げる（根拠は類推であり、実測後に見直す）。`direct=1`・`direct=0` の行ごとに判定する
- **案 B（macOS・Windows の VM 越境経路）**: IO-6 型の倍率（Docker Desktop 比で IOPS 1.5 倍以上）を候補とする。VM 越境オーバーヘッドの是正が主目的のため、Linux とは別の目標値を持つ。計測は platform 系 TASK（`crates/platform-macos/`・`crates/platform-windows/`）を待つ

判定には `scripts/fio-baseline-ratio.sh` の `ratios.iops.value`（candidate ÷ baseline）を使う。上記の出典（IO-6・PoC linux-real-machine）以外から数値を創作しない。

## 実機での確認（人間担当・TASK-25.2 との切り分け）

fio が導入された Linux 環境で `make fio-bench TARGET_DIR=<一時ディレクトリ> LABEL=local_tmp RUNTIME=5` を実行し、JSON が出力されること・実行後に target ディレクトリへ専用サブディレクトリ（`fandhe-fio-randwrite-4k.*`）とデータファイルが残らないことを確認する。`--from-json` の実行条件の照合（`job options` の形）は実 fio 3.36 の出力で確認済み（#1825）。run モードの実 fio での実行は未確認のため、この実行が最初の実機照合になる。`unexpected fio options` や `jobs[0]["job options"] is missing` で終了コード 2 になった場合は、使用した fio の版が想定と異なる形でオプションを記録していることを意味するので、回避せず fio の版と出力 JSON を添えて報告する。Docker ベースライン比の実測・レポート・目標値案は TASK-25.2（#113）、目標値の妥当性判断は TASK-25.h1（#114。人間担当）で行う。
