# 長い行を処理している間の supervisor の常駐メモリ

64 KiB を超える行を流し続けるコンテナの supervisor は、短い行を流すときより常駐メモリが約 0.2 MB（stdout だけ）〜0.5 MB（stdout と stderr、CRI ログあり）増える。
50 本同時のときの 1 本あたりの PSS は最大でも約 0.88 MB で、目標の 2 MB に収まる。
1 本だけのときは、何も出力しなくても約 2.9 MB あり 2 MB を超える。超える原因は行のバッファではない（#5076）。

- 対象ビヘイビア: CORE-7・SUP-2・SUP-7。関連: CORE-8・CRI-2
- 関連 issue: #4653（本書）・#4580（長い行の断片渡し）・#485（SUP-2 の実機での判定。人間担当）・#5076
- ステータス: 開発機の Linux VM での参考値。SUP-2 の合否の判定ではない

## 計測環境

| 項目 | 値 |
| ---- | ---- |
| 計測対象コミット | `39e9ce6387ffbdc6c05f49fd48e1745810e39bef`（release ビルド・既定 feature） |
| 実施日（UTC） | 2026-12-03 |
| 環境 | 開発機の Linux VM（arm64・10 コア・メモリ 16 GB）・カーネル 7.2 系。VM 内の Debian 13（systemd つき）のコンテナで実行 |
| 実行ユーザー | supervisor の起動は非 root（`systemd-run --user --scope`）、計測だけ root |

## 計測方法

指標は [`scripts/bench/supervisor_pss.sh`](../../../scripts/bench/supervisor_pss.sh) の PSS と RSS。
あわせて `/proc/<pid>/smaps_rollup` の `Pss_Anon`（行のバッファを含む、プロセス固有のメモリ）を 5 回読んだ。

条件は次の 4 つ。負荷はどれも 50 ms ごとに 64 KiB（1 ストリームあたり約 1.25 MiB/s）で、行の長さだけを変えた。

| 条件 | コンテナの出力 |
| ---- | ---- |
| なし | 何も書かない |
| 短い行 | 128 バイトの行を stdout へ |
| 長い行 | 1 MiB の行を stdout へ |
| 長い行 × 2 | 1 MiB の行を stdout と stderr の両方へ |

- 1 本だけ: 起動し直して各 5 回。起動から 5 秒後に 1 秒間隔で 10 サンプル。`--cri-log-path` のあり・なしの両方
- 50 本同時: 起動し直して各 3 回。起動から 5 秒後に 1 秒間隔で 3 サンプル。`--cri-log-path` なし
- `--cri-log-path` ありの「長い行」では、CRI ログに部分行 `P` と終端の `F` の両方が出たことを確かめた（長い行の経路を通っている）

## 実測結果

値は kB で、各回の中央値の「中央値（最小〜最大）」。50 本同時の値は 1 本あたり。

### 1 本だけ（5 回）

| 条件 | PSS | RSS | `Pss_Anon` |
| ---- | ---- | ---- | ---- |
| なし | 2924（2879〜2975） | 5440 | 466（456〜476） |
| 短い行 | 2881（2873〜2929） | 5428 | 462（458〜468） |
| 長い行 | 3140（3087〜3153） | 5620 | 650（644〜654） |
| 長い行 × 2 | 3253（3235〜3331） | 5800 | 836（822〜842） |
| なし（CRI ログあり） | 2919（2883〜2979） | 5444 | 476（470〜482） |
| 短い行（CRI ログあり） | 2961（2909〜2988） | 5444 | 478（472〜492） |
| 長い行（CRI ログあり） | 3119（3085〜3155） | 5708 | 740（736〜748） |
| 長い行 × 2（CRI ログあり） | 3388（3347〜3455） | 5924 | 1010（936〜1022） |

### 50 本同時（3 回）

| 条件 | PSS | RSS | `Pss_Anon` |
| ---- | ---- | ---- | ---- |
| なし | 523.0（522.6〜523.1） | 5426 | 460（460〜460） |
| 短い行 | 527.0（526.9〜527.7） | 5431 | 464（464〜466） |
| 長い行 | 703.0（702.5〜705.7） | 5603 | 640（638〜642） |
| 長い行 × 2 | 883.7（883.1〜884.1） | 5796 | 826（826〜826） |

### 長い行による増分（短い行との差）

| 条件 | 50 本同時の PSS | 1 本だけの `Pss_Anon` | 1 本だけの `Pss_Anon`（CRI ログあり） |
| ---- | ---- | ---- | ---- |
| 長い行 | +176 | +188 | +262 |
| 長い行 × 2 | +357 | +374 | +532 |

1 本だけの PSS は、ファイル由来のページの共有のされ方で回ごとに 50〜100 kB ほど動く。増分は `Pss_Anon` で見る。

実装時（#4580）の見込み「ストリームあたり約 +64 KiB」は、切り詰めていた以前の実装（同じ行で 64 KiB のバッファを持つ）との差で、上の表の「短い行との差」とは比べる相手が違う。
以前の実装は測っていない。

## 目標との比較

| 目標 | 値 | 結果 |
| ---- | ---- | ---- |
| SUP-2: supervisor 1 つの PSS（50 本の按分） | 2048 kB 以下 | 長い行 × 2 でも 884 kB。余裕は約 1160 kB |
| SUP-2: supervisor 1 つの PSS（単体） | 2048 kB 以下 | **超える**。出力なしで 2924 kB、長い行 × 2（CRI ログあり）で 3388 kB |
| [リソース効率目標](../resource-efficiency-target.md)の基準 1（CORE-8） | ホスト側プロセスの RSS 合計 約 252 MB 以下 | 直接は比べられない（macOS / Windows・コンテナ 0 個のときの値）。長い行 × 2 を 50 本流した増分は約 18 MB で、上限の約 7% に当たる |

単体の値が 2 MB を超えるのは、実行ファイルと共有ライブラリのページ（`Pss_File` 約 2.4 MB）が 1 本に集まるため。
行のバッファを 0 にしても 2 MB を下回らないので、バッファの上限ではなく数え方と読み込むページの問題として #5076 で扱う。

## 測り方の限界

- arm64 の VM の値で、x86_64 や実機 Linux の値ではない。SUP-2 の判定は #485 で行う
- supervisor が fork する監査用の子プロセス（1 本に 1 つ）は合計に入れていない。この子とページを共有する分、supervisor 本体の PSS は低く出る
- 1 回の計測は 30 秒ほど。長時間流し続けたときの増え方は見ていない
- 50 本同時で `--cri-log-path` を付けた場合は測っていない
- `supervisor_pss.sh` が `status has no Uid line` で失敗した回が 2 回あり、どちらも測り直した値を使った（原因は未確認。bash 5.2）。
  失敗した回の supervisor が残って重なった回と、試し計測の supervisor が残っていた最初の回も、測り直した値に替えた

## 再実行手順

バイナリの配置・`systemd --user` の前提・後始末は [監視プロセス系の実機計測 実行手順書](../../verification/supervisor-measurement-runbook.md)の #485 の手順と同じ。違いは、コンテナの中で次の負荷を動かすこと。

1. 負荷を静的リンクでビルドし（`cc -O2 -static -o emit emit.c`）、bundle の `rootfs/bin/emit` に置く

   ```c
   #include <string.h>
   #include <unistd.h>
   // emit <none|short|long> [both]: 50 ms ごとに 64 KiB を書く。short は 128 バイト、long は 1 MiB ごとに LF
   static char b[65536];
   int main(int c, char **v) {
     if (c < 2 || !strcmp(v[1], "none")) for (;;) pause();
     int lng = !strcmp(v[1], "long"), both = c > 2;
     memset(b, 'x', sizeof b);
     if (!lng) for (int i = 127; i < (int)sizeof b; i += 128) b[i] = '\n';
     for (unsigned n = 1;; n++) {
       if (lng) b[sizeof b - 1] = n % 16 ? 'x' : '\n';
       for (int fd = 1; fd <= 1 + both; fd++)
         for (size_t o = 0; o < sizeof b;) { ssize_t w = write(fd, b + o, sizeof b - o); if (w <= 0) return 1; o += w; }
       usleep(50000);
     }
   }
   ```

2. `config.json` の `process.args` を `["/bin/emit", "long"]`（条件に合わせて変える）にして create し、supervisor を起動する（bash で実行する）。supervisor は標準出力がパイプでないと起動を拒否するため、先に開いた FIFO へつなぐ

   ```bash
   fifo=$(mktemp -d)/report
   mkfifo "$fifo"
   exec {fd}<>"$fifo"
   systemd-run --user --scope --quiet --collect -p Delegate=yes -- \
     fandhe-container-supervisor start --root <状態ルート> [--cri-log-path <ログ>] <id> >"$fifo" &
   echo "supervisor の pid: $!"
   IFS= read -r -t 60 -u "$fd" line; echo "${line:-<60 秒以内に報告なし>}"
   ```

   `FCSUP1 OK <pid>`（pid はコンテナの init）が出れば起動している。`FCSUP1 ERR` か報告なしなら測らずに原因を調べる。止めるまでこのシェルを閉じない

3. 起動から 5 秒待ち、root のシェルで測る（50 本なら `--pid` を 50 個並べて `--samples 3`）

   ```bash
   scripts/bench/supervisor_pss.sh --run-as <利用者> --pid <supervisor の pid> --samples 10 --format json
   grep '^Pss_Anon' /proc/<supervisor の pid>/smaps_rollup
   ```

4. コンテナと supervisor を止め、次の条件に進む。前の回の supervisor が残っているとページの共有で PSS が低く出る
