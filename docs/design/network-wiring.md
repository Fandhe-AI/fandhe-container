# CLI・起動経路への network 結線の設計

`crates/net` に実装済みの `--add-host`・`--dns`・host / none モード・ユーザー定義ネットワーク・DNS ヘルパーを、統一 CLI と supervisor の起動経路から呼べるようにするための結線を設計として確定する。呼び出し主体・順序・後始末・netns への参加方法・hosts / resolv.conf・プロセスをまたぐ状態・排他と期限を決め、残りの実装 issue を起票する。

> **位置づけ**: 本書は #1870 の設計確定である。D1〜D12・D14〜D16 は main（opus）が確定した設計で、実装 issue の入力になる。D13（rootful のユーザー定義ネットワークの実行主体）は 2026-11-13 にオーナーが承認した（#3207）。承認の内容は D13 節の末尾「D13 の承認事項（判断シート）」にある。

- 対象ビヘイビア: NET-6・NET-12（関連: NET-1〜NET-5・NET-7・NET-9・NET-11・CLI-1・CORE-1・CORE-6・SEC-1・SEC-4・SEC-5・SUP-12・SUP-14・PLUG-1・PLUG-12・REPAIR-2〜REPAIR-5・ERR-1）
- タスク: TASK-185・TASK-143 の追補（MS-6・MS-8）
- 関連 issue: #1870（本設計）・#1871・#1872・#1873・#1935・#1939・#1940・#349（実機実測 TASK-186）・#319（実機実測 TASK-140）・#617
- 出典: `docs/spec` の `04-behavior/api-network.md` の `NET-6`・`NET-12` ほか。本書は spec 本文を貼らず ID で参照する

## 前提となる既決事項（再決定しない）

| 出典 | 内容 |
| ---- | ---- |
| NET-6・CLI-1（spec#14・#340） | `--network` の値は `none` / `host` / 名前の 3 種（`container:<id>` は将来）。既定は `none`（NET-9 確定後も変えない）。ユーザー定義ネットワークの入口は stack の `[networks.<name>]` と CLI の `network create/rm/ls` |
| 2026-10-12 オーナー決定（[#4 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-6129145225)） | pasta は core 側（コンテナごとの supervisor が起動・回収）。DNS ヘルパーは plugin 側（`NetworkPlugin` の実装）。`crates/net` は core 側のライブラリ |
| 2026-10-15 オーナー決定（[#4 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-6200154873)・spec#22） | rootful のネットワーク設定（veth・bridge・nftables）は plugin 側（`NetworkPlugin` の実装が net を使う）。core は network namespace を用意してその参照を渡すだけ（CNI 型） |
| NET-9 | rootless の `--network <名前>` は pasta の構成として読む。同名コンテナ同士の通信と名前解決は約束しない。IPv6 は作成前に拒否。pasta の細目は #1935（`rootless-network.md`）が確定し、本書は重複して決めず参照する |

## 現状（main `cd1eab83`）

- `crates/net` には `--add-host`・`--dns` の検証と反映、host / none モード、bridge ネットワーク（作成・接続・公開・削除）、DNS ヘルパーが実装済み。製品コードから呼んでいるのは plugin-cri の `netsetup` だけで、本番には注入されていない。CLI と supervisor の起動経路からは届かない
- 本番の CLI 経路は rootless（`RootlessSingleId` / `RootlessSubordinateIds`）。uid 0 の `start` は `PERMISSION_DENIED` で恒久拒否（#2241 の D1 A・#4709）。uid 0 の network 系の `create` は D13 の実装（#3074 など）がまだ無いため `UNIMPLEMENTED` のまま（#4709 の対象外）
- 特権ランチャー（SUP-14）を CLI の隣に置いた rootful のインストールでは、supervisor が `CAP_NET_ADMIN`・`CAP_SYS_ADMIN` を ambient で持つ。コンテナは引き続き user namespace の中で動く
- core の start は config の network namespace を `Unimplemented` で拒否し、指定が無ければホストの netns を共有する。CRI の bundle は `POD` / `CONTAINER` で `{"type":"network"}` を出し、`NODE` では出さない
- そのため人間担当の実機実測 #349（TASK-186・NET-12）と #319（TASK-140・NET-2〜NET-4）を製品の経路で確かめられない

## 決定

### D1 フラグの形と受けるサブコマンド

- **決定**: `create` だけが受ける（`start` は受けない）。
  - `--network <値>`: 1 回まで。最大 64 バイト（net の `NetworkName` の上限）
  - `--add-host <hostname>:<ip>`: 繰り返し可。最大 `MAX_ADD_HOST_ENTRIES`=256 件、1 件 299 バイト（253 + 1 + 45）
  - `--dns <ip>`: 繰り返し可。最大 `MAX_DNS_SERVERS`=32 件、1 件 45 バイト
  - 上限は確保の前に検証し、超過は使い方エラー
  - ユーザー定義ネットワーク（bridge）では `--dns` の転送先が DNS ヘルパーの上流転送（D11）に渡るため、上記の件数上限とは別に、上流転送の制約（最大 3 件・loopback・link-local・ヘルパー自身の gateway アドレスの拒否。net の `DnsUpstreamMap::set` と同じ検証）を D2 の検証で作成前に適用する。`ResolvConfPlan::for_mode` が bridge の非空指定を `Unimplemented` にする経路は、この検証を通った値を記録経由で渡す形に結線の側で置き換える（bridge で `--dns` を受けて start 時に初めて失敗する形にしない。NET-12）
  - `--network` の解釈: `none` / `host` は完全一致。`container:` で始まる値は `UNIMPLEMENTED`（spec で将来扱い）。それ以外は net の `NetworkName::new`（`crates/net/src/network.rs`）で検証する。予約名 `none`・`host`・`bridge`・`default` は名前として使えず `InvalidArgument`（net の `NetworkMode::parse` は `bridge` を受けるが、spec の値は 3 種で `bridge` モードは無いため CLI は使わない）
  - `network create <name>`・`network rm <name>`・`network ls` は位置引数のみでオプションを持たない（spec に無い。subnet 等を足すなら spec 側の課題）
  - 3 OS で構文は同じ（CLI-1）。Linux 以外は検証を通した後に `UNIMPLEMENTED`（platform の結線は MAC / WIN 系の後続）
- **理由**: NET-12 は「コンテナ作成前に拒否」を求める。作成時の指定は状態として残り、start が使う（D4）。
- **却下した案**: `start` で受ける（作成前の拒否にならない）。`NetworkMode::parse` の流用（`bridge` を受けてしまう）。

### D2 検証の順序と副作用の前の拒否

- **決定**: CLI `create` の順序は、(1) argv の解析、(2) net の検証関数（`parse_add_hosts`・`parse_ip_addr`・`ResolvConfPlan::for_mode`。none は loopback 限定）、(3) ユーザー定義名なら定義ストア（D10）での存在確認（読み取りのみ）と、その定義が bridge である場合の `--dns` の上流転送用検証（3 件以下・アドレス種別。D1。gateway との一致は定義の subnet から算出して照合する）、(4) OS の判定、(5) 起動オプション文書の書き込み、(6) core の create。（ユーザー定義名では、(3) の存在確認に加え、(5)(6) の間に全体の共有ロックを保持した 2 回目の照合を行う。D10・#3550。副作用より前に拒否する順序は変わらない。）状態ディレクトリの作成を含むどの副作用より前に ERR-1 形式で拒否し、メッセージに入力値を含めない。
- **理由**: 規則を CLI 側に二重実装しない（#1871 の受け入れ条件と一致）。

### D3 段階的な導入

- **決定**: #1871 の段階では、検証で不正な値を先に拒否する（#349 の条件 5 を CLI で確かめられる）。正しい値でも `--network`・`--add-host`・`--dns` のどれかがあれば `UNIMPLEMENTED` で拒否し、文書には書かない。#1873 の段階で文書へ書いて反映し、同時に既定の `none` を入れる。
- **理由**: 受理して記録しても反映しない状態を作らない（REPAIR-3）。既定を変える段を 1 つにする。従来は host 相当だった作成の既定が `none` に変わるのは #1873 の 1 段だけで、help と doc にそう書く。
- **却下した案**: #1871 の時点で文書へ記録し、start で無視する。

### D4 CLI から supervisor への受け渡し

- **決定**: 既存の起動オプション文書 `FCOPT1`（`<state_root>/@container-options/<id>`。[container-options-delivery.md](container-options-delivery.md)）に、閉じた語彙の kind を 3 つ足す。
  - `network`: 1 レコード、64 バイト以下
  - `add-host`: 256 件以下、299 バイト以下
  - `dns`: 32 件以下、45 バイト以下
  - CLI は `--network` を省略しても `network none` を必ず書く（NET-6 の既定は CLI が適用する）。supervisor は復号のたびに net のパーサで再検証する（未信頼の入力）。文書に `network` kind が無い（plugin-cri・従来のコンテナ）ときは「config に従う」＝現行の挙動のまま
- 追記（#1935）: rootless のユーザー定義名（pasta 構成）では kind `pasta` と `publish` を足す。詳細は [rootless-network.md](rootless-network.md) 12.4・12.6。`publish` の kind と CLI の `-p` の解析・検証は #3200 で実装済み。CLI が `network`・`pasta`・`publish` とともに文書へ書く処理は #3329 で実装済み（none / host 等の記録は #1873 で実装済み）。
- **理由**: argv・特権ランチャー・`start_client` を変えずに済む。serde / toml を supervisor へ足さない（依存の承認が要る。既存文書でも却下済み）。
- **却下した案**: argv / env で渡す（既存文書の却下理由と同じ）。core の `StateRecord` に同梱する（plugin 境界の型が変わる）。

### D5 呼び出し主体と依存の向き

| 経路 | 呼ぶプロセス | 呼び先 |
| ---- | ------------ | ------ |
| 入力検証（純粋関数） | CLI `create` | net（既存の依存 `cli` → `net`） |
| 再検証・hosts / resolv.conf への書き込み・host / none の照合 | supervisor の start | net（**`supervisor` → `net` を新設**） |
| netns の作成（none）・参加（rootful bridge） | core の launch（supervisor の同一プロセス内） | core 自身 |
| pasta（rootless のユーザー定義名） | supervisor | net（#1936〜#1940） |
| bridge・veth・nft・DNS ヘルパー（rootful） | `NetworkPlugin` の実装（plugin プロセス） | net（D13。置き場所は新 crate `fandhe-container-plugin-net`） |

- **決定**: `supervisor` → `net` は feature を切らない通常の依存にする。net は workspace 内の依存を持たず 3 OS でコンパイルでき（Linux 専用部分は net 側の cfg で閉じている）、循環しない。依存辺を足したときの supervisor の release バイナリのサイズ差分を記録する（CORE-7・SUP-2）。#3065 の PR #3194 では記録が漏れたため、#3212 で記録した（下記「計測（#3212）」）。`core` → `net` は足さない。core は netns を用意するだけ（2026-10-15）で、`lo` の up は D6 で core が自前で行う。
- **却下した案**: supervisor に feature `network` を切る（cfg の組み合わせが増え、`check-standalone-clippy` の行列が増える）。`core` → `net`（core の rlib に netlink / nft の codec が入り、PLUG-4 の不変性判定の対象も広がる）。
- **計測（#3212）**: `supervisor` → `net` の辺（PR #3194・`38a96dcb`）の前後で、supervisor の release バイナリのサイズを測った（CORE-7・SUP-2）。
  - 条件: `cargo build --release --locked -p fandhe-container-supervisor --bins`、x86_64-unknown-linux-gnu、rustc 1.99.0（`b940084d7` 2026-09-28、LLVM 23.1.1）・cargo 1.99.0、GNU binutils 2.46、リンカは GNU ld 2.46（`cc` 経由）。ルートの `Cargo.toml` に `[profile.release]` は無く Cargo の既定（LTO なし・codegen-units 既定）。「strip 前」は Cargo の既定の出力（`strip = "debuginfo"`。シンボル表は残る）、「strip 後」は複製に `strip --strip-all` をかけたもの。3 点とも同じソースパスの 1 つの git worktree を切り替えてビルドし（パス文字列の差が混ざらないようにするため）、target はリポ外で計測後に削除した。計測日 2026-10-28。`38a96dcb` は別の target で作り直して sha256 まで一致した（再現する）
  - 3 点: A = `7b6251b5`（辺の前。issue #3212 の指定）、P = `2df55658`（`38a96dcb` の親）、B = `38a96dcb`（辺を足した commit）。A と B の間には 34 commit があり、その大半は core・supervisor・net に触れる辺と無関係の変更（hosts / resolv.conf 生成・LaunchOptions の network モード・`CLONE_NEWNET` など）を含む。辺の影響として読むのは P → B（ただし #3194 が足した supervisor 側のコード〔`container_options/network.rs`・`document.rs` など〕も含む）

  | 成果物 | 点 | strip 前 | strip 後 |
  | ------ | -- | -------- | -------- |
  | supervisor | A `7b6251b5` | 4,263,656 B（4.07 MiB） | 3,177,184 B（3.03 MiB） |
  | supervisor | P `2df55658` | 4,323,136 B | 3,222,544 B |
  | supervisor | B `38a96dcb` | 4,409,792 B（4.21 MiB） | 3,276,552 B（3.12 MiB） |
  | supervisor の差 | A → B | +146,136 B（+3.43%） | +99,368 B（+3.13%） |
  | supervisor の差 | P → B | +86,656 B（+2.00%） | +54,008 B（+1.68%） |
  | launcher | A | 999,152 B | 677,208 B |
  | launcher | P | 1,000,368 B | 677,768 B |
  | launcher | B | 1,044,784 B | 700,856 B |
  | launcher の差 | A → B | +45,632 B（+4.57%） | +23,648 B（+3.49%） |
  | launcher の差 | P → B | +44,416 B（+4.44%） | +23,088 B（+3.41%） |

  - 内訳（supervisor、strip 前の `size -A`。A / P / B）: `.text` 2,436,534 / 2,471,158 / 2,495,366 B、`.rodata` 153,108 / 157,652 / 158,996 B、`.gcc_except_table` 157,752 / 159,116 / 181,316 B、`.eh_frame` 254,644 / 257,280 / 260,960 B。P → B の増加の大半は `.text`（+24,208 B）と `.gcc_except_table`（+22,200 B）。定義シンボルの総数は 8,938 / 9,063 / 9,595
  - net のシンボル（`nm -C` で `fandhe_container_net` を含む定義シンボル）は A・P で 0 件、B の supervisor で 16 件・合計 5,673 B、launcher で 2 件・合計 200 B。中身は `add_host_dns`（`AddHostEntry::parse`・`HostName::parse`・`parse_add_hosts`・`parse_ip_addr`）、`resolv_conf`（`ResolvConfPlan::for_mode`・`validate_nameservers`）、`network::NetworkName::new` と、これらの `Vec` / `drop_glue` / `RawVec::grow_one` などの単相化だけである。netlink の codec（`netlink*`）と nftables の codec（`nftables_batch` などの組み立て・直列化の関数）は入っていない（`nftables_batch::table_chain::NftName` は `RawVec::grow_one` の型引数に現れるだけ）。supervisor が呼ぶのは net の入力検証と hosts / resolv.conf の純粋関数に限られ、未使用の codec はリンク時に落ちている
  - 所見: net のシンボル自体は 5.7 KB で、P → B の増加（supervisor +86,656 B）の大半は net ではなく #3194 が足した supervisor 側のコードと、それに伴う `.gcc_except_table`・`.eh_frame` である。net の辺そのもののサイズへの寄与は小さい。supervisor が codec を呼ぶ変更（#1936〜#1940 の pasta、D13 の rootful bridge を supervisor に置く場合など）を入れると、codec が入って増加幅が変わるため、その時点で同じ手順で測り直す
  - CORE-7・SUP-2 との関係: バイナリのサイズは PSS ではない。text はページキャッシュで複数の supervisor に共有され、PSS に乗るのは触れたページの按分だけである。SUP-2（supervisor 1 つあたりの PSS 中央値 2MB 以下）の合否はバイト数から推さず、PSS の計測（TASK-158・`scripts/bench/supervisor_pss.sh`。実機は `docs/verification/supervisor-measurement-runbook.md`）で判定する。増加は strip 後で約 3%（net の辺だけでは P → B で約 1.7%）で、現時点で問題とする根拠はない。後続の案: 以後 net の codec を supervisor から呼ぶ PR は、同じ手順の前後差と PSS の再計測を記録する
  - 測っていないもの: PSS・RSS、aarch64・macOS・Windows のサイズ、現在の main のサイズ（#3194 より後に増えた net の利用分は対象外）
- **計測（#3331）**: pasta の結線（PR #3334・`025ffdc1`。supervisor が net の pasta の API と holder を呼ぶ）の前後で、supervisor と launcher の release バイナリのサイズを #3212 と同じ手順で測り直した（CORE-7・SUP-2）。#3212 の所見の「codec を呼ぶ変更を入れたら測り直す」に対応する。
  - 条件: #3212 と同じ（`cargo build --release --locked -p fandhe-container-supervisor --bins`、x86_64-unknown-linux-gnu、rustc 1.99.0（`b940084d7` 2026-09-28）・cargo 1.99.0、GNU ld 2.46・binutils 2.46、`[profile.release]` なし、「strip 後」は複製への `strip --strip-all`）。3 点とも同じソースパスの 1 つの git worktree を切り替えてビルドし、target はリポ外で計測後に削除した。計測日 2026-10-30
  - 3 点: P' = `f516e600`（`025ffdc1` の親）、B' = `025ffdc1`（結線の commit）、M = `1b4443aa`（着手時点の main）。#3212 の A・P・B とは別の点で、P' には #3212 の後に入った net の利用分（DNS ヘルパーなど）がすでに含まれる

  | 成果物 | 点 | strip 前 | strip 後 |
  | ------ | -- | -------- | -------- |
  | supervisor | P' `f516e600` | 4,635,432 B（4.42 MiB） | 3,445,384 B（3.29 MiB） |
  | supervisor | B' `025ffdc1` | 4,927,672 B（4.70 MiB） | 3,657,640 B（3.49 MiB） |
  | supervisor | M `1b4443aa` | 4,967,472 B（4.74 MiB） | 3,673,808 B（3.50 MiB） |
  | supervisor の差 | P' → B' | +292,240 B（+6.30%） | +212,256 B（+6.16%） |
  | supervisor の差 | B' → M | +39,800 B（+0.81%） | +16,168 B（+0.44%） |
  | supervisor の差 | P' → M | +332,040 B（+7.16%） | +228,424 B（+6.63%） |
  | launcher | P' | 1,057,112 B | 708,504 B |
  | launcher | B' | 1,068,624 B | 713,488 B |
  | launcher | M | 1,078,480 B | 718,304 B |
  | launcher の差 | P' → B' | +11,512 B（+1.09%） | +4,984 B（+0.70%） |

  - 内訳（supervisor、strip 前の `size -A`。P' / B' / M）: `.text` 2,623,174 / 2,792,166 / 2,797,894 B、`.rodata` 167,660 / 174,700 / 175,084 B、`.gcc_except_table` 189,768 / 195,576 / 200,412 B、`.eh_frame` 276,708 / 297,236 / 300,688 B。P' → B' の増加の大半は `.text`（+168,992 B）。定義シンボルの総数は 10,093 / 10,620 / 10,816
  - net のシンボル（`nm -C` で `fandhe_container_net` を含む定義シンボル。supervisor）は P' で 96 件・合計 44,284 B、B' で 202 件・97,157 B、M で 210 件・98,265 B。launcher は 2 / 2 / 3 件（200 / 200 / 300 B）。B' で増えた分の中身は pasta の `pasta::process`（起動・停止・回収）・`pasta::binary`（検証）・`pasta::run_dir`（置き場所）・`pasta::port_forward`・`pasta::record`・`pasta::version` と、`netns_holder`（`holder`・`channel`）・`sys::holder` である。netlink の codec（`netlink*`）と nftables の codec（`nftables_batch`・`nftables_rules` の組み立て・直列化）は入っておらず、現れるのは `RawVec::grow_one` と `drop_glue` の型引数だけ（4 件。P'・B'・M で同じ）
  - 所見: P' → B' の増加（supervisor 約 +6%）のうち net のシンボルは約 53 KB で、残りは #3334 が足した supervisor 側のコード（`pasta_attach`）と、それに伴う `.gcc_except_table`・`.eh_frame` である。pasta の結線は net の起動・検証の API だけを呼び、netlink / nftables の codec はリンクされていない。CORE-7・SUP-2 との関係は #3212 と同じで、バイト数は PSS ではない（text はページキャッシュで共有され、PSS に乗るのは触れたページの按分だけ）。SUP-2（supervisor 1 つあたりの PSS 中央値 2MB 以下）の合否はバイト数から推さず、TASK-158（`scripts/bench/supervisor_pss.sh`、実機は `docs/verification/supervisor-measurement-runbook.md`）の計測で判定する。現時点で問題とする根拠はない
  - 測っていないもの: PSS・RSS、aarch64・macOS・Windows のサイズ、D13 の rootful bridge を supervisor に置く場合の codec の増分

### D6 none モード（rootless・CLI 経路）

- **決定**: core の rootless 経路で、中間プロセスが user namespace と同時に `CLONE_NEWNET` を unshare する（netns は user namespace が所有する）。同じプロセスが entrypoint の exec より前に `lo` を up にする。手段は core の `sys` に置く `SIOCGIFFLAGS` / `SIOCSIFFLAGS` の ioctl の薄いラッパー（AF_INET の SOCK_DGRAM）で、事前承認の範囲の新しい unsafe になる（PR 本文に unsafe の一覧と監査の記録を書く。core の libc 照合〔#1847〕が入っていれば `ifreq` の照合も同じ PR で足す）。pin はしない。netns はコンテナのプロセスと一緒に消えるので stop / delete の後始末は不要。
- **理由**: net の `create_none_netns` は `CAP_SYS_ADMIN` を要し、init user namespace 所有の netns を作るため rootless では使えない。supervisor から外の netns へ `setns` するにも init user namespace での `CAP_SYS_ADMIN` が要る。`lo` が down のままだと自己宛て配送が落ちる（#1927・#2077）。
- **却下した案**: supervisor が子の user namespace と netns へ入る補助プロセスで `lo` を up にする（#1939 の同期点が none の起動にも必要になり、fork も増える）。`core` → `net` の依存（D5）。
- **#1939 との関係**: netns の作成と `lo` の up は本項の実装（#3064）が入れる。#1939 はその上に pasta 用の同期点だけを足す。

### D7 config.json との突き合わせ

- **決定**: core の `LaunchOptions` に network モード（`FromConfig`〔既定〕・`Loopback`〔none〕・`Host`）を足す。supervisor は文書の kind から変換する（`none` → `Loopback`、`host` → `Host`、ユーザー定義名 → rootless なら pasta〔#1940〕・rootful なら D12 の参加指定、文書なし → `FromConfig`）。規則は fork・予約より前に判定する。

| モード | config の network namespace | 結果 |
| ------ | ---------------------------- | ---- |
| FromConfig | 無し / 有り | 現行どおり（無しはホスト共有、有りは `Unimplemented`。CRI の `POD` の意味論を壊さない） |
| FromConfig | path 付きで、user・ipc の path の組がある（pod の join。#2872） | `PodJoined`（pod の保持役の netns へ参加する。netns は作らず `lo` も触らない） |
| Loopback | 無し、または path の無い `{"type":"network"}` | 新しい netns と `lo` の up（D6） |
| Loopback | path 付き | `InvalidArgument`（指定の衝突） |
| Host | 無し、または path の無い `{"type":"network"}` | ホスト共有。config のエントリより起動オプションを優先する（`--ipc host` の前例と同じ。`runc spec` の既定 bundle でも使えるように） |
| Host | path 付き | `InvalidArgument` |

- 追記（#1935）: ユーザー定義名かつ rootless の場合、core のモードは「外から付ける netns」（Loopback と同じ中身で、同期点で fd を渡す）になる。[rootless-network.md](rootless-network.md) 12.2・12.3。
- `net.*` の sysctl は、実効のモードが Host なら拒否する（既存の `reject_net_sysctls_without_network_namespace` を実効の名前空間で判定する）。
- **理由**: CLI の既定を変えても CRI の経路（文書なし）の挙動を変えない。
- **却下した案**: core で path の無い network エントリを常に受ける（CRI の `POD` が pod 内で共有されない netns で黙って動く）。Host で config の network エントリを `InvalidArgument` にする（`runc spec` の bundle がそのまま使えず、`--ipc host` と扱いが揃わない）。

### D8 host モード

- **決定**: supervisor は start の入口で自分の netns の (dev, ino) を基準として取る（基準は「supervisor の netns」と定義する）。launch の中の「entrypoint の exec 直前の同期点」（子が exec 前に pipe で待ち、supervisor の検証が済むまで進まない。#3206 で足す。#3058〔PR #3187〕は受け入れ条件に無く `sys` の新しい `unsafe` を伴うため実装しなかった。pasta の同期点〔#1939〕は #3206 の上に fd 2 本への拡張として作る）で、次の方式で確かめる（本番の supervisor は `start_entry.rs` で `PR_SET_DUMPABLE=0` にしており、中間プロセスと exec 前の子もこれを継承する。non-dumpable のプロセスの `/proc/<pid>/ns/*` と `/proc/<pid>/task/<tid>/ns/net` は ptrace アクセス検査で非特権の親から `PermissionDenied` になるため、親が procfs で子の netns を参照する `HostNetns::verify_process(pid)` は本番経路では使わない。既存の non-dumpable 防御〔SEC-1〕は緩めず、`PR_SET_DUMPABLE` を 1 に戻さず、`CAP_SYS_PTRACE` も足さない）。子は同期点で、自分の `/proc/self/ns/net` を `O_RDONLY|O_CLOEXEC` で開き（自分自身の参照は dumpable に依らず許される）、その fd を同期用の `socketpair(AF_UNIX, SOCK_SEQPACKET)` で `SCM_RIGHTS` により親へ渡す。親は受け取った fd を `fstat` し、(dev, ino) を基準と比較する。netns の fd は inode が netns を一意に表すため、procfs の参照と同じ判定になる。fd は 1 本だけを受け、control メッセージ長・fd 数・種別を検証し（余分な fd は閉じて `FailedPrecondition`）、受信には期限を付ける（REPAIR-5）。net 側の判定（Host / Loopback / Other の分類）は pid ではなく (dev, ino) を取る関数 `HostNetns::verify_ns_identity` として切り出し、`verify_process` はその薄い呼び出し元に保つ（実装は #3206 で足す。net 側の切り出しも #3206 の照合に含める。host モードの結線と構造化ログ `network_mode=host` は #1873）。子は同期点で生存が保証されるため、`/bin/true` のように検証前に終了するコンテナでも `NotFound` にならない（verify_process はゾンビを含め生存スレッドが 0 件なら `NotFound` を返す契約で、既定の none にも適用される）。検証後に同期点を解放して exec する。照合は資格情報を落とす前に行う（fd 渡しなので、資格情報の前後に依らず成立するが、順序は変えない）: 同期点は子が `process.user` の setuid / setgid / `setgroups` を行う前（子がまだ supervisor と同じ実 UID の間）に置き、照合の完了を pipe で親子同期してから子が資格情報を切り替えて exec する。これにより RootlessSubordinateIds で `process.user` が非 root（子のホスト UID が supervisor と異なる）でも、`/proc/<pid>/task/<tid>/ns/net` の stat に要る ptrace 相当の権限を増やさずに照合でき、非特権の supervisor が `PermissionDenied` で正常な起動を拒否する（既定の none でも起きる）ことがない。資格情報を落とした後の再照合はしない（netns は setns / unshare 済みで、以後 exec までに変わる経路が無い。エラーの意味は SEC-5 の `FailedPrecondition` に統一し、`PermissionDenied` を照合の失敗として黙って握りつぶさない）。Host は子の全スレッドが基準の netns にいること、Loopback は子が基準と別の netns にいること（`Other`）。違えば子を止めて（同期点で待っているので exec 前に確実に止まる）fail-closed（`FailedPrecondition`）。分離を緩める指定なので、start 時に構造化ログ（REPAIR-4）で `network_mode=host` を 1 行出す。監査ログ（SEC-4）には書かない（分離違反の試行ではないため）。
- 実装（#3206）: core の `crates/core/src/exec/netns_sync.rs`（C 側の `receive_and_verify`・子側の `NetnsSyncSender`）と `launch_intermediate.rs` の配線。決定の本文は変えず、実装で決めた細部は次のとおり（自動運転で安全側に選んだ。「基準の取り方」は 2026-11-24 にオーナーが承認した〔[#3315 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/3315#issuecomment-7127612639)〕。ほかの細部の承認は未取得）。
  - **同期点の位置**: PID 1 の開始ゲート通過後・`child_main`（pivot・stdio・StagePipeline の `CapabilityDrop` 段）の前。PID 1 はこの時点で単一スレッドで、fd 1 本で全スレッドが基準の netns にいることを表せる。C は PID 1 の pidfd を開き、ゲートを開放し、中間プロセスを回収した後、状態 pipe の `P` を読む前に受信する。
  - **範囲**: `LaunchNetworkMode::Host`（期待は基準と同じ）と `Loopback`（基準と異なる）の起動だけが通る。`FromConfig`（既定・CRI の経路）は通さない（D7 の「CRI の経路の挙動を変えない」と整合）。ただし pod の netns へ join する起動（`PodJoined`。#2872）は通し、基準に pin 時に固定した netns の素性を渡して「PID 1 の netns がそれと一致する」ことを期待する（`setns` は固定した fd で行うため通常は一致する。多重防御）。モードと実効の組が不整合なら fork の前に `Internal` で拒否する。
  - **基準の取り方**: launch の入口（fork の前）で C が自分の `/proc/thread-self/ns/net` を開いて取る。launch を呼ぶ C は `Threads: 1` の supervisor そのもので、start の入口から launch までの間に `setns` / `unshare(CLONE_NEWNET)` をしないため、D8 の「start の入口で取る基準」と同じ値になる。restart の再 launch でも同じプロセスの netns を取り直す。取れなければ子を作らずに `FailedPrecondition`（段 `netns_verify`）。この方式を D8 の「start の入口で取る」と同値とみなすことはオーナーが承認した（#3315）。`LaunchOptions` 経由で `start_entry` へ移す作り直しはしない。
  - **ワイヤー**: listener 用とは別の `SOCK_SEQPACKET` の socketpair。子 → C は本文 `N` ＋ `SCM_RIGHTS` の fd 1 本（C の端は `SO_PASSCRED`）、C → 子は本文 `A`。受信側は期待する fd の種別の列（`[Net]` か `[Net, User]`）を取り、#1939 の `Attachable` は netns・user namespace の 2 本を渡す（実装済み。`rootless-network.md` 12.2「実装（#1939）」）。検証は切り詰め・本文・本数・送信元 pid・close-on-exec・nsfs（`fstatfs`）・`readlink` が `net:[<ino>]` であること、そのうえで (dev, ino) を期待と照合する。
  - **期限と fail-closed**: 子の ACK 待ちは 60 秒（開始ゲートと同じ）、C の受信は launch の単一期限の残りまで。EOF・期限切れ・`A` 以外では子は exec せずに終了し、C は PID 1 を kill して回収する。C の端は中間プロセスで閉じ（PID 1 へ継承させない）、親の死は EOF で子に届く。
  - **監査（SEC-4）**: 不一致（理由 `netns_identity_mismatch`）と形式違反（`netns_handoff_invalid`）は、段 `netns_verify`・層 `mount`・パスなしで 1 件記録する（`FailedPrecondition`）。EOF・期限切れ・errno・子の `E` 通知は系のエラーで記録しない。message は固定の英文で、inode の値を含めない。
  - **範囲外**: pasta 構成の fd 2 本と合図は #1939 で実装済み（フックの実装は #1940）。
  - 追記（#1873 で実装済み）: net に `HostNetns::verify_ns_identity`（識別子の純粋照合）と `current_thread_netns()` を足した。supervisor は `ProductionStartDeps::with_container_options` の時点（start の入口の単一スレッド区間）で host モードのときだけ自分の netns を基準として取り、手順 4b で作業スレッドが同じ netns にいることを `HostNetns::detect` で照合する（多重防御。基準が取れない・不一致は `FAILED_PRECONDITION`）。子（PID 1）の照合は core の同期点（#3206）が担う。成功報告の後に構造化ログ 1 行 `{"component":"supervisor","event":"network_mode","network_mode":"host"}` を出す（固定語彙のみ。監査ログには書かない。restart の再 launch では出さない）。
- 追記（#1935）: pasta 構成の同期点では netns と user namespace の fd を 2 本、この順で受ける（[rootless-network.md](rootless-network.md) 12.2）。Loopback・Host は 1 本のまま。
- **却下した案**: 照合を省く（設定誤りを検出できず、#1873 の受け入れ条件にも合わない）。

### D9 hosts / resolv.conf

- **決定**:
  - 生成場所は `<state_root>/@container-etc/<id>/`（ディレクトリ 0700）の `hosts` / `resolv.conf`（通常ファイル 0644・所有者は supervisor の euid）。core の新 API（`etc_files`。型は OS 非依存、実体は Linux）が排他作成（`O_CREAT|O_EXCL|O_NOFOLLOW`・fd 起点）で作る。`@container-options` と同じく `--root` と `<id>` だけから導く
  - `hosts` は core が固定の初期内容（`127.0.0.1 localhost` と `::1 localhost ip6-localhost ip6-loopback`）を書き、supervisor が net の `apply_add_hosts` で `--add-host` を追記する。`resolv.conf` は supervisor が net の `apply_dns` で書く（host / none。`--dns` があるときのみ。rename 置換）。rootful のユーザー定義ネットワーク（bridge）では指定の有無に依らず supervisor が `resolv.conf` を生成する: `nameserver` は DNS ヘルパーの待ち受けアドレス（ネットワークの gateway アドレス。attach 後に確定するため、D14 の順序で attach の結果を受けてから書く）だけにし、`--dns` はコンテナの記録（`members/<id>`）経由でヘルパーの上流（D11 の `--dns` の上流転送）に渡す。この場合 `--dns` の値は `resolv.conf` に直接は書かない。イメージの `/etc/hosts` は読まない（未信頼の rootfs のファイルを読む経路を作らない）
  - 生成条件の限定は host / none にだけ適用する（`--add-host` があれば `hosts`、`--dns` があれば `resolv.conf`）。rootful の bridge は上記のとおり `--dns` の有無に依らず `resolv.conf` を生成する。限定に当たらず生成しないものはイメージのファイルをそのまま使い、従来の挙動を変えない
  - 段は supervisor の start の手順 3〜7（作業スレッド・期限つき）で、launcher を作る前に作成と書き込みを終える。`apply_dns` は rename で inode が替わるため bind mount より前に済ませる。start のたびに作り直し（前回の残りを消してから排他作成）、supervisor 内の restart は同じファイルを使い回す
  - bind mount は launcher のオプションで core に渡し、pivot の前、検証済みの bind（#1915）と同じ段で適用する。ただし利用者の bind（`mounts[]`）の検証〔元が状態ルートの同一・祖先・子孫なら `BindSourceReachesStateRoot` で拒否。SEC-1〕には通さず、core 内部の専用の種別（`EtcFileMount`）として扱う。この種別の元は呼び出し側のパスではなく core が `state_root` と `<id>` から固定の形（`<state_root>/@container-etc/<id>/{hosts,resolv.conf}` の 2 つだけ）で導く（任意のパスを受けない。`@container-options` と同じ流儀）。利用者の bind の元が `@container-etc` を指す場合は従来どおり `BindSourceReachesStateRoot` で拒否し、緩めない。元のファイルは launch の時点で状態ルートから 1 要素ずつ fd 起点（`O_PATH|O_NOFOLLOW`）で開き直し、`@container-etc/<id>` が 0700・所有者 euid であること、ファイルが通常ファイル・所有者 euid・nlink 1 であることを確かめる（不適合は `FailedPrecondition`）。先は rootfs の fd から 1 要素ずつ辿る（`mount_destination` の検証）。rw で mount する（Docker と同等。書き換えても自分の生成ファイルにしか及ばない）
  - 先が symlink: 解決せず `InvalidArgument` で拒否を続ける（#3210 の決定。理由と利用者向けの文言は下の「先が symlink の扱い（#3210）」）。`/etc` が無い、または symlink: `InvalidArgument`。先のファイルが無い: `/etc` の fd の下に 0644 の空ファイルを排他作成してから mount する。`root.readonly` で先が無い: `FailedPrecondition`。利用者の `mounts[]`・tmpfs・注入ファイルと先が重なる: `InvalidArgument`
  - rootless は `SingleId`・`SubordinateIds` のどちらでも、元のファイルの所有者はコンテナの root に当たる uid で 0644 なので読める。mount はコンテナの user namespace が所有する mount namespace の中で行う
  - 後始末: start の失敗時は supervisor が自分で作ったものを消す。CLI の `delete` が成功した後に `@container-etc/<id>` を消す（`@container-options` と同じ条件）。plugin-cri は作らない
- **実装の補足（#1872。core 側の実装済みの範囲）**:
  - core の公開 API は `etc_files`（`create_etc_files`・`remove_etc_files`・`check_etc_overlaps`）と、launcher の起動オプション `LaunchOptions::with_etc_files`、pivot 前段の `exec::mount_etc_files`（`inject_files` の後・`mount_binds` の前。`PrePivotStep::EtcFiles`・`IsolationStage::MountEtcFiles`）。`CreateRequest`・`StateRecord` には何も足さない
  - `create_etc_files` は `<id>` が既にあれば `ALREADY_EXISTS` で拒否する。「start のたびに作り直す」は呼び出し側（supervisor。#1873・#3065）が `remove_etc_files` の後に `create_etc_files` を呼んで実現する
  - mount のモード: 既定は rw（D9 のとおり）。実効の `root.readonly=true` では ro で載せる（containerd の `containerMounts` が `readonly_rootfs` を hosts / resolv.conf の `Readonly` に写す挙動に揃えた、閉じた側の選択。一次情報の確認は #2859 に残し、違えば緩める）。ro のときに先が無いなら rootfs へ書かず `FailedPrecondition`
  - 元の検証は 2 段: launcher が fork 前に所有者・権限・nlink を検査して `(st_dev, st_ino)` を記録し、子（新しい mount namespace）が同じ正規化済みパスを辿り直して `(st_dev, st_ino)` と nlink 1 の一致を要求する（user namespace の中では uid が写像後の値になるため）
  - 実装済み（#1873）: supervisor の start の手順 4b（`prepare_cgroup`・`build_launcher`・`claim_start` の後、世代の照合の前。起動権の予約〔所有ロック〕を握った後でなければ並行する同じ ID の start の生成物を消し得るため）の `prepare_network` が `remove_etc_files` → `create_etc_files` → net の `append_add_hosts` / `apply_dns` を行い、失敗時はその場で巻き戻す。予約を握ったままの失敗（`DiscardClaim`）では、予約を手放す前に `release_network` で生成ファイルを消し、その後に cgroup を消す。予約を手放した後の失敗では別世代の生成物を守るため生成ファイルを消さず残す。cgroup の削除を確かめられない経路でも bind 元を消さない。生成と bind の選択は `NetworkOptions::etc_file_selection` の 1 関数で決まる
  - 実装済み（#1940）: rootless のユーザー定義名（pasta 構成）は、`--dns` の有無に依らず手順 4b で resolv.conf を生成して bind する。`--dns` が無ければ nameserver は pasta の `--dns-forward` と同じ `169.254.1.1`、あればその値（loopback は拒否）。`--add-host` があれば hosts も生成する（`NetworkOptions::etc_file_selection`）。`root.readonly` で先が無いと `FailedPrecondition`（上記の ro の扱いのまま）。pasta の置き場所（`@pasta/<id>`）は同じ手順 4b で、コンテナ単位のロック（`@container-options/@locks/<id>`）の下に期限つきで作り、削除も同じロックの下で行う。core の単一スレッド区間のフックは helper の回収だけを行い、置き場所の削除は launch 失敗の後始末（`PastaAttachingLauncher::adopt`）と `release_network` が担う
- rootful bridge の今の形（#3074）: `--dns` があればその値を書いた resolv.conf を作り、無ければ作らずイメージのものを使う（`NetworkOptions::etc_file_selection`）。**理由**: ヘルパーは起動するようになったが（#5837）、登録の無い名前を上流へ転送しない。上の決定どおりヘルパーのアドレスを書くと、コンテナの外の名前がどれも引けなくなる。ヘルパーのアドレスを書くのは #5837、`--dns` の上流への転送は #3072・#3523 で行う（順番は D18）
- 未実装: `RootfulHostRoot`（launcher が拒否。#2241）
- **先が symlink の扱い（#3210。NET-12・SEC-1）**: 解決せず拒否を続ける。理由:
  1. systemd-resolved 形（`/etc/resolv.conf -> ../run/systemd/resolve/stub-resolv.conf`）は、解決しても救えない。`/run` は実行時の tmpfs でイメージの tarball では空のため、解決先の親ディレクトリを作らない制約の下では結局拒否になる。救えるのは rootfs 内にある通常ファイルを指す symlink だけで、まれな場面と見込む（実イメージでの確認はしていない）
  2. 利用者の bind（`mounts[]`）は先の symlink を解決せずに拒否する（`bind_mounts.rs`）。etc の bind だけ解決すると方針が混ざる
  3. 影響は狭い。host / none では `--add-host` / `--dns` を指定したときだけ生成するため、フラグなしの起動は当たらない
  4. pivot 前の段に新しいパス解決の面を足さない。解決する方式は core の `sys` に `openat2(RESOLVE_IN_ROOT)` の新しい `unsafe` ラッパー（`EAGAIN` の再試行・`RESOLVE_NO_XDEV`・親と葉を分ける 2 段の解決・`check_etc_overlaps` の解決後パス対応）を要する
  - 利用者向けの文言（`InvalidArgument`・固定の英語。rootfs の値は含めない）: hosts は `/etc/hosts in the rootfs is a symbolic link; the container etc mount does not follow symbolic links (replace it with a regular file in the image)`。resolv.conf は同じ文頭で `(replace it with a regular file in the image, or remove it when the rootfs is writable)`。`/etc` 自体が symlink・非ディレクトリ・無い場合の拒否は変えない
  - 見直し条件は「残余・見直し条件」を参照
- **却下した案**: SUP-12 の `injected_files` の流用（親ディレクトリ単位の tmpfs で `/etc` 全体を覆い隠し、単一ファイルの bind は未対応）。CLI の create で生成する（restart と start のたびの再生成を同じ経路にできない）。イメージの hosts を写してから追記する。symlink の先の inode の上に mount する案、rw の rootfs で symlink を消して通常ファイルに置き換える案（rootfs の意味を未検討の形で変える）。解決先の親ディレクトリを作る案（オーナー判断が出たら見直す）。

### D10 ネットワーク定義の状態ストア（CORE-1）

- **決定**: 置き場所は net の新モジュールで、CLI・supervisor・`NetworkPlugin` の実装のどれからも使える。常駐デーモンを置かず、ファイルとロックだけで持つ。

```text
<state_root>/@networks/            0700・所有者 euid
├── @lock                          全体のロック
└── <name>/
    ├── definition                 FCNET1（FCOPT1 と同じ長さ接頭辞のテキスト・閉じた語彙。符号化と復号を同じ型に置く。REPAIR-2）
    ├── @lock
    ├── members/<container-id>
    ├── members-intent/<container-id>   attach 前の意図記録（D11）
    ├── realized
    ├── realized.intent                 作成・削除のカーネル操作中の意図記録（D11）
    ├── pending-reclaim/           既存の ReclaimStore の形を流用
    └── dns-helper
```

- 検証: 開くたびに fd 起点・`O_NOFOLLOW`。ディレクトリ 0700・ファイル 0600・所有者 euid・通常ファイル・nlink 1。違反は fail-closed（`PermissionDenied` / `FailedPrecondition`）。読み込みは上限（1 レコード 4 KiB）を検証してから確保する
- 排他: `flock` を `LOCK_NB` で取り直し、期限つきの backoff で待つ（既定 5 秒、超えたら `Timeout`。[state-lock-contention.md](measurements/state-lock-contention.md) の飢えの対策に倣う）。順序は全体のロック → ネットワークのロック（デッドロック回避）。`ls` は共有ロック
- 上限: ネットワーク数 256（D13 の subnet の pool と一致）。メンバー数は subnet の割り当て可能数（/24 で 253）。超過は作成前に `ResourceExhausted`
- 定義の中身: 名前、作成モード（`pasta` = rootless のインストール / `bridge` = rootful のインストール）、bridge なら subnet
- `network create`: 全体のロックの下で、名前の検証 → 予約名の拒否 → 存在の確認 → 定義の書き込み。カーネル資源は作らない。`network rm`: メンバーも孤児の記録も無いときだけ定義を消し、あれば `FailedPrecondition`。`network ls`: 定義の一覧（形式は既存の `list` に揃える）。`create --network <名前>`: 定義が無ければ `NotFound`。start でも再照合する（作成から起動までの削除を許さない）
- **実装済み（#3329）**: 照合は `NetworkStore::open_existing`（何も作らない読み取り専用の開き方）と supervisor の `container_options::network_definition::check_pasta_definition`（create と start で共有）。create はインストールの種別の判定（rootful・非 Linux は `UNIMPLEMENTED`）と pasta のフラグの有無の判定の後、pasta の解決（`--version` の子の起動）の前に照合する（存在しないネットワークのために子を起動しない）。無ければ `NOT_FOUND`、pasta 構成でなければ `FAILED_PRECONDITION`。start は手順 2c（pasta の再検証より前、ロック待ち 1 秒）で照合し直し、失敗は `FAILED_PRECONDITION`（`network definition no longer exists` / `network definition does not match the container`。`NotFound` だとコンテナの不在と区別できないため）。定義の消失は改ざんではないので SEC-4 の監査には記録しない。照合から pasta の起動までの間の `network rm` は、#3529 の参照走査で閉じている（#3575。下の決定）。pasta のコンテナはメンバー記録を持たないため、この PR の時点では `network rm` が使用中のネットワークも消せた（#3529 で拒否に決定。下記）
- **決定と実装（#3529・NET-6・NET-9・CLI-1）**: pasta 構成のコンテナが参照するネットワークは、作成済み・停止中・実行中のどれでも `network rm` が拒否する（上の「メンバーも孤児の記録も無いときだけ消す」を pasta にも適用する。新しい設計ではなく既存の決定の穴埋め）。`members/<id>` に pasta の記録を足す案は、`members/*` を読む既存処理（DNS ヘルパーの Reload・IPAM の再構築・detach の突き合わせ）が FCMEM1 を bridge の endpoint / アドレスの記録として扱うため採らない。方式は、`network rm` が（#3550 以降は net の全体排他ロックの下で）状態ストアの記録を一覧し、世代注釈を持つ記録ごとに起動オプション文書（FCOPT1）を読んで、作成世代が一致する文書の `network` が対象名を指すものが 1 件でもあれば `FAILED_PRECONDITION`（`network is in use by a container; delete the containers that use it first`、終了コード 5）で拒否する（実装は `crates/cli/src/commands/network_refs.rs`）。判定は、世代注釈なしの記録（plugin-cri・旧形式）は参照なし、一致する世代の文書が別名・`none`・`host`・無しなら参照なし、文書の欠落・世代不一致・読めない・権限不正・破損は判定不能で fail-closed に拒否（`network references could not be verified; inspect or delete broken containers first`）。定義が無い名前は走査せず `NOT_FOUND`。状態記録の無い文書（create の途中・失敗の残骸）は対象外。一覧と読み取りの間に delete された記録は飛ばす。走査は期限つきの作業スレッドで行い（REPAIR-5）、`network.refs.scan` で計測する（REPAIR-4）。回復手順は、参照するコンテナを `delete` する（判定不能の場合は壊れたコンテナを `delete` する）。CRI（plugin-cri）のコンテナは FCOPT1 を書かずユーザー定義ネットワークも使わないので対象外。残余だった create の定義照合から状態記録の作成までの間の窓は #3550 で閉じた（下の決定）。 見直す条件: オーナーが Docker と同じく使用中の削除を許す方針に変える場合
- **決定と実装（#3550・NET-6・NET-9・CLI-1・REPAIR-5）**: create の定義照合から状態記録の作成までの間の `network rm` の窓を、ロックの不変条件 2 つで閉じる。(1) **create（ユーザー定義名のときだけ）**: 早い段の読み取りだけの照合（D2。副作用より前の拒否）は残し、状態ストアを開いた後・`create_with_options` の直前に、net の全体の**共有**ロックを取って 2 回目の照合（`check_pasta_definition_locked`。写像は 1 回目と同じ `NOT_FOUND` / `FAILED_PRECONDITION` / net のコードを保つ `TIMEOUT`）を行い、起動オプション文書（FCOPT1）の書き込みと core の create（状態記録の作成）が戻るまで（成功でも失敗でも、失敗時の巻き戻しの後まで）ロックを放さない（`create_network::with_named_definition_held`）。保持区間に入るのはこの 2 つだけで、コンテナログの回収（最大 10 秒）と pasta の解決（子プロセスの起動）は区間の外に置く。(2) **`network rm`**: 全体の**排他**ロックを取り、そのロックの下で定義の存在確認（無ければ走査せず `NOT_FOUND`）→ 参照の走査 → net の `remove` の検査と削除までを行う（`GlobalLockGuard::get` / `remove`。排他のガードからだけ消せる。入れ子でロックを取り直さない）。これにより、rm の「ロック外の走査」と「排他の取得」の間に create が丸ごと入る窓も無い。以前の「走査は net のロックの外で行う」は、この方式で置き換えた（状態ストアを読む走査が排他ロックの保持を最大 10 秒延ばしうるが、有界で fail-closed）。create が共有ロックを持つ間に始まった rm は排他ロックの取得で待たされ、create の状態記録が見えるようになってから走査して `FAILED_PRECONDITION` で拒否する。共有ロック同士は両立するので、並行する create・start の手順 2c・`network ls` は互いを止めず、止まるのは `network create` / `rm`（排他）だけ。**ロックの順序**は「net の全体 → net のネットワーク → FCOPT1 の ID ロック」で一方向。状態ストアの `@lock` とイメージストアの `@lock` は 1 操作ごとに取って放す葉で、保持したまま他のロックを取らない（ID ロックの保持中に `@lock` を取る経路はある）。逆順（葉や ID ロックを持ったまま net のロックを待つ処理）は無い。start の手順 2c は `BundleLock`（手順 3 以降の `claim_start` で取る）より前にあり、どのロックも持たずに net の共有ロックを取る（#3575 で訂正）。手順 5 は `BundleLock` を持ったまま net のロックを取る（下の「既知の逆順」）。棚卸しは下の「ロックの取得箇所の棚卸し（#3575）」。ロックの待ちと保持中の待ちの期限は D15。注入試験は `crates/cli/src/commands/network.rs` の `net6_net9_cli1_3550_*`・`net6_repair5_3550_*`・`net6_cli1_3550_*`。rootful の bridge は D13（#3207 で承認済み）の実装（#3074 など）がまだ無い。
- **決定と棚卸し（#3575・NET-6・NET-9・CLI-1・REPAIR-5・REPAIR-12）**: (1) **start の手順 2c から pasta 起動までの窓は閉じている**。start の最中はコンテナの状態記録（Created・予約中の Running で pid なし・Running）と世代の一致する FCOPT1（`network <名前>`）が必ずあり、`network rm` は #3529 の参照走査で拒否する（文書の欠落・世代不一致も判定不能で拒否する fail-closed）。以前の「対象外の残余」は #3529 より前の記述で、陳腐化していた。2c の再照合は、状態ストアや文書の外部要因による消失・手作業の削除に対する多層防御として残す。ロックを手順 8 まで延ばす案は、入口スレッドと作業スレッドをまたぎ、fork で flock の fd を継承するため採らない。見直す条件: 参照走査の判定を緩める変更（世代注釈なしの記録を参照ありに数えない等）と、状態記録の無い start を許す変更。注入試験は `net6_net9_cli1_3575_rm_refused_during_start_reservation`（cli）。(2) **ロックの取得箇所の棚卸し**（本番のコード。試験領域を除く）。

| ロック | 本番の取得箇所 | 入る時点で保持 | 保持中に取る |
| ------ | -------------- | -------------- | ------------ |
| net 全体（排他） | `network create`、`network rm`（`commands/network.rs`）、plugin-net の各操作（`RecordedNetwork::with_prepared`。supervisor が RPC で頼む） | CLI はなし。plugin-net 自身もなしだが、頼む supervisor は start の手順 5 と失敗の巻き戻しで BundleLock を持つ（下の「既知の逆順」） | rm は状態ストアの `@lock`（`network_refs` の走査）。ID ロックは取らない（`net6_cli1_3575_rm_does_not_wait_on_id_lock`）。plugin-net は net のネットワーク単位 |
| net 全体（共有） | CLI create の `create_network::with_named_definition_held`、CLI create の早い段の `require_named_definition`、start の手順 2c（`start_entry::read_named_definition`）、start の手順 5（`attach_network` の中の `start_entry::bridge_network`。`read_named_definition` を呼ぶ。rootful）、`network ls` | 手順 5 は BundleLock（下の「既知の逆順」）。ほかはなし（2c は BundleLock・ID ロック・`@lock` のどれも持たない。`net6_net9_cli1_3575_step_2c_waits_on_net_lock_without_id_lock`） | with_named_definition_held のみ、FCOPT1 の ID ロック・BundleLock（待たない `lock_for_create`）→ 状態ストアの `@lock` |
| net のネットワーク単位 | net 内部（`recorded/*`・`reconcile.rs`・`dns_helper/*`）だけ。CLI・supervisor に取得箇所は無い | net 全体 | 状態ストア・ID ロックには届かない（net は core・supervisor に依存しない） |
| FCOPT1 の ID ロック | CLI create の `prepare_options_file`、CLI delete の後始末、supervisor の `pasta_attach` の置き場所の準備、plugin-cri の `remove_stale_bounded` | create のみ net 全体（共有）。ほかはなし | 状態ストアの `@lock`（`id_is_still_deleted`）。net のロックは取らない |
| 状態ストアの `@lock` | `FileStateStore` の各操作 | 呼び出し側による（葉） | なし |
| BundleLock だけ（待たない） | start と中断した start の回復（`StartReservation::lock_owner`）、delete（`delete_inner`）、孤児の rootfs の回収（`reap_published_orphan`）。取れなければ `FAILED_PRECONDITION` で断るか、回収を見送る | 孤児の回収は create の中なので、名前のネットワークなら net 全体（共有）。ほかはなし | 状態ストアの `@lock`。start は手順 5 で net 全体（下の「既知の逆順」） |
| 既知の逆順（#6120）: net 全体と BundleLock | CLI create（`with_named_definition_held` → core の `lock_for_create`）は net 全体（共有）→ BundleLock。start の手順 5（`attach_network`）は BundleLock → net 全体（`bridge_network` は共有、plugin-net は排他） | 左の順のとおり | 下の条件を守る限り、待ち合って止まらない |

取得箇所は `grep -rn 'lock_global_shared\|lock_global_exclusive\|lock_network\|check_pasta_definition\|read_named_definition\|read_definition\|acquire_lock\|BundleLock::acquire\|acquire_waiting\|NetworkStore::open' crates` で列挙する（`crates/net` 内部と試験領域を除く）。取得箇所を増やす PR は、この表と上記の試験を更新する。依存の向きにより、葉のロックの保持中に net のロックを取れる経路は構造的に無い（net は core・supervisor に依存しない）。逆順が見つかった場合は、本表に「既知の逆順（追跡 issue）」として足し、修正は別の PR で行う。取得箇所と `acquire_waiting` の呼び出し元は、CI の `make check-lock-sites`（`scripts/check-lock-sites.sh` の許可リスト。#6126）が照合し、増減すると落ちる。

**BundleLock の条件（#6120・NET-1・REPAIR-5）**: net 全体のロックを握ったまま BundleLock を待たない。上の「既知の逆順」が待ち合って止まらないのは、次の 3 つがそろっているからである（コードを読んで確かめた。並べて走らせる試験は無い）。

- create 側の BundleLock は `try_lock`（`BundleLock::acquire_resolved`）で、取れなければ待たずに `FAILED_PRECONDITION` を返し、net のロックも放す
- start 側の net のロックの待ちには期限がある（`bridge_network` は接続の期限から作成と接続の分を引いた残り。plugin-net は `DEFAULT_LOCK_TIMEOUT` の 5 秒と RPC の期限）
- BundleLock を待って取る（`acquire_waiting`。最大 1 秒）のは、`up` の bundle の書き込み（`lock_bundle_for_write`）と supervisor の再 launch（`lock_for_relaunch`）だけで、どちらも net 全体のロックを握っていない

create 側を BundleLock を待つ取り方に変えると、create は net 全体を握って BundleLock を、start は BundleLock を握って net 全体を待ち、期限が切れるまで両方が止まりうる。そのため `lock_for_create` を待つ取り方に変えてはいけない（`net1_repair5_6126_lock_for_create_does_not_wait` と `make check-lock-sites` が落ちる）。

- **理由**: CLI に特権が無くても動き、CORE-1・D-19 と整合する。
- **却下した案**: 常駐デーモン。core の StateStore への同梱（core の型が変わり、net の状態は plugin 側も使う）。serde / toml（依存の承認が要る）。

### D11 プロセスをまたぐ各状態の持ち方

| 項目 | 持ち方（決定） |
| ---- | -------------- |
| ネットワーク定義 | D10 の `definition` |
| `CreatedNetwork`（作成済みのカーネル資源） | `realized` に bridge 名・ifindex・所有トークン・nft テーブル名・テーブル handle・gateway・subnet を記録する。`create_network` の成功後に書き、`delete_network` の成功後に消す。カーネル操作の前に意図記録（`realized.intent`。操作の種類・bridge 名・所有トークン・予約した subnet）を fsync して書き、成功後に `realized` へ置き換える。操作後・記録前に SIGKILL されても意図記録が残るため、次の特権操作の先頭が所有トークンでカーネルを照合し、実在し、かつ全構成の完成（アドレス設定・up・nft テーブルの作成と、記録する handle の取得）を確認できたときだけ `realized` に昇格する。所有トークンが一致しても未完成（トークン設定の後、アドレス設定・up・nft テーブル作成の途中で SIGKILL された部分状態）の場合は、昇格せず意図記録を残したまま、不足している操作を冪等に完了させるか、完了できなければ所有トークンで照合できた資源だけを逆順に巻き戻して意図記録を捨てる（巻き戻しの失敗は `FailedCreateClaim` 相当の回収待ちとして残す。特権操作の後始末・REPAIR-3）。実体が無ければ意図記録を捨てる。`FailedCreateClaim` は失敗を受け取れる経路でしか生成できないので、クラッシュの回収はこの意図記録が担う |
| 静的 IPAM | 独立したカウンタを持たない。全メンバーのアドレスと隔離（結果不明で保持した）アドレスから、ネットワークのロックの下で操作のたびに `StaticIpam` を組み立て直す（数え違いが起きない） |
| メンバー（attach） | `members/<id>` に endpoint・アドレス・公開（受け口と nft の rule handle）・`--dns` の上流を記録する。attach の前に意図記録（別ディレクトリ `members-intent/<id>`。割り当てるアドレス・endpoint 名・所有トークン）を fsync して書き、成功後に `members/<id>` を作って意図記録を消し、detach の成功後に `members/<id>` を消す。ContainerId はドットを許すため、確定記録（`members/`）と意図記録（`members-intent/`）はディレクトリで名前空間を分け、拡張子による判別は行わない。IPAM の再構成は `members/*` に加えて `members-intent/*` のアドレスも使用中として数えるため、クラッシュで未記録になった endpoint のアドレスを再割り当てしない。意図記録が残っていて実体が無いものは次の特権操作が掃除する。取り残しは既存の `FailedAttachClaim` と `.owned/<endpoint>` |
| DNS ヘルパーの参照カウント | カウンタを持たず、メンバーの記録の件数を正とする（ロックの下で数える）。0→1 で起動、1→0 で停止（NET-7）。停止は plugin-net が、切り離しの結果によらず、ネットワークをロックした後の接続の失敗と、削除でも、ロックの下で「今メンバーが居ないか」を見て行う（#5837。前との差で決めないので、止め損ねたヘルパーは次の要求が片付ける）。起動も plugin-net が、接続のたびに「今動いているか」を見て行い、落ちていれば作り直す（D15「DNS ヘルパーの起動の期限」） |
| 親からの切り離し | ヘルパーを `setsid` と二重 fork で親から切り離して起動し、`dns-helper` に pid・`/proc/<pid>/stat` の開始時刻・boot id を記録する。停止時は記録の pid から `pidfd_open` で pidfd を先に取得し、その pidfd が指すプロセスの開始時刻（`/proc/<pid>/stat`）と boot id を記録と照合して同一性を確かめる（取得後に照合するため、照合と操作の間の pid の再利用で別プロセスを対象にしない）。同一でなければ何も送らず記録を古いものとして扱う。以降の期限つきの待機（pidfd の可読化）と強制停止（`pidfd_send_signal` の SIGKILL）はすべてその pidfd に対して行い、pid 番号へのシグナル送信はしない（制御 UDS の停止要求 → pidfd で期限つきで待つ → 超えたら pidfd へ SIGKILL）。pidfd_open が使えないカーネルでは停止を行わず `Unimplemented` で報告する。`Drop` で止める今の形は試験専用に残す |
| 名前の登録経路 | ヘルパーはメンバーの記録を正として読み込む。登録側は記録を書いた後に制御 UDS（`<name>/dns.ctl`・0600・`SO_PEERCRED` で uid を照合。PLUG-12）へ `Reload{generation}` を送り、`Loaded{generation}` の ack を期限つき（既定 2 秒）で待つ。フレームは型付きの長さ接頭辞（REPAIR-2）。ack が無ければ attach を失敗にする |
| `_` を含むコンテナ名 | DNS に登録しない（fail-closed）。`-` などへの写し替えはしない（名前の衝突・取り違えを起こさないため。写し替えと衝突時の「どちらも登録しない」へは後から広げられる）。コンテナの作成・起動は失敗させず、その名前だけを DNS に載せない: 呼び出し側は `DnsName::new` の失敗を受けて名前を付けずに attach し、ヘルパーは RFC 1123 に通らない ID を登録しない（#3553・NET-5・NET-12。2026-11-24 のオーナー判断） |
| `--dns` の上流転送 | メンバーの記録の `--dns` から、ヘルパーが読み込みのたびに `ForwardingHandler` をコンテナのアドレス単位で組む（製品の経路）。upstream の検証は net の既存関数 |
| ポート予約（`PortRegistry`） | 同じ状態ルート内では、全ネットワークのメンバーの公開を全体のロックの下で集めて照合する。状態ルートをまたぐ衝突（CLI と plugin-cri の `.cri`、別の `--root`）はファイルを共有しても保証できないので、カーネルを正とし、公開の前に全 `fandhe_net_*` テーブルの DNAT を GETRULE で dump して照合する。nft は同一の受け口の重複を拒否しない（`publish.rs` の契約）ため、照会と投入の間に別の `--root` が割り込むと両方が「競合なし」と判定して二重に投入できる。これを nf_tables の版番号（更新のたびに進む、net namespace に 1 つの番号）で防ぐ（#3191・NET-3・SEC-1）。手順は、(1) 版番号を読む → (2) その版を作った更新の終わりを待つ（版が先に進み、ルールが後から dump に出るため） → (3) dump して照合する → (4) その版番号を付けて DNAT を投入する。間に別の更新が入っていればカーネルが投入を断り、何も入らない。DNAT を入れる関数は 1 つ（`network::send_dnat_batch`）で、版番号を付けずに入れる道は持たない。(1) へ戻ってやり直すのは、版番号が古いと断られたときと、読み取りが失敗して版番号が進んでいたときだけで、投入の結果が分からないときはやり直さず予約を残す。やり直しは接続・公開の期限を共有し、残りが 1 秒を切れば `Timeout` で断る。投入を送る前の照合の失敗と時間切れは「入っていない」と確定しているので、予約とアドレスは戻る（送った後の時間切れは結果が分からないので残す）。弱い所は 3 つ。① 版番号は無関係な更新でも進むので、ネットワークが 256 個ほど・ルールが約 3 万で、毎秒 100 回ほど変わり続けるホストでは、公開が 5 秒の時間切れで断られる（二重の公開にはならない）。② やり直す間は全体のロックを放さないので、同じ保存先のほかの接続も待つ。③ 公開の後から手動の nft で入る規則と、legacy の iptables の規則は防げない。以前の決定（専用グループ `fandhe-net` だけが開けるロックのファイルと、投入後の dump での事後確認）は実装せずにやめた（オーナー判断 2027-01-01。理由は [#3191 の決定のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/3191#issuecomment-8282188305)）。ホストのアプリが待ち受けているポートへの公開は、予約の前に 1 回 `/proc/net/{tcp,tcp6,udp,udp6}` を読んで `AlreadyExists` で断る（`network::host_listeners`。利用者の承認 2027-01-01）。DNAT はホストのソケットより先に効き、通せばアプリに外から届かなくなるため。見るのは TCP の待ち受け中と UDP の未接続で、公開先のアドレスか全アドレスで待つもの（IPv4 に写した IPv6 を含む）。読めない・形の分からない・上限を超えた一覧は公開を失敗にする（IPv6 が無効で `tcp6`・`udp6` が無いときを除く）。断りすぎるのは、IPv6 だけで待つアプリ（全アドレスで待つものと見分けられない）、UDP の一時的な送信元ポート、1 つのインターフェースに縛って全アドレスで待つソケット（`SO_BINDTODEVICE`。一覧に縛り先が出ない）。防げないのは、照合の後に待ち受けを始めたアプリ、docker-proxy を切った docker の公開（待ち受けるソケットが無い）、一覧を読む間にほかのソケットが増減したときの読み落とし。rootless の pasta は対象外で、pasta 自身がホスト側のソケットを bind するため、kernel の bind 衝突に任せる。受け口を特定できない保持（`members-intent/*`・ルールの一覧が無い quarantine の請求書）は予約表に登録せず、公開前の dump が検出する。組み直しの不完全の印はプロセスごとの値で、各プロセスが最初の `reserve` の前に自分で組み直す（#3433）。結線する側は `PortRegistry::awaiting_rebuild()` / `with_shared_file_awaiting_rebuild()` で作り、組み直す前の受け口を伴う `reserve` を `FailedPrecondition` で断つ（#3477） |
| 公開先のアドレスの検査（NET-1・NET-3・SEC-1・#5838・#6173・#6174） | rootful の公開は、公開先がホスト自身の IPv4 アドレスと完全に一致するときだけ投入する。公開の DNAT は `prerouting` と `output` に入るため、ホストが持たないアドレスを許すと、そのアドレス宛ての通信（ホスト発・転送）をコンテナへ横取りする。受け口の予約と dump の照合の前に、ホストの netns の `RTM_GETADDR` を dump して `IFA_LOCAL` と比べる。fandhe のネットワークのサブネット内（gateway を含む。別の状態ルートの bridge も所有トークンの接頭辞で見分ける）は、一致しても断る（gateway は DNS ヘルパーの待ち受け先のため）。`bind` の成否では判定しない（broadcast や `ip_nonlocal_bind=1` でも成功する）。違えば `FailedPrecondition`、照会に失敗したら公開を断る（fail-closed。REPAIR-5）。規則は `fib daddr type local` を条件に持ち、公開先がホストのアドレスである間だけ当たる。fib の無いカーネルでは公開を断る（規則のバッチごと `ENOENT` になり、RPC の接続は `FailedPrecondition`。条件の無い規則へは落とさない。NET-1・SEC-1・#6173）。ネットワークの作成は、bridge にアドレスを付ける前と nft テーブルを入れる前に、全 `fandhe_net_*` の公開先を照合し、サブネットに入るものがあるか規則を読めなければ `FailedPrecondition` で断り、作りかけの bridge を片付ける。公開の側も、版番号を読んだ後にホストのアドレスを見直す。どちらも照合した版番号で入れるので、同時でも片方しか成功しない。nftables の更新が絶えず期限までに終わらなければ、作成も `Timeout` で断る（#6174）。start が利用者に返す文には、重なった公開を載せない（SEC-1。調べ方は [network-reclaim-recovery.md](../setup/network-reclaim-recovery.md)「観測の方法」）。残る制限: (1) アドレスが外れる前から張ったままの接続と、同じ送信元ポートで送り続ける UDP は、conntrack が切れるまでコンテナへ届く。(2) アドレスが外れても、規則は切り離しか公開の解除まで残る。外れている間は当たらないが、別の用途（ほかの道具の bridge など）でホストへ戻ればまた当たる。断るのは fandhe のネットワークの作成だけで、ほかの道具が付けるのは止められない。(3) down の interface に付いたアドレスもホストのものとして扱う。(4) VRF に属すアドレスへの公開は、VRF の中のプロセスからのホスト発の通信に当たらない。外からの着信は arm64 の Linux 7.2.12 で届くことを確かめたが、それより前のカーネルと x86_64 の VRF は未確認。(5) 条件の無い古い版が入れた規則は、そのコンテナを切り離すまで元の形で残る（受け口と転送先は今の形と同じに読む）。今の形の規則を古い版は読めないので、古い版へ戻す前に公開中のコンテナを止める |
| 接続の中の公開（NET-1・NET-3・REPAIR-4・REPAIR-5・#5838） | plugin-net は公開を接続と同じ 1 操作で行い、解除は切り離しに任せる。公開があるときだけ、全体の排他ロックの下で、対象のネットワークをロックする前に、待ち状態の予約表を全ネットワークの記録から組み直す（組み直しは各ネットワークを自分でロックするため、下の #3477 のメモの `reconcile` → 組み直しの順にはできない。未照合のネットワークでも、確定記録の受け口は読める）。不完全なら `FailedPrecondition` で、意図記録も netns も作る前に断る。`unknown_port_holders`・`conflicts`・`broken` の件数は、どれかが 0 でなければ stderr の 1 行（`op=net.attach.port_rebuild`）に出す。公開の照会と投入は、要求の受付から 5 秒（ロック待ちと組み直しを含む）までに終える。残りが 1 秒を切れば始めずに `Timeout` で断る（途中で切れると、DNAT が入ったか分からない残りになるため）。組み直しも、ネットワークを 1 つ読む前ごとに同じ残り時間を見て、切れていれば途中で `Timeout` にする（#6138。全体の排他ロックを持ったまま読み続けないため。読み始めた 1 つと、読み終えた後の登録は止めない）。組み直しの時間は、上限の 256 ネットワーク × 256 メンバーで測ると 1 秒を超えた: 1 メンバー 1 公開で、キャッシュを捨てた直後が 3.1〜3.3 秒、続けて読むと 1.2〜2.5 秒。1 メンバー 64 公開（上限）で 5.7〜10.8 秒（打ち切りを入れる前の値。release ビルド、Mac の上の Linux VM〔aarch64・10 CPU〕の ext4、2026-12-31）。このため、上限に近い規模では公開つきの接続が `Timeout` になりうる。公開の無い接続は組み直しも照会もしない。切り離しとネットワークの削除は、組み直していない予約表を渡す（予約表は要求ごとに捨て、共有ファイルを使わないので、解放する予約が無い）。RPC の `attach` の要求は、公開の列 `publish`（`{protocol, host_addr, host_port, container_port}`）を必須の欄として持つ。空の列が公開なしで、欄の省略・65 件以上・不正な要素は復号で断って切断する。公開できないアドレス（`0.0.0.0`・loopback 等）は `INVALID_ARGUMENT` の応答で断り、接続は続く。上限の 64 件は DNAT 128 本の ACK と echo を 1 バッチで返すので、netfilter のソケットは受信バッファを既定より広げて開く（既定のままだと 64 件で `ENOBUFS` になる）。supervisor は start の `-p` を写して渡す（D15 の期限の中。書けるのはホストの IPv4 アドレスを書いた指定だけ）。未実装: CLI の `-p` はまだ解禁しない（#5839）。別の状態ルートとの同時の投入は、上の行の版番号で防ぐ: 同じ受け口を同時に公開すると片方だけが成功し、もう片方は `ALREADY_EXISTS` になる。nftables の更新が絶えず期限までに終わらなければ `TIMEOUT` で断り、ルールも記録も残さない（#3191） |
| 公開ハンドルの再起動後の復元 | dump ではなく永続化で復元する。メンバーの記録の rule handle とテーブル handle を照合し、テーブルが作り直されていた（handle が違う）ら、その rule handle は古いので削除に使わず報告する |
| attach 済みコンテナの detach | net に、コンテナ単体の切り離し（`unpublish_container_port` で公開を個別に解除 → veth → pin → IPAM の記録）を足す。`NetworkPlugin::detach` の attach 済みの `Unimplemented` をこれで埋める |
| masquerade と `ip_forward` | net に `bitwise` / `meta` の expr と、postrouting の masquerade（出口が bridge 以外）を足す。host の `ip_forward` は net が変更しない方針のまま（NET-10 の診断で案内する） |
| `eth0` へのリネーム | attach で peer を netns へ移した後、`IFLA_IFNAME` で `eth0` に変える（`LinkSet` に足す） |

D11 の実装状況（#3346・NET-1・NET-7・REPAIR-4）: 残った `realized.intent` のカーネル照合と実体の無い `members-intent/*` の掃除は `crates/net/src/network/reconcile.rs` が行い、`recorded` の Linux ラッパー 4 本の先頭と公開入口 `reconcile_network_recorded` から呼ぶ。判定表と残余は同ファイルのモジュール doc を正とする。表の記述との差は 3 点ある。(1) 巻き戻しに失敗したときは、`FailedCreateClaim` 相当の請求書へ移さず意図記録を残して次の照合が再試行する（`@networks` 経路で作成・削除の請求書を消費する結線が未実装で、移すと別の記録で同じく止まるだけのため）。(2) `RealizedIntent`（FCRIN1）に gateway を必須項目として足した（昇格で `realized` を組み直すため。出荷済みの書き込み側が無いので magic は変えず、旧形式は `DataLoss`）。(3) pin の不存在確認に置き場が要るため、`attach` が仕様の `netns_dir` を `members-intent`（FCMIN1 の任意項目 `netns-dir`）に記録し、掃除は意図記録ごとの置き場で確かめる（接続ごとに置き場が違いうるため、呼び出しごとの単一の置き場は使わない。置き場の無い旧形式は `PinUnknown` で残す）。`delete_network_recorded` の先頭の照合が前回途中で落ちた削除を完了させたときは、それを成功として返す。`members-intent` は、確定記録・attach の請求書・host veth・pin・DNAT の帳尻のいずれかで実体の存在を否定できないものを消さない（送信元の守りの表〔D18〕はまだ見ない。#6187）。掃除が消さずに残した意図記録のうち、自分のものと証明できた DNAT・host veth・守りの表・pin だけが残ったものは、同じコンテナの detach が回収する（D12 の「再送」。#5833・#5838）。手動回収は `docs/setup/network-reclaim-recovery.md`。

#### 請求書の回収（NET-1・SEC-1・REPAIR-4・REPAIR-5・#5834）

接続の失敗で残った請求書（`pending-reclaim/attach/<endpoint>`）は、`reclaim_attach_recorded`（`crates/net/src/network/recorded.rs`）が
回収する。plugin-net の切り離しの RPC（`crates/plugin-net/src/recorded.rs`）が、確定記録・意図記録の片付けの前に呼ぶ。
次の全部が成り立つときだけ、残りの DNAT・veth・送信元の守りの表・pin を自分のものとみなす。1 つでも欠ければ何も消さず、請求書も残して断る。

1. ネットワークの排他ロックを持ち、`realized.intent` が無く、`realized` の世代（boot ID と network namespace）が今と一致する
2. 請求書のトークンが `realized` の所有トークンと一致する。トークンは作成のたびに変わり、請求書が残る間はネットワークを
   削除できないので、1 と合わせて、今の boot の、このネットワークの請求書だと言える
3. 請求書がアドレスやポートを隔離していない（`quarantine=0`）。隔離つき（`quarantine=1`）は DNAT とアドレスが残りうるため、
   次も全部成り立つときに限る（NET-3・#5838）
   - 同じ endpoint の意図記録がちょうど 1 件あり、そのトークンが請求書の接続のもので、置き場が 5 の置き場と同じ。請求書は
     アドレスを持たないので、意図記録が無ければ、もう別のコンテナへ払い出されたかもしれず、断る
   - 専用テーブルの所有トークンとハンドルが `realized` と一致する。作り直したテーブルでは、ルールのハンドルの意味が変わる
   - 意図記録のアドレスを、ほかの確定記録・意図記録が使っていない
   - そのアドレス宛ての DNAT は、全部が `prerouting` か `output` にあり、ハンドルを読め、接続 1 回の上限（128 本）を超えない
4. 同じ endpoint の確定記録が無い。稼働中の veth と pin も 5〜6 の証明に通るため。意図記録は回収を妨げず、触らずに残す
5. pin: 請求書が pin の置き場の識別子（v3・v4 の `pin-dir`）を持ち、呼び出し側の固定設定の置き場を開いた fd の `dev`・`inode` と
   一致する（所有者と権限の検査にも通ること）。そのうえで、所有記録 `.owned/<endpoint>` の接続トークンとカーネルの実体が
   一致するか、pin が無い。照合・pin の有無の確かめ・削除は同じ fd で行い、パスを開き直さない
6. host veth: 別名が接続トークン（`<所有トークン>/ep/<endpoint>/g/<世代>`）と完全に一致し、master が無いか自分の bridge で
   ある。または、接続時の名前でも別名でも link が見つからない（探し方は残余 1）
7. 送信元の守りの表（D18。veth を挙げた請求書でだけ見る）: ユーザーデータが 6 と同じ接続トークンと一致するか、表が無い。
   chain の有無は問わない。照会に失敗したら断るが、`CAP_NET_ADMIN` が無くて読めないときだけは、表があるものとして消す段へ進む。
   同じ権限が要る削除が失敗して止まり、表・pin・請求書が残る

- 置き場の識別子が無い古い請求書（v1）は、netns を挙げていれば断る。別の置き場を見て「pin が無い」と誤り、元の pin を残して
  請求書を消すのを防ぐため。veth だけを挙げた v1 は置き場を見ないので回収できる。v2 も `pin-dir` を持たないので同じ
- ホストの再起動をまたいだ請求書は、置き場の識別子に関わらず 1 で断る。請求書の boot ID は v4 にしか無いので、`realized` の世代と
  トークンの一致で代える。再起動で `dev`・`inode` が変わった場合も、別の置き場がたまたま同じ値になった場合も、カーネルも置き場も
  見る前に断るので、区別は要らない。片付けは手動
- 同じ boot の中で識別子が変わる（置き場の作り直し・別名への移動・上への重ねマウント・設定の変更）と、5 で断る。値が一致するのは、
  同じディレクトリか、元のディレクトリが消えて番号が再び使われたときだけ。後者は、中の pin のファイルも先に消えている
  （空でないディレクトリは消せず、ファイルシステムごと消えたなら pin も無い）
- 対象は、請求書が残りとして挙げた資源だけ。隔離つきなら、意図記録のアドレス宛ての DNAT・veth・守りの表・pin の全部。全部を証明して
  から DNAT、veth、守りの表、pin、請求書、意図記録の順に消す。DNAT はハンドルで消し、もう一度照会して残りが無いと確かめてから次へ進む。
  DNAT の証明に要る意図記録が最後まで残るので、途中で失敗しても、もう一度呼ぶと、既に無いものを回収済みとして続きから片付く
- 期限は全体で 1 つ。証明の間に過ぎたら何も消さない。veth を消した後に過ぎたら、残りの表・pin と請求書を残して `TIMEOUT` を返す
- 意図記録だけが残る接続も同じ順で片付ける。3 の下の 4 つのうちテーブル・アドレス・DNAT の照合は、そのアドレス宛ての DNAT が
  あるときだけ拒否に使う
- `detach` の失敗で veth か pin が残った請求書は、隔離つきで意図記録が無いので、3 で断る
- 請求書と確定記録の両方がある接続は、`detach_container_recorded`・`detach_member_recorded`・この回収のどれも断る。確定記録だけを
  消すと請求書が残り、以後の接続と削除を断り続けるため。自動の出口は無く、請求書を古い入口 `reclaim_failed_attach` で片付けてから
  切り離す（`docs/setup/network-reclaim-recovery.md`「確定記録と請求書の両方が残ったとき」）
- 残余 1: 接続時の名前の link が無ければ、link の全件から `IFLA_IFALIAS` が接続のトークンと一致するものを探す。一覧を最後まで読めないとき（全体の期限切れ・netlink の応答の上限〔16 MiB・262,144 件〕の超過・`NLM_F_DUMP_INTR`・壊れた応答）と、2 本以上が一致したときは断る。別のプロセスが名前を変えた veth のうち、`IFLA_IFALIAS` も消されたか変えられたもの、`IFLA_IFALIAS` を付ける前に接続が落ちたものは見つけられず「無い」とする。別の netns へ移された veth も同じ
- 残余 2: 請求書のフラグを信じる。`veth=0`・`netns=0` の資源は見ずに請求書を消す。請求書は状態ルートの所有者だけが書ける
- 残余 3: 証明と削除の間に短い窓がある。link は証明した ifindex で消し、pin は消す直前にもう一度証明する。DNAT はハンドルで消すので、
  この間に、ネットワークのロックを取らない別の root が同じ名前のテーブルを作り直すと、別のルールを消しうる（公開の解除と同じ）

請求書が残るコンテナの切り離しを RPC で頼んだときの応答は、次のとおり。

| 場面 | 応答 | 残るもの |
| ---- | ---- | ---- |
| 残りの全部を自分のものと証明して片付けた | 成功。続けて接続し直せ、ほかに記録が無ければネットワークも削除できる | なし |
| 証明した後、消す途中で失敗した（期限切れを含む） | `INTERNAL`（`failed to finish reclaiming the endpoint: ...`） | 請求書か意図記録。もう一度頼むと続きから片付く |
| 証明できない（上の 1〜7 のどれかが欠ける。隔離つきで意図記録が無い、確定記録もある場合を含む）。証明を終える前に期限が切れた・権限が無い（守りの表を読む権限だけは 7 のとおり） | `FAILED_PRECONDITION`（`endpoint has a pending reclaim record: <理由> (<コード>)`） | 全部。何も消さない |
| 同じネットワークに読めない請求書が 1 件でもある | `INTERNAL`（`DATA_LOSS: ...`） | 全部。何も消さない |
| 消した記録の置き場を同期できない。つながっていないコンテナの切り離しでも起きる | `INTERNAL` | 消した記録は見えない（クラッシュの後に戻りうる）。故障が直ってから頼み直すと `NOT_FOUND`。消す前の意図記録があれば残り、頼み直すと続きから片付く |

- 意図記録も残っていれば、請求書の回収に続けて片付ける。2 つの記録は別々に証明するので、請求書の分を片付けた後に意図記録の分を
  証明できないと、意図記録だけが残って `FAILED_PRECONDITION`（意図記録だけが残る場合と同じ文言）になる。隔離つきの請求書なら、
  意図記録の資源も消した後なので `INTERNAL`（もう一度頼む）にする（#5838）。期限は両方で 1 つ
- 請求書を消した後の同期だけに失敗したときは、その場で 1 回だけやり直す。請求書がもう無くても、置き場の同期が通るまでは成功と
  しない（クラッシュの後に請求書が戻りうるため）。通れば成功、また失敗すれば `INTERNAL`。請求書があったことはロックの下で
  確かめてあるので、「初めから何も無い」（`NOT_FOUND`）とは混ざらない
- その `INTERNAL` の後に頼み直すと、消した記録はもう見えない。そこで、成功か `NOT_FOUND` を返す前に
  確定記録・意図記録・請求書の 3 つの置き場を同期し直し、失敗したら `INTERNAL` を返す（#6068）。まだ無い置き場は飛ばす。
  成功の前にも 3 つとも見るのは、接続や前の切り離しが先に消した記録（確定記録を書いた後の意図記録など）の同期も失敗しうるため
- 接続とネットワークの削除も、意図記録を書く前に同じ 3 つの置き場を同期し、失敗したら `INTERNAL` で断る。
  途中で落ちた前の操作の照合は先に済んでいるが、新しい資源は作らず、作成済みの bridge も消さない。
  消したはずの記録が後で戻ると、接続では同じアドレスと endpoint を新しい接続と取り合い、削除では bridge が無いので所有を
  証明できず、手動の回収しか残らないためである
- 作成の請求書は、途中で落ちた作成の照合が消す。照合は、請求書がもう見えなければ置き場（`pending-reclaim`）を同期し直してから、
  作成の意図記録を消す。失敗すれば意図記録が残り、作成と削除は `INTERNAL`、接続と切り離しは今までどおり
  `FAILED_PRECONDITION` で断る。残った意図記録が印になるので、同じ起動の間なら、次の作成か削除が同期からやり直して収束する
- 同期できない間にホストが再起動しても、残った意図記録は、次の作成か削除の照合が片付ける（下の「再起動の後の未完了の操作」）
- 定義だけがあって記録が 1 つも無いネットワークを `NOT_FOUND`（`network does not exist`）と答える前は、`realized` と
  `realized.intent` の置き場であるネットワークのディレクトリを同期し、失敗したら `INTERNAL` を返す。接続・切り離し・削除で同じである。
  作成は、意図記録を書くときに同じディレクトリを同期する
- ネットワークのディレクトリごと無いときは、同期せずに `NOT_FOUND` を返す。3 つの記録は定義と一緒に消えていて、定義の削除は
  `@networks` を同期できてから成功を返す。残余: 定義の削除の同期と、その後に名前を戻す操作の両方に失敗すると、同期し直す相手が無い
- この同期は毎回行う（記録が見えないことは、削除がディスクに届いた証拠にならないため）。計測は `network.store.reclaim_sync` に
  1 回の呼び出しを 1 件として分け、請求書の書き込み・削除の件数（`network.store.reclaim_write`）を増やさない
- 毎回の同期が要らない形は採らない。同期の失敗をメモリに覚える形は、受け口が要求ごとにストアを開き直し、プロセスも替わるので
  残らない。印のファイルを置く形は、印を書く・消すにも同じ同期が要る。`syncfs` で 1 回にまとめる形は、同じファイルシステムの
  ほかの書き込みまで待つ。毎回の同期を足しても、手元（btrfs）の接続・切り離し・削除の時間に、揺れを超える差は出なかった
- 請求書もほかの記録も無いコンテナは、今までどおり `NOT_FOUND`

#### 名前を変えられた veth の切り離し（NET-1・SEC-1・REPAIR-4・#6069）

接続時の名前の link が無ければ、`IFLA_IFALIAS` が接続のトークンと一致する link を全件から探す。道は 2 つある。

- 生きたハンドルからの切り離し（`detach_container`・`detach_container_recorded`）と、`delete_network` に渡した接続。ifindex を
  持つので、同名の別 link（ifindex も別名も違う）に替わっているときも探す
- 記録だけからの切り離し（`detach_member_recorded`）と、接続の失敗の回収（`reclaim_failed_attach`）。ifindex を持たないので、
  同名の link が別名を変えられた自分の veth かを見分けられない。同名の別 link があれば今までどおり断る

| 一致した link | 動き |
| ---- | ---- |
| 無い | 「もう無い」として、pin とアドレスの片付けへ進む |
| 1 本 | 名前で見つけたときと同じ証明（ifindex がハンドルと同じ〔持つ道だけ〕・master がこのネットワークの bridge）を通れば、その ifindex で消す。通らなければ断る |
| 2 本以上、または一覧を最後まで読めない（上の残余 1 と同じ条件） | 断る |

- 断ったときは link・pin・アドレス・確定記録（回収では請求書）を残す。切り離しでは公開のルールを veth より先に消すので、ルールは
  もう消えている。plugin-net の RPC の応答は、取り残しがあるので `INTERNAL`
  （`<理由> (<コード>); N resource(s) left behind`）になる
- 原因が直ってから頼み直せば片付く。例外は 2 つある
  - `detach_container_recorded` は失敗のたびに請求書を保存する。一覧の読み取りの一時的な失敗でも、その後は確定記録と請求書の両方が
    残ったときの手順になる
  - 生きたハンドルからの切り離しが断られ、請求書の回収へ移ったとき、元の名前を別の link が使っていれば、その link を消すか改名する
    まで断る
- 探す手がかりを ifindex でなく別名にした理由: ifindex は使い回されるので、その番号の link があっても自分の veth の証拠に
  ならず、結局は別名を照らすことになる。別名で探せば 2 本の一致にも気づける。ifindex は、見つけた link の証明の条件にだけ使う
- 名前で見つかる普段の切り離しでは、一覧を読まない
- 残余: 見つけられない veth は、上の残余 1 と同じ。`veth=0` の請求書が確かめるのは、その請求書の世代の veth だけである
- 残余: 古い世代のハンドルを `detach_container` に渡すと、新しい世代の veth の名前が変えられていれば、「別の世代」と気づけず
  新しい接続の pin を外しうる。記録つきの入口はトークンの照合で断り、plugin-net は接続ごとにハンドルを 1 つしか持たない

#### 名前を変えられた bridge と、渡されていない接続の veth（NET-1・SEC-1・REPAIR-4・#6069）

ネットワークの削除（`delete_network`・`delete_network_recorded`）、作成の失敗の回収（`reclaim_failed_create`）、途中で落ちた作成・削除の
照合（`reconcile_network_recorded`）は、決まった名前の link が無いか、その別名がネットワークの所有トークンと違えば、`IFLA_IFALIAS` が
トークンと完全に一致する link を全件から探す。

| 一致した link | 動き |
| ---- | ---- |
| 無い | 名前の照会の結果に従う。名前の link も無ければ「もう無い」、別の link があれば今までどおり断る（テーブルは独立に証明して消す） |
| 1 本 | 記録した ifindex と同じなら（記録がある道だけ）、その ifindex で消す。違えば断る |
| 2 本以上、または一覧を最後まで読めない | 断る |

- ここで断るときは、コンテナの veth・pin・テーブル・記録のどれも変えない（`Preflight`。照合は `Unresolved(Unproven)`）。
  `delete_network_recorded` は削除の意図記録を残し、原因が消えるまで接続も削除も断る。消えれば、次の操作の照合が削除を終える
- 途中で落ちた作成で bridge の名前が変えられていれば、昇格せずに bridge とテーブルを巻き戻す。以後の接続は決まった名前で bridge を
  引くので、昇格しても使えない
- `delete_network` は、IPAM に載るのに渡されていない接続の veth が決まった名前で見つからなければ、その接続のトークンを持つ link を
  世代によらず全件から探す。1 本でもあるか、一覧を最後まで読めなければ、veth が見つかったときと同じく何も変えずに断る
- 名前を変えられた bridge の下に接続の veth があるときも同じ。渡されていない接続があれば断り、全部渡されていれば veth・テーブル・
  bridge の順に消す。生きたハンドルからの切り離しは master を ifindex で照らすので、bridge の名前によらず通る
- 残余: 記録だけからの切り離しと、接続の残りの回収（意図記録・請求書）は、bridge の名前が変えられていると断る。bridge の名前を
  戻せば片付く。残すだけで取り違えはなく、通すと「断る」以外の応答が変わるので変えていない
- 残余: 意図記録と請求書は ifindex を持たないので、照合（作成の途中）と作成の失敗の回収では、別名の完全な一致だけが証明になる。
  トークンはネットワーク名・pid・時刻・連番から作るので、ほかのネットワークの bridge とは一致しない
- 残余: 別名も変えられた bridge・veth と、別の netns へ移された bridge・veth は見つけられず「無い」とする
- 直さないと決めた所: 再起動の後の切り離し（`delete/member_after_reboot.rs`）と、前の boot の記録からの `delete_network_recorded` は、
  名前だけで見る。その boot では接続も bridge も作っていないので、残る link は無い。別名でも探すと、消す物が無いのに一覧の一時的な
  失敗で断ることになる

#### 再起動の後の未完了の操作（NET-1・SEC-1・REPAIR-4・#6093）

作成か削除の途中で落ちた意図記録（`realized.intent`）が残ったままホストが再起動したとき、照合は、決まった名前の bridge・別名が
所有トークンと一致する link・テーブルのどれも無いと確かめられたときだけ、記録を片付けて進む。消すのは記録だけで、作成の請求書は
意図記録と同じトークンのものに限る。昇格も巻き戻しもしない。再起動とみなすのは boot ID が違うときで、`realized` があればその、
無ければ意図記録の boot ID を見る。

| 残っている記録 | 作成 | 接続 | 切り離し | 削除 |
| ---- | ---- | ---- | ---- | ---- |
| 作成の意図記録だけ | 成功 | `FAILED_PRECONDITION` | `FAILED_PRECONDITION` | `NOT_FOUND` |
| 削除の意図記録だけ | 成功 | `FAILED_PRECONDITION` | `FAILED_PRECONDITION` | 成功 |
| 削除の意図記録と `realized` | 成功 | `NOT_FOUND` | `FAILED_PRECONDITION` | 成功 |

- どれも、再起動していないときに同じ記録で頼んだ応答と同じ。`FAILED_PRECONDITION` の欄は照合せず、何も変えない
- 作成の意図記録と `realized` の両方があるときは、作成は済んでいる。世代によらず意図記録だけを消し、`realized` だけがあるときと同じ
  応答になる（2 つの所有トークンが違えば、照合が `DATA_LOSS` で失敗し、何も消さない）
- 次のときは何も消さず、作成（`realized` があれば `ALREADY_EXISTS`）・接続・切り離し・削除を `FAILED_PRECONDITION` で断る
  - 同名の bridge・テーブルか、別名が所有トークンと一致する link がある。自分のトークンでも、前の boot のものではありえないので触れない
  - 照会に失敗した、期限が切れた
  - boot ID が同じで network namespace だけが違う（資源が別の namespace で生きうる）
  - 削除の意図記録が `realized` と、または作成の意図記録が定義と食い違う
- 請求書を読めないときも何も消さない。作成は `FAILED_PRECONDITION`（`realized` があれば `ALREADY_EXISTS`）。接続・切り離し・削除は
  読み取りの失敗をそのまま返す。中身が壊れていれば `INTERNAL`（`DATA_LOSS: ...`）、権限が違えば `PERMISSION_DENIED`、
  symlink や種類違いで開けなければ `FAILED_PRECONDITION`
- 片付けの途中の同期に失敗したら `INTERNAL`。直ってから頼み直すと片付く（#6068 と同じ決まり）
- 前提: 状態ルートを、別のホスト・仮想マシン・systemd-nspawn のコンテナなど、boot ID の違う環境と共有しない。共有は対象外である。
  boot ID の違いを再起動とみなすので、共有すると、向こうで生きているネットワークの意図記録や請求書を、こちらから見えないだけで
  「無い」として消しうる。消えると、向こうの bridge とテーブルは所有を証明する記録を失い、手で片付けるしかない

#### ホストの再起動の後の切り離し（NET-1・SEC-1・ERR-1・REPAIR-4・REPAIR-5・#5834）

コンテナをつないだままホストが再起動すると、記録だけが残る。plugin-net の切り離しは、記録が前の boot のものなら
`detach_member_recorded_after_reboot`（#3412）へ回し、記録を片付ける。全部のコンテナを切り離せば、ネットワークの削除も通る。
自動で片付くのは、**再起動の前に接続が済んでいたコンテナだけ**である。

どちらの道へ回すかは `check_detach_after_reboot`（`crates/net/src/network/recorded/after_reboot.rs`）が、記録だけで決める。
請求書の回収も世代の照合で断るので、判定はその前に置く。次の全部を確かめられたときだけ再起動後の道へ回し、1 つでも欠ける・
読めないときは通常の道へ回す。通常の道は世代の照合で断るので、応答は変わらず、何も消えない。

1. `realized.intent` が無く、`realized` の boot ID が今と違う（排他ロックは RPC の側が必ず取り、再起動後の道の先頭でも確かめる）
2. 同じ endpoint の請求書が無い
3. 確定記録があり、所有トークンがこのネットワークのもので、netns の置き場が固定設定と同じで、解除の印（`unpublishing`）つきの
   公開が無い。または、確定記録も意図記録も無い

| 場面（どれも `realized` の boot ID が今と違う） | 応答 | 残るもの |
| ---- | ---- | ---- |
| 確定記録があり、資源がもう無いと確かめて片付けた | 成功。ほかに記録が無ければネットワークを削除できる | なし |
| そのコンテナの記録が何も無い | `NOT_FOUND` | 何も変えない |
| 確かめる途中か片付けの途中で失敗した | 原因どおり（`PERMISSION_DENIED`・`TIMEOUT`・`INTERNAL`） | 確定記録。もう一度頼むと続きから片付く |
| 同名のテーブル・bridge・veth が今の boot にある、pin がマウントされている、pin の所有を証明できない、netns の置き場が無い | `FAILED_PRECONDITION`（理由つき） | 全部。何も消さない |
| 意図記録だけがある、解除の印がある、記録の所有や置き場が違う | `FAILED_PRECONDITION`（`recorded nft handles belong to another boot or network namespace`） | 全部。何も消さない |
| 請求書がある（隔離つき・確定記録もある場合を含む） | `FAILED_PRECONDITION`（`endpoint has a pending reclaim record: <上と同じ文言> (FAILED_PRECONDITION)`） | 全部。何も消さない |

- 成功と `NOT_FOUND` は、ほかの切り離しと同じく、3 つの記録の置き場を同期できてから返す
- 片付けは意図記録、確定記録の順に消す。逆だと、間で落ちたときに意図記録だけが残り、頼み直しても片付かない
- 改名された veth を別名で探すこと（`links_by_alias`。#6063）は、ここには足さない。この道は link を 1 つも消さず、boot が違えば
  前の veth は残らないためである。記録の boot ID が誤っていて接続が生きていても、テーブル・bridge の名前の照会と、pin がマウント
  されていれば断る検査で止まる。取りこぼすのは、そのどれも無く veth だけが別の名前で残るときで、その veth は何にもつながっていない
- 残余: 再起動で netns の置き場の `dev`・`inode` が変わり、同名の pin のファイルも残っていると、所有を証明できないので手動で片付ける

### D12 netns への参加方法（rootful bridge）

- **決定**: plugin の attach の RPC が、netns の作成と接続を 1 操作で行い、応答に netns の名前・pin のパス（netns の置き場の配下）・netns（nsfs）の (dev, ino) を載せる。supervisor がそれを launcher のオプション（参加指定）で core へ渡す。core は `NamespaceJoin` を network に広げて検証する（#2872・#2776 と同じ流儀）。
  - パスを 1 回だけ開いて fd に固定する
  - nsfs であること、`NS_GET_NSTYPE` が net であること
  - (dev, ino) が渡された値と一致すること
  - 所有 user namespace が init であること（rootful の参加先）
  - パスが置き場の配下で `..` を含まないこと
  - user namespace を作る前に `setns` する（init user namespace での `CAP_SYS_ADMIN` は特権ランチャー経由の supervisor から引き継ぐ）。拒否と受理は監査に残す（SEC-4）
- fd の受け渡し（SCM_RIGHTS）は採らない。#460 で未決だった方式をここで決める。**理由**: plugin 境界のフレームを広げる必要があり、パスと (dev, ino) の照合で TOCTOU を閉じられる。
- CRI の pod の join（#2872。user・ipc・net の組）とは別の入口で、init user namespace 所有の net は #2872 では従来どおり `Unimplemented`。実装は #3069。
- **実装（#3069）**: 入口は `LaunchOptions::with_netns_join(NetnsJoinTarget)`（`LaunchNetworkMode::JoinPinned` と対）。start が `PinnedNetnsJoin::pin` で置き場の fd 起点に pin を 1 回だけ開いて固定し（`crates/core/src/oci_runtime/namespace_join/pinned_net.rs`）、中間プロセス I が user namespace の作成前に `exec::join_pinned_netns` で `setns` する。所有者が init であることは nsfs の固定 inode（`PROC_USER_INIT_INO`）と dev で判定する。受理と拒否は層 `netns_join`（`NetnsJoinOutcome` 8 種。relay の TAG `0x88`）で監査に残す。供給側は、応答の型（下の #5822）と値を載せる受け口（#4724）まで実装済みで、応答から `NetnsJoinTarget` を作る client は supervisor の `net_plugin_rpc`（下の「RPC の client」）。start がそれを渡す（下の「予約の後の固定」）。
- **予約の後の固定（#3074）**: attach と detach は、起動権を握りコンテナが動いていない間だけ安全に行える。そのため start は、参加先なしで予約してから attach し、受け取った参加先を固定して起動する。上の「予約の前に固定する」経路（`with_netns_join`・`claim_start`・`start`）は変えない。
  - 手順: `LaunchOptions::with_deferred_netns_join` で launcher を組む → `claim_start_awaiting_netns` → attach → `ClaimedNetnsStart::pin_netns_join` → `ClaimedNetnsStart::launch`。config との衝突（pod の join・network の path・`net.*` の sysctl）は予約の前に、参加先の素性は予約の後に拒否する。検査・文言・監査はどちらの経路も同じ。
  - 失敗の戻し方: core は予約を戻さず呼び出し側へ返す（`NetnsLaunchFailure::claim`）。呼び出し側は detach してから `release` する。**理由**: core が先に予約を戻すと、直後に始まった並行の start の接続を、後からの detach が切りうる。
  - start の手順と巻き戻し（決定）: `crates/supervisor/src/start_entry.rs`。予約 → 生成ファイル（D9）→ 世代の照合 → attach → pin → launch の順に進め、失敗したら報告を書いた後に次のとおり戻す。detach は、予約を握っているか、`Stopped` をまだ記録していない間にだけ行う（最後の終了と孤児の回収では、代わりに接続の印のロックを握って行う。D13「終了での切り離し」）。

    | 失敗した所 | 予約 | 接続の戻し方 |
    | ---------- | ---- | ------------ |
    | attach・pin・launch の前の確認（期限・スレッド数） | 握っている | detach → 生成ファイルの削除 → `release` → cgroup の削除 |
    | launch（プロセスは無い） | 握っている | detach → `release` → 遅れた記録と、戻せなかった予約の確定 → cgroup の削除 |
    | launch（プロセスが残り得る） | 手元に無い | プロセスが無いことを確かめて記録を戻す → 予約を取り直す → detach → `release` → cgroup の削除。確かめられない・取り直せないなら外さない |
    | 起動した後（監査の読み手の接続・端末の接続） | `Running` の記録 | 止めて回収を確かめる → detach → `Stopped` の記録。回収を確かめられなければ外さない。detach が上限（35 秒）までに戻らなければ `Stopped` を記録しない。cgroup は `delete` が消す |

    cgroup は、予約を戻せたと確かめたときだけ消す（CORE-2）。予約を戻せない・取り直せない・detach が戻らないときは、どの行でも cgroup を残し、`delete` に任せる。detach が失敗しただけなら、予約を戻して消す。

  - 巻き戻しの結果の伝え方（決定）: 報告に載せるのは、起動の元のエラーのまま。切り離しも失敗したときは、接続が残り得ることを supervisor の stderr に 1 行残し、終了コードを `INTERNAL` のものにする。予約は detach の成否によらず戻す。**理由**: 握り続けると、動いていないコンテナの起動権が塞がる。戻しても残った接続は失われず、同じネットワークへの次の start の attach が断られ、下の「RPC の client」の表のとおり片付けてからつなぎ直す。
  - 利用者への案内（決定）: 上の 1 行は `{"component":"supervisor","event":"network_attachment_left","code":"<code>","detail":"..."}` で、`detail` は「`-p` つきの start の失敗なら、先にホスト側のアドレスがあることとポートが空いていることを確かめる。その後、もう一度 start するか、もう終わったコンテナなら同じネットワークのほかのコンテナを start するか、`docs/setup/network-reclaim-recovery.md` を見る」という固定の文（終わったコンテナは start し直せない）。残り得るものには、接続と、ネットワークの作成の途中の記録の両方を挙げる。後者だけが残るときも plugin は同じ `FAILED_PRECONDITION` で断り、見分けられないため（#6108）。`-p` を先に挙げるのは、公開先が使用中（`ALREADY_EXISTS`）か、ホストに無いアドレス（`FAILED_PRECONDITION`）で断られただけで、この start の接続は残っていないときも同じコードになり、回収ではなく `-p` の直しが要るため（NET-3・#6169）。パス・入力値・plugin の文言は含めない。後始末が上限までに終わらない・途中で異常終了した・準備のスレッドが戻らないときも、切り離しが済んだか分からないので同じ行を出す（済んでいても出ることがある）。
  - 切り離しを試さなかったとき（決定）: プロセスの不在を確かめられない・起動権を取り直せないために detach を呼ばなかったときは、上の行ではなく `{"component":"supervisor","event":"network_detach_skipped","detail":"..."}` を出す。`code` は載せない。**理由**: plugin が detach を断った `FAILED_PRECONDITION` とは、運用者のすることが違う。こちらは請求書ではなく、コンテナが動いているかを先に見る。
  - 起動に成功したコンテナの接続は、最後の終了で外す（D13「終了での切り離し」）。外せない・試さなかったときの行は、上の 2 つと同じ。
  - `claim` が `None` の失敗（launch の上限超過・子が残り得る・終了の失敗）は、プロセスが netns を使っている可能性がある。その場では detach せず、中断回復（`recover_interrupted_start`）の後に起動権を取り直して行う。
- **供給側の契約（#5822）**: 応答は `crates/plugin/src/network_rpc.rs` の `NetworkAttachedBody::netns`（必須）、core の型は `AttachResponse::netns`（`AttachedNetns`）。`create_netns` の RPC は置かない。
  - RPC の attach は core の `NetworkPlugin::attach` に写さない。トレイトの契約（netns が未作成なら `NOT_FOUND`）は変えず、受け口（#4724。`crates/plugin-net/src/recorded.rs` の `RpcNetwork`）は net の `attach_container_recorded`（意図の記録・netns の作成・接続・確定の記録を 1 つのロックの下で行う）を直接呼ぶ。netns の置き場は `<状態ルート>/@netns`（`netns_dir`）。
  - 置き場の伝播（SEC-1・#5832）: 置き場が shared なマウントの上にある（systemd のホストの `/run`）と、pin が別の mount namespace へ写って外せなくなる。そこで接続のたびに、受け口が全体の排他ロックの下で net の `make_dir_private` を呼び、置き場だけを自分自身へ bind して private にする。`/`・`/run` の伝播は変えない。
    - 既に shared でなければ何もしないので、plugin を何度起動しても bind は 1 つのまま。bind だけ済んで止まった状態からは、次の接続が続きを行う。
    - bind は最後の切り離しの後も残る（ホストの再起動まで）。置き場の (dev, ino) は bind の前後で変わらないので、記録と請求書の照合に影響しない。
    - 前提: 同じ状態ルートを使う plugin と supervisor は、同じ mount namespace で動かす（pin をパスで受け渡すため、元から要る）。違うと、写った bind が相手の側の pin を隠しうる。
    - 置き場の下に pin が残っている（bind すると隠れる）ときと、自分の bind でないものが載っているときは、マウントを変えない。このときと `mount(2)` に失敗したときは、net の伝播の検査が netns の作成を `FAILED_PRECONDITION` で断り、理由を文言の末尾に足す。
    - `<状態ルート>` を手で消す前に、置き場の umount が要る（[network-reclaim-recovery.md](../setup/network-reclaim-recovery.md)）。
  - **理由**: `create_netns` を別の RPC にするか、受け口の中でトレイトの `create_netns` と `attach` を続けて呼ぶと、間で plugin が落ちたときにメンバーの意図記録の無い pin が残り、次の操作の照合（D11）で拾えない。1 操作にして得られるのは、残った pin の追跡とアドレスの保持まで。pin や veth が残った意図記録は、照合では消えず、detach が回収する（下の再送）。
  - 再送: attach は冪等ではない。同じコンテナの確定記録か意図記録がある間は `ALREADY_EXISTS`（DNS 名の衝突でも同じコードになり、やり直しでは解けない）。応答を受け取れなかったときや失敗したときの戻し方は、残った記録で決まる。
    - 確定記録（`members`）がある（`DnsNotLoaded` で失敗したときを含む）: `detach` してから attach をやり直す
    - 意図記録（`members-intent`）だけで実体が無い: 照合（D11）が消した後に attach をやり直す
    - 意図記録だけで pin・veth・守りの表が残る、または有無を判定できない: `detach` してから attach をやり直す。detach は、自分のものと証明できた DNAT・veth・守りの表・pin だけを消す（条件と順は D11「請求書の回収」。`crates/net/src/network/reconcile/pending.rs`・#5833・#5838）
      - 1 つでも証明できなければ何も消さず、`FAILED_PRECONDITION`（`manual reclaim required`）を返す。手動回収（[network-reclaim-recovery.md](../setup/network-reclaim-recovery.md)）の後にやり直す
      - 証明した後の削除に失敗したら `INTERNAL`。意図記録は残り、もう一度 `detach` すれば続きから片付く
      - どの記録も無ければ、`detach` は `NOT_FOUND`。意図記録の置き場 `members-intent` を開けないときは有無が分からないので、何も消さず `FAILED_PRECONDITION`
  - コンテナ ID: netns 名は ID と同じにする。netns 名にできない ID（`.`・`_` を含む等）は、受け口が何も作る前に `INVALID_ARGUMENT` で断る（接続した後に応答を組めなくなるのを防ぐ）。
  - 信頼境界（SEC-1）: DTO は絶対パス・NUL なし・4096 バイト以下まで、`AttachedNetns::new` は `.`・`..` の拒否まで、`NetnsJoinTarget::new` は置き場の直下までを確かめる。nsfs・(dev, ino)・所有者は start が開いた fd で確かめる。これらは応答の値どうしの整合しか見ないので、応答の network・container・netns 名・パスの末尾が要求したコンテナのものかは、supervisor の `net_plugin_rpc` が参加の前に照合する。
  - `PROTOCOL_VERSION` は 2 のまま。未知の欄と欄の省略を拒否するため、新旧の食い違いは復号の失敗になる。
- **RPC の client（#3074）**: `crates/supervisor/src/net_plugin_rpc.rs` の `NetPluginClient`（feature `net-plugin`。既定は無効）。1 要求につき plugin を 1 回起動する。create_network・attach・detach・delete_network を持つ。本番の呼び出し元は `crates/supervisor/src/net_plugin_start.rs` の、start の create_network と attach、巻き戻し・最後の終了・孤児の回収の detach、切り離しの続きの delete_network（D13「終了での切り離し」「ネットワークの作成と削除」）。4 つとも呼び出し側の期限を受ける（D15）。
  - 状態ルートの渡し方: `FileStateStore::open` が所有者・権限・symlink を検査した正規パスを `--state-root` で渡す。CLI の引数や環境変数の値をそのまま渡さない。
  - socket の置き場: `<状態ルート>/@plugin-net/fandhe-container/`（どちらも 0700 で作る。既にあれば所有者・種別・権限を検査し、信頼できなければ断る）。`RuntimeDir::from_env` は使わない。**理由**: ランチャーが supervisor へ渡す環境は `PATH` だけで、置き場を環境から決められない。既定の `/run/fandhe-container` は既定の状態ルートと同じ場所で、socket がコンテナの状態のエントリと混ざる。`@` で始まる名前はコンテナ ID に使えないので混ざらない。
  - パスの長さ: socket のパスは「状態ルート + 最大 55 バイト」。`sun_path`（終端の NUL を含めて Linux 108・macOS 104 バイト）に収まる状態ルートは、Linux で 52 バイトまで。既定の状態ルート（21 バイト）では最大 76 バイト。超えるときは plugin を起動する前に `INVALID_ARGUMENT`（`state root path is too long for the network plugin socket; use a shorter --root`）で断る。
  - 照合（SEC-1）: 応答の network・container・netns 名・pin のパス（`netns_dir` の直下でコンテナ ID と同じ名前）と、指定した固定アドレスを見る。通った後だけ `NetnsJoinTarget` を作る。その置き場は応答からでなく状態ルートから決める。
  - attach の失敗後: 下の表のとおり。detach の `NOT_FOUND` は成功と同じに扱う。ほかの失敗なら、接続が残りうることを示す別の種別（`MayRemainAttached`。code は attach の失敗のもの）で返す。

    | attach の結果 | 扱い |
    | ------------- | ---- |
    | 期限切れ・切断・壊れた応答・照合の不一致・plugin が返した `TIMEOUT` など | 結果不明。1 回 detach し、やり直さずに失敗で返す |
    | `ALREADY_EXISTS` | detach の後に 1 回だけやり直す。2 回目も同じなら detach せずに返す |
    | `INTERNAL`（`DnsNotLoaded`・(dev, ino) の取得の失敗を含む） | detach の後に 1 回だけやり直す。2 回目も同じなら detach して返す |
    | `FAILED_PRECONDITION` | この attach の分は何も残さないが、前の接続の残り（請求書）が理由のことがある。ネットワークの作成・削除の途中の記録（`realized.intent`）が理由のこともあり、そのときは detach も同じ code で断られる。detach を 1 回だけ頼み、成功したら 1 回だけやり直す。detach も `FAILED_PRECONDITION` で断られた（何も消していない）か `NOT_FOUND` なら、attach の失敗をそのまま返す。detach のほかの失敗（消す途中の `INTERNAL` など）は `MayRemainAttached`。2 回目も同じなら detach せずに返す |
    | `INVALID_ARGUMENT`・`NOT_FOUND`・`PERMISSION_DENIED`・`UNIMPLEMENTED` | この attach の分を何も残さない失敗（作る前の拒否か、巻き戻しの済んだもの）。そのまま返す |
    | 渡す権限を縮められないか、起動対象にできない（`LaunchFailed`。D13「plugin に渡す権限」） | plugin を起動していない。そのまま返す |
    | 期限までの残りが足りない（`NotEnoughTime`。D15） | plugin を起動していない。1 回目の attach ならそのまま返し、やり直しなら 1 回目の失敗を返す。detach なら `MayRemainAttached` |

  - 前提: 失敗の後の detach は、同じコンテナ ID の接続を誰のものか区別せずに外す。安全なのは、呼び出し側が起動権（`claim_start`）か接続の印のロックを握り、そのコンテナが動いていない間だけ。start への結線はこの順序を守り、client の呼び出しが戻るまで起動権を放さない。
  - 請求書の残るコンテナ（決定）: attach が `FAILED_PRECONDITION` で断られた後にだけ、上の表のとおり片付ける。毎回 attach の前に detach はしない。**理由**: 片付けなければ同じコンテナの start は断られ続ける。一方、残りの無いふつうの start に、往復 1 回と、要らない切り離しを足さずに済む。自分のものと証明できない残りは detach が断るので消さず、attach の `FAILED_PRECONDITION` を返す。その先は手動回収（上の手順）になる。client は plugin の文言を運ばないので、利用者への案内の文は supervisor が出す（上の「利用者への案内」と同じ 1 行。start はこのとき接続を持たないので detach はしない）。やり直しても `ALREADY_EXISTS` で断られたときも同じ行を出す。同じ ID の接続が別のネットワークに残っているときの code で、このネットワークへの detach では片付かないため（DNS 名の衝突も同じ code なので、残っていなくても出る）。
  - 残り: detach の `NOT_FOUND` は、指定したネットワークに、そのコンテナの記録（確定・意図・請求書）が何も無いことを示す。attach の失敗の後の detach がほかの失敗を返せば、`MayRemainAttached` で返る（`FAILED_PRECONDITION` の後に detach も `FAILED_PRECONDITION` で断られたときだけは、attach の失敗をそのまま返す）。detach の応答の意味は D11 の「請求書の回収」と「ホストの再起動の後の切り離し」の表のとおり。`MayRemainAttached` は attach の失敗の code だけを運ぶので、次の違いを知るには detach を頼み直す。
    - `FAILED_PRECONDITION`: 自分のものと証明できていない残りがあり、それは消していない。多くは手動回収（上の手順）が要る。ネットワークの作成・削除の途中の記録が残るときも同じ code になる。証明の前の期限切れなら、頼み直せば済むことがある
    - `INTERNAL` など: 消す途中か、確かめる途中の失敗。多くは頼み直すと続きから片付くか、済んでいれば `NOT_FOUND` になる。消した記録の置き場を同期できない間は、済んでいても `INTERNAL` のまま（D11。#6068）。読めない記録・権限の不足・置き場の不一致は、原因を直すまで同じ失敗になる
  - delete_network（#3074）: 1 往復だけで、失敗の後のやり直しはしない。応答の名前を要求と照合し、結果を次のとおり区別して返す。

    | 結果 | 意味 |
    | ---- | ---- |
    | 成功 | カーネル資源と記録（`realized`）が無くなった。定義（D10）は残る |
    | `Rejected(NOT_FOUND)` | 消すものの記録が無い（削除済みのほか、状態ルートの指定違いもこれになる） |
    | `Rejected(FAILED_PRECONDITION)` | メンバーか回収待ちの記録が残るときなど。前の作成・削除が途中で止まり、先頭の照合で片付かないときも含み、このときは一部が消えていることがある |
    | `Rejected`（ほかの code） | plugin が失敗を返した。途中まで消えたことがある |
    | `TimedOut`・`Unavailable`・`ProtocolViolation` | 結果不明。消えたとも残ったとも決めない。もう一度削除を頼み、成功か `NOT_FOUND` なら消えている。途中で止まった分は、その先頭の照合（D11）が片づけるか、手動回収になる |

  - 監査（SEC-4）: 照合の不一致と壊れた応答（JSON やチェックサムの不正・長さの上限超過を含む）は、参加の前に拒否し、peer 認証の拒否と同じ中継（`PeerAuditTarget`）で `@audit.log` へ 1 件ずつ記録する。層は `plugin_peer`、理由は `plugin_peer_response_violation`。載せるのは socket の置き場と要求したコンテナ ID だけで（create_network・delete_network はコンテナ ID なし）、plugin が返した値は載せない。切断・期限切れ・plugin が返したエラーは応答の拒否ではないので記録しない。記録の失敗は結果を変えず、`plugin_peer_audit` の失敗として数える。
  - 照合しないもの（決定）: 割り当てられたアドレスとゲートウェイが subnet に合うかは見ない。**理由**: start が応答から使うのは参加する netns だけで、アドレスとゲートウェイは起動にも権限にも使わない。使う機能（DNS ヘルパー #5837・ポート公開 #5838）が、使う所で照合する。

### D13 rootful のユーザー定義ネットワークの実行主体

**決定（2026-11-13 オーナー承認。#3207）**: 実装は新 crate `fandhe-container-plugin-net`（bin）に置き、カーネル資源は最初の attach で作って最後の detach で消す（下の流れ）。実装の進み具合は「D13 の承認後の変更の記録」を参照。

- 前提: CLI は特権を持たない。特権を持つのはランチャー経由の supervisor だけ。2026-10-15 の決定で、設定は `NetworkPlugin` の実装（plugin 側）が行う。
- 流れ:
  1. `network create` は定義（D10）と subnet の予約だけ行う。subnet は pool `10.89.0.0/16` の /24 から、全体のロックの下で空きの先頭を取る（実装済み。#5826。使用中かは保存済みの定義との範囲の重なりで決める。ホストの IPv4 アドレスを含む /24 も飛ばすが、ぶつかりにくくするだけで、アドレスを読めなければ飛ばさずに選ぶ（#6174）。経路との重なりは見ない。読めない定義がある間は、subnet を二重に配らないよう `FAILED_PRECONDITION` で断る）
  2. 最初の attach で supervisor が `NetworkPlugin` の plugin を一回起動し（要る capability だけを渡す。下の「plugin に渡す権限」）、`create_network` を呼ぶ。続けて DNS ヘルパーを起動し、attach の RPC を呼ぶ（netns の作成と接続を中で行う。D12）
  3. 最後の detach（コンテナの最終終了・stop）で `detach` を呼び、0 件なら `delete_network` を呼んでヘルパーを停止する
  4. CLI の `delete` は特権が無いので、接続には触れない。印は supervisor が attach の前に付けておき、supervisor が異常終了しても残る。孤児の回収は次の特権操作（同じネットワークの start）が先頭で行う（下の「終了での切り離し」）。`network rm` は孤児があれば拒否し、手動の手順（[network-reclaim-recovery.md](../setup/network-reclaim-recovery.md)）を示す
- plugin プロセスの置き場所（(A) を採用。(B)・(C) は不採用）:
  - (A) **採用**: 新 crate `fandhe-container-plugin-net`（bin）を作り、plugin-cri の `NetsetupNetwork` などをこの crate の lib へ移して plugin-cri と共有する。crate の追加と [crate-naming.md](crate-naming.md) の改定も承認済み
  - (B) plugin-cri のバイナリに `NetworkPlugin` の RPC を足す（CRI と CLI の結合が増える）
  - (C) supervisor の中で net を直接呼ぶ（2026-10-15 の決定に反する）
- 関連: RootfulHostRoot（#2241）は 2026-11-13 に D1 A で恒久拒否と決定した。D13 の前提は変わらない（D13-4）。plugin の起動の配線は #1869 で設計し 2026-11-13 に #2232 で承認され（W1〜W10 実装済み）、[plugin-backend-wiring.md](plugin-backend-wiring.md) の設計案に従う。
- spec 側の課題（オーナーが持ち込む）: 作成・削除を最初の attach / 最後の detach へ遅らせると、NET-4 の「ネットワーク作成・削除」の時間の意味が変わる（D13-3）。

#### D13 の承認事項（判断シート）

2026-11-13 にオーナーが推奨一式を承認した（記録は #3207）。選択肢・推奨・影響の列は、判断した時点の記述のまま残す。

| 番号 | 判断事項 | 選択肢 | 推奨 | 影響 | 判断 |
| ---- | -------- | ------ | ---- | ---- | ---- |
| D13-1 | rootful の `NetworkPlugin` 実装（plugin プロセス）の置き場所 | (A) 新 crate `fandhe-container-plugin-net`（bin） / (B) plugin-cri のバイナリに `NetworkPlugin` の RPC を足す / (C) supervisor の中で net を直接呼ぶ | (A) | 下の補足を参照 | 2026-11-13 承認: (A)。crate の追加と `crate-naming.md` の改定を含む |
| D13-2 | カーネル資源（bridge・nft のテーブル・DNS ヘルパー）を作る・消す時点 | (i) 遅延: `network create` は定義と subnet の予約だけ。最初の attach で `create_network`、最後の detach で `delete_network` / (ii) 即時: `network create` の時点で作る | (i) | (i) は特権を持たない CLI の前提を崩さない。NET-4 の「作成・削除」の時間の意味が変わる（D13-3）。(ii) は CLI の `network create/rm` にも特権の経路（ランチャー経由の一時プロセス）が要り、SUP-14 の特権の面が広がる | 2026-11-13 承認: (i) |
| D13-3 | D13-2 が (i) のときの NET-4 の計測区間（spec リポ側の事項。本リポでは決めない） | (a) plugin の `create_network` / `delete_network` の RPC 単体を「作成・削除」とする / (b) 最初の attach（作成と接続）・最後の detach（切り離しと削除）をまとめて計測する / (c) CLI の `network create/rm` を計測する | (a)（PoC-15 の計測区間に最も近い。(b) は補助の値として残す） | NET-4 の期待値の読み方と #319 条件 2〜4 の計測手順が決まる。(c) は記録だけの時間のため Docker との比較に意味が無い。spec の文言を改めるかはオーナーが spec リポで判断する | 2026-11-13 承認: (a)。(b) は補助の値として残す。文言は spec 側の課題（オーナーが持ち込む） |
| D13-4 | #2241（RootfulHostRoot）と合わせて判断する必要があるか | 独立に判断する / #2241 の回答を待つ | 独立に判断する | D13 の rootful は、ランチャー経由で ambient capability を持つ非 root の supervisor が、user namespace の中のコンテナのために init user namespace 所有の netns を用意する構成（[privilege-separation.md](privilege-separation.md)）。#2241 は uid 0 のまま user namespace を作らない権限モデルの採否で、どの答えでも D13 の前提は崩れない。D13-1 の推奨は #2241 の結論に依存しない | 2026-11-13 承認: 独立に判断する（#2241 は同日に D1 A で恒久拒否と決定） |

D13-1 の補足（選択肢ごとの影響。判断した時点の記述）:

- (A) 新 crate `fandhe-container-plugin-net`
  - [crate-naming.md](crate-naming.md) の確定一覧への追加（plugin 系 6 個目）とオーナー承認が要る。PLUG-11 の発見はバイナリ名 `fandhe-container-plugin-*` で行うので、命名規約に合う
  - plugin-cri の `crates/plugin-cri/src/netsetup.rs`（`NetsetupNetwork`・`LinuxNetsetup`）と `netsetup/reclaim_store.rs` を新 crate の lib へ移し、plugin-cri がそれに依存する形にする（ワークスペース内の依存辺が 1 本増える。外部依存が増えるなら別途承認が要る）
  - 許可済みハッシュ一覧（[plugin-hash-allowlist.md](plugin-hash-allowlist.md)）の対象と、`scripts/install-privileged-launcher.sh`・`docs/setup/linux.md` の配置対象に加わる。PLUG-11 の検証対象のバイナリが 1 つ増える
  - PLUG-4 の判定（core の rlib の sha256）では core が変わらない
- (B) plugin-cri に RPC を足す: crate は増えない。一方で CRI（kubelet 向け）と CLI 経路が 1 つのバイナリを共有し、plugin-cri の更新と信頼性検証の単位に CLI の rootful 経路が巻き込まれる（REPAIR-1）。plugin-cri の常駐起動と、CLI 経路の一時起動を両立させる設計が別に要る
- (C) supervisor から net を直接呼ぶ: 2026-10-15 のオーナー決定（rootful のネットワーク設定は plugin 側）に反する。選ぶならその決定の変更が先に要り、D5 の表と crate-naming.md の net 行も改める
- どの案でも変わらないもの: D14 の `net-helpers` cgroup への配置、init user namespace 所有の netns への参加（D12）は承認まで実装しないとした（承認済み。D12 の参加は #3069 で実装済み、`net-helpers` は DNS ヘルパーだけに要り、#5837 で実装済み。D14）

#### D13 の承認後の変更の記録

(A) の承認（2026-11-13）を受けて、設計文書の更新は #4694 で行った（PLUG-1・NET-1・SUP-14）。実装は次の issue で進める。

| 区分 | 内容 | 状態・追跡 |
| ---- | ---- | ---------- |
| 設計文書 | `crate-naming.md`（確定一覧 #21・plugin 系 6・決定 8）、本書の位置づけ・D5・D13、`docs/architecture.md`（確定済み設計判断の表へ移動）、リポジトリ構造（`.claude/rules/repo-structure-crates.md` に予定として記載）、Conventional Commits の scope（`net` に含める） | 実施済み（#4694） |
| 実装 | 新 crate の雛形、`reclaim_store` の移設、`NetsetupNetwork`・`LinuxNetsetup` の移設、試験の置き場所、RPC の受け口、配置手順 | 雛形・移設と試験の置き場所（#4673・#4681・#4682・#4685）は実施済み。RPC は create_network・delete_network を D11 の記録つき経路で実施済み（#4723。状態ルートは bin の引数 `--state-root=<絶対パス>`）。attach・detach の受け口も同じ経路で実施済み（#4724。netns の作成は attach の RPC の中で行う。D12。実際の netns・veth を作る試験は `#[ignore]` で、実機では未実行）。本番で bridge の定義を書く経路（rootful の `network create`）も実施済み（#5826）。ほかは未実装（#4696） |
| 結線 | supervisor からの plugin の起動と attach / detach | 起動前の検証（system の探索先と許可済みハッシュ一覧の照合。PLUG-11）は `crates/supervisor/src/net_plugin_launch.rs` に実施済み（#4725）。RPC の client・attach の応答の照合・全体の期限（D15）は `crates/supervisor/src/net_plugin_rpc.rs` に実施済み（D12「RPC の client」）。start からの attach と失敗の巻き戻しは `start_entry.rs`・`net_plugin_start.rs` に実施済み（feature `net-plugin`。既定は無効）。渡す capability の縮小も実施済み（下の「plugin に渡す権限」）。最後の終了での detach と孤児の回収も実施済み（下の「終了での切り離し」）。create_network・delete_network の呼び出しも実施済み（下の「ネットワークの作成と削除」） |
| 試験 | 新 crate の既定のテスト集合で、`create_network` / `attach` / `detach` / `delete_network` の順序と参照カウント（0→1・1→0）を具体値で照合する。実機前提（`CAP_NET_ADMIN`・init user namespace の netns）の試験は `#[ignore]` で分離し、`AGENTS.md`「実機前提テスト」に実行方法を書く | 実装の各 issue で行う |
| spec 側 | NET-4 の「作成・削除」の計測区間の文言（D13-3 (a)） | spec 側の課題（オーナーが持ち込む。本リポからは編集しない） |

#### plugin に渡す権限（SEC-1・#3074）

supervisor が特権ランチャーから受け取るのは 8 個の capability（[privilege-separation.md](privilege-separation.md)）。plugin-net には、そのうち `CAP_NET_ADMIN`・`CAP_SYS_ADMIN`・`CAP_NET_BIND_SERVICE` の 3 個だけを渡す。

`CAP_NET_BIND_SERVICE` は DNS ヘルパーが 53 番を開くためだけのもので（NET-7・#5837）、使い方は D14「53 番の権限」に書く。前の版の特権ランチャーから起動したときは、supervisor が受け取るのは 7 個、plugin-net に渡るのは前の 2 個になる。

| 操作 | 処理 | `CAP_NET_ADMIN` | `CAP_SYS_ADMIN` | 片方を外したときの応答 |
| ---- | ---- | --------------- | --------------- | ---------------------- |
| create_network | bridge・アドレス（netlink）、nftables のテーブル | 要る | 要らない | `PERMISSION_DENIED`。何も作らない |
| attach | netns の作成（`unshare`）、pin の bind mount と置き場の private 化 | 要らない | 要る | `PERMISSION_DENIED`。veth は残らない |
| attach | veth の作成・netns への移動・アドレス・経路 | 要る | 要らない | 同上 |
| attach | DNS ヘルパーの起動（53 番。`CAP_NET_BIND_SERVICE` が要る。#5837） | 要らない | 要らない | `FAILED_PRECONDITION`（`CAP_NET_BIND_SERVICE` を外したとき）。何もつながない |
| detach | veth の削除、送信元の守りの表（D18）の照会と削除 | 要る | 要らない | `INTERNAL`。veth も記録も残り、権限があれば頼み直しで片付く。veth が既に無くても、表が無いことを確かめるのに要る |
| detach | pin の umount | 要らない | 要る | `INTERNAL`。veth は消え、残りは頼み直しで片付く |
| delete_network | bridge とテーブルの削除 | 要る | 要らない | `INTERNAL`。bridge が残る |
| すべて | 状態ルートの記録・ロック・socket への接続 | 要らない | 要らない | - |

- 記録のファイルに `CAP_DAC_OVERRIDE` は要らない。状態ルートの所有者は supervisor と同じ uid で、plugin も同じ uid で動く。状態ルートまでのディレクトリは、その uid がたどれること（たどれなければ、起動の前に `UNAVAILABLE` で断る）。
- plugin の実行ファイルは、supervisor の uid で実行できる権限で置く（`docs/setup/linux.md` の `0755`）。起動の前の検証は `CAP_DAC_OVERRIDE` のあるスレッドで通るが、起動は plugin へ渡す権限だけで行う。root 所有の `0750` などでは起動だけが失敗し、結果の分からない `UNAVAILABLE` として扱う（attach は detach も失敗するので、残り得ると報告する。実際には何も作らない）。
- start が接続へ進むのは、supervisor が `CAP_NET_ADMIN` と `CAP_SYS_ADMIN` を permitted と effective の両方に持つときだけ（`net_plugin_rpc.rs` の `holds_net_plugin_capabilities`）。足りなければ、権限の不足と分かる固定の文言の `FAILED_PRECONDITION` で断る（定義が構成に合わないときの文言とは分ける。足りない capability の名前は載せない。#6128）。`/proc/self/status` を読み解けないときも、理由を添えて断る（持つとはみなさない）。
- 縮める場所: 往復ごとに作る専用のスレッド（`net_plugin_rpc.rs` の `with_capabilities`）。capability はスレッドごとで、子は起動したスレッドの分を継ぐ。**理由**: supervisor のほかのスレッドと、後から起動する launch の子の権限を変えずに済む。fork と exec の間に処理を足さないので、`crates/plugin` の起動の仕方も、ほかの plugin も変わらない。
- 縮める順: bounding の余りを落とす → permitted・effective・inheritable を渡す分だけにする → ambient を空にして渡す分を載せる → 5 つの集合を読み戻し、すべて渡す分ちょうどかを確かめる。bounding も落とすのは、supervisor が uid 0 のときの exec が、permitted を bounding まで満たすため。
- スレッドは plugin の回収まで生かし、client の呼び出しが戻る前に join する。**理由**: plugin は起動したスレッドの終了で止まる設定（`PR_SET_PDEATHSIG`）で動き、後の launch は単一スレッドを要る。
- socket の置き場の残骸を掃除できなかった知らせ（1 行）は、その場で stderr へ書かず、start の報告の後にほかの行と一緒に出す（REPAIR-4・REPAIR-5・#6108）。**理由**: 詰まった stderr へ期限つきで書くとスレッドが残り、単一スレッドを要る launch が断られる。
- 縮められないとき: plugin を起動せず `LaunchFailed`（`FAILED_PRECONDITION`）で返す。広い権限のまま続けない。何も起動していないので、attach の失敗の後の detach もしない。
- plugin に `PR_SET_DUMPABLE=0` は設定しない（決定）。**理由**: カーネルは、対象の permitted が呼び出し側の permitted に含まれないとき、同じ uid でも ptrace の権限を断る。権限を持つ plugin には、同じ uid で権限の無いプロセスから `/proc/<pid>/mem`・`maps`・`environ`・`ns` を開くことも、ptrace・`pidfd_getfd` もできない（Linux 7.2 で実測。権限の無いプロセスが相手なら通る）。残るのは開いている fd の番号の一覧と、`oom_score_adj`・`coredump_filter` への書き込み、シグナルで、権限も接続の内容も渡らない。

#### 終了での切り離し（NET-1・CORE-1・SEC-1・REPAIR-4・REPAIR-5・#3074）

接続は、コンテナの最後の終了で supervisor が外す。外せなかった残り（孤児）は、同じネットワークの次の start が外す。実装は `start_entry.rs` の `detach_after_exit`、`net_plugin_start.rs`、`net_attach_mark.rs`（feature `net-plugin`）。

**接続ごとの印**: `<状態ルート>/@plugin-net/attached/<コンテナ ID>` に 1 ファイル（置き場は 0700）。

- ファイルがあれば、その接続は残り得る。中身はネットワーク名と、プロセスの回収を確かめた後なら空白を挟んだ `exited` だけで、何が残っているかの正は plugin の記録（確定・意図・請求書）のまま。**理由**: plugin の記録を supervisor が読むと、記録の形式に 2 つの crate が依存する。印は「どの ID がどのネットワークか」と「もう動いていないか」だけを持つので、記録を二重に持たない
- supervisor は接続を頼む前に印のロック（`flock`）を取り、外し終えるまで握る。起動し直す間も、待っている間も放さない。プロセスが死ねばカーネルが外すので、ロックを取れることが「持ち主の supervisor が居ない」ことを示す
- `exited` は、回収を確かめた supervisor が切り離しを頼む前に書く。接続を頼む前には除く
- 置き場が symlink・ほかの所有者のもの・他者に開いた権限なら、start を断る。自分の ID の印を読めないときも断る（残りの手がかりを上書きしない）
- 接続と切り離しは、その ID のロックを握っている間にだけ頼む。外せたら（`NOT_FOUND` を含む）印を消してからロックを外す

**どこで外すか**（「外す」は、どれもプロセスの回収を確かめた後）:

| 場面 | 切り離し | 印 |
| ---- | -------- | -- |
| 終了して、再起動の方針で起動し直す | しない。監視の繰り返しの中で、切り離しの所まで戻らない | ロックを握ったまま |
| 自然に終わり、起動し直さない。`stop`・`kill` で止まった | 外す | 外せたら消す。外せなければ `exited` つきで残る |
| 起動し直しに失敗した。再起動の回数を記録できなかった | 外す | 同上 |
| 監視の失敗。出力の捕捉・seccomp の応答・監視の準備の失敗 | 残ったプロセスを止め、回収を確かめて外す | 同上 |
| 回収を確かめられない | しない。`network_detach_skipped` を出す | `exited` なしで残る。記録は `Running` のまま。起動し直しの途中なら `Stopped` のこともある |
| 監視の入口がエラーで戻った（プロセスの状態が分からない） | 同上 | 同上 |
| supervisor が落ちた | できない | `exited` なしで残る（ロックは外れる） |
| start の失敗（attach・pin・launch・起動の後の段） | D12 の巻き戻しが外す。最後の終了の切り離しは呼ばない | 外せたら消す |

動いているコンテナの接続を外す道は無い（SEC-1）:

- 自分の接続: 起動し直すかの判断がすべて終わり、最後のプロセスの回収を確かめた後にだけ外す
- 同じ ID を `delete` して作り直したコンテナの接続: 前の supervisor が印のロックを握っている間、新しい start は接続を頼む前に断られる（`FAILED_PRECONDITION`）。`Stopped` の記録があれば `delete` は通るので、起動権だけでは守れない
- ほかのコンテナの接続: 印のロックを取れ、印が `exited` つきか、コンテナの記録が無いときにだけ外す。`delete` は、コンテナの cgroup にプロセスが居れば断って記録を残すので、記録が無ければプロセスも居ない。記録の状態（`Stopped` など）では決めない。**理由**: 監視は終了のたびに `Stopped` を書いてから起動し直すので、新しいプロセスの起動から `Running` の記録までの間に supervisor が落ちるか、その間に止めようとして回収を確かめられないと、`Stopped` のままプロセスが生きる。ロックを握ったまま確かめて外すので、その間に同じ ID の start が接続することもない

**終了の順（決定）**: 回収を確かめる → `Stopped` と終了コードを記録する → ログと seccomp を閉じる → 切り離す → supervisor が終わる。

- **理由**: `Stopped` を先に記録すれば、切り離しが止まっても終了の記録と終了コードを失わず、`stop` の待ちも延びない。起動権は `Stopped` で空くが、同じ ID の接続は印のロックが守る
- 期限: 切り離しは 1 回だけ頼む（往復の期限 12 秒）。作業用のスレッドを最大 35 秒（D15 の巻き戻しと同じ上限）待ち、戻らなければ印を残して supervisor は終わる
- 伝え方: 結果は supervisor の終了コードに含めない。外せない・期限切れなら、D12 と同じ `network_attachment_left` を stderr に 1 行出す。所要時間と成否は `supervisor.network_detach` として `network_detach_metrics` の行に出す（REPAIR-4）

**孤児の回収（決定）**: start が、起動権と自分の印のロックを取った後、自分の接続を頼む前に行う。

1. 自分の ID の印に別のネットワーク名があれば、先にそこから外す。外せなければ start を断る。**理由**: 同じ ID の接続が 2 つのネットワークに残ると、接続は必ず断られる
2. 同じネットワークの、ほかの ID の孤児を順に外す。印は溜めずに 1 つずつ読んで処理し、合わせて 4 秒か、置き場の名前 4096 個で打ち切る。外せないもの・読めない印は残し、`network_orphan_left` を `code` ごとに 1 行だけ出す。打ち切ったときも同じ行（時間は `TIMEOUT`、個数は `RESOURCE_EXHAUSTED`）を出し、start は続ける
   - 個数の上限（SEC-1・REPAIR-5）: 1 ネットワークのコンテナの上限 256 の 16 ネットワーク分で、1 台で同時に動く数より十分大きい。動いているコンテナの印と、ID として読めない名前も数える
   - 行を `code` ごとにまとめる理由（REPAIR-4）: 行はコンテナ ID を含まないので、繰り返しても情報が増えない。start が溜められるログは 64 行までで、孤児の数だけ出すと、この start 自身の行が捨てられる
   - 読みながら印を消すので、消した印の前後の名前が、その回の読み取りで飛ばされることはあり得る。飛ばした印は消えないので、次の start が見る
3. 自分の ID の印が同じネットワークなら、ここでは何もしない。残りがあれば接続が `FAILED_PRECONDITION` か `ALREADY_EXISTS` で断られ、D12 の「外して 1 回だけやり直す」が片付ける。**理由**: 同じ残りを片付ける道を 2 つ作らない

残る制限:

- 二度と start しないネットワークの孤児は残る。`network rm` が断り、手動回収（[network-reclaim-recovery.md](../setup/network-reclaim-recovery.md)）になる。plugin が自分のものと証明できない残りも同じ
- supervisor が落ちたか回収を確かめられなかったコンテナの接続は、そのコンテナを `delete` するまで、ほかの start は外さない。`delete` の後、同じ ID を別の接続の形（none / host）で作り直すと、それを `delete` するまで残る
- 再起動を待っているコンテナを `delete` して同じ ID で作り直すと、前の supervisor が終わるまで start は断られる
- 毎回時間切れになる孤児があると、その後ろの孤児の回収が進まず、start がふつう最大 4 秒延びる。plugin が止める合図にも応じないときと監査の記録先が応答しないときは、その待ち（D15 の最悪値。約 21 秒）が 4 秒の外に加わり、この start の接続が時間切れで断られることがある
- 時間か個数で打ち切ると、その後ろの孤児はその start では見ない。置き場の名前の並びはふつう毎回同じなので、動いているコンテナの印や読めない名前が前に 4096 個以上並ぶと、後ろの孤児は、前の名前が減るか、同じ ID で start し直すか、手で片付けるまで残り続ける。外せた孤児の名前は消えるので、前に孤児が多いだけなら start のたびに進む
- 中身の壊れた印は自動では消えない。手で消す（[network-reclaim-recovery.md](../setup/network-reclaim-recovery.md)）
- supervisor は、最後の終了の後も切り離しとネットワークの削除が済むまで残る（合わせて最大 35 秒）

#### ネットワークの作成と削除（NET-1・CORE-1・SEC-1・REPAIR-4・REPAIR-5・#3074）

ネットワークのカーネル資源（bridge・nft のテーブル・`realized`）は、start が接続の前に作り、切り離しに成功した supervisor が同じ作業の続きで削除を頼む。supervisor は接続の数を数えない。ほかのメンバーが残っていれば、plugin が `FAILED_PRECONDITION` で断る。

**削除を頼む所**:

| 場面 | 頼むか | 理由 |
| ---- | ------ | ---- |
| 最後の終了で、切り離しに成功した（`NOT_FOUND` を含む） | 頼む | 自分が最後の 1 つかは plugin だけが分かる |
| start の失敗の巻き戻し | 作成を頼んだなら頼む。接続が断られて残っていないときも同じ | 作った後に接続で失敗したとき、空のネットワークを残さない |
| start の失敗だが、作成の plugin を起動していない（期限切れ・起動前の検査の失敗） | 頼まない | 何も作っていない |
| 切り離しに失敗した | 頼まない | メンバーの記録が残るので断られる。印が残り、次の start が片付ける |
| プロセスの回収を確かめられない | 頼まない（切り離しもしない） | 動いているコンテナの接続を外さない（SEC-1） |
| start の先頭の孤児の回収 | 頼まない | 直後に自分が同じネットワークへ接続する |
| 同じ ID の前の印が別のネットワークで、それを外した後 | その別のネットワークの削除を頼む。失敗しても start は続ける（削除が遅く、作成を始める時間が残らなければ `TIMEOUT` で失敗する。次の start には前の印がもう無いので、この削除は頼まれない） | そのネットワークには、後で削除を頼む者が居ないことがある |

**順序**: 自分の印のロック → 別のネットワークの残りの切り離し → 印を書く → 作成 → 孤児の回収 → 接続。

- 作成を孤児の回収より前に置く理由: 回収は 4 秒まで使う。後に置くと、作成を始める 3 秒が残らないことがある
- 作成へ渡す subnet は、定義ストア（D10）から読む。plugin も同じ定義と照合する

**作成の結果の見分け**:

| 結果 | start の進め方 | 巻き戻しでの削除 |
| ---- | -------------- | ---------------- |
| 成功 | 接続へ進む | 接続に失敗したら頼む |
| `Rejected(ALREADY_EXISTS)`（もうある） | 接続へ進む。資源が本当にあるかは接続の結果で決まる | 同上 |
| `Rejected`（ほかの code。断られた） | 接続せず、その code で失敗にする | 頼む。途中まで作ったことがある |
| `TimedOut`・`Unavailable`・`ProtocolViolation`（結果不明） | 同上 | 頼む。作られたことがある |
| 期限が足りない・起動前の失敗 | 同上 | 頼まない |

**競り合い**: plugin-net の全体の排他ロックと、その中で数えるメンバーの記録が守る。接続が先なら削除が断られ、削除が先なら接続が `NOT_FOUND`（`realized` が無い）で断られる。後の場合に備え、接続が `NOT_FOUND` か `FAILED_PRECONDITION` で断られたら、作成と接続を 1 回だけやり直す。やり直しの作成に失敗するか、接続を始める時間が無ければ、最初の失敗を返す。

**削除の失敗**: `NOT_FOUND` と `FAILED_PRECONDITION` は失敗にしない。ほかは `network_delete_failed` を stderr に 1 行出す。終了コードと `Stopped` の記録は、どの結果でも変えない。所要時間と成否は `supervisor.network_delete` として `network_delete_metrics` の行に出す（REPAIR-4）。最後の終了の `supervisor.network_detach` は、切り離しに続く削除までの長さで、成否は切り離しだけを表す。

- 残るもの: 使う者の居ない bridge・nft のテーブル・`realized`。途中で止まれば `realized.intent` も残る
- 片付け方: 同じネットワークの次の start の作成が `ALREADY_EXISTS` になり、そのまま使う。その最後の終了がまた削除を頼む。`realized.intent` は、次の作成か削除の先頭の照合（D11）が片付ける

`net_plugin_create_network` の計測は、もうある（`ALREADY_EXISTS`）ことを失敗に数える。2 つ目以降のコンテナの start では失敗 1 件がふつうで、異常かは start の成否で見る。

残る制限:

- 削除に失敗するか、切り離しの後・削除の前に supervisor が落ち（このときは知らせも出ない）、二度と start しないネットワークの資源は残り、`network rm` も断る。そのネットワークのコンテナを 1 つ start して終えれば片付く。できなければ手動回収（[network-reclaim-recovery.md](../setup/network-reclaim-recovery.md)）になる
- 削除の `FAILED_PRECONDITION` は、メンバーが居るときのほかに、回収待ちの記録が残るときと、bridge が自分のものと証明できず何も消さなかったとき（外から名前を変えられた場合など）も含む。応答の code では見分けられないので、どれも知らせず、計測でも成功に数える。ほかのコンテナの請求書は、次の start の `network_orphan_left` で分かる。ほかは次の作成か接続が断られて分かる
- 状態ルートを再起動で消えない場所に置くと、再起動の後に、資源の無い `realized` が残る。最初の start は `FAILED_PRECONDITION` で失敗し、その巻き戻しの削除が記録を消すので、次の start は成功する（記録だけを残した状態を Linux 7.2 で実測。ホストの再起動そのものは試していない）。再起動の前に複数のコンテナがつながっていれば、ほかのメンバーの記録が残る間は削除が断られ、start の失敗が続く。それぞれを start するか、`delete` した後にどれかを start すると、自分の分と孤児の分が片付いて抜けられる（コードから導いた。実測していない）。既定の状態ルートは `/run` の下で、再起動で消える
- やり直しの間にも別の削除が通れば、start は失敗する。やり直しを増やしても、この窓は無くならない
- 記録に無い同名の bridge かテーブルがあると（別の状態ルートの同じ名前のネットワーク、状態ルートだけを手で消した後）、作成の `ALREADY_EXISTS` を「もうある」と読んで接続へ進み、start は接続の `NOT_FOUND` で失敗する。同名の資源には触れない。見分け方は回収の手順書に置く

### D14 失敗時のロールバック・stop / delete の後始末

- **決定**: supervisor の start の順序は、(1) 文書の復号、(2) cgroup の準備、(3) 起動権の予約、(4) hosts / resolv.conf の作成（D9）、(5) rootful のみ plugin の `attach` と参加先の固定（D12・D13）、(6) launch（netns の作成 / 参加）、(7) host / none の照合（D8）、(8) 報告。k 段目で失敗したら逆順に戻す（detach → 生成ファイルの削除 → 予約 → cgroup。D12 の表）。none / host ではカーネル資源の巻き戻しは無い（netns はプロセスと一緒に消える）。
  - cgroup の準備を予約と attach より前に置く理由: `DelegatedCgroup::prepare` は、委譲親に supervisor と companion 以外のプロセスがあると拒否する。一時プロセスの plugin をその後に起動すれば、検査に掛からない。plugin は supervisor の退避先の leaf を継ぎ、往復が戻る前に回収されるので、cgroup の削除も妨げない。このため plugin に下の `net-helpers` は要らない
- DNS ヘルパーの cgroup 配置（NET-7・#5837。実装済み。呼び出すのは plugin-net の接続）: `setsid` と二重 fork は cgroup の所属を変えないので、何もしないと、(5) の plugin から切り離したヘルパーが supervisor の scope に居続ける。共有ヘルパーはコンテナより長生きするため、コンテナの cgroup や supervisor の scope に置いてはならない（コンテナの終了や scope の削除で巻き添えになる）。そこで次のとおり決める。
  - 配置先: **supervisor の scope（コンテナごとの systemd scope）とは独立した cgroup** `net-helpers` に置く。委譲された cgroup の根（コンテナごとの scope 配下）には置かない（最初の supervisor が終了して scope が破棄されると、配下のヘルパーも道連れになり、同じネットワークの他コンテナの DNS が失われるため）。`net-helpers` は、起動した利用者の user manager の `fandhe-container-net-helpers.slice` の下に、ヘルパーごとに作る transient scope で、どのコンテナの scope・cgroup の祖先でも子孫でもない。寿命は「ネットワークの最後の detach（D11 の 1→0）まで」で、個々の supervisor の寿命には依存しない。ここに置くのは DNS ヘルパー（参照カウントが 0 になるまで生きる共有プロセス）だけ。
  - 移動する時点: 段 1 の exec の前に入れる。`systemd-run --user --scope --quiet --collect --slice=fandhe-container-net-helpers.slice -- <段 1>` は、自分が scope へ移ってから段 1 を exec する（pid は変わらない）。段 1 と段 2 は初めから scope に居るので、supervisor の scope に残る窓は無い。scope に入れなければ起動を失敗にし、D14 の逆順に戻す。
  - 作り方の理由: `user@UID.service` の木は user manager の持ち物で、`Delegate=` の無い所へほかのプロセスが cgroup を作ると、systemd の cgroup の単一の書き手の決まりに反する。そこで特権ランチャーにも本体にも cgroup を作らせず、systemd に作らせる。slice の名前の `-` は階層になるので（`fandhe.slice/fandhe-container.slice/…`）、照合は道の段数を決め打ちしない。
  - 段 1 の照合（`crates/net/src/dns_helper/detach/os/scope.rs`）: 段 1 は `/proc/self/cgroup` を読み、上の slice の直下の scope に居て、起動元の cgroup（`--launcher-cgroup`）の中にも、ほかの scope の中にも居ないことを確かめてから段 2 を起動する。違えば段 2 を起動せずに失敗する。
  - 起動の前提（SEC-1）: `systemd-run` へ `CAP_NET_ADMIN`・`CAP_SYS_ADMIN` を渡さない。渡すのは多くても `CAP_NET_BIND_SERVICE` の 1 個で、口が自分で絞る（下の「53 番の権限」）。uid 0 からは、何も起動せずに断る（exec で権限が戻るため）。rootful の supervisor には `XDG_RUNTIME_DIR` が無いので `/run/user/<uid>` を組み、symlink でないこと・所有者が自分であること・モードが 0700 であることを確かめてから渡す。
  - 53 番の権限（SEC-1・NET-7・#5837。`crates/net/src/dns_helper/privilege.rs`）: ヘルパーが `CAP_NET_BIND_SERVICE` を持つのは、53 番を開くまでに限る。

    | 段 | inheritable・permitted・effective・ambient | bounding |
    | -- | ------------------------------------------ | -------- |
    | 呼び出し側（plugin-net） | 受け取ったまま（口は変えない） | 同左 |
    | 起動用のスレッド・`systemd-run`・段 1・段 2 の bind まで | `CAP_NET_BIND_SERVICE` だけ。1024 番以上で待つときは空 | 呼び出し側と同じ |
    | 段 2 の bind の直後から終了まで | 空（`no_new_privs` も立てる） | 呼び出し側と同じ |

    - 絞る場所: 起動のたびに作る専用のスレッド。capability はスレッドごとで、子は起動したスレッドの分を継ぐ。4 つの集合を読み戻し、合わなければ何も起動しない。段 1 も自分の集合を見て、余りがあれば段 2 を起動しない。
    - 捨てる場所: bind の直後で、最初の 1 バイトを読む前、スレッドを作る前。`/proc/self/task/*/status` で全部のスレッドを確かめ、確かめられなければ応答を始めずに終わる。TCP の待ち受け（NET-5）も、この前に UDP と同じ番号で開く。
    - bounding は縮めない。**理由**: 縮めるには `CAP_SETPCAP` が要り、plugin-net は持たない。permitted が空で `no_new_privs` が立っていれば、exec でも戻らない。
    - 開けないとき: 権限が足りないか、ホストの別の DNS が `0.0.0.0:53` を取っているかを、別の固定の文言の `FAILED_PRECONDITION` で返す。前者は特権ランチャーの入れ直しを案内する。起動の前に権限の有無では断らない。**理由**: `net.ipv4.ip_unprivileged_port_start` を下げたホストでは、権限が無くても開ける。
  - 期限（REPAIR-5）: 段 1 の終了待ちは scope の取得を含めて 2 秒のまま。実測（Docker のコンテナの中の systemd 255、カーネル 7.2、arm64、10 コア、各 20 回）は、無負荷で最大 2 ms、CPU の空回し 80 本で最大 14 ms、さらに `daemon-reload` の連続と 8 本同時の起動を重ねて最大 206 ms だった。素の Linux 機と x86_64 では測っていない。scope での起動は、段 1・識別行・準備完了の待ちを合わせて、呼び出し側が渡す 1 つの期限で切る（それぞれの上限は残す）。失敗の後始末は、その後に最大 4 秒。RPC の中で渡す値は D15「DNS ヘルパーの起動の期限」。
  - 残る場合: `systemctl restart user@<uid>.service` と、linger が無い利用者のログアウトで user manager が止まると、ヘルパーも消える。記録の同一性が合わなくなるので、次の接続が作り直す。作り直すまで、つながっているコンテナの名前解決は失敗する。
  - companion の範囲: plugin とヘルパーは companion に登録しない（登録すると、restart の prepare がコンテナ側へ退避して寿命が壊れるため）。companion は従来どおり、supervisor 自身に付随してコンテナと運命を共にするプロセスに限る。`prepare` の委譲親の検査はそのまま（supervisor と companion 以外のプロセスがいれば拒否）で、plugin は検査の後に起動して回収まで待ち、ヘルパーは `net-helpers` にいるため検査に掛からない。
  - 順序の整合: (5) から戻る時点で、起動したヘルパーの配置が済んでいることを前提とする。0→1 で起動したヘルパーは、最後の detach（1→0）の停止（D11）まで `net-helpers` に居続ける。最初の supervisor が先に終了・異常終了しても、`net-helpers` は supervisor の scope と独立しているのでヘルパーは生き残り、他のコンテナの DNS は途切れない。回収は次の特権操作が先頭で行う（D13）。
  - DNS ヘルパーの起動窓（意図記録）: 二重 fork で切り離した後、`dns-helper` の記録（pid・開始時刻・boot id）を書く前に起動元が SIGKILL されると、`net-helpers` に居る生存ヘルパーが記録に残らず、親の終了でも回収されず、次の起動で gateway:53 の bind が競合する。これを CreatedNetwork の意図記録と同じ扱いで閉じる。(i) 起動の前に意図記録（`dns-helper.intent`。ネットワーク名・起動 nonce・gateway:53）を fsync して書く。(ii) 子は起動直後に自身の識別情報（pid・開始時刻・boot id・nonce）を起動元との同期用 pipe へ送り、起動元が `dns-helper` の記録を fsync して書き終え ack を返すまで、期限つき（既定 2 秒。D15）で待つ。bind と応答の開始は ack の後で、期限内に ack が無ければ子は bind せず自ら終了する（起動元が記録前に死んだ場合もこの経路で子が残らない）。(iii) 記録の確定後に意図記録を消す。(iv) 次の特権操作の先頭は、意図記録が残っていれば `net-helpers` の cgroup の中から nonce を持つプロセス（起動引数の nonce を `/proc/<pid>/cmdline` で照合し、pidfd 取得後に開始時刻を再確認）を探して pidfd 経由で停止し、意図記録を捨ててから起動し直す。回収前に段 2 が終了して subreaper の子のゾンビになると、cmdline が空で nonce では帰属できず、cgroup v2 ではゾンビが `cgroup.procs` にも現れない（終了処理で task が css_set から外れる）。そこで識別行の照合後、`dns-helper` を書く前に、意図記録へ同一性（pid・開始時刻・boot id）を原子的に追記する（#3344。rename での置き換えで nonce を失う窓を作らない）。回収は同一性があれば候補の列挙に依らず先にその同一性で pidfd を取って照合し、生存なら停止、終了済みなら `waitid` で回収し、開始時刻が違えば何も送らない。段 1 の `SPAWN <pid>` 行が識別行より先に届いたときは、識別行を待つ前に、pidfd・nonce・開始時刻・boot id を照合できた相手の同一性を同じ方法で記録する（#3414。識別行が届く前に起動元が止まっても帰属できる。識別行の時点で同値なら置き換えを飛ばし、成功した起動の書き込み回数は変わらない）。書き込み回数の観測（#3455）: 計装 `NetworkStoreDnsHelperWrite` の成功サンプルは成功した起動で 3 件（意図記録の新規作成・同一性つきへの置き換え・`dns-helper`）で、SPAWN 先行でも識別行先行でも変わらない（`dns_helper_process` の `spawn_write_count` が照合）。`dns_helper_store.rs` から導出した fsync は、新規作成が `sync_all` と `dir.sync` の 2 回、置き換えが 2 回で、書き込み 3 回で 6 回、READY 後の意図記録の削除（`dir.sync` 1 回）で +1 回の計 7 回である（導出値で、計装が数えるのは操作の回数であり fsync の syscall ではない。残骸の回収の `dir.sync` は残骸があるときだけ加わる）。端から端までの照合は `launcher_killed_after_spawn_line`（起動元を SPAWN 行の後に SIGKILL）。候補の走査では、nonce も同一性も一致しない終了済みの子に `waitid` しない（#3414。同じ呼び出し元の別の部品の子から終了状態を奪うため）。SPAWN 行も識別行も得られず pid が分からない場合は帰属できないが、段 2 は ack の期限で自分から終了し、終了した段 2 は、親になる child subreaper の supervisor が終わるまでゾンビで残る（起動元の plugin-net は child subreaper でないので、親にならない）。supervisor の終了の後は user manager か init が回収する。意図記録は次の接続か、最後の切り離し・削除が消し、scope とポートも残らないので、次の起動は止まらない。数は接続のやり直しの回数まで（成功した start で多くて 3 つ。1 つにつき pid 1 個）なので、supervisor に知らない子を回収させる口は足さない（別の部品の子の終了状態を奪うおそれのほうが大きい。実機前提の試験 `net5_repair5_5837_real_unidentified_helper_goes_with_its_supervisor` が照合する。#5837）。この手順は記録ベースの停止が使えない窓の専用回収である。 #3482 で、後始末の kill は cmdline の `--nonce` の直後の引数が偽の段 1 の書いた nonce と完全一致したときだけ送るようにした。否定確認（手元のみ・非コミット）: SIGKILL を 10 秒遅らせると起動元が `Timeout` で自分から戻り終了コード 3 で終わり、試験は `launcher must die by our SIGKILL, not by itself (exit Some(3))` で落ちる（3 秒では起動元が期限後の後始末の最中でまだ生きており落ちない。感度の境界は ack 期限の 2 秒ではなく後始末の完了時点）。#3508: この経路の後始末は `fail_before_ack_reap` の pidfd 待ち（`DNS_HELPER_KILL_REAP_TIMEOUT` 2 秒）と `kill_and_confirm` で、`DNS_HELPER_STOP_GRACE` は停止の経路（`stop_inner`）だけで使うため、境界は ack 2 秒＋`DNS_HELPER_KILL_REAP_TIMEOUT` 2 秒の約 4 秒である。試験専用 feature `dns-helper-test-support` の入口 `override_stop_timeouts_for_test` で、起動元の子モード（第 4 引数 ms）が両方を 50 ms に短縮し（製品の既定値と `net7_3070_timeout_constants` は不変。リリースビルドでは compile_error）、見逃す窓を ack 期限＋約 50 ms まで狭めた。陽性対照は `launcher_self_exits_after_ack_deadline`（kill せず待つと起動元が終了コード 3 で自分から終わり、段 2 相当を止め、意図記録も `dns-helper` の記録も残さない。成功行 `dns_helper_process: launcher_self_exits_after_ack_deadline ok launcher_exit=3 stage2_gone=1 intent_after=none record_after=none`）。#3559: 回収全体の期限 `DNS_HELPER_RECOVER_TIMEOUT`（30 秒）も同じ feature の別の入口 `override_recover_timeout_for_test` で短縮できるようにし（製品の既定値は不変で `net7_3070_timeout_constants` が 30 秒を照合）、`recover_deadline_keeps_intent` が期限切れの `Timeout` と意図記録の保持を照合する。3 OS の 100 回以上の繰り返し結果は PR 本文に記録する（未実施なら未実施と書く）。#3576 の否定確認（手元のみ・非コミット。Linux）: 親から子への ms 引数を外すと、子が使い方の誤りで終了コード 2 になり、`child must observe Timeout` で落ちる（left `Some(2)`・right `Some(0)`）。補強として、引数を残したまま子の `override_recover_timeout_for_test` の引数を 30 秒に替えると、回収が `Recovered { stopped: 0 }` で終わって子が終了コード 3 になり、同じアサーションで落ちる（`Timeout` が期限の短縮から来ていることの裏付け）。
  - 残ったヘルパーを探して回収する口（(iv) の実装。`recover_dns_helper_in_scopes`。plugin-net が、ヘルパーの起動と停止の前に呼ぶ）: 列挙と回収を 1 つの口にまとめ、列挙の結果を呼び出し側に渡させない。回収は候補が空だと何も止めずに意図記録を消すので、列挙の失敗を空の列と取り違えると、残ったヘルパーを見失うため。
    - 探す場所: 自分の cgroup（`/proc/self/cgroup`）から `user@<uid>.service` までを取り（2 つ以上あれば入れ子の user manager なので断る）、slice の名前の `-` を階層に開いて組む（`fandhe.slice/fandhe-container.slice/fandhe-container-net.slice/fandhe-container-net-helpers.slice`）。読むのは直下の `*.scope` の `cgroup.procs` だけで、symlink はたどらない。`dns_helper_process` の `--scope-real` が、実際の systemd の置き方と合うことを照合する。
    - 前提: 呼び出し元が `user@<uid>.service` の下に居ること。ログインの `session-N.scope` から直接呼ぶと、意図記録があるときは `FAILED_PRECONDITION` で断る。
    - 候補なしと扱うのは、slice が無いときだけ。列挙の途中で消えた scope は飛ばす。user manager の cgroup が見えない・読めない・自分の pid namespace から見えない pid（`cgroup.procs` の 0）がある・上限（pid 4096 件、slice の項目 8192 件）か期限を超えたときは、何も止めずに失敗にし、意図記録を残す。列挙の後の照合で、`hidepid` などで `/proc` に無いのに生きている候補に当たったときも、意図記録を残して失敗にする。
    - 期限（REPAIR-5）: 呼び出し側が渡す（0 より長く 10 秒まで）。列挙・照合・停止の確認を合わせた期限で、切れたら意図記録を残して `TIMEOUT`。RPC の往復の中では 1.9 秒以下を渡す（D15）。既存の口の 30 秒では往復が先に切れるため。実測（Docker のコンテナの中の systemd 252、カーネル 7.2、arm64、各 20 回）の最大は、ほかの scope が無いときに 0.5 ms、scope 200 個で 4 ms、さらに CPU の空回し 80 本と scope の作り消しを重ねて 7 ms だった。素の Linux 機と x86_64 では測っていない。
  - 実装: `net-helpers` の作成とヘルパーの配置を #5837 に、DNS ヘルパーの同期手順（ack 待ち・意図記録・先頭での回収）を #3070 の設計と受け入れ条件に、`DelegatedCgroup` 側の変更が要れば（`net-helpers` を検査の対象外とする指定）core の cgroups に、受け入れ条件として入れる。
- 並行する同じ ID の start: 生成(2)は起動権の予約(`claim_start` の所有ロック)を握った後にだけ行い、巻き戻し(`release_network`)は自分が作った分(`etc_created`)だけを消す。したがって予約に負けた側の巻き戻しは勝った側の `@container-etc/<id>` を消さない。既定の集合の照合は supervisor の `start_network_prepare`(`net12_core2_loser_release_keeps_winner_etc_files`)、実機の補強は cli の `network_modes_real`(running への 2 回目の start。#3345)。
- stop / delete の後始末: none / host は delete で `@container-etc` を消すだけ。pasta は supervisor が PID 1 の回収後に pasta → holder の順で止めて `@pasta/<id>` を消し、CLI の delete は残骸の削除だけを行う（実装は #1940。`docs/design/rootless-network.md` 12.2「実装（#1940）」。CLI の受け口と D10 の再照合は #3329 で実装済み、監査は #3330 で実装済み、実機の通し確認の試験は `crates/supervisor/tests/pasta_launch_rootless.rs`〔#3331。実行と結果の記録は #341〕）。rootful bridge は D13「終了での切り離し」（supervisor が最後の終了で detach し、CLI の delete は接続に触れない）。netns の pin・veth・公開・DNS からの離脱は `detach` が逆順で行う。

### D15 期限（REPAIR-5）

| 操作 | 期限 |
| ---- | ---- |
| ストアのロック待ち | 5 秒 |
| create の 2 回目の照合の共有ロック待ち（#3550） | 5 秒（超えたら `TIMEOUT`。状態を作る前に失敗） |
| create が共有ロックを保持している間の待ち（#3550） | 区間内の待ちはすべて既存の期限つき（FCOPT1 の I/O 10 秒・状態ストアの `@lock`・イメージの create ゲート）。新しい無期限の待ちを足さない。イメージ指定の create では core の create にイメージ rootfs の展開も含まれるため、展開が 5 秒を超えると、その間は無関係な `network create` / `network rm`（排他ロック）が `TIMEOUT` になりうる（fail-closed で有界。展開をロックの外へ出す案は未実施） |
| `network rm` の排他ロック待ち（#3550） | 5 秒（保持中の create が超えれば `TIMEOUT`、`network store lock timed out`。構造化エラーで fail-closed） |
| `network rm` の排他ロック保持中の走査（#3550） | 10 秒（走査が 5 秒を超えると、並行する create の 2 回目の照合・`network create` が `TIMEOUT` になりうる。有界で再試行で解消） |
| DNS の ack | 2 秒 |
| 残った DNS ヘルパーの列挙と回収（#5837） | 呼び出し側が渡す（10 秒まで）。RPC の往復の中では 1.9 秒以下（D14「残ったヘルパーを探して回収する口」） |
| DNS ヘルパーの起動（NET-5・#5837） | 要求の受付から 3 秒まで（下の「DNS ヘルパーの起動の期限」） |
| 使われなくなった DNS ヘルパーの停止（NET-5・#5837） | 切り離しと接続の失敗では要求の受付から 9 秒まで、削除では 4 秒まで（下の「DNS ヘルパーの停止の期限」） |
| plugin の RPC | 1 往復は既存の `OneShotTimeout`（既定・最大とも 10 秒）。plugin の終了と回収の待ちは別にかかる。attach と detach は呼び出し側の期限も受け、下の「plugin の RPC の全体の期限」のとおり切り詰める |
| host / none の照合 | 既存の `MAX_PASSES` で有界（fd 方式〔D8。#3206〕では、子の ACK 待ちが 60 秒、C の受信が launch の単一期限の残り） |
| supervisor の手順 3〜7 | 既存の `result_deadline` |

launch の前に `launch_step_budget` が残っていることを確かめる（既存）。

DNS ヘルパーの停止の期限（決定。NET-5・REPAIR-5・#5837）: 切り離しの 5 秒に、回収の 2 秒と停止の最悪の 6 秒（停止要求 2 秒・猶予 2 秒・SIGKILL の後の確認 2 秒）を足すと 13 秒で、往復の 10 秒に収まらない。そこで、停止を終える時刻を受付から決め、残り時間に収まる手順だけを行う。

- 最悪の和: 切り離しの 5 秒・回収 2 秒（1.9 秒と切り替えの 0.1 秒）・SIGKILL での停止 2 秒・応答の余白 1 秒で 10 秒。削除は、回収と停止を 4 秒までに終え、残りの 5 秒を削除に、1 秒を余白に残す。この関係は `crates/plugin-net/src/dns_stop.rs` の `const` の照合が固定する
- 保証しないもの: 公開の無い接続と削除の 5 秒は、カーネルへの 1 要求ごとの期限で、全体の期限ではない（前からの形）。要求が続けて遅れると 10 秒を超え、起動側が途中で打ち切る。削除は意図記録、接続は請求書と意図記録が残り、次の要求が続きを片付ける
- 停止要求と猶予を省く場合: 残りが 6 秒に足りなければ、すぐ SIGKILL にする。**理由**: ヘルパーが持つのは記録から読んだ名前だけで、急に止めても失うものが無い。ふだんの切り離しは短く、停止要求から始める
- 始めない場合: 残りが 2 秒に足りなければ止めずに `TIMEOUT` とし、記録を残す。ロックの待ち（全体とネットワークで各 5 秒まで）が長いとこうなる
- 応答: 切り離しは、コンテナの片付けが済んでいても、ヘルパーを止めたと確かめられなければ成功とも `NOT_FOUND` とも答えず `INTERNAL` にする。もう一度頼めば停止だけをやり直す。ヘルパーの記録が見えず、使うメンバーも居ないときは、ネットワークのディレクトリを同期し直してから止まったと扱う（D11 の #6068 と同じ決まり）。ほかの失敗は元のコードのまま、ヘルパーが残ったことを文言に足す。削除は、止められなければネットワークを消さず、同じく `INTERNAL` にする。**理由**: 停止の失敗の `FAILED_PRECONDITION` をそのまま返すと、supervisor が「ほかのメンバーが居る」と読んで成功と扱うため
- 呼び出し側の期限が 10 秒より短い往復（下の「取り分け」の 3 秒など）では、止め終える前に plugin が打ち切られうる。記録は残るので、次の要求が片付ける

DNS ヘルパーの起動の期限（決定。NET-5・REPAIR-5・#5837。`crates/plugin-net/src/dns_start.rs`）: 接続は、bridge があることを確かめてから、動いていないヘルパーを起動し、その後でコンテナをつなぐ。ロックの待ちと残ったヘルパーの回収も含めて、受付から 3 秒までに起動を終える。

- 最悪の和: 起動の失敗は 3 秒と後始末の 4 秒で 7 秒。続く停止の 2 秒を足しても、停止を終える 9 秒に収まる。`-p` つきの接続は、公開を受付から 5 秒までに終えるので、起動の後に 2 秒以上が残る。この関係は `const` の照合が固定する
- 始めない場合: 残りが 1 秒に足りなければ起動せずに `TIMEOUT` とし、接続を失敗にする。別々のネットワークの最初の接続が同時に多く重なると、全体のロックの待ちで後のほうがこうなりうる
- 失敗したとき: 何もつないでいない段階で接続を失敗にし、元のコードを返す。起動の途中で残ったものは、メンバーが居なければ同じ接続が片付け、居れば次の接続が片付ける
- bridge が無いとき: 起動せずに接続へ進む。接続が元の応答で断り、再起動の前の作りかけの記録も片付ける（#6093）
- 接続と切り離しの後: 名前の変更を `Reload` で伝える。切り離しでは、動いているヘルパーが答えなければ `INTERNAL` とし、頼み直すとやり直す。残りが `Loaded` の期限の 2 秒に足りなければ送らず、同じ扱いにする。**理由**: 消えたコンテナの名前を答え続けるのを、済んだと扱わないため。答えないヘルパーも、最後の切り離しは SIGKILL で止める

plugin の RPC の全体の期限（決定。#3074）: start の `result_deadline`（56.9 秒）は延ばさない。`NetPluginClient` の attach と detach に呼び出し側の期限を渡し、残りの足りない往復を始めない。

- 渡す期限: start は、`result_deadline` から launch の分（`launch_step_budget` と、その前のスレッドの消滅の待ち 1 秒）と報告の書き込みの 1 秒を引いた時刻を渡す。既定の上限では起動から 15.45 秒後で、監査の確かめ・cgroup の準備・attach がこれを分け合う（`attach_deadline`）
- 限界: 前の 2 つに約 7.45 秒より長くかかると、attach を始めずに `TIMEOUT` で start を断る。そこまで遅くなるのは状態ルートのストレージか cgroup の操作が詰まっているときで、attach も同じ状態ルートへ記録を書くため、始めても通る見込みが薄い。始めてから期限で止めると残りが増えうるので、始めずに断る方を選ぶ
- 往復の期限: 残りから子の回収の 2 秒（`PLUGIN_REAP_TIMEOUT`）を引いた長さと 10 秒の短い方。1 秒に足りなければ plugin を起動しない。起動しても途中で止めるだけになり、残りが増えうるため
- 取り分け: attach の往復（やり直しを含む）は、detach の 5 秒（往復 3 秒と回収 2 秒）をさらに引いて決める。1 回の attach を始めるには 8 秒、detach は 3 秒の残りが要る
- 監査の待ち: 応答を拒否したときの記録の待ち（1 件につき最大 `RECORD_WAIT_LIMIT`。11.45 秒）は、短く切らない。中継は待ちの期限が切れると helper を止め、同じ start の後の監査も書けなくなるため（SEC-4）。使った時間は次の往復の残りから引かれる。取り分けにこの最悪値は足さない。足すと attach を始められる時間が残らず、ここまで待つのは状態ルートのストレージが止まっているときで、同じ場所へ書く detach も通らない
- 期限の後に戻ることがある: 始めた往復の後の待ちは切らない。応答した plugin が終わらないときは終了待ち 5 秒・回収 2 秒・stderr の 2.5 秒で最大およそ 9.5 秒待ち、監査が詰まればその分も加わる。start の報告は、入口が自分の期限で行う（既存）。起動権は client の呼び出しが戻るまで放さない
- 後始末の期限: attach が成功した後に start が失敗したときの detach には、上の期限を使い回さず、新しい有限の期限（12 秒）を渡す。上の期限は launch の失敗の時点で過ぎていて、使い回すと `NotEnoughTime` で切り離しが始まらないため。報告を書いた後に行うので、`result_deadline` は延びない。最悪でも、往復の 10 秒・終了の待ち 9.5 秒・監査の 11.45 秒を足した約 31 秒で、切り離しの上限（35 秒）に収まる。後始末の枠は、launch の前の失敗でも後の失敗でも、残りの後始末の時間にこの上限を足して決める。**理由**: launch の前の枠は起動の上限から決まり、短い上限では 35 秒を下回って、切り離しが途中で切れるため
- 間に合わずに残った接続: plugin の記録（確定・意図・請求書）に残る。同じネットワークへの次の start が、attach を断られた後の detach で片付ける（D12 の表）。片付くのは自分のものと証明できる残りだけで、証明できないものは手動回収になる。別のネットワークで start したときと、二度と start しないコンテナの残りは、孤児の回収が片付ける（D13「終了での切り離し」）
- 最後の終了と孤児の回収の期限: 最後の終了の detach には後始末と同じ期限（往復 12 秒・全体で 35 秒）を渡す。start の先頭の回収は attach の期限の中で行い、この start の attach に 9 秒を残す。ほかのコンテナの孤児には合わせて 4 秒までしか使わない
- 作成の期限: 上の 15.45 秒の中で行う。定義の読み取りのロックの待ちは残りから 12 秒を引いた長さまで、作成は attach の 9 秒を引いた時刻までにする。始めるには 3 秒が要り、足りなければ何も起動せず `TIMEOUT` で断る
- やり直しの期限: 新しい時間は足さない。作成は同じ時刻まで、2 回目の attach は残りが 8 秒あるときだけ始める。孤児の回収が 4 秒を使った後などで足りなければ、最初の失敗を返す。残ったものは巻き戻しの削除か、次の start が片付ける
- 削除の期限: 切り離しの 12 秒を分け合い、新しい時間は足さない。どの往復も 10 秒までに切れるので、後の待ちを足した最悪は切り離しだけのときと同じ約 31 秒で、35 秒に収まる。切り離しに時間がかかって削除を始める 3 秒が残らなければ、削除は始めず `network_delete_failed`（`TIMEOUT`）を出す。残ったネットワークは次の start が使う

pasta 構成の期限（`--version` 2 秒・holder の READY 2 秒・準備完了 5 秒・停止の各段）は [rootless-network.md](rootless-network.md) 12.9 で決めた。起動側の合計は上の `result_deadline` と `launch_step_budget` に収める。

### D16 実装単位

下の「実装 issue」を正とする。2h 以下の粒度で、親 #3056 の配下に起票した。

### D17 create の定義照合の計測（op ログの 2 組。#3558・REPAIR-4・NET-6）

`create --network <名前>` の定義照合は、本体の `OpRecorder`（`production_runtime` が `Runtime.recorder` として所有）とは別の記録器 `net_recorder` に `network.store.open` / `network.store.get` を記録する。#3558 で次を契約として決めた（記録器は統合しない）。

契約:

- `create` は `FANDHE_CONTAINER_OP_LOG` へ最大 2 組を、この順で追記する。1 組目は本体の記録器（`create` ほか）、2 組目は定義照合の記録器（`network.store.open` / `network.store.get`）
- 各組は自分の `op_stats_meta` 行で終わり、1 回の write で追記される（他プロセスの行と混ざらない。2 組の間に別プロセスの組が挟まりうる）
- 照合が走らないとき（`none` / `host` / 既定、`--pasta-path` も `--pasta-path-search` も無く `decide` の段で失敗する場合）は 2 組目を出さない
- 操作名は固定文字列でネットワーク名・パスを含まない（start の再照合と同じ）
- 読み手は「1 プロセス 1 メタ行」を仮定しない（plugin-cri の `pull-inventory-wiring.md` と同じ形）

統合案（`Runtime.recorder` を `Arc<OpRecorder>` にして 1 つへ寄せる）の波及評価と、採らない理由:

- 波及: `production_runtime` の引数と `Runtime`、呼び出し 9 か所（create_start 2・list_logs 4・stop_delete 3）、試験の `Runtime` 構築 2 か所、`run_start` の分解。`&rt.recorder` の約 35 か所は deref で通る見込み（未確認）
- 得るもの: `op_stats_meta` 行が 1 行減ることだけ。集計値は変わらない
- 全ライフサイクルコマンドの入口に触れるため、計測の issue としては波及が大きい（REPAIR-1）。64 種の上限（`MAX_TRACKED_OPS`）も統合の動機にならない
- 再評価条件: op ログの読み手が 1 プロセス 1 組を要するようになったとき

照合: 実バイナリの `repair4_net6_cli1_3558_create_named_network_records_store_ops_in_second_group`（`crates/cli/tests/binary_entry.rs`。状態ルート無し・名前違い・pasta 無し・pasta 指定なしの 4 場面）。保持区間の記録は `create_network.rs` の関数単位の試験も固定する。

成功経路（core の create まで到達）と保持区間内の失敗は、#3577 で実バイナリの `repair4_net6_cli1_3577_create_named_network_success_records_two_groups` が照合する（足せると評価した）。

- 方式: create は pasta を起動せず、信頼検証（`verify_pasta_binary`。`--version` の出力と、`/` からの全祖先の所有者・権限）だけを通ればよい。非 root の試験が自前で用意できる信頼できる経路は `$XDG_RUNTIME_DIR` だけなので、そこへ排他作成した 0700 のディレクトリに `--version` にだけ答える偽の pasta を置き、製品の検証器をそのまま通す（試験用 feature で anchor を緩める案は、本物の検証を通すことが価値のため採らない）。
- 照合する 2 場面: (e) 成功は終了コード 0・出力なしで、1 組目 `create`（成功 1）、2 組目は `network.store.get` 成功 2・`network.store.open` 成功 2（早い段の `require_named_definition` と保持区間の `with_named_definition_held` で各 1 回）。続く `network rm` が `FAILED_PRECONDITION`（使用中）になることで、保持区間が状態記録まで届いたことも見る。(f) rootfs の無い bundle で core の create が失敗しても、1 組目は `create`（失敗 1）、2 組目は (e) と同じ。
- 環境要件: `XDG_RUNTIME_DIR` が絶対パスで、全祖先が root か実効 UID の所有かつ group / other 書き込み不可（CI の ubuntu は前提確認ステップが保証する）。満たさなければ skip せず `PRECONDITION FAILED` で失敗する。
- 残余: `XDG_RUNTIME_DIR` を持たない環境（`make docker-ci` の開発コンテナ）ではこの 1 試験が前提エラーになる。

### D18 送信元の固定と、DNS ヘルパーの上流への転送（NET-5・NET-12・SEC-1・#3523・#3072・#5837）

「実装の本」の 1（#6184）と 6（#6189）は実装済みで、ほかは設計だけ。承認は #3523 のコメント（2027-01-02）。新しい権限・`unsafe`・依存は要らない。RPC の形の変更は、
`--dns` を付けたコンテナの転送にだけ要る（下の「`--dns` を付けたコンテナ」。承認の範囲の外なので、承認が出るまで作らない）。

**決定の要約**: コンテナ 1 つごとに、ホスト側の veth の入口（netdev family の ingress hook）へ既定で落とす chain を置き、
記録したアドレスの IPv4 と ARP だけを通す。plugin-net は、入れた規則を読み戻して一致を確かめてから口を bridge に付け、コンテナ側を up にする。合わなければ接続を失敗にする。
したがって、確定したメンバーの記録があるコンテナは守りが入っている。ヘルパーは、記録のあるコンテナからの問い合わせだけをホストの DNS へ転送する。
ネットワーク全体の照合と証明のファイルは、上流がコンテナごとに変わる本 14 の前に入れる。

#### 守りの前提（何に効くか）

| 構成 | コンテナの root の権限 | この守りの役目 |
| ---- | ---------------------- | -------------- |
| CLI の rootful bridge | netns は init user namespace の持ち物（D12）なので、コンテナの root はその netns への `CAP_NET_ADMIN` も `CAP_NET_RAW` も持たない。MAC・IP の変更も、生の枠の送信もできない | 多層防御 |
| plugin-cri の pod（結線は #3075） | netns は pod の user namespace の持ち物。capability の既定の集合に `CAP_NET_RAW` が入るので、何も足さなくても生の枠を送れる | 主な守り |

- user namespace を使わない構成（`RootfulHostRoot`）は launcher が常に断るので、CLI から上の前提は崩せない（SEC-5）
- pod で「接続の途中で落ちて残った口を、中から up にできないか」は、順番で閉じる。規則を入れるまで、ホスト側の口は bridge に付かず down のままなので、
  中から up にしても枠はどこにも届かない。規則の後は、途中で落ちても守りが残る
- #3075 の前提: pod のプロセスを netns に入れるのは、接続が終わってからにする。**理由**: MAC は接続の途中で netns の中の口から読む。先にプロセスが居ると、
  読む前に隣の MAC へ変えられる

#### 固定するもの

表は endpoint ごとに 1 つ。名前は `fandhe_ep_<11 桁>`（ホスト側の veth `fcvh<11 桁>` と同じ導出）、ユーザーデータは veth の別名と同じ
世代つきの所有トークン（`host_owner_token`）。中身は次の形だけにする。

```text
table netdev fandhe_ep_<11 桁> {
  chain ingress {
    type filter hook ingress device "fcvh<11 桁>" priority -500; policy drop;
    ether saddr <MAC> @ll,96,16 0x0800 ip saddr <IPv4> accept
    ether saddr <MAC> @ll,96,16 0x0806 <ARP の固定部。op 1> <送信側 MAC = MAC> <送信側 IP = IPv4> accept
    ether saddr <MAC> @ll,96,16 0x0806 <ARP の固定部。op 2> <送信側 MAC = MAC> <送信側 IP = IPv4> accept
  }
}
```

- ARP の固定部は、先頭の 8 バイト（ハードウェア種別 1・プロトコル 0x0800・長さ 6 と 4・op）の一致
- 型は `meta protocol` ではなく、枠の 12 バイト目（`@ll,96,16`）で見る。**理由**: カーネルは ingress の前に VLAN タグを外して
  `skb->protocol` を中の型に替える（`net/core/dev.c` の `__netif_receive_skb_core`。v6.12 で確認）。`meta protocol` では、タグ付きの枠を
  中の型で通す
- IPv6・VLAN（0 番を含む）・QinQ・RARP・LLDP・STP・PPPoE は、通す決まりが無いので落ちる
- 規則は口（veth）に付くので、コンテナの中で MAC・IP を変えても、macvlan・ipvlan・VLAN の口を足しても、出てくる枠は同じ照合を受ける

ほかの口からの詐称は、ネットワークの `ip` の表（`fandhe_net_<name>`）に filter の chain を 1 本足して落とす。
`prerouting`・priority -300 で、入った口がこの bridge でも `lo` でもなく、送信元がサブネット内のものを落とす。口は名前ではなく ifindex で
比べる（bridge の名前を変えられたときに、正しい通信を落とさないため）。**理由**: ヘルパーは gateway のアドレスで待つので、`rp_filter` が 0 か 2 の
ホストでは、LAN やほかの bridge の機械がサブネット内の送信元を名乗った問い合わせも届く。

bridge のネットワークで通らなくなるもの:

| 通信 | CLI の構成で実際に変わるか |
| ---- | -------------------------- |
| コンテナどうし・コンテナとホストの、IPv6 の link-local の通信 | 変わる。権限なしで使えるのはこれだけ |
| コンテナの中の DHCP・重複検査の ARP・VRRP の仮想 IP と仮想 MAC・macvlan・ipvlan・VLAN の口 | 変わらない。netns の `CAP_NET_ADMIN` か `CAP_NET_RAW` が要るので、今もできない。pod では変わる |

#### 入れる時点と消える時点

| 場面 | すること |
| ---- | -------- |
| 接続 | veth の作成 → 別名 → peer を netns へ移す → アドレスの割り当て → netns の中で `lo`・改名・アドレス → peer の MAC を読む → 表・chain・規則を 1 つのバッチで入れ、読み戻して照合する → bridge へ所属 → ホスト側を up → peer を up → 経路 → ポートの公開 |
| 最初の 1 パケット | 規則を照合するまで、口は bridge に付かず、両側とも down。コンテナのプロセスが始まるのも接続の後（D14）なので、規則の前に出られるものは無い |
| 接続の失敗 | 規則を入れられない・読み戻しが合わないなら、接続を失敗にする。巻き戻しは veth → 表 → netns の順 |
| 切り離し | DNAT → ホスト側の veth → 表 → pin の順。veth より先に表を消さない（守りの無い口を作らないため）。表はユーザーデータのトークンを確かめ、handle で消す。無ければ回収済みとして進む。他人の表なら、DNAT も含めて何も変えずに断る。表だけを消せなかったときは pin を残し、請求書には veth の残りとして載せる（記録の形を変えないため。回収は veth が無いことを確かめてから表を消す） |
| 途中で落ちた（意図記録・請求書が残る） | 今の回収（D11「請求書の回収」）に「表」を 1 つ足す。表の名前と期待するトークンは、どちらも今の記録から決まるので、記録の形は変えない |
| supervisor・plugin-net の SIGKILL | カーネルに残る。コンテナが生きている間は守りも残る |
| コンテナの netns が先に消えた | veth は消えるが、表は残る。中の chain が残るかはカーネルの版で違う（下）ので、回収は chain の無い表も自分のものとして消す。次の切り離しか回収が消す |
| ネットワークの削除 | 記録つきの削除はメンバーが 0 なので、endpoint の表は無い。CRI 用の記録なしの削除は生きたコンテナを渡されるので、切り離しと同じ順で表も消す。`ip` の表の chain は表と一緒に消える |
| ホストの再起動 | すべて消える。再起動の後の切り離しは、同名の表が無いことの照会を 1 つ足す |

- bridge への所属とホスト側の up は、今は veth を作った直後にある。これを規則の照合の後ろへ動かす。規則は口に付くので、bridge に付いていなくても入る
- 動かすと、bridge に付いていない veth が残る場面が増える。意図記録からの回収（`prove_veth`）は、別名のトークンが合えば所属なしでも消す。
  請求書だけからの回収（`reclaim_failed_attach`）は所属なしを断るので、同じ規則にそろえる。確定記録からの切り離しの応答は変えない
- MAC は決めて付けるのではなく、netns へ移した後に読む。**理由**: 移した後はホストの udev が変えられない。記録もしない（照合は規則そのものから読む）
- 同名の表が既にあれば、接続を断る（今の veth の名前の衝突と同じ）。落ちた接続と切り離しの表は、上の回収が記録から消すので、ふつうは起きない。
  起きるのは、状態ルートを手で消したときなど。文言に表の名前を載せる

#### 照合と、転送を許す条件

接続のたびに、その口の表のトークン・chain の種類と hook と device と priority と policy・規則の本数と並びと中身が、上の形と完全に一致することを、
入れた直後に読み戻して確かめる。合わなければ接続は失敗し、確定記録は書かれない。ネットワークの作成では、ほかの口からの詐称を落とす chain を同じように確かめる。読み戻す間に nftables の版番号が進んだら、読んだ結果を捨てて期限の中で読み直す（無関係な更新で断らず、途中の形で判断もしない）。

ヘルパーは今も、確定したメンバーの記録（`members/*`）だけから名前とアドレスを組み、途中の記録（`members-intent/*`）は読まない。`SourceVerified` は、この読み込みだけが作れる形にする。
記録の無い送信元は今までどおり REFUSED。**RPC・制御 UDS・メンバーの記録の形は変わらない。**

「確定記録がある＝その口は照合済み」が成り立つ条件（今の main で確かめた）:

1. 確定記録を書く製品の入口は、plugin-net の記録つきの接続 1 つだけで、書くのは接続の成功の後。CRI 用の記録なしの接続は記録を書かないので、ヘルパーには未登録のまま
2. 守りの入る前の版で接続した記録は無い。リリースもタグも無く、CLI は rootful の `--network <ユーザー定義名>` を `UNIMPLEMENTED` で断る（#5839 が open）。
   supervisor の接続の部分（`net-plugin` feature）も、製品のビルドでは有効になっていない
3. カーネルのネットワークも最初の start が作る（D13）ので、`network create` で定義だけを作った人に、古い `ip` の表は残らない

したがって、本 5・6 を #5839 の先行にする。この順を守れば記録が混じる道は無く、ファイルも版の欄も要らない。例外は、開発機で feature を手で有効にして作ったネットワークだけで、
コンテナを全部止めれば消える。転送を有効にする本 8 と #5839 は、どちらが先でもよい。

| ずれ | 本 8 からの扱い | 本 13 の後 |
| ---- | --------------- | ---------- |
| bridge に手で口を足した | 気付かない。その口は、コンテナのアドレスを名乗って転送を使える | 次の接続・切り離しで転送を止める |
| 規則や表を手で消した・veth の名前を変えた | 気付かない。そのコンテナの詐称が通る | 同上。入れ直しはしない |
| `nft flush ruleset` | 動いているコンテナの守りも、公開したポートも消える。次の接続は今も `ip` の表の照合で断る。切り離しは通る。コンテナを全部止めると作り直される。手で打つときだけでなく、`nftables.service` の reload・restart・stop でも起きる（Debian は設定ファイルの先頭と停止、Fedora は unit の reload と停止で打つ） | 同じ。次の切り離しでも転送を止める |
| `Reload` が失敗した | ヘルパーは古い写しのまま転送を続ける。接続なら失敗で返る。新しいコンテナは未登録なので REFUSED、外れたコンテナの名前とアドレスは残る。上流が全員同じ間は、残っても得るものが無い | 本 14 の前に、失敗したら転送を止める形にする（外れたコンテナのアドレスを継いだコンテナが、前の上流へ聞いてしまうため） |
| コンテナの中から自分の口を消した（pod） | 影響なし。無い口は詐称できない | 同じ。ほかのコンテナの転送も止めない |
| ホストの再起動 | 口もヘルパーも消える。前の boot の記録が残っていても、その口は無い | 同じ。証明は boot id で捨てる |

- 手で消された規則を入れ直さない理由: 消すのはホストの root で、`ip` の表を消されたときに今も直さず断る扱いに合わせる

#### 後回しにするネットワーク全体の照合（本 11〜13。本 14 の前に必ず入れる）

後回しで失うのは、手で足した口と、手で消された規則に、次の接続や切り離しで気付くこと。**後回しにしてよい理由**: どちらもホストの root だけができ、
上流が全員同じ（ホストの DNS）間は、隣のアドレスを名乗っても自分で聞くのと同じ答えしか得られない。本 14 で上流がコンテナごとに変わると、
隣の専用の DNS を使えるようになるので、その前に入れる。

plugin-net が、接続と切り離しの最後に、ネットワークの排他ロックの下で次を全部確かめる。

1. bridge に付いている口（`RTM_GETLINK` の dump で `IFLA_MASTER` が bridge のもの）に、メンバーの記録に無いものが無い。名前・別名も記録と一致する。
   記録にあって口が無いのは許す（詐称できない。許さないと、コンテナの中から自分の口を消すだけで、全員の転送を止められる）
2. 口ごとに、表が上の「接続のたびに」と同じ条件を満たす。表に余分な chain が無い
3. 規則の IPv4 が、メンバーの記録のアドレスと一致する。規則の MAC が 3 本とも同じで、ほかの口とも bridge とも重ならない
4. `ip` の表の handle が `realized` と一致し、ほかの口からの詐称を落とす chain が上の形である

全部合ったら、`<state_root>/@networks/<name>/source-guard` を rename で置き換える。中身は boot id・bridge の所有トークン・
メンバーごとの endpoint とアドレスと所有トークンだけ（閉じた語彙の長さ接頭辞のテキスト。REPAIR-2）。1 つでも合わない・読めない・期限が切れたら、ファイルを消す。
その後に今までどおり `Reload` を送る。

ヘルパーは `Reload` と起動のときに、`members/*` に加えて `realized` とこのファイルを読む（今のヘルパーが読むのは `members/*` だけで、`realized` の読みは新しく要る）。
boot id と bridge のトークンが合い、証明に同じ endpoint・アドレス・トークンの行があるメンバーだけ転送する。証明が無ければ全員 REFUSED。

#### `--dns` が無いコンテナの上流（ホストの DNS）

- 読むもの: ホストの `/etc/resolv.conf` だけ。symlink はたどり、通常ファイルで 64 KiB 以下のものに限る。読むのはヘルパー（権限は要らない）
- 読む時点: 起動のときと、転送の直前に前の読み込みから 5 秒以上たっていたとき。読むのは転送のワーカーで、登録済みの名前の応答（NET-5 の p50・p99）を待たせない。
  VPN や DHCP でホストの DNS が変われば、動いているコンテナにも 5 秒ほどで効く
- 読めないとき: 最後に読めた内容を使う。一度も読めていなければ SERVFAIL。読めて `nameserver` が 0 件なら、前の内容を捨てて SERVFAIL（glibc の既定の 127.0.0.1 へは行かない）
- 3 件を超えるとき: 使えるものを上から 3 件。試行の順と期限は今の `forward_query` のまま

| ホストの `nameserver` | 扱い |
| --------------------- | ---- |
| loopback（127.0.0.53 など・`::1`） | 使う。ヘルパーはホストの netns に居るので届く。ホストの設定から来た値だけの別の型（`HostUpstream`）にし、`UpstreamServer::new`（`--dns`）の拒否は変えない |
| IPv4 の link-local（169.254.0.0/16） | 使う。クラウドの DNS がここにあるため。コンテナからは masquerade を通って今も届く見込みで（確かめていない）、送るのは DNS の問い合わせだけ |
| IPv6 のふつうのアドレス | 使う |
| IPv6 の link-local（`fe80::…%eth0`） | 飛ばす（scope の解決を持たない。残余） |
| この網の gateway・unspecified・multicast・broadcast | 飛ばす |

- systemd-resolved の stub のときに `/run/systemd/resolve/resolv.conf` へ読み替えない。**理由**: stub に聞けば、ドメインごとの振り分けもホストと同じになる
- 輪: 自分の gateway は飛ばす。ほかのネットワークのヘルパーや、ホストの DNS がヘルパーを上流にしている場合も、ヘルパーは登録したコンテナのアドレス以外からの問い合わせを
  REFUSED にするので、2 段目で必ず止まる
- `search`・`options` は写さない（承認は DNS サーバーだけ）。短い名前にホストの検索ドメインは付かない。systemd-resolved の stub も付けない
  （v257 の `resolved-dns-stub.c` は、stub に来た問い合わせを `SD_RESOLVED_NO_SEARCH` つきで引く）
- 読み直しは起動と `Reload` だけにしない。**理由**: stub のホストでは足りるが、NetworkManager などが `/etc/resolv.conf` を直接書くホストでは、
  VPN の切り替えの後、動いているコンテナが外の名前を引けなくなる

#### 登録の無い 1 ラベルの名前は上流へ送らない

末尾の「.」を除いて点が無い名前（`db`・`my-app`）は、登録が無ければ上流へ送らず、ヘルパーが NXDOMAIN（AA=0）を返す。問い合わせの型は問わない。
登録の無い送信元と、IN 以外のクラスは、今までどおり先に REFUSED にする。

- **送らない理由**: 止めたコンテナの名前や打ち間違いが、ホストの stub から LLMNR で LAN へ流れる。LAN の誰かが答えると、コンテナはその相手へつながる
- **NXDOMAIN にする理由**: 「その名前は無い」と正しく伝わるのが NXDOMAIN だけだから

| 応答 | glibc 2.41 | musl 1.2.5 |
| ---- | ---------- | ---------- |
| NXDOMAIN | すぐ「名前が無い」で返る。検索ドメインがあれば次へ進む | 同じ |
| REFUSED | サーバーの故障とみなして次のサーバーへ移り、全部だめなら「一時的な失敗」（`EAI_AGAIN`）で返る | 応答を捨て、時間切れ（既定 5 秒）まで待ってから `EAI_AGAIN` |

#### TCP の受け口（resolv.conf を向ける前に要る）

ヘルパーは UDP だけで、上流の応答が 512 バイトを超えると TC=1 を返す。クライアントは TCP で聞き直すが、受け口が無いので失敗する。
今のコンテナは、`--dns` かイメージの resolv.conf の上流へ直接聞くので、TCP の聞き直しも通る。つまり、このまま resolv.conf をヘルパーへ向けると、応答の大きい名前だけが引けなくなる。
そこで、向ける前に gateway の TCP 53 番を足す。

- 開くのは UDP と同じ、権限を捨てる前（D14「53 番の権限」が想定した位置）。権限は増えない
- 送信元が登録したコンテナかは、accept の直後、同時の接続数に数える前に確かめる。違えば何も読まずに閉じる。**理由**: 後で確かめると、
  LAN やほかの bridge からつなぐだけで接続の枠を使い切れる
- 名前の扱いは UDP と同じ関数で決め、転送するものは上流へも TCP で聞く
- 同時の接続数・1 接続の期限・長さ（65,535 バイト）に上限を置く。UDP の受信ループとは別のスレッドにする（REPAIR-5）

決めた値（`crates/net/src/dns_helper/tcp.rs`。spec に規定は無い）:

| 上限 | 値 | 理由 |
| ---- | -- | ---- |
| 同時の接続数 | 16（全員で分ける。UDP の転送の枠とは別） | 転送の枠と同じ数。1 接続に 1 スレッド（スタック 128 KiB）を使うので、増えても 2 MiB に収まる |
| 1 接続の全体の期限 | 6 秒。途中で延ばさない | glibc は A と AAAA を 1 接続で続けて聞く。転送 1 件の上限 2.5 秒の 2 件分と、読み書きの 1 秒 |
| 受け取る問い合わせ | 512 バイト | UDP と同じ検証を使う。質問 1 件なら 512 バイトを超えない |
| 上流への 1 試行 | 接続・送信・受信を合わせて 1 秒 | UDP の転送と同じ。黙る上流を見切って次へ進む |
| 上流への転送 1 件 | 2.5 秒と、接続の期限の早い方 | UDP の転送と同じ。接続の期限は延ばさない |
| 上流の応答 | 65,535 バイト | 長さの欄（2 バイト）の上限。中身の検証は UDP と同じ |

超えた接続は答えずに閉じる。登録したコンテナかは、メンバー記録のアドレスの全部で見る（DNS に載せられない名前のコンテナも TCP で聞けるように、名前の表とは分ける）。

#### 有効にする順

| 入った時点 | 変わること | 変わらないこと |
| ---------- | ---------- | -------------- |
| 本 1〜4 | 無し（守りの表を作る所が無い） | 全部 |
| 本 5・6 | 接続したコンテナの詐称と、ほかの口からの詐称が落ちる。この後に #5839 を開ける | 名前の引き方。転送はまだ無い |
| 本 7・9 | 無し（TCP は登録済みの名前だけ応答する） | 同上 |
| 本 8 | ヘルパーに聞けば外の名前が引ける | resolv.conf はまだ向けないので、コンテナの見え方は同じ |
| 本 10 | `--dns` の無いコンテナの resolv.conf がヘルパーを指す。コンテナ名と外の名前の両方が引ける | `--dns` を付けたコンテナ |
| 本 11〜13 | 手で足した口・消した規則に気付いたら、転送が止まる | 上のどれも |
| 本 14 | `--dns` を付けたコンテナも、コンテナ名を引ける | `--dns` の無いコンテナ |

本 10 の supervisor は、手順 4b で空の resolv.conf を作って bind の対象に選び、接続の後・launch の前に gateway を書く。守りが入っていることと、ヘルパーが名前を読み込んだことは、
接続の成功が表すので、別の確かめは置かない。接続か書き込みに失敗したら start を断り、D14 の逆順に戻す。
なお、bridge では常に resolv.conf を載せるので、D9 の制限（先が symlink なら断る、読み取り専用の rootfs で先が無ければ断る）に当たるイメージが増える。

#### 利用者に見える挙動（本 10 まで入った後。利用者向けの文書に書く）

rootful の bridge で、`--dns` を付けないコンテナの話。

| 場面 | 見え方 |
| ---- | ------ |
| 外の名前・社内の DNS の名前 | ホストと同じ DNS サーバーの答えが返る。VPN などでホストの DNS が変わると、5 秒ほどで追い付く |
| ホストの `/etc/hosts` の名前 | systemd-resolved の stub を使うホストでは、点のある名前ならコンテナからも引ける（`ReadEtcHosts=` の既定が yes）。ほかのホストでは引けない |
| 点の無い名前（`nas` など） | 同じネットワークのコンテナ名だけが引ける。外へは聞かず、すぐ「名前が無い」になる。社内の機械は `nas.example.com` のように全部書く |
| IPv6 | 使えない。今もコンテナに IPv6 のアドレスは配っておらず（IPAM は IPv4 だけ）、変わるのは、カーネルが自動で付ける link-local の通信も通らなくなること |
| `--dns` を付けたコンテナ | 今と同じ。指定した DNS サーバーへ直接聞き、コンテナ名は引けない（本 14 で引けるようになる） |

#### `--dns` を付けたコンテナ

NET-12 は `--dns` の上流への転送もヘルパーに求めるが、接続の RPC（`NetworkAttachBody`。未知の欄は拒否）に `dns` の欄が無く、plugin-net は値を受け取れない。
記録とヘルパーの読み込みは実装済みで、足りないのはこの欄だけ。欄を足すまでは今の形（値を resolv.conf に直接書く）を保つ。その間、サービス名は引けない（今と同じ）。
ヘルパーから見ると `--dns` の指定が分からないので、コンテナが自分で gateway に聞けばホストの DNS で答える。

#### ほかの構成

- 前の版から動いているコンテナ・ネットワーク・ヘルパー: 無い（上の「転送を許す条件」の 2・3）ので、作り直しや移行の処理は作らない
- rootless（pasta）・none・host・macOS・Windows: 変わらない。bridge もヘルパーも使わない。macOS のゲストのカーネルには nf_tables と bridge の設定が無い
- plugin-cri: 接続の関数を共有するので規則は入る。記録とヘルパーの結線は #3075

#### 試験

| 場所 | 確かめること |
| ---- | ------------ |
| 単体（全 OS） | 規則と chain の符号化、読み戻しの照合（1 か所ずつ変えて全部不一致になる）、接続の操作の並び、1 ラベルの名前の応答、resolv.conf の解釈。本 11〜13 で証明の符号化と「ずれ」の表 |
| `unshare -r`（`#[ignore]`。CI の ubuntu で流す） | 本物の netns 2 つと bridge で、下の 23 種の枠のうち正しい IPv4 と ARP だけが通り、MAC の付け替わりが起きない。MAC の変更・2 つ目の IP・VLAN・macvlan。接続の各段で落として回収が収束し、規則の前に落ちた口は中から up にしても届かない。ほかの口からの詐称。TCP の聞き直し |
| 実機前提（3 つの権限・systemd の scope） | 特権ランチャー経由の start で resolv.conf が gateway を指し、コンテナ名と外の名前が引ける。詐称した問い合わせと 1 ラベルの名前が上流へ出ない。最後の 1 つの終了で表・ヘルパーが残らない。systemd-resolved のホスト |

生の枠は python3 の標準ライブラリ（`AF_PACKET`）で送る。**理由**: Rust で書くと、試験に新しい `unsafe` が要る。`net` の crate で `unshare -r` の試験は
`publish_race_userns` と同じ作りにし、成功行の照合（`scripts/check-success-lines.sh`）も付ける。

#### 手元で確かめたこと（2027-01-02）

Docker（Linux 7.2.12・arm64・nftables 1.1.3）の中の bridge 1 つと netns 2 つ。`rp_filter=0`、`bridge-nf-call-iptables=1`。
枠は 23 種: 正しい IPv4・正しい ARP・偽の IP・偽の MAC・両方・送信元 0.0.0.0・ARP の偽（送信側 IP、送信側 MAC、枠の MAC、gateway の名乗り、短い枠）・
VLAN（番号つき 2 種、0 番 2 種）・QinQ・IPv6・RARP・PPPoE・壊れた IPv4 ヘッダ・LLDP・LLDP 宛ての偽の IPv4・STP。

| 条件 | 結果 |
| ---- | ---- |
| 規則なし | 偽の IP・MAC・VLAN 0 番の問い合わせが gateway のソケットに届く。偽の MAC・ARP・LLDP・STP で、隣のコンテナの MAC が攻撃側の口に付け替わる |
| bridge family（prerouting と input。既定で落とす） | 通常の詐称は落ちるが、2 つ抜ける。(1) 宛先 01:80:c2:00:00:0e の枠は hook を 1 つも通らずに MAC を学習させる。(2) 同じ宛先に偽の IP を載せると、そのまま gateway のソケットに届く |
| netdev ingress（上の形） | 23 種のうち、正しい IPv4 と正しい ARP だけが通り、ほかは全部落ちた。MAC の付け替わりも 0。gateway と隣への ping は通る |
| コンテナの中で MAC・IP の変更、macvlan・ipvlan・VLAN の追加 | 全部落ちる。MAC を戻すと通る |
| 権限 | `CAP_NET_ADMIN`・`CAP_SYS_ADMIN`・`CAP_NET_BIND_SERVICE` の 3 つだけで、投入・読み戻し・削除ができる。権限なしでは読み戻しも `Operation not permitted` |
| `unshare -r`（uid 1000・権限なしから） | 規則なし・ありとも、上と同じ結果 |
| ほかの口からサブネット内の送信元を名乗る | 規則なしでは、その口の `rp_filter` が 0 でも 2 でも gateway のソケットに届く。`ip` の chain（ifindex で比べる形）で落ち、コンテナどうし・ホストからの通信は、bridge の名前を変えた後も通る |
| ホスト側の veth の名前を変える | chain が外れ、詐称が通る。名前を戻すと効く |
| veth を消して同じ名前で作る | 表は残り、古い規則が新しい veth に付く（新しい MAC は落ちる。閉じた側） |
| 速さ（各 2 回） | TCP は 120・130 から 116・129 Gbit/s、64 バイトの UDP は送信数で 7〜13% 減 |

文書とソースで確かめたこと:

- bridge の抜け道 (1)(2) は `net/bridge/br_input.c` の `br_handle_frame` の作り（v7.0。宛先の末尾 0x0E だけ hook を通さない分岐）と一致する
- netdev の表は、Ubuntu 6.8 generic・6.17 azure と、WSL2（x86_64・arm64）の設定で有効（`CONFIG_NF_TABLES_NETDEV=y`）。WSL2 の x86_64 は `CONFIG_NF_TABLES_BRIDGE` が無効
- veth が消えたとき、v6.13 以前は chain も一緒に消え、v6.14 以降は chain が口なしで残る（`net/netfilter/nft_chain_filter.c` の `nft_netdev_event`）。上の「表は残り、古い規則が新しい veth に付く」は 7.2 だけで確かめた
- systemd-resolved の stub・glibc・musl の動きは、それぞれ v257・2.41・1.2.5 のソースで読んだ。コンテナの中では動かしていない
- `CONFIG_NF_TABLES`・`CONFIG_NF_TABLES_NETDEV`・`CONFIG_NETFILTER_INGRESS` が要る。無いカーネルでは接続を失敗にする

確かめていないこと:

- 素の Linux 機・x86_64・6.x のカーネルでの実行。とくに、veth が消えた後に残るものと、6.15 以前で veth の名前を変えたときに chain が残るか（ソースでは残る側に見える）と、VLAN のタグを `@ll,96,16` で見分けられるか
- 規則を入れてから bridge に付ける順（実験は、bridge に付けた口へ規則を入れた）
- 口が多いとき（上限 253）の、ネットワーク全体の照合の時間（本 12）
- 本物の systemd-resolved の stub への転送、TCP の受け口
- 特権ランチャー・systemd の scope を通した製品の経路の全部

#### 選ばなかった案

- bridge family の表 1 つで全部の口を見る: 上の抜け道が 2 つ残る。ホストの全部の bridge（docker0 など）の枠も通り、WSL2 の x86_64 では使えない
- bridge の口の設定（学習を切り、固定の転送表と `locked` を使う）: MAC は固定できるが IP と ARP は見ない。抜け道 (2) も残る
- 1 つの netdev の表に全部の口を入れる: 接続のたびに共有の表を書き換えるので、所有の証明と回収が口ごとに閉じない
- ヘルパーが送信元の MAC を自分で見る: UDP のソケットからは見えず、`AF_PACKET` には `CAP_NET_RAW` が要る
- ヘルパーのソケットを bridge に縛る（`SO_BINDTODEVICE`）: ほかの口からの詐称は防げるが、標準ライブラリに無く、新しい `unsafe` が要る
- コンテナの root が netns の `CAP_NET_ADMIN` を持たないこと（D12）だけに頼る: CLI の構成では詐称を防げるが、pod では成り立たない。守りが 1 つだけになるので、D12 の作りを変えたときに気付かず破れる
- 証明のファイルを最初から入れる: 守りの無い記録が混じる道が無く、上流が全員同じ間は詐称の得も無いので、ファイルを足す前に転送を始められる
- 証明をメンバーの記録の項目にする: 全体の照合の結果は接続のたびに変わるのに、ほかのコンテナの記録を全部書き直すことになる
- ヘルパー自身が規則を読む: 読むだけでも `CAP_NET_ADMIN` が要り、権限を全部捨てる決定（D14）に反する
- 登録の無い 1 ラベルの名前を REFUSED にする: musl が時間切れまで待ち、glibc も「一時的な失敗」と伝える
- ヘルパーが権限を捨てる前に nft の変更の知らせを購読する: 捨てた後も届くことは確かめた。取りこぼし（`ENOBUFS`）と無関係な変更で転送が止まる害があり、上流が全員同じ間は詐称の得も無いので、今は入れない。
  `--dns` ごとの転送を有効にする前に見直す
- `--dns` の値を、plugin-net が create の起動オプション文書から読む: RPC を通らない入力の道が増え、plugin-net が supervisor の持ち物の形に依存する

#### 実装の本

1 本は試験込みで 300 行以下を目安にする。どの本も、`unsafe`・依存・権限・RPC の形を変えない（本 14 の RPC だけ例外）。

| 本 | 変えるもの | 試験 | 受け入れ条件 | 先行 |
| -- | ---------- | ---- | ------------ | ---- |
| 1 | net: 枠の先頭からの読み出し（LL）と、accept・drop の式 | 単体（`nft --debug=netlink` と同じ並び） | 読み戻しの復号が往復で一致する | なし |
| 2 | net: netdev の ingress の chain（device・policy）の作成と読み戻し。family 単位の表・chain・規則の dump | 単体、`unshare -r` で作成と読み戻し | 既存の family の符号化が 1 バイトも変わらない | なし |
| 3 | net: 口ごとの守りの組み立て・投入・照合・削除（`source_guard`）。呼ぶ所は無い | 単体（1 か所ずつ変えて不一致）、`unshare -r` で 23 種の枠と CI の 1 段 | 正しい IPv4 と ARP だけが通る。別のトークンの表を消さない | 1・2 |
| 4 | net: 切り離し・接続の巻き戻し・今の回収（意図記録・請求書・再起動の後）で表を消す | 単体（操作の並び。表が有る・無い・chain だけ無い・他人のもの）、`unshare -r` | 表が無ければ今と同じ結果。veth より先に表を消さない。他人の表なら何も変えずに断る。2 回目も収束する | 3 |
| 5 | net: 接続で守りを入れ、照合してから bridge へ付けて up にする。請求書の回収が、所属の無い自分の veth も消す | 単体の操作の並び、`unshare -r` で各段の中断と詐称 | 入らなければ接続が失敗し、残りが 0。規則の前に落ちた口は、中から up にしても何も届かない。コンテナの詐称が落ちる | 4 |
| 6 | net: ネットワークの作成に、ほかの口からの詐称を落とす chain を足す | 単体、`unshare -r` でほかの口から | コンテナどうし・公開したポート・ホストからの通信が変わらない | 1 |
| 7 | net: ホストの resolv.conf の解釈と 5 秒ごとの読み直し、`HostUpstream`、転送先の「ホスト」 | 単体（上の種別の表の全行・読めない・変わった・0 件） | `--dns` の loopback の拒否が変わらない | なし |
| 8 | net: ヘルパーがホストの DNS へ転送する。`SourceVerified` を記録の読み込みから作る。登録の無い 1 ラベルは NXDOMAIN | 単体、`dns_helper_process` で転送の有無 | 未登録の送信元と 1 ラベルの名前は、上流に 1 つも届かない | 5・6・7 |
| 9 | net: TCP の受け口と、上流への TCP。300 行を超えるなら受け口と上流の 2 本 | 単体、`dns_helper_process` で 512 バイト超・同時接続の上限・途中で黙る相手・未登録の送信元 | 黙る相手が居ても UDP の応答が遅れない。未登録の送信元は接続の枠を使わない。権限を捨てる前に開く | なし |
| 10 | supervisor: `--dns` の無い bridge の resolv.conf をヘルパーへ向ける（#5837 の残り。同 issue の試験の補強も入れる） | 単体（start の順と巻き戻し）、実機前提の通し | コンテナ名・外の名前・512 バイト超の名前が引ける。失敗で resolv.conf もヘルパーも残らない | 8・9 |
| 11 | net: 証明のファイルの形・読み書き・メンバーとの突き合わせ。書く所は無い（**後回し**） | 単体 | 食い違いは全部「証明なし」になる | なし |
| 12 | net: ネットワーク全体の照合（上の 1〜4）。結果を返すだけ（**後回し**） | 単体、`unshare -r` で余分な口・消した規則・名前の変更・足りない口 | 1〜4 のどれかが欠ければ不一致、足りない口だけなら一致。期限を守る | 5・6 |
| 13 | net・plugin-net: 接続・切り離しで証明を書き、ヘルパーが `realized` と証明を読んで、証明のあるメンバーだけ転送する。`Reload` の失敗で転送を止める（**後回し**） | 単体（「ずれ」の表の全行）、`unshare -r` で証明の有無と転送 | 証明が無ければ上流に 1 つも届かない | 8・11・12 |
| 14 | plugin・plugin-net・supervisor: 接続の RPC に `dns` を足し、`--dns` も記録とヘルパーを通す（**承認待ち**。2 本に分ける見込み） | 単体、実機前提で 2 つのコンテナが別の上流に届く | NET-12 の「サービス名の解決と `--dns` の両立」を満たす（#3072 の残り） | 10・**13（必ず先）**と承認 |

- #5839（CLI で bridge を開ける）は、本 5・6 の後にする
- 本 11〜13 は、本 14 をしない限り急がない

#### 残余（D18）

- 本 13 までは、手で足した口と、手で消された規則に気付かない。本 13 の後も、次の接続・切り離しまでは気付かない。どちらもできるのはホストの root だけ
- 転送の同時処理は 16 件を全員で分ける（`MAX_INFLIGHT_DEFERRED`）。1 つのコンテナが使い切ると、ほかのコンテナの外の名前が遅れるか落ちる。送信元を信じられるようになるので、コンテナごとの上限は本 8 の後に足せる
- TCP の接続の 16 件も全員で分ける。1 つのコンテナが使い切ると、ほかのコンテナの TCP は閉じられる（UDP は影響を受けない）
- 落とした枠の数も相手も記録しない（REPAIR-4。SEC-4 の 3 つの層には当たらない）
- 社内の短い名前（`nas` など）は、ホストで検索ドメインが効いていてもコンテナからは引けない
- トップレベルドメインそのものへの問い合わせ（`com` の NS・DS など）も 1 ラベルなので NXDOMAIN になる。コンテナの中で DNSSEC を自分で検証するリゾルバーは、ヘルパーを上流にできない
- 点を含む名前は、止めたコンテナのものもホストの DNS へ出る。`.local` は、mDNS が有効なホストでは LAN へ流れる（ホストのアプリと同じ）
- IPv6 の link-local の DNS しか無いホストでは、外の名前が引けない

## 未実装範囲の棚卸し

| 項目 | 該当ファイル | 待っている人間担当の条件 | 完了させる issue |
| ---- | ------------ | ------------------------ | ---------------- |
| CLI のフラグと作成前の検証 | `crates/cli/src/commands/args.rs` | #349 条件 4（拒否側）・5 | #1871 |
| hosts / resolv.conf の生成と bind | core（新規 `etc_files`）・`exec/rootfs.rs` | #349 条件 1（host / none）・3 | #1872 |
| none の netns と `lo` の up | `crates/core/src/exec.rs`・`oci_runtime/start.rs` | #349 条件 1（none）・4（loopback の反映） | #3058・#3064 |
| 文書の kind と `supervisor` → `net` | `crates/supervisor/src/container_options/document.rs` | #349 条件 1・3 | #3065 |
| host / none の結線と既定の none | cli・supervisor | #349 条件 1（host / none）・3・4 | #1873（実装済み。実機前提の結合試験と CI への組み込みは後続） |
| ネットワーク定義・`CreatedNetwork` の永続化 | `crates/net/src/network.rs` | #349 条件 1（ユーザー定義）・2、#319 条件 2〜4 | #3059・#3067 |
| `network create/rm/ls` | cli | #319 条件 4 | #3066 |
| 静的 IPAM の永続化 | `crates/net/src/network/ipam.rs` | #349 条件 2、#319 条件 2〜4 | #3067 |
| 公開ハンドルの復元 | `crates/net/src/network/recorded.rs`・`unpublish.rs`・`network_store/member.rs` | なし（NET-3 の残余。実装済み） | #3068・#3343 |
| rootful の実行主体（承認） | — | #349 条件 1（rootful）・2、#319 条件 2〜4 | #3207（2026-11-13 承認。判断シートは #3057） |
| init user namespace 所有の netns への参加 | `crates/core/src/oci_runtime/namespace_join/pinned_net.rs` | 同上 | #3069 |
| plugin の起動と attach / detach の結線 | supervisor | 同上 | #3074 |
| DNS の参照カウントと切り離し | `crates/net/src/dns_helper/refcount.rs`・`dns_helper.rs` | #349 条件 2 | #3070 |
| 名前の登録経路 | `crates/net/src/dns_helper.rs` | #349 条件 2 | #3071 |
| `--dns` の上流転送（製品の経路） | `crates/net/src/dns_helper/upstream.rs` | #349 条件 2 | #3072 |
| masquerade 本体 | `crates/net/src/network.rs`・`nftables_rules` | なし（NET-1 の期待の一部。#349 の上流 DNS はヘルパーが host の netns から送るため不要。#319 の 3 経路の (c) も DNAT のみ） | #3060・#3073（実装済み。postrouting の masquerade を `create_network` のバッチへ投入。外向きの実トラフィックは実機前提の試験 `network_paths_privileged` の経路 (d) で照合する〔root での実行は #1626〕。削除後に残りうる conntrack のエントリは [network-reclaim-recovery.md](../setup/network-reclaim-recovery.md) の「削除後に残る conntrack の NAT エントリ」。#3348） |
| `eth0` へのリネーム | `netlink_route/link.rs` | なし | #3061 |
| コンテナ単体の detach | `crates/net/src/network/delete.rs` | #319 条件 4（削除）・CLI の stop | #3062 |
| 状態ルートをまたぐ受け口の衝突と、ホストのアプリとの衝突 | `crates/net/src/network/listener_dump.rs`・`host_listeners.rs`・`publish.rs` | なし | #3063（公開前の DNAT の dump と照合）・#3191（版番号つきの投入と、ホストで待ち受け中のポートとの照合）。どちらも実装済み |
| plugin-net の netsetup の永続化 | `crates/plugin-net/src/netsetup.rs` | なし | #3075 |
| rootless のユーザー定義名（pasta） | net・supervisor | #349 条件 1（rootless）。条件 2 は NET-9 で約束しないため対象外 | #1936〜#1940 |
| stack の `[networks]` の up / down | stack・cli | なし | #617（D10 の定義ストアを使う）。stack 側の検証（`plan_networks`）・用意のポート（`NetworkProvisioner`）・launcher への接続指示（`LaunchRequest`）は #619 で実装済み。本番アダプタは #3639、down は #620 |

### #349・#319 の条件ごとの対応

「すべて完了すると製品の経路で確かめられる」issue の集合。

| 条件 | issue |
| ---- | ----- |
| #349 条件 1（host / none） | #1871・#1872・#1873・#3058・#3064・#3065 |
| #349 条件 1（ユーザー定義） | #3059〜#3074・#1936〜#1940 |
| #349 条件 2 | #3059・#3067・#3057〜#3072・#3066 |
| #349 条件 3 | #1871・#1872・#1873・#3065 |
| #349 条件 4 | #1871（拒否）、#1873・#3064（loopback の反映） |
| #349 条件 5 | #1871 |
| #319 条件 2〜4 | #3059・#3066・#3067・#3057・#3069・#3074・#3062（条件 4 の作成・削除の意味は D13-3 (a)） |

## 実装 issue

親: #3056（#3206 の親は #3032）。依存欄は各 issue の本文を正とする。状態は 2026-10-29 時点で、正は各 issue の状態。

| issue | 内容 | 担当 | 依存 | 状態 |
| ----- | ---- | ---- | ---- | ---- |
| #3058 | core: `LaunchOptions` の network モードと config との突き合わせ（D7） | runtime-builder | なし | 実装済み（PR #3187） |
| #3206 | core: entrypoint の exec 直前の同期点と netns の素性の照合（D8。親 #3032） | runtime-builder | #3058・#3064 | 実装済み |
| #3064 | core: rootless の `CLONE_NEWNET` と `lo` の up（D6） | runtime-builder | #3058 | 実装済み（PR #3195） |
| #3065 | supervisor: 起動オプション文書の kind 追加と net での再検証（D4・D5） | runtime-builder | #3058 | 実装済み（PR #3194） |
| #3059 | net: ネットワーク定義の状態ストア（D10） | net-builder | なし | 実装済み（PR #3188） |
| #3067 | net: メンバー記録・IPAM の再構成・`realized`（D11） | net-builder | #3059 | 実装済み（記録と合成。残った意図記録のカーネル照合・実体の無い意図記録の掃除は #3346 で実装済み。下の注） |
| #3066 | cli: `network create/rm/ls`（D10） | cli-stack-builder | #3059 | 実装済み（rootful の create も実装済み。#5826） |
| #3529 | cli: pasta 構成のコンテナが参照するネットワークの `network rm` を拒否（D10・FCOPT1 の走査） | cli-stack-builder | #3066・#3329 | 実装済み |
| #3550 | cli: create の定義照合から状態記録までの間の `network rm` を防ぐ（D10。create は共有ロック・rm は排他ロックの下で判定から削除まで） | cli-stack-builder | #3529 | 実装済み |
| #3575 | cli: network 関連ロックの逆順経路の不在確認（取得箇所の棚卸し）と、start 2c から pasta 起動までの窓の判断（閉じている） | cli-stack-builder | #3550 | 実装済み |
| #3068 | net: 公開ハンドルとテーブル handle の記録と照合（D11） | net-builder | #3067 | 実装済み（個別解除まで。記録だけでの detach は #3347、`PortRegistry` の組み直しは #3362 で実装済み。下の注） |
| #3347 | net: 再起動後に記録だけから行う detach の入口（D11。#3068 の残り） | net-builder | #3067・#3068 | 実装済み（`detach_member_recorded`。ホストの再起動をまたぐ回収は #3412。supervisor / plugin-cri の結線は後続。下の注） |
| #3412 | net: ホスト再起動をまたぐ記録だけの detach・前の世代の予約・破棄された pin の回収の採否（D11。#3347・#3343 の残り） | net-builder | #3347・#3343 | 実装済み（boot ID の違う記録だけ `detach_member_recorded_after_reboot`。破棄された pin は手動回収のまま。plugin-net の切り離しが呼ぶ〔#5834〕。plugin-cri の結線は後続。下の注） |
| #3362 | net: 公開の記録から再起動後の `PortRegistry` を組み直す（D11。#3068 の残り） | net-builder | #3068・#3343 | 実装済み（`rebuild_port_registry_recorded`。plugin-net の公開つきの接続が呼ぶ〔#5838〕。plugin-cri からの呼び出しは #3075。下の注） |
| #3433 | net: `PortRegistry` の組み直しの残余（受け口不明の保持・不完全の印のプロセス間伝播）を決める（D11。#3362 の残り） | net-builder | #3362 | 判断済み（dump に任せる・印は伝えず各プロセスが組み直す。挙動は変えず契約と試験で固定。下の注） |
| #3477 | net: 組み直す前の `reserve` の拒否と不完全の印の共有（形式 v2）の採否を決めて記録する（#3433 の残り） | net-builder | #3433 | 判断済み（状態での拒否を opt-in の構築口で採る・型と既定は採らない・形式 v2 は却下を維持。下の注） |
| #3057 | 人間担当: rootful の実行主体の判断シート（D13） | 人間 | なし | 完了（判断シートは PR #3186。2026-11-13 に #3207 で承認） |
| #3069 | core: init user namespace 所有の netns への参加（D12） | runtime-builder | #3057・#3058 | 実装済み |
| #3074 | supervisor: rootful の plugin 起動と attach / detach の結線（D13・D14） | runtime-builder | #3057・#3059・#3067・#3069・#3065 | 実装済み（start の作成・attach と失敗の巻き戻し・渡す capability の縮小・最後の終了での detach と削除・孤児の回収）。DNS ヘルパーの起動と停止は実装済み（#5837。コンテナの resolv.conf に書くのは残る）、`-p` のポート公開は #5838 で実装済み（start は、既定で無効の feature `net-plugin` の中）、CLI の解禁は #5839 |
| #3070 | net: DNS ヘルパーの切り離し起動と停止（D11） | net-builder | #3059 | 実装済み（切り離し起動・記録・pidfd 経由の停止・起動窓の回収の判定。停止要求の UDS は #3071 で接続済み、残ったヘルパーを `net-helpers` の slice から探して回収する口は D14。起動・停止・回収の呼び出しは plugin-net に配線済み〔#5837〕） |
| #3071 | net: DNS ヘルパーの制御 UDS と記録からの名前の読み込み（D11） | net-builder | #3067・#3070 | 実装済み（制御 UDS `dns.ctl`・`Reload` / `Loaded` / `Stop` / `Error` のフレーム・メンバー記録からの名前の読み込み・attach の `Reload` の ack 待ちと失敗の結線・`Stop` による停止。呼び出し元の配線は #3074・#3075、`--dns` の上流は #3072、別 uid の実機確認は人間担当） |
| #3531 | net: DNS ヘルパーにコンテナ名でも登録する（メンバー記録への名前の追加。NET-5） | net-builder | #3071 | 実装済み（FCMEM1 の省略可能な `dns-name`・読み込み時の ID と名前の 2 系統の登録と衝突の drop-both・記録つき attach の事前衝突検査。コンテナ名を `ContainerAttachSpec::with_dns_name` へ渡す配線は #3074・#3075） |
| #3072 | net: `--dns` の上流転送を製品のヘルパーで有効化（D11） | net-builder | #3071 | 一部実装（記録の `--dns` からの上流の割り当ての組み直しまで。製品の待受を `ForwardingHandler` へ切り替える転送の有効化は、`SourceVerified` の製品での証明〔bridge 側の送信元詐称防止〕が無いため未実装。下の実装メモを参照） |
| #3523 | net: コンテナの送信元の固定と `SourceVerified` の証明（D18） | net-builder | #3072 | 設計済み（D18。本 1・6 は実装済み） |
| #3060 | net: nftables の `bitwise`・`meta` expr（D11） | net-builder | なし | 実装済み（PR #3189） |
| #3073 | net: postrouting の masquerade（D11） | net-builder | #3060 | 実装済み |
| #3061 | net: attach で peer を `eth0` へリネーム（D11） | net-builder | なし | 実装済み（PR #3190） |
| #3062 | net: attach 済みコンテナ単体の切り離し（D11） | net-builder | なし | 実装済み（PR #3192） |
| #3063 | net: 公開前に `fandhe_net_*` の DNAT を dump して衝突検出（D11） | net-builder | なし | 実装済み（PR #3193。照合から投入までの窓は #3191） |
| #3191 | net: 照合から投入までの窓を版番号で閉じ、ホストで待ち受け中のポートへの公開を断る（D11。#3063 の残り） | net-builder | なし | 実装済み |
| #3075 | cri: netsetup の `CreatedNetwork`・IPAM の永続化 | oci-cri-builder | #3059・#3067・#3057 | 未実装 |

Issue #3071 の実装メモ: 制御 UDS は `crates/net/src/dns_helper/control.rs`（フレームは `control/frame.rs`、サーバーと送り手は `control/os.rs`）、名前の導出は `dns_helper/load.rs`。D11 の決定は変えず、次の細部を埋めた。(1) ヘルパーはネットワークのロックを **取らずに** `members/*` を読む。`attach_recorded_with` も `spawn_inner` も排他ロックを持ったまま ack / `READY` を待つため、ヘルパーが共有ロックを取ると 5 秒待って 2 秒の `Loaded` の期限（D15）を必ず超える。読むのは rename / link で原子的に公開された完全なファイルだけで、読み込みは排他ロックの保持者からの `Reload`（と起動時の初回）に限る。食い違えば前のレジストリを保ったまま `Error{code}` を返す（`Error` は D11 の語彙への追加で、ack の不在を時間切れや EOF に頼らず即座に失敗にするため）。(2) FCMEM1 にホスト名が無いため、登録名はメンバー ID（コンテナ ID）を RFC 1123 のホスト名規則に通したもの。`_` を含む ID などは登録せず件数だけを数え、正規化（小文字化）で同名になる ID は **どちらも登録しない**（名前の乗っ取りの防止）。コンテナ名を使う拡張は #3531 で対応（下の「Issue #3531 の実装メモ」）。(3) ヘルパーへは `--state-root`（絶対パス）と `--network` を切り離し起動の 2 段で渡し、ヘルパー自身が `NetworkStore::open` で開き直す。単独の `--listen`（試験専用）は NOTIMP のまま。(4) `dns.ctl` の削除は排他ロックを持つ側（停止・起動・回収・`network rm`）だけが行い、ヘルパー自身は消さない。(5) attach の成功の後で `Reload` を送り、ack が来なければ `RecordedError::DnsNotLoaded`（メンバー記録は消さず、値を返して呼び出し側が `detach_container_recorded` できる）。detach の後の `Reload` は送らない（古い名前は次の attach の `Reload` か 1→0 の停止で消える。attach から ack までの最大 2 秒は再利用されたアドレスを古い名前が指しうるが、attach はコンテナの起動より前に行う）。

Issue #3534 の追補（#3071 の事後監査）: 制御 UDS の認証・照合の失敗の SEC-4 監査を、ヘルパー側の `SO_PEERCRED` 取得失敗と送り手側（`Reload`・`Stop`）の uid / pid 不一致にも広げた。送り手側の記録先もネットワークのディレクトリの `dns.audit` とする（排他ロックのガードが検査済みの fd を持つため。net は core に依存できず、core の `@audit.log` は使わない。記録先は `dns.audit` のままで、上位の監査経路へは中継しない。#3552 のコメント〔2026-11-09〕のオーナー判断の案 A。再評価条件は #3573 の判断メモを参照）。書き手が 2 つ（ヘルパーはロックなし、送り手は排他ロックの下）になるため `O_APPEND` で 1 行を 1 回の write にする。行の語彙は `dns_helper/control.rs` の doc を参照。あわせて `sun_path` のコピーを fail-closed にした（NET-5・PLUG-12・SEC-4）。

Issue #3573 の判断メモ（#3551 の対象外の 2 点。NET-5・PLUG-12・SEC-4）:

- **掃除経路の connect 前の lstat（採用）**: `remove_dns_control_socket_if_no_listener` は connect の前に `dns.ctl` を lstat し、種別（socket）と所有者（実効 uid）だけを検査する。`connect(2)` は最後の要素の symlink をたどるため、検査が無いと symlink 先の無関係な socket へつなぎ、紛らわしい `dns_control_cleanup_*` の監査行を残しうる。無ければ connect せず `false`、socket でなければ `FailedPrecondition`、他人所有なら `PermissionDenied`（`remove_dns_control_socket` と同じ固定文言・述語を共有）。**権限 0600・nlink は見ない**: `bind_control` は bind の後で 0600 に直すので、その間にヘルパーが死ぬと umask 由来の権限の残骸が残り、送り手と同じ検査では消せず `spawn_inner` が失敗し続けるため。事前の拒否は監査しない（送り手側の `check_control_socket` の失敗と同じ。0700 の自分のディレクトリに置けるのは同 uid か root だけで、別 uid からの接続の痕跡ではない）。残余: lstat から connect までの差し替え（TOCTOU）は同じ uid か root に限られ脅威モデルの外で、削除の直前に再検査する。`O_PATH` 経由の connect は新しい `sys` ラッパーに見合わないため採らない。
- **監査の core への中継（しない）**: 制御 UDS の 7 語彙（ヘルパー側 2・送り手側 3・掃除経路 2）は core の `@audit.log` へ中継しない。#3552 のコメント（2026-11-09）のオーナー判断の案 A による。理由は、SEC-4 の 3 レイヤーは seccomp・Landlock・マウント検証 / API で制御 UDS の認証失敗は PLUG-12 系の痕跡であること、DNS ヘルパーは rootful の bridge 専用で実行主体 D13 の実装（#3074）がまだ無く本番経路が無いこと、ヘルパーは切り離された常駐プロセスで `dns.audit` に残ること、net が core に依存しない設計（依存方向）。中継しないので `control_relay` の層の列挙（`AuditLayer`）への対応づけは当てはまらず、層も足さない。再評価条件: rootful の bridge（D13）が本番に入ったとき、net に監査 sink のトレイトを置き呼び出し側が core の `FileAuditSink` へ写す案 C を検討する。

Issue #3072 の実装メモ: 上流の組み立ては `crates/net/src/dns_helper/load.rs` の `upstreams_from_members`、差し替えは `DnsUpstreamMap::replace_all`（`upstream.rs`）、結線は `control/os.rs` の `load_into`。(1) `Reload` のたびに名前と上流を **両方作り、件数の上限を検査してから** 差し替える。食い違い・上限超過では両方とも前の状態を保つ。(2) 上流の検証は `DnsUpstreamMap::set` と同じ `validated_list`（件数 1〜3・`UpstreamServer::new` の拒否・gateway の拒否）を共有する。記録は untrusted として扱い、無効なメンバーだけを飛ばして件数を数える。(3) gateway は D11 の「`realized` にある」ではなく、ヘルパーの `--listen` の IPv4（製品では gateway:53）を使う（ロックを取らない読み口 `NetworkDir` に `realized` の読みが無く、読み口を増やさないため）。(4) 同じ IPv4 のメンバーが複数あればどれも登録しない（名前の衝突と同じ fail-closed）。**残余（要判断）**: `ForwardingHandler::new` は `SourceVerified`（bridge の nft による ether saddr と IPv4 saddr の対応固定・ARP 詐称の防止）を要求するが、製品に証明を作る実装が無く D11 も触れていない。迂回して転送を有効にすると他コンテナの上流を詐称で使えるため、製品の待受は `RegistryHandler`（転送しない）のままにした。有効化には、attach で送信元の対応を固定するルールを入れて照合し証明を返す実装（新しいセキュリティ機能・オーナー承認待ち・追跡 issue は #3523）が要る。create 時の上流検証（D2）と supervisor・plugin-cri からの配線は #3074・#3075。

Issue #3531 の実装メモ（NET-5・SEC-1・REPAIR-2）: DNS ヘルパーがメンバー ID に加えてコンテナ名でも引けるようにした。(1) 記録: FCMEM1 に省略可能な `dns-name <len>\n<RFC 1123 の正準形>\n` を `pin` の直後・`dns` の前に固定位置で足した。magic は変えない（`pin`・`table-handle` と同じ。書き込み側〔#3074・#3075〕が未結線で出荷済みの記録が無いため）。`hostname` と呼ばないのは core の `exec::Hostname`（コンテナ内の hostname）と別物のため。値は `DnsName` の正準形（小文字・末尾ドットなし）だけを受け、検証に通っても正準形と違えば `DataLoss`。FCMIN1（意図記録）には足さない（IPAM の数え上げと掃除のためだけの記録で、名前を引く経路に入らない）。253 バイトの名前でも `RECORD_MAX_BYTES` に収まる（最悪値の試験）。(2) 互換: 名前の無い旧形式は名前なし（`None`）として読み、ヘルパーは従来どおり ID だけを登録する。新形式を旧バイナリが読むと末尾の余りとして `DataLoss` になり、`Reload` は `Error` を返して前のレジストリを保ち、attach は `DnsNotLoaded` で失敗する（fail-closed。ダウングレードは許容）。(3) 入口: `ContainerAttachSpec::with_dns_name`。`attach_container_recorded` の署名は変えず、記録なし版は名前を使わない。コンテナ名から `DnsName` への変換（Docker は `_` を許す）は呼び出し側が行い、`_` を含む名前は登録しない（D11 の表。#3553）。(4) 衝突の規則は 2 段。登録時: `attach_recorded_with` が、意図記録・カーネル操作の前に、新しい名前を既存メンバーの ID・名前・意図記録の ID と、新しい ID を既存メンバーの名前と照合し、一致すれば `AlreadyExists`（ID どうしの大文字小文字だけの衝突は従来どおり受け付ける）。名前は利用者が選ぶので、読み込み時の drop-both だけだと後から来たコンテナが既存コンテナの名前解決を消せる（妨害）ためである。読み込み時（`names_from_members`）: 記録は untrusted なので、同じ正規化名を 2 つ以上の**別メンバー**が主張したら誰にも登録しない（乗っ取りの防止）。同じメンバーの ID と名前が同じなら 1 件で、衝突しない側の名前は登録する。`skipped_invalid` は RFC 1123 に通らない ID の数（`dns-name` は復号で検証済み）、`dropped_collisions` は衝突で落とした (名前, メンバー) の組の数。名前を持たないメンバーだけなら従来と同じ値になる。(5) 残余: 事前検査の照合相手は記録された名前と ID で、attach 中のメンバーの名前（意図記録に無い）との衝突は読み込み時の drop-both が担う。

Issue #3067 の実装メモ: 記録は `crates/net/src/network_store/`（`member`・`realized`・`ipam_rebuild`・`imp/records.rs`）、記録つきの合成は `crates/net/src/network/recorded.rs`。D11 の列挙に、メンバー記録へ `token`（host veth の所有トークン）・`netns-dir`・`netns-dir-id` を補助項目として足した（組み直した IPAM に `NetnsDirRecord` を戻し、`delete_network` が復元した払い出しの pin を判定不能として扱う劣化を避けるため）。`CreatedNetwork::name_resolution` は記録せず、復元時に呼び出し側が渡す。残った `realized.intent` のカーネル照合（昇格または巻き戻し）、実体の無い `members-intent/*` の掃除、`--dns` 上流をヘルパーが消費する部分（#3071・#3072）は後続で、それまで `realized.intent` が残るネットワークの次の操作は `FailedPrecondition` で拒否し、意図記録のアドレスは使用中として数え続ける。

Issue #3068 の実装メモ: テーブル handle は create の成功直後に GETTABLE（userdata が所有トークンと一致するテーブルだけ）で取り、`realized`（FCREA1）に必須項目 `table-handle` として記録する（取れなければ `Uncommitted` で意図記録を残す。FCREA1 の書き込み側が未着手で出荷済みの環境が無いため magic は変えず必須にした）。公開は attach の成功時に、受け口と rule handle 2 本を `publish` 項目（0〜64 件）、投入先のテーブル handle を `table-handle` 項目として `members/<id>`（FCMEM1）へ記録する（公開が 1 件以上のときだけ `table-handle` を置く。旧形式はそのまま読める）。記録 1 件の上限は最悪値の見積もり（約 7 KB）に合わせ 16 KiB に上げた。再起動後は `restore_published_ports` が dump を使わず記録から `PublishedPort` を復元し、`unpublish_port_recorded` が記録との完全一致を確かめ、生きたテーブルの handle と照合してから DELRULE を送る。userdata が同じでも、ルールセットの退避・復元でテーブルが作り直されると handle が変わり、記録した rule handle は別のルールを指しうるため、食い違えば DELRULE を送らず `StaleHandles` で断る（他者のルールを消さない。NET-3・SEC-1）。解除の成功後は、メンバー記録から該当の公開を外して原子的に書き直す。対象外: 生きた `AttachedContainer` を持たない記録だけでの detach（veth・pin の回収）、detach 失敗の請求書へのルール handle の記載（#3285）、記録からの `PortRegistry` の組み直し（#3362 で実装済み。組み直さない空の予約表では解放は 0 件で成功する）、実カーネルでの handle の作り直しの照合は実機前提の `crates/net/tests/network_publish_record_privileged.rs` で行う（root での実行は未実施）。attach は kernel 資源を作る前に生きたテーブルの handle と `realized` の記録を照合し、食い違えば `FailedPrecondition` で断る（テーブルだけが作り直された状態で新しいルールへ古い handle を束縛して、以後の解除が `StaleHandles` で拒否され続けるのを防ぐ）。

Issue #3347 の実装メモ: 再起動後は生きた `AttachedContainer` を持てないため、`detach_member_recorded`（`network::recorded`）が `members/<id>` から請求書を合成し、既存の `reclaim_failed_attach` と同じ規則（DNAT ルール → host veth → netns の pin。所有はテーブルの userdata とハンドル・別名と bridge への所属・pin の三者照合で証明）で外す。pin の三者照合のため FCMEM1 に省略可能な項目 `pin <len>\n<dev:ino:serial>\n`（`netns-dir-id` の直後・`dns` の前）を足した（magic は変えず、無い旧形式はそのまま読める。旧形式の pin は残っていれば `Unknown` で手動回収）。カーネル操作の前に、排他ガード・未完了の操作が無いこと・世代（boot ID と network namespace）の一致・メンバー記録と所有トークン・同じ endpoint の回収待ちの請求書が無いこと・`netns_dir` が記録と一致すること（実体の st_dev・st_ino の照合は回収側）・解除の印つきの公開が無いことを確かめ、満たさなければ何も変えずに断る。成功したらポート予約を解放してメンバー記録（= IPAM のアドレス）を消し、失敗したら記録を残す（再実行は冪等に収束する）。検証で拒否した `detach_container_recorded` が渡されたコンテナの pin を外さない判断と見分け方は [network-reclaim-recovery.md](../setup/network-reclaim-recovery.md)。

Issue #3412 の実装メモ（#3347・#3343 の残り）: 採否は [network-reclaim-persistence.md](network-reclaim-persistence.md)「ホストの再起動をまたぐ記録の回収」に書いた。再起動をまたぐ記録だけの detach と前の世代の予約の解放は `detach_member_recorded_after_reboot`（boot ID が違う記録だけを受け、カーネルに同名の bridge・テーブル・host veth・pin のマウントが無いことを照会で確かめてから、残った空の pin・予約・メンバー記録を片付ける。DELRULE は送らない）で採る。plugin-net の切り離しの RPC が呼ぶ（D11「ホストの再起動の後の切り離し」。#5834）。`member not found` で破棄された pin は所有記録が世代に結びつかず帰属を証明できないため採らず、`docs/setup/network-reclaim-recovery.md` の手動回収に残す。実機前提の試験は `network_publish_record_privileged` の (10)（実行は #1626）。

Issue #3343 の実装メモ（#3068 の後続）: DELRULE の成功後に予約の解放が失敗した状態から再試行で抜けられない問題を、`publish` 行の状態として足した墓標（末尾の `unpublished`。解除の意図の印 `unpublishing` と併記しない。magic は FCMEM1 のまま）で解く。解除の順序は「DELRULE → 記録から公開を外す → 予約を解放」とし、記録に受け口の行がある間は予約を解放しない（取り残しは `delete_network` と detach の quarantine が回収する安全側）。予約の解放が失敗したときは墓標を書き戻し（書き戻しに失敗しても取り残しの向き）、墓標と完全に一致する値（受け口・rule handle 2 本・テーブル handle・ネットワーク・所有トークン・ホスト世代）での再試行は、カーネル操作と DELRULE をせずに予約の解放だけを完了する。一致しない値・記録に無い値・別世代は従来どおり記録も予約も変えず `FailedPrecondition`。行を外す書き込みが失敗したときは記録を読み直し、行が残っていれば予約を解放せず `Uncommitted`、消えていれば予約を解放して `Uncommitted`（永続化を確認できていない）を返す。`restore_published_ports` は墓標を返さず（detach に渡すと消えたルールへ DELRULE するため）、墓標は `restore_unpublished_ports` で復元して `unpublish_port_recorded` にだけ渡す。墓標の予約が残ったままの detach は `held_by` により quarantine される。結線は #3074・#3075 の担当。残余: reboot 後は記録全体が世代の照合で断られ、前の起動の予約は `delete_network` が回収する。実機前提の試験への墓標の場面は未追加。

Issue #3362 の実装メモ（#3068 の残り）: 再起動後の `PortRegistry` は空から始まり、記録済みの公開と同じ受け口への新しい公開を予約表では検出できず、「記録に受け口の行がある間は予約を保つ」不変条件も成り立たない。`network::recorded::rebuild_port_registry_recorded(&GlobalLockGuard, &mut PortRegistry)` が、全ネットワークのメンバー記録の `publish` 行（Active・解除中・墓標のすべて）と、回収待ちの請求書（#3285）の DNAT ルールの受け口を、持ち主 `(ネットワーク名, endpoint)` で予約表へ登録する（カーネル操作なし。全体のロックは共有・排他のどちらでもよく、列挙には `GlobalLockGuard::list` を足した）。想定する呼び出し順は、起動時に `reconcile` → 本関数 → 以降の attach / publish / `restore_published_ports` → `unpublish_port_recorded`。世代（boot ID・netns）は照合しない（再起動前の記録でも行がある間は予約を保ち、回収が予約ごと解放する。飛ばすと手動回収が済むまでの間に予約が抜ける）。登録しすぎは新規公開を余分に断るだけだが足りないと二重投入になるため、迷えば登録する側に倒す。fail-closed: 読めない記録・定義が壊れたネットワーク・所有トークンの食い違い（行は登録したうえで `DataLoss`）・`realized` の無いメンバー記録・別の持ち主が持つ同じ受け口・関数全体の失敗（共有ファイルの失敗を含む。`Err` の前に印を立てる）があれば、予約表に「不完全」の印を立て（`PortRegistry::is_incomplete`）、印がある間は受け口を伴う `reserve` を `FailedPrecondition`（`port registry is incomplete; rebuild from records failed`）で拒否する。解放系と公開なしの attach は止めない。完全に成功した呼び出しで印が外れる。結果は `PortRegistryRebuild`（走査数・登録数・既存数・衝突数・`broken` の名前と分類・受け口を特定できない保持の数・未照合のネットワーク数）で返し、ログは呼び出し側（#3074・#3075）が出す。残余 2 件（受け口不明の保持・不完全の印のプロセス間伝播）は #3433 で扱いを決めた（下の「Issue #3433 の実装メモ」）。呼び出し側が本関数を呼ばない限り効果は無い。壊れた記録の見分け方と回復は [network-reclaim-recovery.md](../setup/network-reclaim-recovery.md)。

Issue #3433 の実装メモ（判断。#3362 の残余 2 件。挙動は変えず、扱いを契約として固定した）:

- 判断 1（受け口を特定できない保持は登録せず、カーネル dump に任せる。今の扱いを保つ）: FCMIN1（`members-intent/*`）も v1 の請求書も受け口 `(proto, addr, port)` を持たず、登録の材料が無い。選べるのは「ポートを伴う公開を状態ルート全体で断る」か「カーネルに照合させる」かの 2 つで、後者を採る。落ちた attach が残す DNAT は `fandhe_net_*` テーブルの静的なルールで、`PortRegistry::reserve` の製品の呼び出し元（attach 時・attach 後の公開）はどちらも直前に dump の照合（`ensure_no_listener_conflict`）を通すため、同じ受け口の新規公開は `AlreadyExists` で必ず断られる。カーネルに残っていなければ二重に投入される相手が無い。#3191（別の状態ルートの同時投入。版番号で防ぐ）とは別の問題である。同じ状態ルートで実行中の attach は DNAT の投入前に共有ファイルへ予約を書くため、組み直しの最中に生きた attach を指す `members-intent` があっても予約表が検出する。不完全にすると quarantine の請求書は `delete_network` まで残り、1 件の取り残しで状態ルートの `-p` をすべて断つため採らない。新しい `reserve` の呼び出し元を足すときも dump の照合を必須とする
- 判断 2（不完全の印は他プロセスへ伝えない。各プロセスが自分で組み直す）: 予約は DNAT の投入前に共有ファイルへ書くので、共有ファイルがカーネルより遅れることは無い。印が表すのは「このプロセスが記録と照合しきれなかった」ことで、判定は記録だけで決まる（同じ記録なら組み直したプロセスはどれも同じ判定になる）。契約: `PortRegistry` を持つプロセスは、ストアを開いた後・最初の `reserve` より前に、自分の予約表で `rebuild_port_registry_recorded` を 1 回呼ぶ。記録を直した後は各プロセスが組み直し直す（再起動を含む）。印は解放系を止めない。呼び出し側（#3074・#3075）は `unknown_port_holders`・`broken`・`conflicts` を構造化ログに出し、回復手順書を案内する（両 issue の受け入れ条件。本 issue では実装しない）
- 却下した案: 印を共有ファイルに持たせる案（形式 v2・旧バイナリは拒否・誰がいつ外すか・一時的な `Timeout` の印を他プロセスが外してよいか・組み直さない呼び出し元が止まり続けたときの回復手順・新しく解析する欄が増える）は、各プロセスで組み直せば同じ安全性が得られるため採らない。組み直す前の `reserve` を型で拒否する案は既存の呼び出しと試験への影響が大きく、#3074・#3075 の結線と同時に判断する（#3477 で決定。下のメモ）
- 再評価の条件: 判断 1 は (a) `reserve` の前に dump を通らない製品の公開経路が足される (b) dump の対象外のテーブル・family に DNAT を入れる (c) FCMIN1 か請求書が受け口を持つ（登録へ切り替える）のとき。判断 2 は組み直さずに `reserve` する製品の呼び出し元が必要になったとき
- 固定する試験: `recorded.rs` の `net3_3433_*` 3 件（受け口不明の保持の計上・dump による拒否の向き・印がプロセスごとで共有ファイルに載らないこと）

Issue #3477 の実装メモ（判断。#3433 の残り 2 案の採否）:

- 置き場所: `PortRegistry` の行（D15）と #3433 の記録がここにあるため、本書に置く。`network-reclaim-persistence.md` は請求書と取り残しの記録の永続化を扱うので、ここには書かない
- 案 1（組み直す前の `reserve` の拒否）は、状態での拒否を opt-in の構築口で採る: `PortRegistry::awaiting_rebuild()` / `with_shared_file_awaiting_rebuild()` で作った予約表は、`rebuild_port_registry_recorded` を 1 回通る（完全・不完全・`Err` のいずれでも。不完全なら印が拒否を続ける）まで、受け口を伴う `reserve` を `FailedPrecondition`（`port registry has not been rebuilt from records`）で断る。共有ファイルのロックより前に返すので、ファイルは作らない。解放系と公開なしの attach は止めない。結線する #3074・#3075 が使えば、順序の取りこぼしが黙って通らず、結線側の試験で機械的に固定できる
- 却下した部分（型・既定）: 型（組み直し済みの証跡を引数に取る）は `&mut PortRegistry` を取る公開関数 10 か所以上の署名が変わり、plugin-cri と約 17 本の特権試験に及ぶ。`recorded` が Linux 限定のため、全 OS の試験に逃げ道も要る。既定（`new()`・`with_shared_file()`）の待ち状態化は、plugin-cri の `netsetup.rs` が `LinuxNetwork` ごとに `PortRegistry::new()` で公開する現行の本番経路と約 150 か所の試験を止める
- 案 1 の再評価の条件: (i) #3074・#3075 が待ち状態の構築口で結線され、製品コードに `new()`・`with_shared_file()` で公開する経路が無くなったとき（既定の切り替えか、待ち状態でない構築口の試験専用化を判断する） (ii) `reserve` の製品の呼び出し元を新しく足すとき (iii) 関数をまたいで組み直し済みを保証する必要がある呼び出し元が現れたとき（型を再検討）
- 案 2（不完全の印の共有ファイルへの記録・形式 v2）は、#3433 の却下を維持する。待ち状態で作ったプロセスは自分で組み直すまで通らないので、組み直さずに `reserve` する呼び出し元が構造上生まれず、旧バイナリの拒否・誰がいつ外すか・一時的な `Timeout` の印の扱い・回復手順・解析する欄の増加を負う理由が無い。共有ファイルは v1 のまま
- 案 2 の再評価の条件（#3433 の条件に足す）: (a) 組み直しを呼べない製品の呼び出し元が `reserve` を要するとき（短命な CLI に組み直しが重すぎると実測で分かった場合を含む） (b) 同じ共有ファイルを使うプロセスの間で記録の見え方が異なり、組み直しの判定がプロセスごとに変わりうるとき (c) 共有ファイルに予約以外の状態を載せる必要が出たとき
- 受け入れる残余: 結線までは本番の構築口が待ち状態でないため、再起動後の残った DNAT の検出はカーネル dump（`ensure_no_listener_conflict`）に頼る。dump はすべての `reserve` 呼び出し元に必須のまま。非 Linux には組み直しの関数が無いので、待ち状態の予約表は受け口を伴う予約を通さない（net の DNAT 公開は Linux 限定）
- #3074・#3075 への影響: 待ち状態の構築口で作り、`reconcile` → `rebuild_port_registry_recorded` → attach / publish の順で呼ぶ。結果の `unknown_port_holders`・`broken`・`conflicts` を構造化ログへ出す。組み直す前の `reserve` が `FailedPrecondition` になることを結線側の試験で固定する
- 固定する試験: `publish.rs` の `net3_3477_*` 2 件（待ち状態の拒否・ロックより前に断ること）と `recorded.rs` の `net3_3477_*` 4 件（組み直しで待ちが解ける・不完全でも印が拒否を続ける・他プロセスの組み直しで解けず形式が v1 のままであること・`Err` でも待ちが解けること）

既存の #1871（D1〜D3）・#1872（D9）・#1873（D4・D6〜D9・D14）・#1939（D6）・#1940（D5・D10）・#1935（D1・D10）は、本書の該当項を参照する。コード内のドキュメントコメントの陳腐化（`crates/net/src/lib.rs` の「PLUG-1 区分は検討中」、`network_plugin.rs` の「host / none は #19 で確定」）は本 PR では直さず、#3059 と #3058 の受け入れ条件に入れた。

## セキュリティ上の確認

- インジェクション: `--add-host` / `--dns` / `--network` は net の検証を通してから使う。生の文字列をファイル・パス・コマンドへ連結しない。resolv.conf には `IpAddr` の表記だけを書く。エラーメッセージに入力値を含めない
- アクセス制御: 状態ストアと生成ファイルは 0700 / 0600（hosts / resolv.conf は 0644）・所有者 euid・fd 起点・`O_NOFOLLOW`・nlink 1。DNS の制御 UDS は 0600 で `SO_PEERCRED` が別 uid なら切断する（PLUG-12）。host モードは明示した場合だけ使い、ログに残す
- 不安全な設計の防止: 件数・長さは確保の前に検証する。ロック・ack・RPC・照合はすべて期限つき（REPAIR-5）。失敗時は逆順に巻き戻す。既定は `none`（閉じた側）。指定の衝突は `InvalidArgument`
- 完全性: netns への参加はパスを 1 回だけ開いて fd に固定し、nsfs・種別・(dev, ino)・所有 user namespace・配下性を照合する（SEC-1）。pid の再利用は、pidfd を先に取得してから開始時刻と boot id を照合し、待機と強制停止をその pidfd に対して行うことで除く。公開の rule handle はテーブル handle と照合し、古い handle で他者のルールを消さない
- コンテナ分離: bind mount の先は rootfs の fd から辿り、symlink・`..`・外への脱出を拒否する。init user namespace 所有の netns への参加は所有者と (dev, ino) を照合してから行う（D12・#3069）。コンテナ内の root は init user namespace 所有の netns に対して `CAP_NET_ADMIN` を持たない
- 依存: 新規依存なし。serde / toml を supervisor へ足さない。`lo` の up の ioctl は core の `sys` の事前承認の範囲で、PR 記録の条件は #3064 の受け入れ条件に入れた

## spec 側への報告事項（本リポで決めない）

- CLI のポート公開フラグ（`-p` / `--publish`）が CLI-1・NET-6 に無い。pasta（NET-9）と rootful のどちらでも入口が要る
- `network create` のオプション（subnet 等）が spec に無い。本設計では持たず、subnet は pool から自動で予約する（D13）
- rootless で `--network <名前>` に事前の `network create` を要するか。本設計は「要る」と読む（NET-6 の入口の定義から）。確認を求める
- rootful で作成・削除を最初の attach / 最後の detach に遅らせると、NET-4 の作成・削除時間の意味が変わる。計測区間は RPC 単体とする（D13-3 (a)。2026-11-13 承認）。文言は spec 側の課題（オーナーが持ち込む）
- `--dns` が無いコンテナの外の名前をホストの DNS へ転送すること（D18。2027-01-02 承認）が NET-12 に無い

## 残余・見直し条件

- /etc/hosts・/etc/resolv.conf の先が symlink の場合は解決しない（D9・#3210）。次のいずれかが起きたら見直す: (1) オーナーが解決先の親ディレクトリの作成（runc の securejoin + MkdirAll と同等）を認めた、(2) rootful bridge の resolv.conf（D13・#3074）で `--dns` の有無に関わらず resolv.conf を作るようになり、この拒否に当たる場面が増えた、(3) 実イメージの調査で、rootfs 内の既存の通常ファイルを指す symlink の resolv.conf が多いと分かった
- #1935（pasta の設計。[rootless-network.md](rootless-network.md) 12 章）は予約名と名前の照合を変えなかった。D1・D10 の見直しは不要。今後変わったら見直す
- D13 の実装（#4673・#4681・#4682・#4724・#3074）が入ったら、D13 節の「まだ無い」の記述と D5 の表の「予定」を更新する
