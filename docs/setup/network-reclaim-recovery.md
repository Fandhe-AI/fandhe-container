# 作成失敗で残った資源の観測と手動回収

`create_network` の失敗で bridge・nft テーブルが残ったときの見分け方と、所有を証明できない bridge（印を刻む前の失敗）を手で回収する手順。NET-1・NET-6・REPAIR-3・REPAIR-4・#2604・#2681。設計は [network-reclaim-persistence.md](../design/network-reclaim-persistence.md)。

## 自動で回収されるもの

所有トークンを刻んだ後の失敗（アドレス設定・up・nft テーブル作成）で残った bridge・テーブルは、請求書が `<状態ルート>/.cri/net/pending-reclaim/<名前>.claim` に残り、plugin を再起動しても、`NetworkPlugin::delete_network` を呼ぶと自動回収される。成功すると記録ファイルも自動で消える。手で消す必要はない。

> 現状の制約（REPAIR-3・CRI-2・NET-1）: `NetworkPlugin` はまだ CRI の RPC（RemovePodSandbox 等）から呼ばれていない（`adapter.rs` の `network()`・`pod_network.rs`）。現時点で回収できる経路は `NetworkPlugin::delete_network` を直接呼ぶ場合だけである。CRI の RemovePodSandbox の再試行による自動回収は、後続の結線後に有効になる将来仕様で、それまでは下の手順で手動回収する。

## 自動回収されないもの

| 状況 | 理由 |
| ---- | ---- |
| 印を刻む前の失敗（`CreateBridge` の結果不明・ifindex の解決失敗・所有トークンの設定失敗）で残った bridge | 別名が空で所有を証明できない |
| 他者の同名資源が残っている | 自分のものと証明できない |
| 記録の書き込みに失敗した（`could not be persisted`）後に plugin が再起動した | 請求書を失った |
| 壊れた記録 | 復号できない（ファイルは消さずに残る） |

## 観測の方法

- `delete_network` の応答（直接呼び出し時）: `FailedPrecondition` の `manual reclaim required`、または `Internal` の `N resource(s) left behind`
- 記録ファイル: `ls <状態ルート>/.cri/net/pending-reclaim/`（残っていれば回収待ち）
- 記録器の失敗件数: `net.delete_network`（回収の失敗）と `net.reclaim_store_load`（起動時に読めなかった記録）
- supervisor の stderr の `"event":"network_attachment_left"`: rootful のコンテナの start が失敗したか、コンテナが終わった後の切り離しができず、接続か、ネットワークの作成の途中の記録が残り得る（NET-1・#3074）。接続は無く、作成の途中の記録だけが残っていることもある（`code` は `FAILED_PRECONDITION`。#6108）。start の失敗で出て、コンテナに `-p` の公開があるなら、先に `-p` を見る。公開先のポートが使用中（`ALREADY_EXISTS`）か、公開先のアドレスがホストに無い（`FAILED_PRECONDITION`）だけでも同じ行が出て、そのときこの start の接続は残っていない（NET-3・#6169）。ポートを空けるか、アドレスをホストに付けるか、`delete` して正しい `-p` で作り直す。それ以外のときは、まず同じコンテナをもう一度 start すると（終わったコンテナは start し直せないので、同じネットワークのほかのコンテナを start するか、`delete` して作り直してから start すると）、自分のものと証明できる残りは片付く。同じ行が続くときは、`code` が `FAILED_PRECONDITION` なら下の「請求書の回収が断ったとき」（ネットワークに `realized.intent` が残っていれば「未完了の操作の記録」の A、ホストを再起動した後なら「再起動をまたいだ記録の回収」）、それ以外なら「attach の取り残し」を見る。`INTERNAL` は、消した記録をディスクに書き切れたか確かめられないだけのこともある。状態ルートのストレージの故障を直してから start し直す。`ALREADY_EXISTS` は、同じ ID の接続が別のネットワークに残っているか、DNS 名がほかのコンテナと重なっている。名前が重なっていなければ、前に使っていたネットワークの記録を同じ節で見る
- supervisor の stderr の `"event":"network_detach_skipped"`: start の失敗か監視の終わりに、コンテナがまだ動いているかもしれないので、切り離しを試していない（NET-1・SEC-1・#3074）。請求書を調べる前に、`fandhe-container state <id>` と記録の pid でプロセスの有無を見る。別の start が動かしているなら、その接続は使用中なので何もしない。プロセスが残っているだけなら `fandhe-container stop <id>` で止め、終わったことを確かめる。その後、記録が `created` なら start し直し、それ以外なら `delete` して同じ ID で作り直してから start する。同じネットワークの接続の残りは、その start が片付ける。それが `network_attachment_left` を出したら、上の項で見る
- supervisor の stderr の `"event":"network_orphan_left"`: start の先頭で、もう動いていないほかのコンテナの接続を外そうとして、できなかったか、全部を調べ終える前に打ち切った（NET-1・REPAIR-4・#3074）。start 自体は続く。1 回の start で同じ `code` は 1 行だけなので、残りが 1 つとは限らない。残っているのは `<状態ルート>/@plugin-net/attached/` のファイルのどれかで、ファイル名がコンテナ ID、中身がネットワーク名（後ろに空白を挟んで付く `exited` は、コンテナのプロセスの終了を確かめた印）。同じネットワークの次の start がまた試すので、`TIMEOUT` は待てばよい。`RESOURCE_EXHAUSTED` は、このディレクトリの名前が 4096 個を超えていて途中で打ち切った。名前の数を調べ、コンテナ ID でない名前など、supervisor が作ったのではないファイルを除く。同じ行が続くときは、ファイル名の ID について、`code` ごとに上の `network_attachment_left` と同じ所を見る。残りを手で消した後、印のファイルは消さなくてよい（次の start が、残りが無いことを確かめて消す）。ただし、中身がネットワーク名として読めない印（途中で切れた `exited` など）は `INTERNAL` で毎回出て、同じ ID の start も断られる。その ID のコンテナが動いていないことと、その ID の残りが無いことを上と同じ所で確かめてから、そのファイルだけを消す
- supervisor の stderr の `"event":"network_delete_failed"`: 最後の終了か start の失敗の後か、前と違うネットワークでの start の先頭に、使う者の居なくなったネットワークの削除を頼んだが、消せたか分からない（NET-1・REPAIR-4・#3074）。残ったのは、`<状態ルート>/@networks/<名前>/` に `realized` があり、`members/` が空のネットワークで、start の先頭で出たときは今のネットワークではなく前のものを指す。コンテナの終了コードと記録には影響しない。同じネットワークのコンテナを start すれば、残った bridge と nft テーブルをそのまま使い、最後の 1 つが終わるときにまた消すので、急いで片付ける必要はない。もう使わないネットワークなら `fandhe-container network rm <名前>` が `FAILED_PRECONDITION` で断るので、コンテナを 1 つ start して終わらせてから `network rm` する。それでも同じ行が続くときは、`<状態ルート>/@networks/<名前>/` に `realized.intent` が残っていれば「未完了の操作の記録」の A を見る。無ければ bridge に触る前に失敗しているので、`code` に応じて、`TIMEOUT` は同じ状態ルートのほかの操作が終わるのを待ち、`INTERNAL` は状態ルートのストレージ、`UNAVAILABLE`・`FAILED_PRECONDITION` は plugin-net の導入と、起動に使う socket の置き場の権限を直してから、同じように start して終わらせる
- supervisor が `NOT_FOUND`（`network plugin rejected the request`）で start に失敗し続け、上のどの行も出ない: 記録に無い同名の bridge か nft テーブルがある（NET-1・#3074）。別の状態ルートに同じ名前のネットワークがあるか、状態ルートだけを手で消した後に起きる。下の「カーネルの資源」で探し、ほかの状態ルートのものならどちらかの名前を変える。持ち主の居ない残りなら「手順（所有トークンを持つ bridge）」で消す
- start が `network plugin refused to create the network; ...` で失敗する: plugin-net がネットワークの作成を `FAILED_PRECONDITION` で断った。この start が作った bridge・nft テーブルは残らない（途中の記録 `realized.intent` は、消すのに失敗したときだけ残り、次の start が片付ける）。前の作成や削除の残りを片付けられずに断ったときは、その残りがある（下の 4 を見る。NET-1・SEC-1・#6174）。多いのは、作るネットワークのサブネットに、動作中のコンテナが `-p` で公開しているアドレスが入っているとき。文には相手を出さないので、次の順で探す
  1. root で `nft list ruleset | grep -E '^table ip fandhe_net_|dnat to'` を打つ。公開は、ネットワークのテーブルの見出しの下に `ip daddr 192.0.2.10 tcp dport 18080 fib daddr type local dnat to 10.89.1.2:8080` の形で、1 件につき 2 行出る。`ip daddr` が公開先、`dnat to` が公開しているコンテナのアドレス
  2. `ip daddr` が、作るネットワークのサブネット（`<状態ルート>/@networks/<名前>/definition` の `subnet` の次の行）に入る行を探す。`grep -rl '^10.89.1.2/' <状態ルート>/@networks/<見出しのネットワーク>/members/` のように `dnat to` のアドレスで探すと、出たファイルの名前が、公開しているコンテナの ID になる。そのコンテナを止めてから start し直す。止められなければ、断られたコンテナを `delete` し、別の名前で `network create` したネットワークで作り直す。前のネットワークはその後で消す（先に `network rm` すると、公開先のアドレスがホストに無いときは同じサブネットがまた選ばれ得る）
  3. そのコンテナが動いていなければ、切り離せなかった残りである。同じネットワークのコンテナを start すれば片付く。見出しのネットワークがこの状態ルートに無ければ、別の状態ルートのものなので、その持ち主に頼む
  4. サブネットに入る行が無ければ、まずもう一度 start する。断られた後に、公開していたコンテナが終わっていれば通る。ほかのプログラムが nftables を更新しただけなら、作成は読み直すので断らない。更新が期限まで続いたときは、この文ではなく `TIMEOUT` で失敗する（NET-1・SEC-1・#6189）。同じ文が続くなら、ほかのプログラムが `fandhe_net_*` を書き換えているか、手で足した読めない規則があるか、この状態ルートの残りを片付けられていない。1 つめはそのプログラムを止め、2 つめは足した規則を除く。3 つめは `<状態ルート>/@networks/<名前>/` に `realized.intent` があれば「未完了の操作の記録」の A、`pending-reclaim/create` があれば「手順（所有トークンを持つ bridge）」の 1〜3、どちらも無ければ「請求書の回収が断ったとき」を見る。`pending-reclaim/create` は自動では消えないので、bridge と nft テーブルが残っていないことを確かめてから手で消す
- plugin の stderr の `unusable pending-reclaim record(s)`（件数のみ。ファイル名は出ない）
- カーネルの資源: bridge は `ip -o link show type bridge`（名前は `fcbr` + 11 桁の 16 進で、ネットワーク名から決まる）。所有の印は行内の `alias fandhe-net:<名前>:...`。nft テーブルは `nft list tables`（`fandhe_net_<名前>`）

## 手順（別名の無い bridge）

1. 対象のネットワーク名を、`delete_network` のエラーを返した要求から確認する。bridge 名は `fcbr` + 名前の FNV-1a 64bit の下位 44bit の 11 桁 16 進で、`ip -o link show type bridge` で `alias` の無い行のうち、作成を試みた時刻の近いものを候補にする。**名前から確定できない候補は消さない**
2. 候補が自分の作成の残りであることを確かめる。slave（veth）が付いていないこと（`ip link show master <bridge名>` が空）、別名が空であること
3. ifindex を確認したうえで消す: `ip link delete <bridge名>`。nft テーブルが残っていれば、`fandhe_net_<名前>` であることを確認して `nft delete table ip fandhe_net_<名前>`
4. `delete_network` を再び呼ぶ。bridge が既に無いため回収は収束し、記録ファイルがあれば自動で消える（実カーネルでの確認は `bridge_owner_token_privileged` の (8)）
5. 壊れた記録の場合だけ、残っている資源を上の手順で確認・削除したうえで、記録ファイルを手で消し、plugin を再起動する（メモリ上の登録を捨てるため）

root と `CAP_NET_ADMIN` を要する操作で、ホストの他の bridge を巻き込まないよう、必ず名前を確認してから実行する。

## 手順（所有トークンを持つ bridge）

作成に成功した bridge は `IFLA_IFALIAS` に所有トークン `fandhe-net:<名前>:...` を持つ。plugin の再起動後は作成に成功したネットワークの記録が無いため、自動回収されず（上の表）、「別名の無い bridge」の手順（別名が空であることを条件にする）はそのままでは使えない。次の手順で、別名が所有トークンであることを確認して手で回収する（NET-1・REPAIR-3・#2681）。

1. ネットワーク名から bridge 名（`fcbr` + 11 桁の 16 進）を求め、`ip -o link show type bridge` の該当行の `alias` が `fandhe-net:<名前>:` で始まることを確認する。**別名が別のネットワークのもの・空・不明なら消さない**（空なら上の「手順（別名の無い bridge）」）
2. 残っている接続を確認する: `ip link show master <bridge名>`。各 veth の `alias` は `<bridge の別名>/ep/<endpoint>/g/<世代>` の形である。attach の記録（`attach/<endpoint>.attach`）の `token` が bridge の別名と一致し、`endpoint` が veth の別名と一致する veth だけが、その取り残しの対象になる（`generation` が一致しない veth は別の接続のものなので消さない）
3. 生きているコンテナの veth が付いていないことを確かめてから、veth を消す: `ip link delete <host側veth名>`（名前は `VethNames` の導出で、`ip link show master` で確認する）。その後、nft テーブル `fandhe_net_<名前>` が自分のものであることを確認して `nft delete table ip fandhe_net_<名前>`、bridge を `ip link delete <bridge名>` で消す
4. 手順 3 で消した接続の `attach/<endpoint>.attach` と、ネットワークの記録ファイルがあれば手で消し、plugin を再起動してメモリ上の登録を捨てる

root と `CAP_NET_ADMIN` を要する操作で、ホストの他の bridge・veth を巻き込まないよう、名前・別名・ifindex を確認してから実行する。

## attach の取り残し（#2681）

`attach` の巻き戻しで取り残した host 側 veth・netns の pin は、請求書が `<状態ルート>/.cri/net/pending-reclaim/attach/<endpoint>.attach` に残る。`NetworkPlugin::detach`（同じコンテナ）または `delete_network`（ネットワーク）を呼ぶと、別名と master の一致を確かめた veth だけが自動回収され、成功すると記録ファイルも消える。

自動回収されないもの:

| 状況 | 理由 | 手順 |
| ---- | ---- | ---- |
| 照合できない netns の pin（旧いバイナリの請求書、置き場の `.owned/<endpoint>` の欠落・破損・不一致、`ns=-` のままの pin、none モードの pin） | 請求書と永続の所有記録とカーネルの実状態の三者が一致する pin しか外さない（一致する pin は plugin の再起動後も自動回収される。#2824） | 下の手順 |
| 請求書の `pin-dir` と設定の置き場が違う（`netns directory differs from the one used at attach`） | 接続のときと別の置き場を見ている。pin が見つからなくても回収済みとは言えない（#6059） | 設定を接続のときの置き場へ戻して頼み直す。戻せなければ下の「v3・v4 の請求書」の手動回収 |
| 請求書に `pin-dir` が無く、設定の置き場に pin も見つからない（`claim has no netns directory identity; netns pin not confirmed absent`） | 別の置き場を見ているのか、pin を外した後なのかを区別できない（#6059） | 接続のときの置き場が分かり、そこに pin が無いことを確かめてから、下の手順の 4・5 |
| 別名の無い・別名の異なる veth、bridge に繋がっていない veth | 所有を証明できない | 手動で確認する（`ip -o link show` の `alias fandhe-net:<名前>:...` が `/ep/<endpoint>/g/<32 桁の 16 進>` で終わるものだけが対象。`<32 桁の 16 進>` は接続ごとの世代で、同じ endpoint の再接続では変わる。請求書の `generation` と一致しない veth は別の接続のもので消さない） |
| 再起動後の bridge・nft テーブル | 作成に成功したネットワークの記録が永続化されていない（#1870 の後続） | 下の「手順（所有トークンを持つ bridge）」 |
| アドレス・ポート予約と、ルールのハンドルを持てなかった DNAT ルール（quarantine）がカーネル側の回収後も残るとき（`detach` の失敗でルールのハンドルを請求書に載せられた DNAT ルールは、`detach` の回収が消す。#3285） | プロセス内の保持で、`detach` は `released only when the network is deleted` の `FailedPrecondition` を返し登録を保持する（同じコンテナの再 attach は拒否） | `delete_network` を呼ぶとネットワークごと解放される。ネットワークを残す場合は下の「ハンドルを持たない DNAT ルール」 |
| 壊れた attach の記録 | 復号できない（ファイルは消えずに残り、同じコンテナの再 attach は `AlreadyExists` で拒否される） | 資源を確認・削除したうえで、記録ファイルを手で消して plugin を再起動する |

復元したネットワークで `delete_network` が `attach leftovers were reclaimed; the network itself was not tracked across the plugin restart and needs manual reclaim` の `FailedPrecondition` を返したら、取り残しの回収は済み、ネットワーク本体（bridge・nft テーブル）は手動回収が必要という意味である。

照合できない pin の手動回収:

1. `<状態ルート>/.netns/<endpoint>` を確認する。`findmnt <パス>` で `nsfs` がマウントされているか見る
2. 他のプロセスがその netns を使っていないことを確かめる（`lsns -t net`）
3. `umount <パス>` でマウントを外し、空の通常ファイルになったことを確認して `rm <パス>`。所有記録 `<状態ルート>/.netns/.owned/<endpoint>` が残っていれば `rm` してよい（残っていても次の作成が上書きし、無害）
4. 請求書に veth も含まれる場合は、請求書を手で消さない。pin の削除後に `NetworkPlugin::detach`（同じコンテナ）または `delete_network` を再試行して、残りの veth を自動回収させる。請求書に `pin-dir` が無ければ、veth が消えても応答は失敗のまま（pin が無いことを証明できない）なので、5 へ進む
5. `ip -o link show` で、その endpoint の host veth（世代が請求書と一致するもの）と pin の両方が無いことを確認してから、`attach/<endpoint>.attach` を手で消す（請求書は全対象資源の回収を確認した後にだけ消す。veth が残ったまま消すと追跡できなくなり、再 attach が `AlreadyExists` になる）

root を要する操作で、ホストの他の netns を巻き込まないよう、必ずパスと endpoint を確認してから実行する。

## ハンドルを持たない DNAT ルールの quarantine と手動回収（NET-1・NET-3・REPAIR-4・#3413）

次の公開は、ルールのハンドルがどのテーブルの世代のものか証明できないため、再起動後も自動回収されない（テーブルを作り直すとハンドルの採番がやり直しになり、古いハンドルの削除は別のルールを消しうる）。

- `attach` の巻き戻しで DNAT の投入結果が不明だった公開（請求書は `quarantine=1` で、`rule=` 行が無い。veth・netns を戻せていれば `veth=0`・`netns=0`）
- `detach` の失敗でテーブルハンドルを持たなかった公開、テーブルハンドルが食い違う公開

見分け方:

1. `pending-reclaim/attach/<endpoint>.attach` が `fandhe-net-attach-claim v1`・`v3`・`v4` のどれかで `quarantine=1`、`rule=` 行が無い（`head -1` と `grep -E 'quarantine|rule'`）。記録つきの attach なら `members-intent/<id>` も残る
2. `nft -a list table ip fandhe_net_<名前>` に、該当 endpoint のアドレス宛ての `dnat to <アドレス>:<ポート>` が見える

回収:

経路で手段が違う。`@networks/<名前>/` の状態ストアにネットワークの記録がある（記録つきの）ネットワークかどうかで分ける。

- 記録の無い経路（プロセス内の保持だけのネットワーク）: 第一の手段は `delete_network`。テーブルごと消え、アドレスと予約も解放される。quarantine の解放は `delete_network` の後（または plugin の再起動の後）である
- 記録つきの経路（`@networks/<名前>/pending-reclaim/attach/` の請求書や `members-intent/<id>` が残るもの）: `delete_network` は第一の手段にならない。回収待ちの請求書または意図記録が残る間、`network has pending reclaim records`（または `network has an unreconciled operation` / `network still has members`）の `FailedPrecondition` で拒否される。先に、同じコンテナの切り離し（plugin-net の `Detach`）を頼む。残りの全部を自分のものと証明できれば、資源も記録も自動で片付く。`FAILED_PRECONDITION` で断られたときだけ、対象資源を手動で回収し、請求書と意図記録を整理してから進める（下の手順と「請求書の回収が断ったとき」）
- ネットワークを残すとき、および記録つきの経路では、下の「B. メンバー単体の回復」の手順 3 と同じく、宛先が該当アドレスのルールだけを `nft -a` のハンドルを指定して消す。確定メンバーの DNAT・masquerade・テーブルは消さない。判別できなければ消さない
- 消したあと、全資源（ルール・veth・pin）が無いことを確かめてから請求書（`pending-reclaim/attach/<endpoint>.attach`）と該当の `members-intent/<id>` を手で消し、plugin を再起動する。そのうえで、ネットワークが不要なら `delete_network` を呼ぶ

root と `CAP_NET_ADMIN` を要する操作で、名前・ハンドル・アドレスを確かめてから実行する。

## v2 の請求書が残ったまま旧バイナリへ戻した場合（NET-1・REPAIR-4・#3285・#3413）

attach の請求書の先頭行が `fandhe-net-attach-claim v2`（`head -1`）の記録は、DNAT ルールのハンドルを載せた記録である。旧バイナリはこれを版の不一致（`attach claim record version mismatch`）として拒否する（fail-closed）。plugin-cri では壊れた記録と同じ扱いで、`net.reclaim_store_load` の失敗件数と stderr の `unusable pending-reclaim record(s)` に現れ、ファイルは消えず、同じ endpoint の再 attach は `AlreadyExists` になる。`@networks/<名前>/pending-reclaim/attach/` の請求書も同じ符号化のため同様に読めない。

推奨: v2 を読めるバイナリへ戻し、`detach`・`delete_network` で自動回収させてから、改めてダウングレードする。

戻せない場合の手動回収:

1. 記録の `table-handle=` と `rule=<proto addr:port cport pre out>` を読む
2. `nft -a list table ip fandhe_net_<名前>` で、テーブルの所有（別名・トークン）と、生きたテーブルのハンドルが `table-handle` と一致することを確かめる。一致しなければテーブルは作り直されておりルールは既に無いので、何も消さない
3. 一致すれば `nft delete rule ip fandhe_net_<名前> prerouting handle <pre>` と `nft delete rule ip fandhe_net_<名前> output handle <out>` を実行する
4. veth・pin が残っていれば、上の「attach の取り残し」の手動回収に従う
5. 全資源が無いことを確かめてから請求書を手で消し、plugin を再起動する

root と `CAP_NET_ADMIN` を要する操作で、名前・ハンドルを確かめてから実行する。

## v3・v4 の請求書が残ったまま旧バイナリへ戻した場合（NET-1・SEC-1・REPAIR-4・#5834・#6059）

先頭行が `fandhe-net-attach-claim v3` の記録は、v1 の内容に pin の置き場の識別子（末尾の `pin-dir=<dev>:<ino>`）を足したもので、DNAT ルールのハンドルは載せない。`v4` は、さらに pin を作ったときの boot ID（`boot-id=`）を足したもので、`table-handle=`・`rule=` の行が続くこともある（そのルールは、上の v2 の手動回収の 1〜3 で消す）。旧バイナリの振る舞い（版の不一致として拒否し、ファイルを残す）と推奨（読めるバイナリへ戻して自動回収させる）は、上の v2 と同じである。

止まる範囲も v2 と同じで、`@networks/<名前>/pending-reclaim/attach/` に読めない請求書が 1 件でもあると、そのネットワークのほかの endpoint の接続と、確定記録からの切り離しも `DATA_LOSS` で断られる。v3・v4 はポート公開の無い接続の失敗でも書かれるので、戻す前に `grep -l 'fandhe-net-attach-claim v[234]'` で残りが無いことを確かめる。

戻せない場合の手動回収（旧バイナリはこの請求書を読めないので、`detach`・`delete_network` の再試行には頼れない）:

1. pin のある置き場を確かめる。`stat -c '%d:%i' <pin の置き場>` が `pin-dir` と一致すれば、pin を作ったディレクトリである。一致しないときは、設定が別のディレクトリを指しているか、ホストの再起動で `st_dev` が変わったか、置き場が作り直されている。接続したときの置き場が分かり、そこに pin が無いことを確かめられるまでは、請求書を消さない
2. pin が残っていれば、上の「照合できない pin の手動回収」の 1〜3 に従って外す
3. `veth=1` なら host 側 veth を確かめる。別名が請求書の `token` に `/ep/<endpoint>/g/<generation>` を続けたものと一致する veth だけを `ip link delete <host側veth名>` で消す。一致しない veth は別の接続のものなので消さない。veth が無いことを確かめてから、送信元の守りの表も下の「未完了の操作の記録」の手順 B の 2 の条件で消す
4. `quarantine=1` なら、上の「ハンドルを持たない DNAT ルール」の確認も行う
5. 全資源が無いことを確かめてから請求書を手で消し、plugin を再起動する

root と `CAP_NET_ADMIN` を要する操作で、名前・別名を確かめてから実行する。

## 未完了の操作の記録（`realized.intent`）と接続の意図記録（`members-intent`）（#3346）

状態ストア（`<状態ルート>/@networks/<名前>/`）の `realized.intent` は作成・削除のカーネル操作の途中で、`members-intent/<id>` は attach の途中で落ちたことを示す記録である。`realized.intent` が残っている間、`create` / `attach` / `detach` / `delete` は `network has an unreconciled operation`（`FailedPrecondition`）で拒否される。`members-intent/<id>` が残っている間は、同じコンテナの `attach` が `member already exists`、`delete` が `network still has members` で拒否される。次の記録つきの操作の先頭、または `reconcile_network_recorded` が、所有トークンでカーネルを照合して自動で処理する。

自動で処理されるもの:

| 状況 | 処理 |
| ---- | ---- |
| create の途中で落ち、bridge とテーブルの両方がトークン一致で揃っている | `realized` へ昇格 |
| create の途中で落ち、片方だけトークン一致で残っている | 残った方を巻き戻して意図記録を消す |
| create の途中で落ち、bridge の名前が変えられている（別名がトークンと一致する link が 1 本） | bridge とテーブルを巻き戻して意図記録を消す |
| create の途中で落ち、カーネルに何も無い | 意図記録を消す |
| delete の途中で落ちた | 残った資源を巻き戻して `realized` と意図記録を消す（削除済みなら記録だけ消す） |
| create / delete の途中で落ちた後にホストを再起動し、同名の bridge・テーブルも、別名がトークンと一致する link も無い | 意図記録と `realized`、同じトークンの作成の請求書を消す。plugin の `Create` か `Delete` を頼み直せば進む（#6093） |
| 確定記録（`members/<id>`）と同一の `members-intent` | 意図記録だけ消す |
| 実体の無い `members-intent`（attach の請求書・host veth・送信元の守りの表・pin が無く、DNAT が公開の記録で説明でき、そのアドレス宛ての DNAT が残っていない） | 消す（アドレスは次の操作で再び払い出せる） |

照合が残した `members-intent` のうち、自分の host veth・送信元の守りの表・pin だけが残ったものは、同じコンテナの detach（`detach_member_recorded`。plugin の `Detach`）が回収する（#5833）。supervisor の接続は、`ALREADY_EXISTS` のときに detach してから 1 回やり直すので、手動の操作は要らない。

照合で処理されないもの（意図記録を残す。見分け方は `ReconcileReport` の `Unresolved` / `IntentKeep` と、上のエラー）:

| 状況 | 理由 |
| ---- | ---- |
| bridge の別名が空・他のトークン、テーブルの `NFTA_TABLE_USERDATA` が無い・不一致、カーネル照会の失敗 | 所有を証明できないため触れない |
| 名前を変えられた bridge が、別名の一致する link が 2 本以上で決められない、または ifindex が `realized` の記録と違う | 所有を証明できないため触れない。余分な別名を外せば、次の操作が片付ける |
| 巻き戻しの取り残し（`RollbackIncomplete`） | 次の照合が再試行する。繰り返すときは原因（権限・カーネルのエラー）を確認する |
| 再起動の前の `realized.intent` があり、同名の bridge・テーブルか、別名がトークンと一致する link がある、または照会に失敗する（`GenerationMismatch`） | 今の boot のほかの利用者の資源かもしれないため触れない。照会の失敗なら原因を除き、資源があれば手順 A の 2・3 で確かめて片付けると、次の `Create` か `Delete` が進む。記録は手で消さない |
| 再起動の前の `realized.intent` が `realized` か定義と食い違う、または `pending-reclaim` を読めない（`GenerationMismatch`） | 記録を信用できないため触れない。食い違いは手順 A で手動回収する。`pending-reclaim` を読めないときは、作成のほかの操作が読み取りの失敗を返す。`INTERNAL`（`DATA_LOSS: ...`）なら、先に下の「請求書の回収が断ったとき」で請求書を片付けてから頼み直す。`PERMISSION_DENIED`（`... mode must be ...`）か `FAILED_PRECONDITION`（`failed to open ...`・`... not a regular file`）なら、置き場とファイルの権限・種類を直してから頼み直す |
| boot ID が同じで network namespace だけが違う（`GenerationMismatch`） | 資源が別の namespace で生きうるため触れない。作ったときの namespace で頼み直す。その namespace がもう無ければ手順 A |
| 旧形式（gateway の無い）の `realized.intent` | 復号が `DataLoss` で失敗する。下の手順で手動回収する |
| attach の請求書（`pending-reclaim/attach/<endpoint>`）が残る `members-intent`（`AttachClaim`） | 接続の失敗の取り残しか、quarantine の追跡中。同じコンテナの detach が、請求書、意図記録の順に片付ける。断られたら下の「請求書の回収が断ったとき」 |
| host veth が残る（`VethPresent`）・判定不能（`VethUnproven`）、送信元の守りの表が残る・判定不能（`SourceGuard`）、pin が残る（`PinPresent`）・判定不能（`PinUnknown`、置き場が与えられない場合を含む） | 照合では消さない。detach が所有を証明できれば消す。できなければ下の表 |
| DNAT の受け口が公開の記録で説明できない、または候補のアドレス宛ての DNAT が残っている・転送先を読めない（`DnatUnaccounted`） | 残った DNAT がそのアドレスへ転送し続けうるため、再割り当てしない |

detach も回収できないもの（`FAILED_PRECONDITION`。何も消さず、意図記録も残す）は、下の手順 B で手動回収する:

| 拒否の文言（`message`） | 意味 |
| ---- | ---- |
| `unfinished attach left resources: port rules ...` | そのアドレス宛ての DNAT を、接続が作ったものと証明できない（決まったチェインの外にある・ハンドルを読めない・多すぎる）、ルールを読めない、または消す前に期限が切れた |
| `unfinished attach left resources: nft table ...` | DNAT かアドレスの隔離が残り、テーブル `fandhe_net_<名前>` の所有トークンかハンドルが `realized` の記録と違う。テーブルが作り直されていて、中のルールを自分のものと言えない |
| `unfinished attach left resources: address is used by another member ...` | DNAT かアドレスの隔離が残り、ほかのコンテナの `members/*` か `members-intent/*` が同じアドレスを持つ。DNAT はそのコンテナのものかもしれないので消さない |
| `unfinished attach left resources: netns pin ownership not proven ...` | pin の所有記録に接続のトークンが無い（旧いバイナリの pin）・一致しない（ほかのネットワークの接続の pin を含む）、所有記録を書き終える前に落ちた（`ns=-`）、マウント中の pin の所有記録 `.owned/<endpoint>` が無い・壊れている、置き場が差し替わった |
| `unfinished attach left resources: host veth ...` | veth の別名が接続のトークンと一致しない（別名を付ける前に落ちたものを含む）、別の bridge につながっている、同じ別名の link が複数ある、照会に失敗した |
| `unfinished attach left resources: source guard ownership not proven ...` | 送信元の守りの表 `fandhe_ep_<11 桁>` のトークンが接続のものと一致しない、または照会に失敗した。消し方は手順 B の 2 |
| `unfinished attach left resources: record ...` | 意図記録に置き場の識別子が無い、別のネットワークのトークンを持つ |
| `unfinished attach record cannot be read ...` | 意図記録（同じネットワークのほかのメンバーのものを含む）が壊れているか、記録や置き場 `members-intent` を開けない。`(DATA_LOSS)` なら手順 B の「記録が壊れている場合」で片付ける。ほかは手順 B の「記録や置き場を開けない場合」で直す。壊れた記録がある間、同じネットワークの attach と delete も `DATA_LOSS` で失敗する |
| `unfinished attach used another netns directory ...` | 接続したときと `netns_dir` の設定が違う。同じ設定で detach し直す。意図記録に `netns-dir` が無い旧形式も同じ文言で、これは手順 B |
| `unfinished attach shares its endpoint with another member ...` | ほかのメンバーの記録が同じ endpoint を持つ |

supervisor 経由の接続では、この文言は届かず `network attach failed and the container may still be attached; detach it before retrying` になる。`members-intent/<id>` が残っているかで見分け、文言は plugin の `Detach` を直接呼んで確かめる。

文言の途中に `(CODE)` があれば、証明できなかった原因の分類である。`PERMISSION_DENIED`・`TIMEOUT` なら、原因を除いて detach をやり直せばよい。

手動回収の手順は、壊れているものによって 2 つに分ける。他の確定メンバーが稼働中のネットワークでは、ネットワーク全体の手順を使わない（テーブルと bridge の削除で、他メンバーの DNAT・masquerade・接続も失われる）。

### A. ネットワークの作成・削除の途中で落ちた場合（`realized.intent`）

再起動の前に落ちたものを含め、ふつうは `Create` か `Delete` を頼み直せば片付く。上の「照合で処理されないもの」に当たり、原因を除いても断られるときだけ行う。
ネットワーク自体の回復で、メンバーが 1 つも稼働していないことを確かめてから行う（`ip -o link show master <bridge名>` が空、`members/` が空）。
bridge の名前は変えられていることがあるので、`<bridge名>` は手順 2 で別名から見つけた link の今の名前を使う。

1. 記録を読む: `<状態ルート>/@networks/<名前>/realized.intent` の `op`（create / delete）と `token` を確認する
2. カーネルの状態を確認する: `ip -o link show` の全件から、`alias` の全体が記録の `token` と一致する link を探す（決まった名前は `fcbr` + 11 桁の 16 進だが、その名前に無くても「無い」としない）。`nft list table ip fandhe_net_<名前>` でテーブルが自分のものかも見る
3. 別名がトークンと一致する資源だけを消す: `nft delete table ip fandhe_net_<名前>`、bridge は `ip link delete <bridge名>`。別名が空・他のトークンの link は触らない
4. 資源を片付けたら `Create` か `Delete` を頼み直す。それでも断られるときだけ、`realized.intent`（delete の途中なら `realized` も）を手で消し、plugin を再起動してメモリ上の登録を捨てる

### B. メンバー単体の回復（`members-intent/<id>` だけが残り、detach も断る場合）

ネットワーク（bridge・テーブル・他のメンバー）は削除しない。対象 endpoint の資源だけを回収する。

1. `members/<id>` があれば中止し、通常の detach を使う（接続が稼働中のことがあり、意図記録と同じトークンを持つので下の照合を通る）。無ければ `members-intent/<id>` の `endpoint`・`address`・`token`・`netns-dir` を読む
2. 対象 endpoint の host 側 veth（`ip -o link show` で探す。bridge につながる前に落ちていれば master は無い）と netns の pin（`<netns置き場>/<endpoint>`。置き場は意図記録の `netns-dir`）を、次の条件で消す。どの場合も、先に `lsns -t net` でその netns の利用者がいないことを確かめ、いれば消さない。pin は `umount` してから、空になったファイルと `.owned/<endpoint>` を消す。pin の置き場は全ネットワークで共通なので、pin があるだけでは消さない
   - veth: 別名の全体が、意図記録の `token` と一致する
   - 送信元の守りの表（netdev family の `fandhe_ep_<11 桁>`。11 桁は host veth の `fcvh` の後と同じ）: 持ち主のトークンは `nft` の表示に出ないので、守る口が残っていないことで決める。`ip -o link show` に `fcvh<11 桁>` も、別名に `/ep/<endpoint>/g/` を含む link も無いときだけ、`nft delete table netdev fandhe_ep_<11 桁>` で消す。中の chain が無くても同じ。口が残っていれば、生きているコンテナの守りかもしれないので消さない
   - pin: `<netns置き場>/.owned/<endpoint>` の `token=` が、意図記録の `token` と一致する
   - 別名や `token=` があって一致しないもの: ほかの接続の持ち物なので消さない（veth の名前は endpoint だけから決まり、状態ルートが違っても同じ名前になる）。資源には触れず、手順 3 と 4 で意図記録だけを片付ける
   - 別名や `token=` が無いもの: 持ち主が分からない。このホストのすべての状態ルートで、`@networks/*/` の `members/*`・`members-intent/*`・`pending-reclaim/attach/*` と `.cri/net/pending-reclaim/attach/` に同じ endpoint の記録がほかに無く、`lsns -t net` と `findmnt` でその netns の利用者がいないと確かめたときだけ消す。確かめられなければ消さず、意図記録も残す。別名を付ける前に落ちた veth は master も無い（名前は `fcvh` + 11 桁の 16 進）
3. `nft list table ip fandhe_net_<名前>` で `dnat to <意図記録のアドレス>` のルールが残っていないことを確かめる。残っていれば、そのルールだけを `nft -a` で出るハンドルを指定して `nft delete rule ip fandhe_net_<名前> <chain> handle <N>` で消す（確定メンバーの DNAT・masquerade・テーブルは消さない。宛先が意図記録のアドレスのものに限る）。判別できなければ消さず、意図記録も残す
4. 上の確認がすべて済み、`pending-reclaim/attach/<endpoint>` が無いときだけ `members-intent/<id>` を手で消し、plugin を再起動してメモリ上の登録を捨てる

記録が壊れている場合（`DATA_LOSS`）:

- 壊れた意図記録のコンテナに `members/<id>` があれば、接続は確定している。detach せず、壊れた `members-intent/<id>` のファイルだけを消す（detach すると稼働中の接続が切れる）
- `members/<id>` が無ければ、`token` や `address` を読めない限り所有を照合できない。その endpoint（plugin 経由の接続ではファイル名 `<id>` と同じ）の veth も pin も請求書（`pending-reclaim/attach/<endpoint>`）も無く、`nft list table ip fandhe_net_<名前>` の DNAT がすべて確定メンバーのアドレス宛てだと確かめたときだけ、`members-intent/<id>` を消す。確かめられなければ残す

記録や置き場 `members-intent` を開けない場合（`DATA_LOSS` 以外）:

- `RESOURCE_EXHAUSTED`（fd やメモリの不足）なら、原因を除いて detach をやり直す
- `ls -ld <状態ルート>/@networks/<名前>/members-intent` で、本物のディレクトリ（symlink でない）で、所有者が plugin の実行ユーザー、権限が `0700` かを見る。中の記録は通常ファイルで `0600`。所有者か権限だけが違うなら、誰が変えたかを確かめてから戻し、detach をやり直す
- symlink やほかの種別に変わっていれば、差し替えられている。中の記録を信用せず、元の置き場を戻せるまで何も消さない

root と `CAP_NET_ADMIN` を要する操作で、ホストの他の bridge・veth・テーブルを巻き込まないよう、名前・別名・ifindex を確認してから実行する。

## 請求書の回収が断ったとき（NET-1・SEC-1・REPAIR-4・#5834）

`@networks/<名前>/pending-reclaim/attach/<endpoint>` の請求書は、同じコンテナの切り離し（plugin-net の `Detach`）が、残りの全部を自分のものと証明してから片付ける（net の入口は `reclaim_attach_recorded`）。条件と応答の表は `docs/design/network-wiring.md` の D11「請求書の回収」。

| `Detach` の応答 | すること |
| ---- | ---- |
| 成功 | 何も無い。接続し直せる |
| `INTERNAL` で `failed to finish reclaiming the endpoint: ...; retry the detach` | 消す途中で失敗したか、消したことをディスクに書き切れたか確かめられない。もう一度 `Detach` を頼むと続きから片付く（既に全部消えていれば `NOT_FOUND` が返り、それで済んでいる）。書き切れたと確かめられるまでは、接続とネットワークの削除も `INTERNAL` で断る。繰り返すときは、文言の理由とコードから原因（権限・カーネルのエラー）を除く |
| `FAILED_PRECONDITION` で `endpoint has a pending reclaim record: <理由> (<コード>)` | 何も消していない。`<理由>` を下の表で引く。コードが `TIMEOUT`・`PERMISSION_DENIED` なら、原因を除いて頼み直せばよい |
| `FAILED_PRECONDITION` で、文言が `endpoint has a pending reclaim record` で始まらない | 隔離つきでない請求書の分は片付き、意図記録が残っていることがある。上の「未完了の操作の記録」の表で引く。文言の途中のコードが `TIMEOUT`・`PERMISSION_DENIED` なら、原因を除いて頼み直せばよい |
| `INTERNAL` で `DATA_LOSS: ...` | 何も消していない。下の表の `DATA_LOSS` の行 |

supervisor は、接続が `INTERNAL` で失敗した直後に、自分で detach してから 1 回やり直す。既に残っている請求書のために接続が `FAILED_PRECONDITION` で断られたときも、1 回だけ detach し、片付いたら 1 回やり直す。それでも接続が失敗するなら、`Detach` を明示して頼み、応答を上の表で引く。

| 拒否の文言（`message`） | 意味と対処 |
| ---- | ---- |
| `unfinished attach left resources: netns directory not proven ...` | 今の設定の置き場が、pin を作った置き場（`pin-dir`）と違うか、開けない。設定の違い・置き場の移動・上への重ねマウントなら、元へ戻して再実行する。戻せなければ上の「v3・v4 の請求書」の手動回収 |
| `unfinished attach left resources: record has no netns directory identity ...` | 置き場の識別子が無い古い請求書（v1）で、netns を挙げている。上の「v3・v4 の請求書」の手動回収の 2〜5。置き場は接続時の設定から確かめる |
| `unfinished attach left resources: address or port rules are held ...` | 隔離つき（`quarantine=1`）で、アドレスを示す意図記録 `members-intent/<id>` が無い。アドレスや DNAT が残りうる。上の「ハンドルを持たない DNAT ルール」と、`rule=` 行があれば「v2 の請求書」 |
| `unfinished attach left resources: records are from different attaches ...` | 請求書と意図記録が別の接続のもの。どちらのアドレスと資源か決められない。上の「ハンドルを持たない DNAT ルール」 |
| `unfinished attach left resources: netns pin ownership not proven ...`・`host veth ...`・`source guard ownership not proven ...`・`record is from another network ...`・`port rules ...`・`nft table ...`・`address is used ...` | 上の「未完了の操作の記録」の表と同じ。隔離つきの請求書では、置き場が動いた・差し替わったときも `netns pin ownership not proven ...` になる。元へ戻して頼み直す |
| `unfinished attach left resources: netns pin ownership not proven ...` で、pin はマウントされているのに `.owned/<endpoint>` が無い・壊れている | 所有記録が外から消されたか壊された。netns の番号は使い回されるので、pin を作ったプロセス自身が頼んでも断り、頼み直しても解けない。上の「未完了の操作の記録」の手順 B の 2 の「別名や `token=` が無いもの」の条件を全部確かめられたときだけ、pin を手で外して `Detach` を頼み直す |
| `unfinished attach left resources: host veth cannot be read (FAILED_PRECONDITION)` | link の一覧を読む間に、ホストの link が増減した。`Detach` を頼み直す |
| `unfinished attach left resources: host veth ownership token is on several links` | 接続のトークンと同じ別名の link が複数ある。`ip -d link show` で別名の一致する link を並べ、接続の veth（種別が `veth`）でないものの別名を外してから `Detach` を頼み直す。どれが接続のものか決められなければ、何も変えない |
| `recorded nft handles belong to another boot or network namespace` | `realized` の boot ID が今と違えば、ホストの再起動をまたいだ請求書で、置き場の識別子が一致していても断る。上の「v3・v4 の請求書」の手動回収。boot ID が同じなら network namespace が違う。資源は記録した側の namespace で生きているので、そこで再実行する。今の namespace に veth が見えないことを「無い」の根拠にして請求書を消さない |
| `endpoint with a pending reclaim record is still a member ...` | 確定記録もある。次の節 |
| `DATA_LOSS` | 同じネットワークに、壊れた請求書か読めない版の請求書が 1 件でもある（ほかの endpoint のものを含む）。`detach_container_recorded`・`detach_member_recorded` も同じ理由で断る。その請求書を上の「attach の取り残し」の表に従って片付けると進める。請求書が読めて隔離つき（`quarantine=1`）なら、同じネットワークの意図記録 `members-intent/*` が壊れている。手順 B の「記録が壊れている場合」で片付ける |

- 手動で pin を外すときは、`<pin の置き場>/.owned/<endpoint>` の `token=` が、請求書の `token` に `/ep/<endpoint>/g/<generation>` を続けたものと一致するものだけを外す。置き場は全ネットワークで共通なので、同じ名前の pin がほかの接続のものであることがある

## 確定記録と請求書の両方が残ったとき（NET-1・SEC-1・REPAIR-4・#5834）

切り離しが途中で失敗すると、確定記録 `members/<id>` と請求書 `pending-reclaim/attach/<endpoint>` の両方が残ることがある。この間、plugin-net の `Detach` は `FAILED_PRECONDITION` で断る。net の入口では、`detach_container_recorded`・`detach_member_recorded` は `endpoint has a pending reclaim record`、`reclaim_attach_recorded` は `endpoint with a pending reclaim record is still a member` で断り、ネットワークの削除も断られる。待っても再実行しても解けない。

出口は、請求書を先に片付けることである。plugin の RPC からは呼べないので、net の API で行うか、手動で行う。

1. コンテナが止まっていることを確かめる。動いていれば止めてから進める（稼働中の接続の veth と pin も、請求書と一致すれば消えるため）
2. 請求書が `netns=1` なら置き場を確かめる（`netns=0` なら不要）。`reclaim_failed_attach` は、接続のときの置き場と確かめられなければ断る（#6059）
   - `pin-dir` があれば、`stat -c '%d:%i' <pin の置き場>` と一致すること。一致しなくても、`boot-id` が今の `/proc/sys/kernel/random/boot_id` と違い、置き場に `<endpoint>` が無ければ進める（置き場ごと消えていれば、実行ユーザー所有の 0700 で作り直してから）。それ以外は下の手動の道を使う
   - `pin-dir` が無ければ、`<pin の置き場>/<endpoint>` があること。無ければ下の手動の道を使う（前の回で pin だけ先に消えていることもあるので、接続時の設定と同じ置き場かを確かめる）
3. ネットワークの排他ロックを持ち、`reclaim_records()` で読んだ請求書を `reclaim_failed_attach` に渡す。`netns_dir` は接続時と同じ設定。成功したら `remove_reclaim_attach_if` で請求書を消す
4. `detach_member_recorded` で確定記録とアドレス・公開を片付ける。`realized` の boot ID が今と違う（ホストの再起動をまたいだ）ときは断られるので、代わりに `detach_member_recorded_after_reboot` を使う

手動で行うときは、3 の代わりに上の「v3・v4 の請求書」の手動回収の 1〜5 を行い、4 は plugin の `Detach` を呼ぶ（請求書が無くなれば、再起動をまたいだ確定記録もこの `Detach` が片付ける）。`members/<id>` は手で消さない（アドレスと公開の記録が失われる）。

## 記録の検証で拒否された detach の見分け方と、記録からの回収（#3347）

`detach_container_recorded` は、渡された `AttachedContainer` がメンバー記録と一致しないと、カーネル操作の前に拒否して渡されたコンテナを破棄する。破棄されるのは netns の fd だけで、netns の pin（nsfs のマウント）・host veth・DNAT ルールは残る。拒否の時点では渡されたコンテナと記録が同じものと証明できず、外すと別メンバーの pin を外しうるため、意図して外さない（fail-closed）。NET-1・NET-6・REPAIR-4・SEC-1。

見分け方（すべてが当てはまると、この拒否で資源が残っている）:

1. 戻り値が `RecordedError::Store` で、`message` が `container does not match the member record` / `network has an unreconciled operation` / `recorded nft handles belong to another boot or network namespace` / `network operations need the exclusive network lock` / `member not found` / `endpoint has a pending reclaim record`（同じ endpoint の請求書も残っている）のいずれか。または、コードが `DATA_LOSS`（同じネットワークに読めない請求書がある）
2. `<状態ルート>/…/@networks/<ネットワーク名>/members/<メンバー ID>` が残っている（`member not found` は無い）
3. `<netns_dir>/<endpoint>`（nsfs のマウント）と `<netns_dir>/.owned/<endpoint>` が残っている
4. host veth の別名が `<token>/ep/<endpoint>/g/<世代>` のまま残っている（`ip -o link show` の `alias`）

回収:

- メンバー記録が残っている場合は、`detach_member_recorded`（記録だけから行う入口）を同じメンバー ID で呼ぶ。排他ロック・世代の一致・回収待ちの請求書が無いことが前提で、`netns_dir` は接続時と同じ固定設定を渡す。失敗しても記録は残り、再実行で収束する。`pending-reclaim/attach` に同じ endpoint の請求書があるときは、先に上の「確定記録と請求書の両方が残ったとき」で片付ける。公開に解除の印が残るときは先に `unpublish_port_recorded` を呼ぶ
- ホストの再起動をまたいで世代が違う場合（`realized` の boot ID が現在と違う）は、`detach_member_recorded_after_reboot` を呼ぶ（次の「再起動をまたいだ記録の回収」）。同じ boot で network namespace だけ違う場合、カーネルに同名の資源が残る場合、置き場に pin が残る場合は、入口が断るので手動回収のままにする
- 確定記録が無く `members-intent/<id>` だけがある場合も、`detach_member_recorded` が回収する（上の「未完了の操作の記録」）。どちらの記録も無い（`member not found`）場合は、記録から回収できない。「記録の無いコンテナの手動回収」の手順で回収する
- 旧形式の記録（`pin` 項目が無い）は pin が残っていると `Unknown` の取り残しで断られる。手動回収の後に、同じ入口を再実行すると記録が消える

## 再起動をまたいだ記録の回収（NET-1・NET-3・SEC-1・REPAIR-4・#3412）

ホストを再起動すると、bridge・host veth・nsfs のマウント・nft テーブルはカーネルから消え、`@networks` の記録（`realized`・`members/<id>`）、ポート予約、`<netns_dir>/<endpoint>` の空ファイルと `.owned/<endpoint>` だけが残る。この状態は通常の `detach_member_recorded` では抜けられない（世代の照合で断られる）。

見分け方:

1. `@networks/<ネットワーク名>/realized` の boot ID が `/proc/sys/kernel/random/boot_id` と違う
2. 通常の入口の戻り値が `recorded nft handles belong to another boot or network namespace`
3. `ip -o link show` に host veth（別名 `<token>/ep/<endpoint>/g/<世代>`）・bridge が無く、`nft list tables` に `fandhe_net_<名前>` が無い

回収: plugin-net の `Detach` を、つながっていたコンテナごとに頼む（#5834）。記録が片付けば、ネットワークの削除も通る。自動で片付くのは、再起動の前に接続が済んでいた（`members/<id>` がある）コンテナだけである。`members-intent/<id>` だけが残るもの（接続の途中で落ちた）と請求書が残るものは、`recorded nft handles belong to another boot or network namespace` を含む文言で断られ、何も消えない。上の「未完了の操作の記録」「v3・v4 の請求書」の手動回収を行う。

net の API で行うときは、`detach_member_recorded_after_reboot`（記録だけから行う再起動後の入口）を、メンバーごとに同じメンバー ID と `netns_dir`（接続時と同じ固定設定）で呼ぶ。

- 前提: 排他ロック、`realized.intent` と `members-intent/<id>` の残りが無いこと、同じ endpoint の `pending-reclaim/attach` の請求書が無いこと（あれば先に `reclaim_failed_attach`）。解除の印や墓標が残る公開もこの入口が予約ごと解放する
- この入口はカーネル資源を消さない。bridge・テーブル・host veth・送信元の守りの表が今の boot に無いことを照会で確かめ、残った空の pin ファイルと `.owned/<endpoint>`、ポート予約、メンバー記録（= アドレス）だけを片付ける。DELRULE は送らない
- 全メンバーを片付けたら `delete_network_recorded` を呼ぶと `realized` が消え、同じ名前で作り直せる
- 失敗しても記録は残り、再実行で収束する

断られたとき（手動回収）:

| 拒否の文言（`message`） | 意味 | 手動の手順 |
| ---- | ---- | ---- |
| `member belongs to the current boot; use detach_member_recorded` | boot ID が同じ（再起動をまたいでいない） | 通常の `detach_member_recorded` を使う |
| `record is from another network namespace of the same boot` | 同じ boot で netns だけ違う。資源が別の namespace で生きている可能性がある | 該当の namespace を確かめてから、下の「記録の無いコンテナの手動回収」の手順で個別に回収する |
| `resources of the recorded network exist in this boot` / `host veth of the member exists in this boot` / `source guard of the member exists in this boot` | 同名のテーブル・bridge・veth・送信元の守りの表が今の boot にある（ルールセットの復元・同名の再作成） | `nft list tables`・`ip -o link show` で所有を確かめ、他者のものは触れない。自分のものだけ `nft delete table ip <テーブル名>`、`ip link delete <名前>`、守りの表は上の「未完了の操作の記録」の手順 B の 2 の条件で消してから再実行する |
| `netns pin remains in a directory that differs from the record` | 置き場が作り直されたのに同名の pin が残っている | 「照合できない netns の pin の手動回収」の手順でパスと endpoint を確認し、`umount`（マウントがあれば）と `rm` を行ってから再実行する |
| `netns pin is mounted in this boot` / `claim has no pin identity; netns pin left in place` | pin にマウントがある、または識別子の無い旧形式で pin が残っている | 同上。マウントは今の boot の別の利用者のものかもしれないので、`findmnt` で確認してから `umount` する |
| `endpoint has a pending reclaim record` | 回収待ちの請求書がある | 先に `reclaim_failed_attach` で回収する（再起動前の請求書は世代を照合しないため、ルールハンドルの再利用に注意し、テーブルが作り直されているなら `nft -a list table` でルールを確かめる） |

## 記録の無いコンテナの手動回収（`member not found`。#3412）

`detach_container_recorded` が `member not found` で拒否した場合、渡されたコンテナは破棄され、記録も請求書も無い。破棄された pin を自動では回収しない（`.owned/<endpoint>` はネットワーク・メンバー・接続の世代に結びつかず、記録の無い生きた利用者を除外できないため）。手動で次を行う。

1. 全ネットワークの `members/*`・`members-intent/*`・`pending-reclaim/attach/*` と、旧置き場 `.cri/net/pending-reclaim/attach/` に、その endpoint を参照するものが無いことを確かめる（あれば上の入口や `reclaim_failed_attach` で回収する）
2. `lsns -t net`・`findmnt` で、その netns の利用者（生きたコンテナ）がいないことを確かめる
3. host veth の別名（`ip -o link show` の `alias`。`.../ep/<endpoint>/g/<世代>`）と master を確かめてから `ip link delete <host veth 名>` で消す。続けて、送信元の守りの表 `fandhe_ep_<11 桁>` を消す（条件は上の「未完了の操作の記録」の手順 B の 2）
4. `nft -a list table ip fandhe_net_<名前>` で、宛先がそのコンテナのアドレスの DNAT ルールだけをハンドル指定で消す（`nft delete rule ip <テーブル> <チェイン> handle <番号>`）
5. `umount <netns_dir>/<endpoint>` してから、pin ファイルと `<netns_dir>/.owned/<endpoint>` を `rm` で消す
6. プロセス内の予約表には予約が残る。plugin / supervisor を再起動して、記録から組み直す

## 状態ルートを手で消す前の umount（NET-1・SEC-1・#5832）

状態ルートが shared なマウントの上にあるホスト（systemd の `/run` など）では、最初の接続が `<状態ルート>/@netns` を自分自身へ bind して private にする。この bind は全部のコンテナを切り離した後も残る（ホストの再起動で消える）ので、そのまま `@netns` を消すと `rmdir` が `EBUSY` になる。状態ルートを手で消すときは、root で次を行う。

1. 生きているコンテナが無いことを確かめ、残っている接続は `detach` かこの文書の手順で回収する
2. `findmnt -rn -o TARGET,FSTYPE | grep -F '<状態ルート>/@netns'` で、置き場と、その下のマウントを確かめる（`findmnt <置き場>` では、置き場自体がマウントでないときに下の pin が出ない）。下に pin（`nsfs`）が残っていれば 1 に戻る。何も出なければ umount は要らない
3. `umount <状態ルート>/@netns` を 1 回行う。`umount -l` は、残った pin に気づけないので使わない
4. 2 のコマンドが何も出さないことを確かめてから、状態ルートを消す

umount だけして状態ルートを残しても、次の接続がまた bind するので支障は無い。

## 使われていない DNS ヘルパーを止められないとき（NET-5・REPAIR-4・#5837）

切り離しかネットワークの削除が `INTERNAL` の `failed to stop the unused dns helper: ...` で断り続けるか、接続の失敗の文言に `the dns helper was not stopped` が付く。コンテナの片付けは済んでいて、残っているのはヘルパーのプロセスか、その記録である。

1. `<状態ルート>/@networks/<名前>/members/` が空であることを確かめる。**空でなければ、ヘルパーは使用中なので触らない**
2. 文言の `(CODE)` を見る。`TIMEOUT` は、もう一度頼めば片付く。`FAILED_PRECONDITION` は、`user@<uid>.service` の下（ログインのセッションではなく user manager の下）から頼み直す。`DATA_LOSS` は `dns-helper` か `dns-helper.intent` が壊れていて、頼み直しても変わらない。3 へ進む
3. `ps -eo pid,args` で、引数に `--dns-helper-stage2` と、この状態ルート・このネットワーク名の両方を持つプロセスを探し、あれば `kill <pid>` で止める。どちらかが違うものは別のネットワークのヘルパーなので止めない
4. プロセスが無いことを確かめてから、`<状態ルート>/@networks/<名前>/` の `dns-helper`・`dns-helper.intent`・`dns.ctl` だけを消し、同じ要求を頼み直す

## 予約表の組み直しが不完全なとき（NET-3・REPAIR-4・REPAIR-5・#3362）

再起動後、`rebuild_port_registry_recorded` が記録から `PortRegistry` を組み直す。読めない記録・食い違う記録が 1 件でもあると、予約表に「不完全」の印が立ち、受け口を伴う新規の公開と attach の公開が `FailedPrecondition`（`message` が `port registry is incomplete; rebuild from records failed`）で拒否される。公開なしの attach・detach・解除・ネットワーク削除は止まらない（解放は安全側のため）。

見分け方:

1. 拒否のメッセージが上記と一致する
2. 組み直しの結果（`PortRegistryRebuild`）の `broken` に、壊れたネットワークの名前と分類が載っている。`DataLoss` はメンバー記録・請求書・`realized` の破損か所有トークンの食い違い、`FailedPrecondition` は `realized` が無いのにメンバー記録がある状態。`Timeout` はロック待ちの期限切れで、再実行で直ることが多い。`conflicts` が 1 以上なら、同じ受け口を複数の持ち主の記録が主張している
3. `<状態ルート>/@networks/<ネットワーク名>/` の `members/`・`pending-reclaim/attach/`・`realized` を確認する（所有者・権限 0600 / 0700 も検査の対象）

回復:

- 壊れた記録が回収待ちの取り残しを表すなら、「attach の取り残し」「記録の検証で拒否された detach の見分け方と、記録からの回収」の手順で資源を回収し、記録を消す。記録を直せない場合は、残っている DNAT ルール・veth・pin を確認して手で外してから記録を消す
- 修正または回収の後に、組み直しを再実行する（plugin / supervisor の再起動）。完全に成功すると印が外れる。印はメモリ上の値なので、プロセスの再起動でも消えるが、再起動後の組み直しでも同じ記録が壊れていれば再び立つ
- 不完全の印はプロセスごとの値で、他のプロセスや共有ファイルには伝わらない。印の無いプロセスもあるが、各プロセスが自分で組み直す契約のため、記録を直した後は印のあったプロセスだけでなく、予約表を持つ各プロセス（plugin / supervisor）を再起動する（#3433）
- 受け口を特定できない保持（`members-intent`・ルールの一覧が無い quarantine の請求書）は組み直しでは登録されない。残った DNAT は公開時のカーネル dump が検出して拒否する。拒否のメッセージは `port listener is already published by a fandhe_net table in the kernel` （`AlreadyExists`）で、予約表に持ち主がいないのにこれが出たら、「attach の取り残し」の手順で `nft -a list table` を確かめ、残った DNAT を回収する（#3433）

## 削除後に残る conntrack の NAT エントリ（NET-1・NET-10・NET-11・#3348）

`delete_network` は専用の nft テーブル（masquerade を含む）をテーブルごと消すが、カーネルの conntrack に既にあるエントリ（変換済みの接続の記録）は flush しない。masquerade の仕組みが conntrack を消すのは出口 interface の down・アドレス削除に紐づくエントリだけで、bridge の削除では消えない。残ったエントリはプロトコルごとのタイムアウト（`net.netfilter.nf_conntrack_*_timeout` の sysctl）まで生きる。

- 影響: 同じサブネット・アドレスでネットワークを作り直した直後、残ったエントリに一致する通信が古い変換のまま扱われうる。NET-10 の診断で案内する前提である
- 観測: `conntrack -L -s <サブネット>`（conntrack-tools）。モジュールの構成によっては `/proc/net/nf_conntrack`
- 手動の消し方: `conntrack -D -s <サブネット>`。root と `CAP_NET_ADMIN` が要る。他のコンテナ基盤が同じホストにあるときは、そのエントリを巻き込まないようサブネットを確かめてから実行する
- 本製品は conntrack を自動では flush しない（現状の範囲。REPAIR-3）。実機での確認は行っていない（#1626・人間担当）
