# macOS の `--isolation vm` の構成

MAC-4・CLI-1・STACK-1・TASK-191・#5437。macOS で 1 コンテナ = 1 VM を選ぶ経路の置き場・保持役・ロックの順・後始末の要点。
既定の経路（常駐 VM 共用）は [macos-shared-vm.md](macos-shared-vm.md)、書き方と OS ごとの挙動は
[docs/api/isolation.md](../api/isolation.md) を参照。

## 置き場

```text
<--root>/
├── @vm-keeper/                         既定の経路の保持役の基準ディレクトリ（0700）
│   ├── cli-id-locks/<小文字の ID>      ID のロック（IdLock。両経路で共有）
│   └── fandhe-container/…              既定の保持役の socket・共有ルート・ログ
└── @vm-keeper-vm/                      vm 用ディレクトリの置き場（0700）
    └── <ID の sha256 の先頭 16 桁>/     vm 用ディレクトリ（0700）
        ├── container-id                ID（0600。名前の衝突と取り違えの照合に使う）
        └── fandhe-container/…          容量 1 の保持役の socket・共有ルート・ログ
```

- 経路は vm 用ディレクトリの有無だけで決まる。在れば `start`・`stop`・`kill`・`state`・`delete` はその保持役へ、無ければ既定の保持役へ中継する
- vm 用ディレクトリの保持役は容量 1（`--capacity 1`）で起動し、最後の登録の解除で VM を止めて終わる。既定の保持役の参照数 0 の猶予は使わない
- `container-id` の中身が要求の ID と違えば、そのディレクトリの下に何も作らずに断る
- `container-id` は一時名 `container-id.tmp` に書いて fsync し、`link` で正式な名を付ける（既に在れば失敗し、上書きしない）。
  途中のクラッシュで空や途中の中身が正式な名に残らない
- vm の create は `@vm-keeper-vm` の所有者（`@vm-keeper` と同じ）と mode（group / other の権限なし）を確かめ、違反は
  `PERMISSION_DENIED`（終了コード 6）で何も作らずに断る。CLI は 0700 で作るので、当たるのは手で作った・mode を変えた置き場だけ。
  `chmod 700` で直す。読めるだけの置き場では、在る vm 用ディレクトリへの `delete` などは断らない。group / other が書ける置き場
  （sticky なし）は、保持役の置き場の検査（`RuntimeDir`）が vm 経路の全操作を断る
- `@vm-keeper-vm` と vm 用ディレクトリは symlink を辿らない。保持役の置き場（`fandhe-container`）は既定の経路と同じ検査（`RuntimeDir`）を通す

## create の手順とロックの順

```text
bundle の検証 → plugin の検証と死活確認
  → @vm-keeper の検証（経路によらない）
  → IdLock の取得（最大 60 秒。期限切れは TIMEOUT・終了コード 7）
  → @vm-keeper-vm の検査（vm のときだけ）→ vm 用ディレクトリの判定 → 経路の混在の照合
  → @vm-create のロック → 数の上限の検査 → vm 用ディレクトリの作成 → @vm-create の解放（vm で、ディレクトリが無いときだけ）
  → 容量 1 の保持役の起動 → 所属の登録 → bundle の配置 → create の中継
  → IdLock の解放（コマンドの終わり）
```

- 混在の照合: 同じ ID がもう一方の経路に在れば、create は何も作らずに `ALREADY_EXISTS`（終了コード 4）で断る
  - `--isolation vm`: 既定の共有ルートに bundle が置かれているか、既定の保持役の所属記録（`vm-keeper-default.members`）に
    その ID の行が在れば断る。所属記録は保持役を起こさずに読むので、登録だけが残った ID（既定の delete が
    `cleanup left the registration behind` で終わった後）も保持役が止まっていても見つかる。記録を読めなければ
    `FAILED_PRECONDITION`（終了コード 5）で断る。登録だけが残った ID は、既定の経路でもう一度 delete して登録を外してから vm で作る
  - 既定・`--isolation shared-vm`: vm 用ディレクトリが在れば断る
- 大文字小文字だけ違う ID の照合（IO-5・#5451）: どちらの経路の create も、もう一方の経路と同じ経路の両方を ASCII の
  大文字小文字を無視して照合し、当たれば既定の経路どうしと同じ `ALREADY_EXISTS`（終了コード 4・同じ文言）で断る。
  文言は `a container id differing only in case is already in use`。下の 3 つのどれで当たっても正しいよう、場所は言わない（#5648）
  - 見る物: 既定の共有ルートの項目（両経路の create）、全部の vm 用ディレクトリの `container-id`（両経路の create）、既定の
    保持役の所属記録（vm の create だけ）
  - 数えない物: `container-id` が無い・途中まで（保持役の起動より前に置くので、コンテナも無い）・読めない・ディレクトリの
    名前と合わない（持ち主が分からない）vm 用ディレクトリ。1 つ残っていても、関係の無い ID の create は断らない
  - 同時の create: IdLock のファイル名を小文字の ID にするので、大文字小文字だけ違う ID も、FS が区別するかによらず
    直列になる。照合と作成の間に割り込まれない
  - 残余: 既定の経路の create は所属記録を見ない（大文字小文字だけ違う登録だけが残っていても通る。既定の経路どうしの今の形）。
    `container-id` を読めない vm 用ディレクトリの ID は見落とす。大文字小文字を区別する FS で、ロック名が ID の綴りのままの
    前の版の CLI と同時に動かすと、大文字を含む ID は版の間で直列にならない
  - 前の版で並べて作った ID はそのまま使え、stop・delete もそれぞれに届く（照合は create だけ）。前の版の綴りのロックの
    ファイル（0 バイト）は消さない。区別しない FS では同じファイルを使い続け、区別する FS では使われずに残る
- vm の操作（`start`・`stop`・`kill`・`state`・`delete`）と両経路の `create`・`delete` は、同じ IdLock を本体の終わりまで持つ。
  vm の delete の片付け中に来た create・start は vm 用ディレクトリに触らず `TIMEOUT` で返る
- ロックの順は常に ID → `@vm-create`（下の「数の上限」）で、逆の順に取る所は無い
- 保持役は IdLock を取らないため、待ちは輪にならない。持つ間の保持役との通信はそれぞれ期限つき

## 数の上限

`--isolation vm` のコンテナは 1 つの `--root` に同時に 16 個まで（`VM_LIMIT`。#5450・CORE-7〜9）。

- 値: 固定。VM の既定のメモリ 1 GiB で割り当てが最大 16 GiB に収まり、OS の上限（`kern.hv.max_address_spaces`。M 系の
  Mac で 128）にも余裕がある。実 VM では未計測
- 数え方: `@vm-keeper-vm` の直下のディレクトリ全部。vm 経路の保持役は必ず先に vm 用ディレクトリを持つので、VM の数を下回らない。
  保持役が落ちた残りと作成途中の残りも、delete が消すまで 1 枠使う。生死は見ない（起動・終了との競合で少なく数えうる）
- 既定の経路の VM は数えない。`--root` ごとに最大 1 つで、中のコンテナの数に別の上限がある。数えると、既定の保持役が起きているか
  どうかで vm の create の答えが変わる
- 達したとき: `RESOURCE_EXHAUSTED`（終了コード 10・`too many containers with --isolation vm; delete one and retry`）で、
  ディレクトリも保持役も作らない。CLI 自身が保持役の起動の前に断るので、文言はそのまま stderr に出る。ID の重なりの
  `ALREADY_EXISTS` の照合を先にする
- 排他: 別の ID の同時の create が上限を超えないよう、数えてから作るまで `cli-id-locks/@vm-create` のロックを持つ（`@` は ID に
  使えないので ID のロックと重ならない）。保持役の起動の前に放す。待ちは最大 60 秒で、期限切れは `TIMEOUT`（終了コード 7）
- delete はこのロックを取らない。数を減らすだけで、上限を超えさせない
- create が失敗して vm 用ディレクトリを消せば枠は戻る。残したとき（下の表）は delete が戻す

## 後始末

| 場面 | 扱い |
| ---- | ---- |
| create が何も作らずに失敗した（作られていないと確か） | 保持役の終了を最大 80 秒待ってから vm 用ディレクトリを消す。終わらなければ残し、delete が片付ける |
| create の所属の登録が失敗した（届いたか分からない失敗を含む） | この create が作った vm 用ディレクトリの保持役へ、登録の解除を 1 回送る（期限 5 秒。80 秒の待ちに含める）。登録が届いていれば保持役はすぐ、届いていなければ起動の猶予（30 秒）の後に終わり、vm 用ディレクトリを消す。返すのは元の登録の失敗で、解除の失敗では変えない |
| create の失敗が不確か（plugin の失敗の答えなど） | bundle・登録・vm 用ディレクトリを残し、delete が片付ける |
| delete | 中継と登録の解除の後、保持役の終了（KeeperLock の解放）を最大 80 秒待ってから vm 用ディレクトリを消す |
| delete の待ちの期限切れ | `TIMEOUT`（終了コード 7）で vm 用ディレクトリを残す。保持役が終わった後の delete が中継せずに消す |
| 保持役が居ない vm 用ディレクトリ | delete は中継せずに消す。`container-id` が無いディレクトリは delete だけが消す |
| create の途中のクラッシュの残り | `container-id` が無い（`container-id.tmp` だけを含む）か空なら、delete だけが消す（ほかは `FAILED_PRECONDITION`）。`container-id` が在れば `container-id.tmp` は無視し、delete がディレクトリごと消す |
| `container-id` が途中まで・別の ID | 持ち主を言い切れないので delete も `FAILED_PRECONDITION` で断って残す。中身を確かめて手で消す |

- 登録の解除を送るのは、この create が vm 用ディレクトリを作ったときだけ（ID のロックの下で作った直後の保持役に、他の create の
  登録は無い）。既定の保持役と既に在った vm 用ディレクトリでは、他の create が登録した同じ ID を消しうるので送らない
- 残余: 解除も届かない・保持役が断る（所属記録の fsync の失敗の後）ときは、今までどおり最大 80 秒待ち、vm 用ディレクトリを残す
- `@vm-keeper-vm` 自体は消さない
- IdLock のファイルは vm 用ディレクトリの外に置くため、vm 用ディレクトリの削除で消えない

## 範囲外

- macOS の `up`: TOML の `isolation = "vm"` は読み込みと子の `create` への受け渡しまで。macOS の `up` は isolation を見る前に `UNIMPLEMENTED`
- 別の `--root` をまたぐ VM の数の上限（上限は `--root` ごと）
- 実 VM での所要時間は未計測（保持役の起動・停止の期限は既定の経路と同じ値）

## 試験

- 置き場・経路・ロックの順・混在の照合・後始末: `crates/cli/src/commands/keeper_relay.rs` の `mac4_5437_*`・`mac4_5450_*`（数の上限）・`mac4_5451_*`・`mac4_sec1_5451_*`・`io5_*5451_*`（偽の保持役）
- CLI の実行ファイルから保持役の実プロセスを通す一巡・混在と大文字小文字だけ違う ID の拒否・置き場の検査・空の `container-id` の回収・数の上限: `crates/plugin-macos/tests/keeper_acceptance.rs`
- 入口の受け付け（macOS 以外の `vm` は `UNIMPLEMENTED`）: `crates/cli/tests/binary_entry.rs`
