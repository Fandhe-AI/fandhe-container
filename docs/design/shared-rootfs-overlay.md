# rootfs の overlay 共有（同じイメージのコンテナ間のページキャッシュ共有）

同じイメージから作ったコンテナが、展開済みのイメージの木を overlay の下位層として共有し、
ファイル由来のページ（Pss_File）を 1 組にする設計案（#5395・#4655。OCI-2・CORE-8・CORE-9・SEC-1・OCI-4・IO-5・SEC-5・OCI-7）。

> **位置づけ**: `unsafe` の個別承認（D2）は 2026-12-10 に出た（[PR #5396 のコメント](https://github.com/Fandhe-AI/fandhe-container/pull/5396#issuecomment-7577581762)）。
> 2026-12-28 に、共有を既定にすると利用者が決めた（下の「判断事項」）。`up` は本方式が既定で、
> `up --unpack` がコンテナごとの展開（[image-rootfs-lifetime.md](image-rootfs-lifetime.md)）に戻す（#5999）。
> CRI の既定はコンテナごとの展開のまま。`create` は方式を引数で選ぶ（`--rootfs-overlay` か `--unpack`）。

## 困りごと

npm ci 10 並列の Docker 比（`scripts/bench/npm_ci_compare.sh`・#5383）で、fandhe のメモリの山が Docker より大きい。
差のほぼすべては、コンテナごとに複製した rootfs の node 本体などのファイル由来のページで、10 個の間で何も共有していない。

| 山の時点の PSS（MiB） | Docker | fandhe | 差 |
| ---- | ---- | ---- | ---- |
| node 10 個の Pss_File | 56.3 | 553.8 | +497.5 |
| node 10 個の Pss_Anon | 757.9 | 610.7 | -147.2 |
| ランタイム側 | 197.1 | 8.2 | -188.9 |
| 合計の山 | 1018 | 1123 | +105 |

出典は run 48483813665（3 回の中央値・GitHub ホステッドの ubuntu 4 vCPU）。
別の run 48484352920 では山が Docker 1008・fandhe 1340、Pss_File の差は約 504 MiB、Pss_Anon はほぼ同じだった（#5395 のコメント）。

## 見積もり

- **メモリ**: 同じ inode をページキャッシュで共有すれば、Pss_File の差 約 500 MiB が消える見込み。
  山は run 48483813665 で 1123 → 約 620 MiB（Docker 比 約 0.6）、run 48484352920 で 1340 → 約 836 MiB（同 約 0.83）。
  幅は Pss_Anon の揺れで、その原因は確かめておらず見込みに入れていない
- **memcg の課金**: 共有ページは最初に触れたコンテナの memcg に課金される。`memory.max` の効き方がコンテナごとの展開と変わる（CORE-4。Docker と同じ性質）
- **ディスク**: 同じイメージの N 個のコンテナで、イメージの木は N 個から 1 個になる。
  コンテナごとに残るのは上位層（書いた分だけ）と workdir。npm ci 10 並列では rootfs の複製で約 1.4 GiB の dirty が溜まっていた（#5395）
- **起動時間**: 2 個目以降の create は展開（木の複製）を省ける。start には overlay の組み立て（syscall 数回）が加わる。
  ハードリンクの走査は start のたびに下位層と上位層の両方で行い、省けない（下の「ハードリンクの検査」）。いずれも未計測
- **計測の前提**: 比較スクリプト（`scripts/bench/npm_ci_compare.sh`）は `NPM_CI_COMPARE_ROOTFS` で fandhe の rootfs の道を選ぶ。
  `copy`（既定）はコンテナごとに複製し、`overlay` は同じ木を 1 層のイメージとして入れて 10 件で 1 つの下位層を共有する
  （CLI に取り込みの手段が無いため、試験用の `crates/oci/examples/seed_rootfs_image.rs` で入れる。#5495）。
  10 件の state の `rootfsOverlay.lower` が 1 つでなければ計測は失敗する
  - CI の計測は範囲写像（runner の既定の subuid・subgid の行）で行い、複製と overlay を同じ条件で並べる（#5716）。
    スクリプトは、自分の行が無い環境では単一 ID（1 対 1）で同じ計測をする。どちらで測ったかは結果の `id_model` に残る
  - 上の表の値（#5383）は範囲写像・複製の道で、overlay を入れる前の参考値として summary.md に並べる

## 方式（案）

イメージ単位の 1 層を共有する。レイヤーごとの積み重ねはしない（「採らない案」B）。

| 要素 | 内容 |
| ---- | ---- |
| 下位層（lower） | 既存の展開器（core の `ImageRootfsUnpacker`）が作った木を、CRI と同じ置き場 `<イメージストア>/rootfs/sha256/<config-hex>/rootfs/` に 1 つだけ置く（oci の `PullSession::ensure_rootfs`）。whiteout は展開時に今までどおり適用済みで、下位層は平らな木 |
| 下位層のキー | 名前は config の digest。展開結果を決めるほかの入力（書式の世代・所有者の写像〔oci の `OwnershipPolicy`・rootless の subuid 範囲〕・特殊ビットの方針〔[oci-layer-special-bits.md](oci-layer-special-bits.md)〕）は同じエントリの `unpack-record` に固定書式で書き、使う側が自分の設定と照合する（食い違いは拒否。`rootfs_record.rs`）。展開器を直したら世代を上げ、旧い木を新しいコンテナに使わない |
| 上位層（upper）・workdir | コンテナごとに bundle 配下へ、同じファイルシステム上の互いに別の部分木として空で作る。所有は core（下の「所有と削除」） |
| 組み立ての場所 | コンテナの mount namespace の中（`MountIsolation::establish` の後・`prepare_rootfs` の前）。ホストの mount namespace にはマウントを残さない。プロセスが消えれば外れるので、ホスト側の unmount もクラッシュ後の掃除も要らない |
| 組み立ての手順 | 新マウント API（`fsopen("overlay")` → `fsconfig` → `fsmount` → `move_mount`）。tmpfs と同じ形（`sys::mount_tmpfs_on`） |
| 層の渡し方 | 下位層・上位層・workdir は固定済みの `O_PATH` fd を `/proc/thread-self/fd/<n>` の文字列で渡す。文字列は整数から作り、利用者の文字列を含めない（`,`・`:` の注入が無い） |
| 固定のオプション | `redirect_dir=nofollow`・`metacopy=off`・`index=off`・`xino=off`・`nfs_export=off` を値つきで渡し、モジュールパラメータや Kconfig の既定に頼らない（`redirect_dir=off` は Kconfig によって追従が残るため `nofollow`）。`userxattr` は常に付ける（入れ子の user namespace で動く rootful も `trusted.*` を書けないため）。組み合わせの受理は実装の PR で確かめる |
| マウントの属性 | `fsmount` の attr で最初から `nodev` を付ける。overlay のマウントの属性は自分の vfsmount の flag だけで決まり、層のマウントの `nosuid`・`noexec` は見ない（exec の検査も overlay のマウントの flag を見る）。そこで lower と upper の `fstatfs` の `ST_NOSUID`・`ST_NOEXEC` の OR を attr へ写す（どちらか一方の層の属性も落とさない。core の `exec/overlay_rootfs.rs`） |
| 有効化 | `up` は既定で有効（#5999。`--unpack` で外す）、CRI は既定で無効。使えない環境では明示エラーにし、黙って展開の経路へ戻さない |

## 安全の見直し

### rootfs の外へ書けない保証（SEC-1・OCI-4）

- 書き込みはすべて上位層へ行く。下位層のファイルへの書き込みはカーネルが copy-up で上位層へ写してから行うので、共有の木の inode は変わらない
- **固定した fd の差し替え**: 現行の `prepare_rootfs` は、rootfs を親の fd から名前で開き直し、固定した fd と (dev, ino) を照合する（`RootfsMoved`）。
  overlay を `move_mount` で rootfs のディレクトリへ載せた後、名前で開き直した fd を新しい固定の fd とし、`fstatfs` の `OVERLAYFS_SUPER_MAGIC` と、`fsmount` の fd から取った mount ID との一致で、自分が載せたマウントであることを確かめる。
  以後の自己 bind・`nodev` の付与・サブマウントの拒否（`RootfsHasSubmounts`）・pivot は現行の手順のまま、この fd を起点にする。overlay の top を配下のサブマウントと数えないことを試験で固定する
- **載せる前の宛先の検査**: overlay を作る前に、固定した宛先が shared なマウントの上に無いこと（`RootfsOnSharedMount`）と、固定後に移動していないこと（`RootfsMoved`）を、`prepare_rootfs` と同じ関数（`check_pinned_rootfs_place`）で確かめる。
  どちらも子の状態 pipe で親へ届き、段 `prepare_rootfs` の監査に残る（SEC-4）。一方、start だけが出す配置の理由（`rootfs_overlay_layers_overlap`・`rootfs_overlay_layer_outside_bundle`）と、出さない `rootfs_overlay_with_bind_mounts` は、子から届いても受理しない
- **start の固定の間の bundle の差し替え**: start は rootfs と 3 層を別々に `/` から辿って固定する。間に bundle が別のディレクトリへ替わると rootfs だけが旧い bundle のものになるので、
  rootfs の祖先に今の bundle が無ければ予約・fork の前に拒み、`rootfs_overlay_layer_outside_bundle` で記録する（`rootfs_overlay_pin.rs`）。
  残る隙: `config.json` の読み取りと起動権の所有ロックも bundle を別々に辿るが、固定した rootfs・層と同じ bundle のものかは照合しない。間に bundle が替わると、旧い config で新しい rootfs・層を起動するか、新しい bundle をロックする。
  起こせるのは bundle か祖先を差し替えられる者だけで、その者は `config.json` ごと差し替えられるため、新たな能力にはならない（`start.rs` の `claim_inner_with_swap`・`launch.rs` の `BundleLock`）
- **bind の元の保護**: `mounts[]` の bind の元の拒否対象（状態ルート・rootfs・bundle。[bind-mounts.md](../api/bind-mounts.md)）に、共有の下位層・上位層・workdir と同一・祖先・子孫を足す。
  足さないと、イメージストアが状態ルートの外にある構成で下位層の実体を rw で bind でき、copy-up を経ずに共有の inode を書ける（rootless では下位層は subuid 所有で、コンテナ内の root が所有者）
- **逆方向の照合**: 保護対象が overlay 上にあると、現行の照合（`protected_overlay_layers`）は mountinfo の super_options の層を `/` から辿る。
  自分で載せた overlay は層を `/proc/thread-self/fd/<n>` で渡すので、mountinfo にこの文字列が載ると（未確認）解決に失敗するか、fd 番号の使い回しで別の実体に解決される。
  自分で載せた overlay の層は mountinfo を使わず、固定済みの fd の (dev, ino) の鎖を保護対象へ直接渡す
- **fd を残さない**: 層の `O_PATH` fd と `fsmount` の fd は `O_CLOEXEC` で開き、pivot の前に閉じる。コンテナに残ると `openat` で下位層を直接書ける。
  exec の経路は `close_range` を持つが、launch の経路にも残らないことを試験（コンテナの `/proc/self/fd` の照合）で固定する
- `setuid` などの特殊ビットは [oci-layer-special-bits.md](oci-layer-special-bits.md) の条件のまま（木の中身は展開器が決め、overlay は変えない）。
  Landlock の規則は overlay 上の inode に掛ける必要がある見込み（下層の fd で作った規則は効かない。未確認）

### ハードリンクの検査

- overlay 越しの `st_nlink` は実体の値で、`index=off` では copy-up でリンクが切れる。下位層のリンクの片方を copy-up・削除すると、
  restart で overlay 越しに走査したとき木の中の名前が `st_nlink` より少なくなり、`RootfsHasExternalHardlink` で起動できなくなる（busybox 型のイメージ）
- そこで `mount_overlay_rootfs` が、載せる前に下位層と上位層の実体のディレクトリを別々に走査する（起動のたび・固定した fd から辿る。CORE-1・#5468）。
  どちらかに層の外へつながるリンクがあれば `rootfs_has_external_hardlink` で拒否する。下位層は公開後に書かないが、ホスト側から作られるリンクに備えて毎回見る
- 走査するのは、層を配下のマウント抜きで複製した木（`open_tree(2)` の非再帰の複製。接続せずに捨てる）。overlay は層を子マウント抜きで使うため、
  層の中のマウントに覆われた名前もコンテナから見える。元のパスから辿ると覆った側だけを見て、覆われた外部リンクを見落とす（SEC-1）
- 上位層の走査では whiteout（文字デバイス 0:0）だけを数えない。カーネルは whiteout どうしと work の 1 本をハードリンクで共有するため、
  数えると 1 件でも削除した上位層を拒む。whiteout はデバイスとして開けず、書き込みの経路にならない
- `prepare_rootfs` の合成ビューの走査を省くのは、開き直した rootfs が載せた overlay の top と同じマウント・同じ実体のときだけ。
  overlayfs かどうかでは決めない（ホストの FS が overlayfs の通常の rootfs は、今までどおり走査する）
- 残る制約（fail-closed）: ホストの停止などで、カーネルがリンクの作成の途中の名前を work に残したまま止まると、上位層の名前が `st_nlink` より
  少なくなり起動を拒む。work を片付けるのは載せるときのカーネルで、走査はその前のため

### whiteout と FS 正規化（IO-5）

- イメージの whiteout（`.wh.*`・`.wh..wh..opq`）は、下位層を作るときに展開器が適用する。下位層は平らなので、overlay の whiteout への変換は要らない
- 実行中の削除・置き換えでは、カーネルが上位層に whiteout（文字デバイス 0:0）や opaque の印を作る。`userxattr` なので opaque は `user.overlay.*` になる
- 名前の正規化の衝突の検出（[fs-normalization.md](fs-normalization.md)）は展開器の段で今までどおり効く。overlay は名前を書き換えない

### 互換の差（D1 の判断材料）

- `redirect_dir=nofollow` では、下位層にあるディレクトリの rename が `EXDEV` になる（多くのツールは複製へ戻る）
- `index=off` では、copy-up でハードリンクが切れ、片方への書き込みがもう片方に見えなくなる
- 案 D を「rootfs の意味が変わる」で退けたのに対し、本方式の差はこの 2 点に限られる見込み。Docker の既定の overlay2 も同様の差を持つ（設定の値は未確認）

### 所有と削除（[image-rootfs-lifetime.md](image-rootfs-lifetime.md) の見直し）

- **コンテナが所有するもの**: 上位層・workdir・マウント先の空のディレクトリ。delete が状態削除の後に、bundle の所有ロックを持ったまま消す（単位 6。実装は core の `bundle_overlay::remove_overlay_dirs`）。
  - 範囲: ロック済みの bundle の fd から、記録の upper・work（`.fandhe-overlay/upper`・`.fandhe-overlay/work` に限る）と config の `root.path` をリンク非追従で辿る。lower と bundle の外には触れない
  - 前提: コンテナのプロセスと、overlay を載せたコンテナの mount namespace が残っていない。overlay はその中だけにあり、ホスト側の delete からは見えない。
    残っていると、rootfs の `rmdir` も upper・work の削除も通り、残った側のマウントの中身が壊れる（delete はこれを検出しない）。
    delete を受けるのは `Stopped` と pid の無い `Created` だけで、init の終了か起動の失敗の回収を確かめた後に記録される。init が終わると子孫は pid namespace ごと終わる（pod の pid namespace を共有するコンテナは、supervisor が cgroup の kill-all で止める）。cgroup の配置があれば、空でない cgroup も拒む。
    exec の worker は、コンテナの cgroup に入ってから mount namespace へ入る。先に入れば delete が空でない cgroup を拒み、delete が先に cgroup を消せば worker の参加が失敗して mount namespace に入らない。
    cgroup の配置の記録が無いまま動くコンテナは、本番の起動からは生じない。start は launch の前に配置を記録して cgroup を作り、失敗すれば launch しない。記録の更新も配置を引き継ぐ。state.json を手で書き換えた場合は含まない（書ける者は信頼する）。
    前提の外: コンテナの外の者が mount namespace を fd や nsfs の bind で持ち続ける場合
  - 照合: 消す前に、印のトークンと upper・work・rootfs の (dev, ino) を下の「作成世代の証跡」と照合する。木を消す時点でも、開いた末尾の (dev, ino) が記録と一致するときだけ消す。
    create の後に config の `root.path` を書き換えても、書き換えた先は消さない。rootfs の照合から `rmdir` までの差し替えは見分けられない（bundle へ書ける者は信頼する。消えるのは空のディレクトリだけ）。
    書き換えた先が存在しなければ、消すものが無いとみなして upper・work を消し、元の rootfs は残る（手動で消す）
  - 順序: 空の rootfs を `rmdir` → upper・work の木 → 印 → 空の `.fandhe-overlay`。木の消し方は記録の rootfs と同じ（権限を補う・マウントを跨がない・rootless の決定 C）。
    workdir の中にカーネルが作る mode 0 の `work/` もこの手順で消える
  - 止まる条件（fail-closed）: 証跡が無い・印のトークンが違う・upper・work・rootfs が作成時の実体と違う・lower が bundle の中に解決される、rootfs が空でない・マウントポイント（overlay が載ったまま）・symlink なら何も消さない。
    upper・work・途中の要素が symlink かマウントポイントなら消さない。どれも `FailedPrecondition` で、delete の結果は rootfs の後始末が `Kept`（状態は消えている）。監査は op ログ `image_rootfs_remove` の失敗で残す
    upper・work の木の削除は rootfs の `rmdir` の後のため、そこで止まる（途中のマウント・権限）と、一部が消えた状態で `Kept` になる。
    期限（REPAIR-5）は入口と最初の削除の直前で確かめ、過ぎていれば何も消さず `Timeout`。木の削除中に過ぎると、一部が消えた状態で `Timeout` になる
  - 残り: 印を消してから `.fandhe-overlay` を `rmdir` するまでに落ちると、空の `.fandhe-overlay` が残り、同じ bundle の次の create は `AlreadyExists` になる（手動で消す）
  - 権限: CLI の delete は、overlay の記録で範囲写像を使える環境なら user namespace の子の中で消す（コンテナの uid 0 以外が書いた物は subuid の所有で、
    ホストの実効 ID では消せない。SEC-5・#5999）。子に入れなければホストの権限で消し直さず `Kept` にする
    - upper・work は、先にホストの実効 ID で、実効 uid の所有の物だけを消す（CORE-10・#6045）。コンテナの uid 0 は実効 uid に写るので、
      子の中で消すのと結果は同じで、照合・マウント・期限の確かめも同じ。全部消せれば子を作らない（子 1 つに約 3 ms かかる）
    - 別の uid の物に当たったら触らずに止め、残りを子に渡す。このとき子に入れなければ、実効 uid の所有の物の一部が消えた状態で `Kept` になる
- **作成世代の証跡**（`RootfsOverlayOwner`。core の `with_bundle_rootfs_overlay` の経路だけ）: create は upper・work を作った後に
  `.fandhe-overlay/.fandhe-overlay-owner`（中身はトークン 1 行・umask に依らず 0400・リンク非追従の排他作成・ファイルと親ディレクトリを sync。`.fandhe-overlay`・work も umask に依らず 0700、rootfs・upper は 0755）を書き、トークンと upper・work・rootfs の
  (dev, ino) を state.json の `rootfsOverlay.owner` に記録する。rootfs は mkdir の直後（overlay を載せる前）の下のディレクトリの値。印は upper・work の外に置き、コンテナから見えない
  - delete（単位 6）はこの記録と印・実体を照合できた層だけを消す。`owner` の無い記録（呼び出し側が用意した層・証跡を導入する前の記録・
    `owner` を知らない旧いバイナリが書き直した記録）は照合できないので消さずに fail-closed で残す
  - `owner.rootfs` は任意の欄。欄の無い旧い記録は rootfs を照合せずに消す（rootfs だけ残すと、状態は消えていて delete をやり直せず、同じ bundle の次の create が `AlreadyExists` になる）。
    欄があって値が不正（0・upper や work と同じ実体・`null`・形の合わない値）なら、記録全体を破損として拒む。`owner` を知る旧いバイナリはこの欄を無視して読み、書き直すと欄が落ちる
  - 作成の巻き戻しは、`.fandhe-overlay` を消す前に印を消す
- **イメージストアが所有するもの**: 共有の下位層。寿命はイメージと同じで、OCI-7 のコンテナ参照（[container-ref-reconcile.md](container-ref-reconcile.md)）がある間は `image rm`・`image prune` で消さない
- **作るときの排他と永続**: 既存の公開の手順（予約名のラッパーの中で展開 → `renameat2(RENAME_NOREPLACE)` で公開・`flock`）を使い、負けた側は勝った側の木を使う。
  公開の前に木を sync し、完了の印を最後に書く。印の無い木は使わず、孤児の回収（決定 A・H）で消す
- **参照との窓**: create が下位層を見つけてからコンテナ参照を記録するまでを、イメージストアのロック（prune と排他）の中で行う
- **削除**: rootless の下位層は subuid 所有で、実効 uid では消せない。`image rm`・`image prune` から user namespace の中で消す経路（`ImageRootfsPrivilege` の配線。#2315・#2243）が、本方式の前提になる。
  削除は先に回収用の名前へ rename してから行い、途中のクラッシュは孤児の回収で拾う
- **公開前の保持**: oci の `PullSession::ensure_rootfs` は照合・公開の前に config へこの pull のリースを付け、manifest の登録まで木を守る。
  同じ config の blob のトークンの解放（`release_leased`・再利用の Absent）では外さず、publish・abort だけが外す（`PullSession` の `rootfs_held`）
- **回収の手順**（oci の `ImageStore::reclaim_unused_rootfs`）: `rootfs/sha256/<config-hex>` は、登録済み manifest の config か pull のリースがある config なら生きている
  - コンテナ参照（CRI・CLI とも create から delete まで保つ）の木は manifest の config として生きている。参照のある manifest は在庫から外せず（`remove_manifest`・削除ジャーナルの再実行が拒否）、在庫に無い manifest への参照が残る間は何も外さないため。
    参照は config を持たないので、この不変条件を外すなら参照に config を記録してから回収の live に足す
  - 置き場の検査: `rootfs/`・`sha256/`・`reclaim/` は `ensure_rootfs` と同じ条件（通常のディレクトリ・実効 uid の所有・group / other の書き込み不可）を、
    開いた実体のメタデータで確かめる。満たさなければ何も動かさず・消さずに `FailedPrecondition` で返す
  - 直列: 回収の全体を root 直下の `@reclaim-lock` の排他で 1 本ずつにする。取れなければ何もせずに返し、次の回収で拾う。
    ロックの順は `@reclaim-lock` ＞ `@lock`（`@lock` を持ったまま取らない）
  - 名前を外す: ストアのロックの中で、生きていないディレクトリだけを `rootfs/reclaim/<hex>` へ rename する。symlink・ファイル・hex でない名前は動かさない。
    在庫に無い manifest を指すコンテナ参照が残る間は外さない
  - 永続化: 消し始める前に `sha256/`・`rootfs/`・`reclaim/` を sync する。直列のため、この sync の後に `reclaim/` へ未同期の名前が増えることは無い
  - 消す: ロックの外で `reclaim/` の直下だけを、symlink を辿らずマウントを越えずに消す。途中で落ちた残骸と消せなかったものは次の回収で再試行する
    - 各エントリは `unpack-record` を先に消して sync してから木を消す。消しかけの木が `sha256/` へ戻っても、記録が無いので使われない
    - `reclaim/` 直下の symlink・ファイルは辿らず名前だけ消す（残すと毎回失敗に数え続ける）
  - rootless: エントリのディレクトリはホスト所有で、中の `rootfs/` だけが subuid 所有。呼び出し側は注入口へ、エントリの fd を親として固定名 `rootfs` を消す既存の helper（plugin-cri の `RemoveTarget::BundleRootfs`）を渡す。
    CLI の `image rm`・`image prune` は成功の後に回収を呼ぶが、CLI に helper は無い。範囲写像では木を消さず
    （ホスト権限の削除へ縮退しない）`FAILED_PRECONDITION` の失敗に数え、`reclaim/` に残った木は plugin-cri の次の回収が消す（plugin-cri を動かさない構成では残る。#5697）
  - 安全の前提（削除の安全のレビューで確かめた範囲）:
    - 木を使う者は、manifest・pull のリース・コンテナ参照のどれかで守られてから木に触る。回収は `@create-gate` を見ないので、
      overlay の create は「下位層を見つけてから参照を記録するまで」を `@lock` の中で行う
    - `reclaim/` へ名前を足すのは `@reclaim-lock` を持つ回収だけ。`reclaim/` から `sha256/` へ戻す経路は作らない
    - 削除は退避の sync の後に限り、sync が失敗したら消さない。木は再生成できるキャッシュとして扱う
    - 非 Linux はパス起点で、同じ uid の差し替えまでは防がない
    - 走査は `sha256/`・`reclaim/` ごとに先頭から上限（`MAX_CACHE_SCAN_ENTRIES`）件までで打ち切り、見た分だけを外す・消す。
      外した・消した名前は次の走査に出ないので、次の回収は先へ進む。打ち切った回は `ResourceExhausted` の失敗として記録する。
      hex でない名前・生きている木・ディレクトリ以外は消えずに数に入るため、それだけで上限が埋まると進まない（置くには同じ uid の書き込みが要る）
- 変わること: 現行の「core が所有する rootfs を別のコンテナと共有する構成は支援しない」は、下位層については共有が前提になる。消すのはイメージストア側だけにし、コンテナの delete は下位層に触れない

### rootless の user namespace での overlay

- 非特権の user namespace での overlay のマウントと `userxattr` は Linux 5.11 以降。
  本リポは Landlock ABI 6（Linux 6.12 以降。CORE-5）を前提にしているので、新しいカーネルの下限は生じない見込み
- 下位層は呼び出し元の写像の中の所有者（rootless では展開器が subuid へ写した木）でなければならない。写像が違うコンテナとは共有しない（キーに写像を含める）
- 上位層のファイルシステムは `user.*` の xattr と d_type を要る。上位層が overlay の上にある（入れ子）場合は、カーネルの `EINVAL` の前に `fstatfs` で見て明示エラーにする。
  状態ルートが tmpfs なら上位層の書き込みはメモリに載る（見積もりの外）
- `user.*` の xattr が無い FS でも、カーネルは警告だけで overlay を作る（opaque・redirect が使えず、下位層にあるディレクトリの削除と作り直しが壊れる）。
  そこでマウントの前に、上位層の fd へ `user.*` の属性を作成だけ（`XATTR_CREATE`）で試し書きして消し（`fsetxattr`・`fremovexattr`）、非対応（`EOPNOTSUPP`）なら `FailedPrecondition` の明示エラーで拒む。
  同名の属性が既にあれば（`EEXIST`）触らずに合格とする（保存できる証拠で、自分が作った属性だけを消す）。
  作業ディレクトリは上位層と同じ FS なので上位層だけ試す。消せなかった場合もエラーで返す。tmpfs の `user.*` の xattr は Linux 6.6 以降
- 新マウント API での overlay の `fsconfig` のキー・値の扱い、上の版数は、実装の PR で一次情報（カーネルの `Documentation/filesystems/overlayfs.rst` とソース）を commit 指定で確かめて記録する

### restart の窓（`index=off`）

- `index=off` では、同じ upper・work を使う生きた overlay があってもカーネルは警告（`ovl_report_in_use`）だけで `EBUSY` にしない。2 つのマウントが同じ upper を書くと結果は未定義
- superblock は mount namespace ではなく最後の参照で消える。
  コンテナの cgroup が空で ns が消えても、overlay 上のファイルの fd（SCM_RIGHTS で外へ渡されたものなど）や `open_tree` で切り離したマウントが残れば生きている
- そこで組み立て関数が、前の overlay が消えたことをカーネルの印で確かめる（#5468）。overlay が生きている間、カーネルは `index=off` でも
  upper の inode に使用中の印を付ける。`index=on` の作成はこの印があると `EBUSY` になるので、必ず失敗する作成（workdir に upper 自身を渡す）で印だけを読む（`sys::probe_overlay_upper`）
  1. 作る前: 空き（`EINVAL`）になるまで最大 1 秒待つ。使用中（`EBUSY`）のままなら `rootfs_overlay_upper_in_use` で拒否する
  2. 本番のマウントは `index=off` のまま作る
  3. 作った後、接続の前: 使用中と報告されることを確かめる。されなければ `rootfs_overlay_upper_use_undetectable` で拒否する
- **前提**: カーネルが使用中の検査を workdir の検査より先に行うこと（Linux v6.12・v7.0 の `fs/overlayfs/super.c` で確認。文書化された契約ではない）。
  順が変わった版・印が効かない FS では手順 3 が落ち、起動しない側に倒れる
- **初回の起動にも効く**: 検査は restart だけでなく overlay の起動すべてに掛ける。印を読めないカーネル・upper の FS では、
  これまで起動できた初回の start も上の理由で拒否に変わる
- **カーネルログ**: 検査のたびに overlayfs の行が 1 行出る（空きなら workdir と upperdir の重なり、使用中なら in-use の旨）。故障ではない。
  使用中の間は 50 ミリ秒ごとに検査するので、上限まで待つと 20 行ほどになる
- **残る制約**: 2 つの組み立てが同時に進むと、どちらも手順 1 を通りうる。印は持ち主を区別しないので手順 3 でも見つからない。
  並べないことは、start が launch の間持つ bundle の所有ロック（`BundleLock`。別の ID で同じ bundle を指す場合も止める）が受け持つ。
  restart の再 launch も、固定した bundle の実体に同じロックを取ってから組み立て、失敗時の後始末から戻るまで持つ（`LaunchSpec::lock_for_relaunch`）。
  子の回収を確認できずに戻ったときは、SIGKILL を送った子が残る間にロックが外れる（start と同じ。組み終えた overlay は使用中の検査が見つける）
- **再 launch がロックを取れないとき**: 最大 1 秒待ち（create・delete・tmpfiles の走査が短く終わればやり過ごす）、取れなければ launch せずに
  再 launch の失敗として終わる。再 launch の失敗は再試行されないので、同じ bundle を別の ID で start している間や、
  `/tmp` に置いた大きい bundle を tmpfiles が 1 秒を超えて走査している間に終了したコンテナは再起動しない。
  このとき supervisor の構造化ログの `restart_failed` の行に `"primary":"bundle_lock_busy"` が付く。ほかの `FAILED_PRECONDITION` の失敗には付かない
- **残る隙間**: 終了の記録（Stopped）から再起動の記録（Running）までの間に来た delete は、ロックが空いていれば層を消せる。再 launch の前なら
  層が無いか別の実体なので launch が失敗する。後なら、新しい init が cgroup に居る間は delete が層を消す前に拒まれ、
  すでに終わっていれば層は消えて再起動の記録が失敗する。どちらも動いたまま残らない
- work だけを共有する overlay は見つけない。create は upper と work を対で作るので、この形は作られない
- work は組み立てのたびに空か、カーネルが作る `work/` だけであることを確かめる（ほかの中身は別用途のディレクトリを渡した誤りとして拒否）

### 下位層を壊されたときの影響

- **書ける者**: rootful では下位層は root 所有でイメージストア root（[image-store-root-trust.md](image-store-root-trust.md)）の下にあり、書けるのは root だけ。
  rootless では本人と、本人の subuid の範囲のプロセス。コンテナからは overlay 越しに下位層へ書けない（copy-up）。bind の元にもできない（上の「bind の元の保護」）
- **起きること**: マウント中に下位層を変えたときの overlay の挙動は未定義（カーネル文書。クラッシュはしないとされる）。
  変更は同じイメージの全コンテナに見えるので、1 か所の改ざんが複数コンテナへ広がる。木を消すと、使用中のコンテナは `ENOENT` などで失敗する
- **防ぐ手立て**: 下位層は公開の後に書かない（書き手を作らない）。digest は展開時に検証済みで、公開後の再検証はしない（残余）。
  通常の経路での削除はコンテナ参照で防ぐ。壊れた木を見つけたら新しいコンテナには使わず（世代を上げて作り直す）、使用中の旧い木は参照が外れてから回収する。
  現行のコンテナごとの展開でも、本人がコンテナの rootfs を書き換えられる点は同じで、新しく増えるのは「1 か所の変更が複数のコンテナに及ぶ」範囲である
- **情報の漏れ**: 同じページを共有するので、ページキャッシュの状態を使う副チャネル（どのファイルを読んだかの推測）がコンテナ間に生じうる。
  rootless では下位層の所有者がコンテナ内の root なので、`mincore` などで常駐ページを直接見られる。Docker と同じ水準として受け入れるかは D1 で判断する

## `unsafe` の範囲（D2・2026-12-10 承認）

- 必要な syscall は `fsopen`・`fsconfig`・`fsmount`・`move_mount` で、番号・定数・FFI 宣言は `crates/core/src/sys.rs` に既にある（tmpfs 用。#1472）。`mount(2)` の旧 API は使わない
- 新しく要るのは、`sys.rs` の中の overlay 用の作成関数（tmpfs の `create_tmpfs_mount` と同じ形の `unsafe` ブロック数個）と、`OVERLAYFS_SUPER_MAGIC` の定数（`libc` と照合する）。
  `move_mount` は既存の安全な入口（`move_mount_empty_path`）を使う。`sys` の外に `unsafe` は置かない
- 安全な入口は型で入力を絞る: 固定済みの fd 3 つ（下位層・上位層・workdir）と、`nosuid`・`noexec` を付けるかの 2 値だけを受ける。
  `fsconfig` のキーは閉じた一覧（`lowerdir`・`upperdir`・`workdir`・上の固定のオプション・`userxattr`）の静的文字列、値は整数から作る `/proc/thread-self/fd/<n>` か静的な値に限る。`FSCONFIG_SET_FD` は使わない
- 形は事前承認の範囲（`sys` の薄いラッパー）に当たる。一方、足す動機は性能（メモリ）で、事前承認は「性能目的の `unsafe` は個別承認」としている（[#4](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-5856057084)）。
  #4655 も個別承認を前提にしていたため、本書は事前承認に頼らず、個別の承認を求める

承認を求める文面の案:

```text
#5395 の rootfs の overlay 共有について、次の unsafe の追加を承認します。
- 場所: crates/core/src/sys.rs の中だけ。overlay の切り離したマウントを作る関数
  （fsopen("overlay") → fsconfig → fsmount）の unsafe ブロック。move_mount は既存の安全な入口を使い、
  sys の外へ unsafe fn を出さない
- 入力: 固定済みの O_PATH fd 3 つ（下位層・上位層・workdir）と nosuid・noexec の 2 値だけ
- fsconfig: キーは lowerdir・upperdir・workdir・redirect_dir・metacopy・index・xino・nfs_export・userxattr に限る。
  値は /proc/thread-self/fd/<n> と静的な値だけで、利用者の文字列を渡さない。FSCONFIG_SET_FD は使わない
- fsmount: attr は nodev と、上の 2 値に応じた nosuid・noexec だけ
- 条件: // SAFETY: の記載、OVERLAYFS_SUPER_MAGIC の libc 照合、security-auditor 観点のレビューの記録、
  PR 本文の unsafe 箇所の一覧と本コメントへのリンク
- 範囲外: mount(2) の旧 API、sys の外の unsafe、上記以外の fsconfig のキーと fsmount の attr
```

## 採らない案

| 案 | 採らない理由 |
| ---- | ---- |
| A. ハードリンクで rootfs を共有する | rootfs の外にもリンクを持つファイルは `RootfsHasExternalHardlink` で拒否され、start が `prepare_rootfs` で失敗する（run 48483414095）。検査を緩めると、コンテナの書き込みが共有の inode を直接変え、他のコンテナと元の木を書き換える（SEC-1） |
| B. レイヤーごとに下位層を積む | レイヤー間でディスクを共有できるが、OCI の whiteout を overlay の whiteout・opaque の xattr へ変換する段が要り、rootless では作り方がさらに変わる。メモリの効果は同じイメージのコンテナ間ではイメージ単位と同じ。イメージをまたぐディスクの共有が問題になったら再検討する |
| C. reflink（`FICLONE`）で複製する | ディスクのブロックは共有できるが inode が別なので、ページキャッシュは共有されない。メモリの困りごとに効かない |
| D. 共有の木を読み取り専用で bind し、書く場所だけ tmpfs を重ねる | イメージのどこへでも書ける rootfs の意味が変わる（npm ci のように任意の場所へ書くワークロードが壊れる） |
| E. fuse-overlayfs | 外部の依存と常駐プロセスが増え、フルスクラッチ方針と常駐メモリの目標（CORE-7）に反する |
| F. KSM | 対象は匿名ページだけで、ファイル由来のページには効かない |

## #4655 の再検討の条件への追加（提案）

[#4655](https://github.com/Fandhe-AI/fandhe-container/issues/4655) は「v0.1 では採らない」とし、再検討の条件を「起動時間かディスク使用量が問題になったとき」とした。
ここに **「同じイメージのコンテナ間でページキャッシュを共有できないことによるメモリ（Pss_File）が問題になったとき」** を足す。
[#5395](https://github.com/Fandhe-AI/fandhe-container/issues/5395) の数値（Pss_File の差 約 500 MiB・山は Docker の 1.1〜1.3 倍）が、この条件に当たるかの判断材料になる。

### 状態の記録（契約 17）

- `state.json` に `rootfsOverlay`（`lower` は絶対パス、`upper`・`work` は bundle からの相対パス）を足す。欄の無い記録は overlay なしとして読む
- 欄を持つ記録だけ `ociVersion` を `1.2.0+fandhe.rootfs-overlay` で書く。版と欄の有無が食い違う記録は破損として扱う
- 古いバイナリは未知のキーを無視するが、`ociVersion` が `1.2.0` 以外の記録を `unsupported ociVersion` で拒む（core の `state_store.rs` の読み込みで確認）。
  このため overlay の記録を overlay なしとして start・書き戻しすることは無い。代わりに古いバイナリの `list` は全件で、`delete` もこの記録で失敗する。
  古いバイナリの案内どおりに purge すると参照が外れ下位層が回収の対象になるため、新しいバイナリへ戻してから扱う
- start は overlay の記録から 3 層を 1 要素ずつリンク非追従で開いて固定し、launch の仕様へ載せる。upper・work と `root.path` の重なりの検査は start のマウントの前に行う
- `mounts[]` の bind（暗黙の `/proc`・`/dev` 系を除く）は overlay と併用できる
  - start: 固定した lower・upper・work と同一・祖先・子孫の元（symlink 経由を含む）を `ForbiddenSource` で拒み、
    層を固定時の鎖を持つ保護ルートとして bind の集合へ載せる
  - 適用の段（`exec::bind_mounts::mount_binds_over`・照合は `check_overlay_root`）: rootfs が「覆われた宛先の上の overlay とその自己 bind」であることを mountinfo と mnt_id で照合してから、
    宛先を overlay の top から 1 要素ずつリンク非追従で解決する（無い先は上位層に作る）。照合できない・食い違うときは `FailedPrecondition`。
    mnt_id は mount namespace ごとに違うので、照合には establish の後に開いた `move_mount` の宛先の fd を使う
  - `..` の鎖は覆われた宛先を飛ばすため、その (dev, ino) を rootfs の鎖に足し、そこを元にする bind も拒む
  - 監査の理由 `rootfs_overlay_with_bind_mounts` は出さないが、記録の語彙として残す
  - 照合の試験は実機前提の `tests/rootfs_overlay_mount.rs` と `exec/bind_mounts.rs` の単体試験
- restart（supervisor の restart ポリシー）は overlay と併用できる（SUP-3・#5468）。再 launch は同じ upper・work を使い、前の起動の書き込みを引き継ぐ。
  前の overlay が残っていないことと、ほかの組み立てと並ばないことは「restart の窓」の検査とロックで確かめ、確かめられなければ再 launch しない
- exec は pivot 後の `/` の (dev, ino) を root の識別子として記録し、それと照合する（rootfs のディレクトリの識別子は overlay の下段で、top と違うため）

## 判断事項

**2026-12-28 の利用者の決定（D1・D3 の改め）**: 共有を既定にする（[#5395 の案 1](https://github.com/Fandhe-AI/fandhe-container/issues/5395#issuecomment-8126265080)）。

- 順序は `up`（#5999）、次に CRI（別の件）。`create` は今のまま、方式を引数で選ぶ
- 複製（コンテナごとの展開）に戻す指定を残す。共有を使えない環境では、黙って複製へ戻さず、その指定を案内して止める
- 起動時間をさらに縮める案（同じコメントの案 2）は、起動の内訳を測ってから決める

表は 2026-12-10 の時点の推奨。

| ID | 内容 | 推奨 |
| ---- | ---- | ---- |
| D1 | 本方式を採るか（イメージ単位の下位層の共有。互換の差とページキャッシュの副チャネルを受け入れるかを含む） | 採る。ただし D3 の opt-in から始め、比較スクリプトで山の減りを確かめてから既定を見直す |
| D2 | `sys.rs` の overlay 作成関数の `unsafe` の個別承認 | 上の文面の範囲で承認を求める |
| D3 | 既定の有効・無効 | 既定は無効（opt-in）。使えない環境は明示エラー |
| D4 | #4655 の再検討の条件にメモリを足すか | 足す |

## 実装の単位

1. `sys.rs` の overlay 作成関数と定数の照合（D2 の承認後）
2. rootless の `image rm`・`image prune` の user namespace での削除（#2315・#2243。本方式の前提）
3. 下位層の作成・sync と完了の印・公開・参照・回収（イメージストア側。oci）
4. start での組み立て・固定 fd の差し替えと事後検証・fd を残さないこと（core）。サブマウント・ハードリンクの検査の分割
5. bind の元の拒否対象への層の追加と、自分で載せた overlay の逆方向の照合（core）
6. delete での上位層・workdir の削除（core。rootless の決定 C の経路）
7. opt-in の配線（cli）と、比較スクリプトの切り替え・再計測（scripts）。切り替えは上の「計測の前提」。
   再計測は `bench-fio-docker.yml` を入力 `npm-rootfs=both` で dispatch する
8. 実機前提の試験（rootless の user namespace での overlay・copy-up が下位層を変えないこと・restart でのハードリンク）。
   start までは `production_launcher` のシナリオ OV（`create_with_image` の overlay を本番の launcher で rootless に start し、
   記録の root が `/proc/<pid>/root` と一致してホストの rootfs ディレクトリと違うこと・`/` が overlay・書き込みが上位層に入り下位層が変わらないこと）。
   exec の通しは `exec_subordinate_e2e` のシナリオ OV（範囲写像の rootless で start し、`run_command_with_pidfd` の exec が
   記録の overlay の root と同じ `/` を見て下位層のファイルを読むこと）。単位 6 の delete は結合試験（`crates/core/tests/oci_create_rootfs_overlay.rs`）で照合済み。
   実 start の後の本番の delete は、`production_launcher` のシナリオ OV が、コンテナの終了の後に rootfs・upper・work（カーネルの `work/work` を含む）を消して下位層を残すことを照合する。
   restart は `supervisor_bin_real` のシナリオ P（`--restart on-failure:1` の supervisor の bin が本番の launcher で再 launch し、2 回の起動の
   書き込みが同じ上位層に残ること。下位層のハードリンクの片方の copy-up と whiteout をまたぐ）
