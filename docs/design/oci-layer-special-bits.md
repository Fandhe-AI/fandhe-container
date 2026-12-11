# レイヤー展開の setuid / setgid / sticky の扱い

OCI-1・OCI-2・SEC-5・SEC-1・REPAIR-3・REPAIR-4（#1810・#2251・#2437。前段は TASK-52.3・#409）。実装は `crates/oci/src/layer/extract.rs`。

## 背景

レイヤー展開物は実行ユーザーの所有になる。ホスト root が、ほかのユーザーも辿れる場所へ展開すると、tar 由来の
setuid 実行ファイルが root 所有で残り、ホスト上の権限昇格に使える。そのため既定では通常ファイルの
setuid / setgid / sticky を常に落とし、件数を `ExtractedLayer::files_with_stripped_special_bits` に返す
（`SpecialBitsPolicy::Strip`）。一方、展開した rootfs ではイメージ内の setuid 実行ファイル（`su`・`mount` 等）が効かない。

## 方針

`SpecialBitsPolicy::PreserveIfOwnerMapped { uid, gid }`（opt-in）を渡した呼び出しだけが、下表の条件を満たすビットを
tar の値のまま適用する。満たさないものは落とす（fail-closed）。既存の入口は `Strip` のままで挙動を変えない。
新しい入口は `extract_layers_with_policy` / `extract_image_layers_with_policy`（パスで開く旧入口 `extract_layer_blobs_with_*` は #2535 で廃止した）。

閉じ込めを `root` 自身ではなく 0700 の祖先ディレクトリで判定する入口 `extract_image_layers_confined_in`（fd 版）・
`extract_layers_confined`（パス版）を追加した（#4778 の B 案・#4804・SEC-5・SEC-1・OCI-2）。祖先は開いた fd（`ExtractRoot`）で渡し、
`root` 自身は 0755 でもよい（cri の `open_rootfs_for_search` が展開後に rootfs を 0755 にするため）。祖先を渡さない従来の入口は
挙動を変えない。祖先は `PreserveIfOwnerMapped` と `PreserveIfChowned` のときに使い（#4849 で `PreserveIfChowned` にも効かせた。
create の 0755 化との両立は下の「`PreserveIfChowned` と rootfs の 0755 化の両立」）、`Strip` では読まない。

`uid` / `gid` は user namespace の写像（core の `IdMapping` と同じ意味の `container_id host_id count` の 1 行）を
`IdRange` で渡す。`host_id` は展開するプロセス自身の user namespace から見える ID（そのプロセスの `fstat` が返す
uid / gid）で渡す。入れ子の user namespace の中で展開するときは、初期 user namespace のホスト ID ではなく展開プロセスの
名前空間での ID を渡す（取り違えると所有者の照合が別の ID と一致したり、常に食い違ったりする。#2251 P2-4）。

## 条件

ポリシー全体（展開の開始時に 1 回評価。結果は `SpecialBitsDecision`）

| 条件 | 満たさないとき | 根拠 |
| ---- | -------------- | ---- |
| ポリシーが `PreserveIfOwnerMapped` | `StripPolicy` | 既定は fail-closed |
| ホストが Linux | `UnsupportedHost` | macOS は非 root の通常ファイルへの sticky が `EFTYPE`、setgid の継承規則も異なる。Windows には mode が無い |
| `root` がディレクトリで `mode & 0o077 == 0`（祖先を渡さないとき） | `RootAccessibleByOthers` | 0700 ならほかのユーザーは `root` より下へ入れず、祖先の権限は判定に要らない |
| 祖先がディレクトリで `mode & 0o077 == 0`、所有 uid が `root` と同じ、`root` が祖先の配下（自身を含む）（祖先を渡すとき。上の `root` の条件の代わり） | `ConfinementAncestorRejected` | 祖先が 0700 で同じ uid だけが辿れるなら、`root` が 0755 でもほかのユーザーは `root` に届かない。個別の原因は区別しない（#4804） |
| （展開中）`root`（祖先を渡すときは祖先）の所有者と 0700 が開始時のまま | `RootChangedDuringExtraction` | 展開の途中で変えられても、以後のビットを保持しない（#2437・#4804。下記「展開中の再確認」） |

ファイル単位（`write_file` で書いた後、`fchmod` の前に評価。所有者は書いたファイル自身の metadata から得る）

| ビット | 残す条件 |
| ------ | -------- |
| 共通 | `root` の所有 uid が、書いたファイルの所有 uid と一致する |
| setuid | ファイルの所有 uid が 0 でなく、`uid.map_to_host(tar の uid) == ファイルの所有 uid` |
| setgid | ファイルの所有 uid と gid がともに 0 でなく、`gid.map_to_host(tar の gid) == ファイルの gid` |
| sticky | 共通の条件のみ（Linux の通常ファイルの sticky は権限を与えない） |

- rootful（ファイルの所有 uid が 0）は setuid / setgid を常に落とす。gid が 0 でなくても落とし、sticky は共通の条件だけで決まる（#2251 P2-1）
- `ExtractLimits::max_entries` にはグローバル PAX ヘッダも数える（`ExtractedLayer::entries` には含めない。パス 1 で書き込み前に
  拒否する。#2251 P2-3）

- tar の uid / gid は PAX の `uid` / `gid` を優先する。解析できない・u32 に収まらない値は `None` とし、setuid / setgid を落とす
- 適用後に mode を読み戻し、求めたビットが残っていなければ（所属しない gid への setgid をカーネルが落とす等）、
  適用したことにせず落とした件数に入れる。保持した件数は `SpecialBitsOutcome::preserved_files`
- ビットごとの件数は `SpecialBitsOutcome::preserved_bits`（読み戻しで残ったビット）と `stripped_bits`（求めたが残らなかったビット）。
  setuid と setgid を求めて setgid だけが落ちたときは、setuid を `preserved_bits`、setgid だけを `stripped_bits` に数える。
  ファイル単位の件数（`preserved_files`・`files_with_stripped_special_bits`）は従来どおり、一部でも落ちれば後者に数える（#2251 P2-6）
- hardlink は inode を共有するため、mode は参照先のものになる
- ディレクトリの mode（setgid・sticky を含む）はポリシーに関係なくそのまま適用する

## 呼び出し側の契約

- `root` を排他的に所有し、展開から rootfs として使い終わるまで 0700 を保つ。展開中の権限の変更は、特殊ビットを保持する
  経路について展開中に検出して fail-closed にする（下記「展開中の再確認」・#2437）。展開の後は確かめ直さない。呼び出し側は
  展開中も展開の後も group / other に開かない（#2251 P2-2）
- 展開の後に呼び出し側が所有者を変えるときは、fchown → fchmod の順にし、所有者と mode を読み戻して確かめる。Linux は `chown` で
  setuid / setgid を落とすため、mode を先に適用するとビットが失われるか意図しない所有者の setuid が残る。展開内の `chown`
  （`ChownMapped`）は #2225 でこの順序を実装済み（#2251 P2-5）
- コンテナ内で setuid が実際に効くかは `process.noNewPrivileges` に依る。本変更はビットの保持までを扱う
- 祖先を渡す入口では、`root` ではなく祖先を排他的に所有し、`root` を rootfs として使い終わるまで祖先を 0700 に保つ（#4804）。
  祖先は `root` と同じ uid の所有でなければならない。祖先の条件は #2547（イメージストア root の権限基準）のどの案よりも厳しい側にある

## 所有者の適用（chown。#2225・SEC-5）

`ExtractOptions { ownership, special_bits }` を受ける入口 `extract_layers_with_options` /
`extract_image_layers_with_options`（当時はパス版の `extract_layer_blobs_with_options`。#2535 で廃止）を足した（既存の `*_with_policy` はこれへ委譲し、挙動は変えない）。
`OwnershipPolicy::ChownMapped { uid, gid }`（複数行の写像 `IdMap`。core の `IdMapSet::new` と同じ検証規則で、
`tests/idmap_core_parity.rs` が同じ入力の表で照合する）を渡すと、tar の uid / gid を写像してホストの ID へ `chown` する。
既定は `Keep`（`chown` しない）。

| 項目 | 決定 |
| ---- | ---- |
| 呼び出し側 | 初期 user namespace で `CAP_CHOWN` を持つプロセス（典型はホスト root）。ホストの非特権ユーザーは subuid 範囲へ `chown` できず、`EPERM` は `PermissionDenied`（fail-closed）。写像はコンテナ起動時の user namespace の写像と同じものを渡す。入手経路は 1 本だけで、cli の `image_ownership`（start の launcher と同じ supervisor `id_model::resolve_rootless_id_source` → core `SubordinateIdSource::resolve_id_maps` を呼ぶ。#2389。本番の呼び出し元は plugin-cri の対応表〔#2792〕で、現状は変換を要さない値だけを選ぶため未使用） |
| 非 Linux | 開始前に `Unimplemented`（黙って飛ばさない）。特殊ビットは従来どおり `UnsupportedHost`（Strip 相当） |
| 範囲外・不正な ID | 写像に無い ID は `PermissionDenied`、解析できない ID（PAX の不正値を含む）は `InvalidArgument`。パス 1 で書き込み前に拒否 |
| ホスト ID 0 | `IdMap::new` が `PermissionDenied` で拒否する（コンテナ root をホスト root に写さない。SEC-5） |
| 通常ファイル | 書き込み後に `fchown` → 所有者を読み戻して照合（不一致は `FailedPrecondition`）→ 特殊ビット判定 → `fchmod`。`chown` を先にするのは Linux が `chown` で setuid / setgid を落とすため |
| ディレクトリ | 全レイヤーの後に深い順で `lchown` し、直後に mode を適用する。子の作成を妨げないため |
| 暗黙のディレクトリ | tar に所有者が無いため、コンテナ内 0:0 を写した ID にする |
| symlink | `lchown`（追従しない）。mode は扱わない |
| hardlink | `chown` しない。inode を共有する参照先の所有者と特殊ビットを書き換えないため。所有者は参照先のエントリのもの |
| `root` | 最後にコンテナ内 0:0 を写した ID へ `chown`。mode は 0700 のまま（ホスト root 所有のままだとコンテナ root が `/` を辿れない） |
| PAX `uname` / `gname` | 使わない（読まない）。数値の uid / gid だけを正とする。名前はイメージの `/etc/passwd` に属し、ホストの NSS で引くと別のユーザーに写りうるため。NSS 解決の FFI も要る |
| xattr | 扱わない |

結果は `ExtractedLayer::ownership`（`OwnershipOutcome { decision, chowned_entries }`）。ディレクトリと `root` の件数は
最後のレイヤーに数える。

## rootful で特殊ビットを残す条件（`SpecialBitsPolicy::PreserveIfChowned`）

`ChownMapped` と組み合わせたときだけ有効（`Keep` との組み合わせは開始前に `InvalidArgument`）。`chown` と読み戻しの後の
所有者で判定する。ポリシー全体の条件は `PreserveIfOwnerMapped` と同じ（Linux・`root` が 0700。祖先を渡した入口では祖先が
ディレクトリ・0700・`root` と同じ所有 uid・`root` が祖先の配下。#4849）。祖先と `root` の所有 uid は展開プロセスの名前空間から見た値
（`fstat`）で、`chown_root` より前に比べる。

| ビット | 残す条件 |
| ------ | -------- |
| setuid | 読み戻した所有 uid が 0 でなく、`uid.map_to_host(tar の uid) == 所有 uid` |
| setgid | 読み戻した所有 gid が 0 でなく、`gid.map_to_host(tar の gid) == 所有 gid` |
| sticky | ポリシー全体の条件のみ |

- 「`root` の所有 uid と一致」の共通条件は使わない（`chown` 後の所有者は写像先のため）
- 根拠: `IdMap` はホスト ID 0 を含む写像を拒否するため、残る setuid / setgid はホスト上で非特権の subuid / subgid にしか
  効かない。`root` が 0700 なのでほかのホストユーザーは辿れない。コンテナ内で setuid が効くかは `process.noNewPrivileges` 次第
- 適用後に mode を読み戻し、残っていなければ落とした件数に入れる（既存の規則と同じ）
- TOCTOU は Linux の x86_64 / aarch64 ではディレクトリ fd 起点の解決と展開中の再確認で縮める（下記）。呼び出し側が `root` を
  排他的に所有する契約は引き続き前提

## ディレクトリ fd 起点の解決と展開中の再確認（#2437・OCI-1・OCI-2・SEC-5）

実装は `crates/oci/src/layer/anchored.rs`（`AnchoredRoot`）と `crates/oci/src/sys/at.rs`（`openat2` 等の自前宣言。新しい `unsafe` は
`sys` の中だけ。宣言は子 `libc_abi` で `libc` と機械照合する〔#2590〕。照合の対象外とその理由は
`docs/design/ffi-libc-check.md`「適用状況」）。

- 解決は 2 段にする。各コンポーネントの `lstat` による確認（別表記の検出 IO-5・型の衝突・symlink の chroot 意味論）は残し、
  変更操作（作成・削除・symlink・hardlink・`chown`・mode の適用・whiteout の削除）だけを `root` の fd 起点にする。`root` は
  展開の開始時に 1 回だけ `O_NOFOLLOW | O_DIRECTORY` で開き、以後パスで開き直さない
- 親ディレクトリは、解決済みの物理コンポーネント列（symlink も `..` も含まない）を `root` の fd からの相対パスとして
  `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV)` で開き直す。列に symlink が
  無いはずなので `RESOLVE_NO_SYMLINKS` は差し替えの検出器になる。確認の後に祖先が symlink にされると `ELOOP`、マウントを
  またぐと `EXDEV`、非ディレクトリにされると `ENOTDIR` で失敗し、`FailedPrecondition`（`an extraction path changed during
  extraction`）にする。`RESOLVE_IN_ROOT` は二重の保険。`EAGAIN`（解決中の rename・mount の競合）は 8 回まで再試行し、超えたら
  同じエラー
- 最終コンポーネントは親 fd に対する `*at(2)` で追従しない形にする: 作成は `O_CREAT | O_EXCL | O_NOFOLLOW`、`mkdirat`、
  `symlinkat`、`linkat`（flags 0 で参照元の symlink を追従しない。`AT_EMPTY_PATH` は非特権で使えない）、`unlinkat`、
  `fchownat(AT_SYMLINK_NOFOLLOW)`。hardlink は作成後に通常ファイルであることを確かめ、違えばリンクを消して拒否する
- 古いカーネル: `openat2` は Linux 5.6 以降。`ENOSYS`・`E2BIG`・`EINVAL`（`open_how` や `RESOLVE_*` を知らない）は展開の開始前に
  `Unimplemented`（`openat2 is not available on this kernel`）で拒否し、パス起点へ縮退しない。`Strip` ポリシーでも同じ（Landlock
  前提の 5.13 より古いカーネルは CORE の前提外）。seccomp による `EPERM` は `PermissionDenied`
- 他の OS・アーキテクチャ: macOS・Windows はパス起点のまま（特殊ビットの保持は Linux 限定で `UnsupportedHost` になるため、
  SEC-5 の TOCTOU は Linux 固有）。Linux の他アーキテクチャは定数を確かめていないので展開は `Unimplemented`
  （`remove_extracted_tree` はパス起点のまま。理由と残余は下記「未実装」。#2598）
- whiteout の削除（`remove_tree` / `remove_contents`）も fd 起点で、`getdents64` で列挙する。子は 1 コンポーネントずつ
  `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV` で開く。所有者の rwx が欠けるディレクトリは権限を戻して消す。
  所有者に `r` が無い（0000）ディレクトリは、同じ `dirfd` と名前から `O_PATH` で開き、`/proc/self/fd/<n>` 経由で権限を戻し
  （`fchmodat` は最終コンポーネントの symlink を追従するため使わない）、その fd の `.` を開き直す（名前を解決し直さない）。
  `/proc` が必要で、無ければ失敗する。所有者でなければ `PermissionDenied`（#2598）
- 公開の `remove_extracted_tree` も同じ削除（`remove_path_tree`）で fd 起点にした（#2598）。`path` の親だけは信頼済みの
  接頭辞としてパスで 1 回開き、`path` から下の差し替えは `FailedPrecondition`、`file_name` を持たない `/`・`..` 終わりは
  `InvalidArgument`。木の中に残ったマウントは `RESOLVE_NO_XDEV` で `FailedPrecondition` になり、中身を消さない
  （非特権では作れないため試験では確かめていない）

### 展開中の再確認（SEC-5）

- 特殊ビットを判定する直前と、ビットを付けた直後に、開いた `root` の fd の `fstat` で「ディレクトリで、`mode & 0o077 == 0`、
  所有 uid が開始時と同じ」を確かめる。費用は特殊ビット付きのファイル数に比例する
- 変わっていたら判定を一方向にラッチする（`SpecialBitsDecision::RootChangedDuringExtraction`）。そのファイルを含め以後は
  すべて落とし（付けた直後の検出では `fchmod` で外す）、落とした件数は `stripped_bits` に数える
- 保持済みのビットが 1 件でもある状態で前提が崩れた場合は、遡って外さず、全レイヤーの展開後（`chown_root` の前）に
  `FailedPrecondition`（`the extraction root changed while special mode bits were preserved`）で展開全体を拒否する。`Err` を
  受けた呼び出し側は `root` ごと破棄する（契約）。`chown_root` は `root` の所有者を正当に変えるため、その後は確認しない
- 祖先を渡したときは、上の「`root` の `fstat`」を祖先の `fstat`（ディレクトリ・0700・所有 uid が `root` と同じ）に置き換える。
  「`root` が祖先の配下」は全レイヤーの展開後に 1 回だけ、`root` の fd から `..` を `openat2` で辿って (dev, ino) を比べて確かめる
  （パス文字列・`/proc` の readlink を使わない。根に達する・深さ 2048 超は偽）。同じく `FailedPrecondition` の文言は変えない
- 残る窓: `fstat` と `fchmod` の間は、事後の確認で縮めるがゼロではない。0700 は `root` の inode の性質なので、`root` のパスを
  rename で動かされても fd 起点の書き込みと配下の保護は保たれる

## rootless の user namespace の中での展開（`OwnershipPolicy::ChownInUserNamespace`。#2382・OCI-2・SEC-5）

`ChownMapped` は展開プロセスが初期 user namespace で `CAP_CHOWN` を持つ前提（rootful）で、ホストの非特権ユーザーは
subuid 範囲へ `chown` できない。rootless では展開プロセス自身がコンテナと同じ写像の user namespace の中に入り、
tar のコンテナ内 ID をそのまま `chown` する（namespace の中では恒等写像）。渡す写像は `ChownMapped` と同じく cli の `image_ownership` で作り、start と食い違わせない（#2389）。

- 責務の分け: namespace へ入る処理（fork・`unshare`・`newuidmap`。core の `isolate` / `isolate_rootless_subordinate`）は
  core の責務で、oci は入らない。oci は「呼び出しプロセスがすでに入っている」契約を開始前に検証する。
- 契約: 単一スレッド・初期 user namespace の直下に作った namespace・ns 内で euid / fsuid / egid / fsgid が 0。
- `IdMap` の意味は `ChownMapped` と同じ（コンテナの写像。`container_id parent_id count`。ホスト ID 0 は `IdMap::new` が拒否）。
  tar の ID が写像に含まれるかの判定にだけ使い、宛先は tar の ID そのまま。暗黙のディレクトリと `root` は ns 内の 0:0。
  写像に無い ID は `PermissionDenied`、解析不能は `InvalidArgument`（そのレイヤーの書き込み前）。順序は `ChownMapped` と同じ。
- 開始前の検証（`root` に触れる前。失敗は `FailedPrecondition`）: `/proc/self/{uid,gid}_map` を上限つき（16 KiB・340 行）で
  厳格に解析し、(1) 初期 user namespace の恒等写像（`0 0 4294967295`）でない、(2) 渡された `IdMap` と行の集合として完全一致、
  (3) `/proc/self/status` の effective / fs の uid・gid が 0。`user_namespaces(7)` のとおり、読む側と対象が同じ namespace に
  いるとき写像の 2 列目は親の namespace の ID なので、ホストから見た `IdMap` と直接比べられる。写像はカーネルが 1 回しか
  書かせないため、検証から使用までの間に書き換えられない（TOCTOU なし）。新しい `unsafe` は無い。
- `chown` の `EINVAL`（ns の中で写像に無い ID）は `PermissionDenied` に写す（fail-closed）。
- 特殊ビット（`PreserveIfChowned` と組み合わせたとき）: 「所有 uid ≠ 0」の条件はこのモードには合わない（コンテナ root の所有は
  ns 内 uid 0）。代わりに、setuid は読み戻した所有 uid が tar の uid と一致し、その ID が写像に含まれること、setgid は gid で
  同様、sticky はポリシー全体の条件（Linux・`root` が 0700）だけで決める。根拠は上の rootful と同じで、残る setuid / setgid は
  ホストでは起動ユーザー自身か subuid にしか効かず、`root` が 0700 なので他のホストユーザーは辿れない。
- 残余・制約: 入れ子の user namespace では「親の ID ≠ 0」が「ホスト ID ≠ 0」を意味しない（契約で初期 namespace の直下に限る）。
  展開した木はホストから見ると subuid の所有になり、ホスト側の後始末（`CreatedRootfs::remove`・delete）は `EPERM` で失敗しうる。
  削除も namespace の中で行う必要がある（`remove_extracted_tree`）。plugin-cri では再 exec helper の削除モードで消す
  （#4800。cri の注入点 `SubordinateTreeRemover`・plugin-cri の `UsernsTreeRemover`。展開設定が `ChownInUserNamespace` のときだけ
  通る。H6〔#4801〕で範囲写像の行が `ChownInUserNamespace` になり有効）。端から端の後始末が動くとは言わない。

## 未実装（REPAIR-3）

- rootless の user namespace へ入って `ImageRootfsUnpacker::unpack` を呼ぶ core 側の配線（子プロセス方式。tokio の
  マルチスレッドの pull 経路ではプロセス内で入れない）と、subuid 所有の rootfs の削除経路（#2315・#482）。
  `PreserveIfOwnerMapped` の rootless 経路（`chown` しない 1 行の写像）は従来どおり
- macOS・Windows・Linux の他アーキテクチャでの、展開と公開の `remove_extracted_tree`・`ExtractRoot` の `child_names` /
  `unlink_child_file` のディレクトリ fd 起点の解決（#2598 で広げないと決め、#2657 で macOS 既定方式〔#1906〕の後も変えない
  と確かめた）。パス起点のままで、確認から使用までの TOCTOU と、木の中に残ったマウントの中身の削除を防げない。理由:
  - 特殊ビットの保持は Linux 限定で、SEC-5 の TOCTOU は Linux 固有
  - macOS ホストはこれらに届かない。cli の `image` は `non_linux_failure` が先に止め、保持役の経路の `create` は `--image` を
    `UNIMPLEMENTED` にする。plugin-cri（`SpecBundleProvider`・pull の利用者）は状態ルートの既定の解決が macOS で
    `FailedPrecondition` になり起動しない（[macos-state-root.md](./macos-state-root.md)）
  - ゲストへ見せるホストの木は読み取り専用の共有ルートだけで、ホストがそこへ置く・消すのは cli の `keeper_bundle`（oci の展開・
    削除を使わない。[macos-shared-vm.md](./macos-shared-vm.md)）
  - Windows の本番経路も `non_linux_failure` と plugin-cri の非 unix の `Unimplemented` で届かない（下記「Windows ホストでの
    非 unix 分岐」）。ハンドル起点の操作の要否と方式はオーナー判断
  - Linux の他アーキテクチャは展開が `Unimplemented` で展開物が無く、削除も空の木を消すだけ
  - macOS の `openat` 系は新しい FFI 宣言・libc 照合が要る
  - 優先度が上がる条件: macOS のホストがイメージを展開して共有へ置く経路（ゲスト内の pull を採らない場合）、または
    書き込める rootfs の層を共有に置く変更
- 本番の呼び出し元の配線（#2534・#2792）: plugin-cri の `extract_identity` が start と同じ権限モデルの解決から
  `ExtractOptions` を選び、pull と create へ 1 回の解決結果を渡す（失敗は縮退せず fail-closed）。対応表は
  `Keep` + `Strip`（`RootlessSingleId` だけ #4805 で `Keep` + `PreserveIfOwnerMapped`（コンテナの 0 → 展開プロセスの euid / egid）、
  `RootlessSubordinateIds` は #4801・#4849 で `ChownInUserNamespace` + `PreserveIfChowned`。create は bundle を祖先として helper へ fd で渡す）:
  ホスト root は本番の start が無く（#2241 D1:A。`ChownMapped` の本番の消費者が無い）、
  SubordinateIds の `ChownInUserNamespace` は tokio のマルチスレッドから user namespace に入れず未配線。
  閉じ込めの祖先（#4805）: create は `<bundles>/<id>`（`SpecBundleProvider` が `create_child_private_dir` で毎回新規に 0700 で作り
  fd で保持する `BundleDir`）を渡し、直下の `rootfs/` は展開後に 0755 になっても閉じ込めが成り立つ。bundle ディレクトリの mode を
  変える経路は無く、oci が展開の開始・各判定・終了時に `fstat` で再確認する。pull は祖先を渡さず、毎回新規の 0700 の根
  （`staging/<id>/unpack/entry/rootfs`。公開後も 0700）自身で判定する（`unpack/` は公開の `renameat` 後に祖先でなくなる。
  キャッシュ root・`rootfs/sha256` の権限基準 #2547 にも依存しない）。切り替え前に SingleId で pull した既存エントリは記録が
  `special-bits=strip` のため `FAILED_PRECONDITION`（`image rootfs cache entry was unpacked with different settings`）で
  拒否される。該当の `<cache>/rootfs/sha256/<hex>` を手動で消して pull し直す（自動移行は未実装）。
  再 exec する helper の入口（隠し引数・親側の起動部品・参加・結果の返却）は #4795 で実装済み
  （[userns-extract-helper.md](./userns-extract-helper.md)。削除 H3 は #4800、helper の展開モードは #4847、cri の展開の注入点と呼び出しは #4848 で実装済み。対応表の切り替え H6 は #4801、特殊ビットの保持は #4849 で実装済み〔`ChownInUserNamespace` + `PreserveIfChowned`。範囲写像の行〕・CI H7 は未）。
  残り（後続 issue・要起票）: `ChownInUserNamespace` の展開本体・記録の符号化・
  `image_ownership` の置き場所。
  pull と create は `ImageExtractConfig` の 1 か所から同じ値を配る（食い違うと記録の照合で `FAILED_PRECONDITION`）。配線するときの確認事項: `ChownMapped` で展開した rootfs に、
  0700 の bundle 配下から写像先の uid で到達できること（core の launcher 側。SEC-5・CRI-2）の試験を同時に足す
- `IdMap` と core の `IdMapSet` を下位 crate へ共通化するかどうか（crate 境界の判断）

## Windows ホストでの非 unix 分岐（#4407・OCI-1・OCI-7・SEC-1・REPAIR-1）

- 本番経路では到達しない: CLI の `image` / `create` は `non_linux_failure` で先に拒否し、plugin-cri の `serve` は非 unix で `Unimplemented`、`VerifiedLayerBlob` の構築（`open` / `from_file`）も非 unix では常に `Unimplemented` のため、`VerifiedLayerBlob` を受ける `extract_image_layers*` は Windows で呼べない。
- 削らない分岐: 生の reader を受ける公開の入口（`extract_tar*` / `extract_layers*`）と `remove_extracted_tree` は ImageStore を通らず Windows でもパス起点で動き、crate の試験（`layer_extract`・`layer_overlay`・`layer_whiteout`・`extract.rs` の単体試験）が main の Windows で回す。そのため `extract.rs`・`whiteout.rs` の非 unix 分岐は残す。特に `bytes_to_os` の `\`・`:` の拒否と、予約デバイス名・末尾の `.` / 空白の拒否はパス脱出の防御（OCI-1）で、消さない。
- 拒否の message の使い分け: `layer.rs` の非 unix の `Unimplemented` は固定文言 `verified blob access is not supported on non-unix hosts`（定数 `NON_UNIX_VERIFIED_BLOB_UNSUPPORTED_MESSAGE`）に揃えた。ImageStore 側の stub（`pull.rs`）は `ImageStore::open` の恒久拒否と同じ `windows_host_rejected()`（`FailedPrecondition`）を返す。

## 試験との対応

cri 側（#4805）: `crates/cri/tests/bundle_image_rootfs.rs` の `sec5_4805_single_id_setuid_bits_survive_in_bundle_rootfs`・
`sec5_4805_rootfs_root_stays_searchable_with_preserve`、実機前提（root）の `sec5_4805_other_uid_cannot_reach_below_bundle_ancestor_real`。
plugin-cri の対応表は `extract_identity.rs` の `sec5_oci1_2792_extract_options_table`。

祖先での閉じ込め（#4804）: `extract.rs` の `anchored_tests`（`sec5_ancestor_0700_allows_bits_with_root_0755`・
`sec5_ancestor_equal_to_root_is_beneath`・`sec5_ancestor_0750_is_rejected`・`sec5_ancestor_owner_mismatch_is_rejected`・
`sec5_ancestor_not_above_root_is_rejected`・`sec5_ancestor_confines_matrix`・`sec5_ancestor_ignored_for_strip`・
`sec5_ancestor_mode_change_after_preserved_file_fails_closed`・`sec5_ancestor_mode_change_before_special_file_strips_remaining`）と、
`tests/layer_extract.rs` の `sec5_special_bits_confined_by_ancestor_via_public_api`（実 fstat・実 uid）。
`PreserveIfChowned` への拡張（#4849）: `chown_tests` の `sec5_4849_chowned_userns_ancestor_0700_preserves_with_root_0755`・
`sec5_4849_chowned_ancestor_0750_is_rejected`・`sec5_4849_chowned_ancestor_owner_mismatch_is_rejected`・
`sec5_4849_chowned_ancestor_not_above_root_is_rejected`・`sec5_4849_chowned_ancestor_mode_change_after_preserved_file_fails_closed`。
cri の祖先の受け渡しは `sec5_4849_*`（`bundle_image_rootfs.rs`・`image_pull.rs`。create は bundle、pull は `None`）、wire は
`sec5_4849_ancestor_flag_roundtrips_and_rejects_bad_bytes`、helper への fd の受け渡しは `userns_helper_process.rs` の
`sec5_4849_ancestor_fd_is_received_by_the_real_helper`、実機前提は `userns_helper_real` の対応表の行（setuid / setgid が保たれ、別 uid が
0700 の bundle の下へ届かないこと）。

`extract.rs` の単体試験。`sec5_special_bits_preserved_when_owner_mapped`（条件を満たす経路で tar の値どおり）、
`sec5_special_bits_stripped_when_root_is_accessible_by_others`・`sec5_special_bits_dropped_when_tar_owner_is_not_mapped`・
`sec5_special_bits_dropped_when_file_owner_is_host_root`・`sec5_special_bits_dropped_when_pax_uid_is_malformed`
（満たさない経路で落ち、件数が出る）、`oci1_directory_setgid_is_applied`（ディレクトリの setgid）、
`sec5_special_bits_to_keep_matrix`・`sec5_id_range_maps_with_checked_arithmetic`（純関数の条件の組み合わせ）、
Issue #2251 で追加: `sec5_setgid_dropped_when_file_owner_uid_is_host_root`・`oci2_global_pax_headers_count_toward_entry_limit`・
`oci2_global_pax_headers_accumulate_across_layers`・`sec5_readback_setgid_only_drop_does_not_count_setuid_as_stripped`・
`sec5_special_bit_counts_add_bits`。

fd 起点の解決と再確認（#2437）: `extract.rs` の `anchored_tests`（`oci1_parent_swapped_to_symlink_after_probe_is_rejected`・
`oci2_whiteout_parent_swapped_to_symlink_does_not_remove_outside`・`oci2_opaque_parent_swapped_to_symlink_does_not_remove_outside`・
`oci1_hardlink_target_parent_swapped_is_rejected`・`sec5_root_mode_change_before_special_file_strips_remaining`・
`sec5_root_owner_change_is_detected`・`sec5_root_mode_change_after_preserved_file_fails_closed`・
`oci1_extract_refuses_when_openat2_unavailable`・`oci1_eagain_is_retried_with_a_cap`）、`anchored.rs` の単体試験と `sys/at.rs` の
単体試験（dirent の解析・名前の検証・`RESOLVE_NO_SYMLINKS` の `ELOOP`）。既存の拒否試験（`oci1_path_traversal_is_rejected`・
`oci1_symlink_*`・`oci1_hardlink_*`・`oci2_*_does_not_follow_symlinks`・`io5_*`）は期待値を変えずに通る。

chown（#2225）: `extract.rs` の `chown_tests`（`chown` を記録する差し替え口で呼び出しの値・順序を照合。
`sec5_chown_maps_tar_owner_through_multi_line_map`・`sec5_chown_order_file_before_mode`・
`sec5_chown_dirs_deepest_first_before_mode`・`sec5_hardlink_is_not_chowned`・
`sec5_owner_outside_map_is_rejected_before_layer_writes`・`sec5_malformed_pax_owner_is_rejected_when_chowning`・
`sec5_chown_readback_mismatch_is_failed_precondition`・`sec5_chown_eperm_is_permission_denied`・
`sec5_preserve_if_chowned_*`・`sec5_special_bits_to_keep_chowned_matrix`・`sec5_keep_policy_does_not_chown`）、
非 Linux の `sec5_chown_is_unimplemented_off_linux`・`sec5_non_linux_preserve_policy_strips_everything`（main の 3 OS 実行で確認）、
`idmap.rs` の単体試験、`tests/idmap_core_parity.rs`（core との照合）、`tests/layer_extract.rs` の
`sec5_chown_via_public_api_with_real_syscalls`・`sec5_chown_outside_map_and_without_privilege_fail_closed`
（実 syscall。権限なしで通る）。実機前提（root）の `sec5_chown_subuid_range_as_root` は `#[ignore]`（docs/verification/real-machine-tests.md）。

rootless の user namespace の中での展開（#2382）: `extract.rs` の `chown_tests` の `oci2_userns_*`・
`oci2_check_user_namespace_cases`・`oci2_parse_status_ids`・`sec5_userns_preserve_if_chowned_end_to_end`・
`sec5_special_bits_to_keep_in_userns_matrix`（`/proc/self` の見え方の差し替え口で開始前の検証と宛先の値を照合）、
`idmap.rs` の `sec5_parse_proc_id_map`・`sec5_same_lines_as`、`tests/idmap_core_parity.rs` の
`oci2_parse_proc_id_map_matches_core`。実機前提の `tests/userns_extract.rs`（`harness = false`。`unshare --user --map-root-user`
で子を namespace へ入れ、ホストから見た所有者・setuid を照合。`newuidmap` の範囲写像のケース〔#2642〕を含む。`-- --ignored`。docs/verification/real-machine-tests.md）。

PullImage の読み取り（#2534）: cri の `image_pull.rs` の `oci1_sec_config_rewritten_in_place_after_trust_check_is_rejected`
（config は読んだ本文そのもののハッシュで照合する）、oci の `image_management/rootfs_record.rs` の
`oci1_unpack_record_worst_case_fits_within_the_limit`・`oci1_write_unpack_record_rejects_oversized_record_before_creating_it`、
cri の `tests/image_pull.rs` の
`oci1_repair5_pull_rejects_fifo_unpack_record_without_hanging`・`oci1_pull_rejects_oversized_unpack_record_and_keeps_rootfs`・
`oci1_repair5_pull_deadline_exceeded_during_extraction_is_not_published`。blob の信頼判定は oci の `check_blob_trust` に
一本化し、`layer.rs` の `oci1_sec_blob_trust_*` で照合する。公開入口 `check_blob_trust(facts, owner: u32)` は所有者の
照合が必須で、省略口を持たない（#2796・SEC-5）。所有者に `None` を受ける `check_blob_trust_with_owner` は `pub(crate)` で、
oci 内部の非 unix 経路（`dir_owner` が `None` を返す場合）専用である。他 uid 所有の staged blob を `verify_staged_blob`
が chmod せずに拒否し、検証済みに登録しないことは、実ファイルで `crates/oci/tests/staged_blob_owner.rs`
（範囲写像の subuid 所有・`-- --ignored`・#2907・OCI-7・SEC-1）が照合する。

pull 時と start 時の subuid / subgid のずれ（#2539・#2528 の事後監査 P3・SEC-5・CORE-6）: 展開結果は pull 時の所有者写像に
依存する（rootfs の所有者は pull 時の `ExtractOptions` で決まる）。pull の後に subuid / subgid の割り当てが変わると、start 時の
写像と展開済み rootfs の所有者が食い違う。検出は、公開済みエントリの展開設定の記録（`unpack-record` の設定行。
`encode_extract_options` が id map の行を含む）を正とする。pull と create は `ImageExtractConfig` の 1 か所から同じ値を受け、
食い違えば照合点 `match_recorded_settings`（pull の `check_unpack_record` と create の `read_layers` が共有）が
`FAILED_PRECONDITION` で拒否する（#4799。`ownership=` 行の完全一致・固定文言・旧い `keep` の記録も拒否。試験は
`sec5_match_recorded_settings_distinguishes_id_mapping_mismatch`・`oci1_sec5_pull_rejects_*`・
`sec5_create_rejects_unpack_record_with_other_id_mapping`）。範囲写像の行は H6（#4801）で `ChownInUserNamespace` になり、#4849 で特殊ビットを `PreserveIfChowned` で保つ。
記録に写像が入って subuid のずれを検出する（両立の確認結果は「`PreserveIfChowned` と rootfs の 0755 化の両立」）。
設定の切り替え（#4849）で、切り替え前（`special-bits=strip`）に範囲写像で pull したキャッシュは、記録の設定行が食い違い
`FAILED_PRECONDITION`（`image rootfs cache entry was unpacked with different settings`）で拒否される。該当の
`<cache>/rootfs/sha256/<hex>` は subuid 所有の木のためホスト側では消せないことがあり、範囲写像の user namespace の中で消す
（自動移行は未実装。具体的な手順は環境の `unshare` / `newuidmap` の版に依るため、実機で確かめてから `docs/setup` に足す）。
切り替え前に範囲写像の環境で pull したキャッシュ（記録が `ownership=keep`）は `image rootfs cache entry was unpacked with a different id mapping` で
`FAILED_PRECONDITION` になる。ホスト所有の木なので `<cache>/rootfs/sha256/<hex>` を手動で消して pull し直す（自動移行は未実装）。
詳細は [pull-inventory-wiring.md](pull-inventory-wiring.md)。

## `PreserveIfChowned` と rootfs の 0755 化の両立（#4801 の着手前確認。SEC-5・OCI-1・OCI-2・REPAIR-3）

結論: create の経路では、`root` 自身の 0700 を前提にする限り両立しない。2026-11-16 のオーナー判断で C を採り、まず対応表
（`extract_options_for`）の `RootlessSubordinateIds` を `ChownInUserNamespace` + `Strip` に切り替えた（#4801）。続く #4849 で A
（閉じ込めの祖先を `PreserveIfChowned` にも効かせる）を実装し、`ChownInUserNamespace` + `PreserveIfChowned` に切り替えた。
以下の「両立しない」「oci は祖先を使わない」は #4801 時点の記録で、#4849 で解消済み。

| 経路 | `root` の mode | 契約（展開から rootfs として使い終わるまで 0700）との関係 |
| ---- | -------------- | -------------------------------------------------------- |
| pull（`staging/<id>/unpack/entry/rootfs`） | 毎回新規に 0700・公開後も 0700 | 両立する |
| create（`crates/cri/src/bundle/image_rootfs.rs`） | 0700 で作り、展開直後の `open_rootfs_for_search` が 0755 にする | 両立しない |

- oci は `PreserveIfChowned` では閉じ込めの祖先を使わず、`root` 自身の 0700 を展開中に確かめる。展開後の 0755 化は契約違反になる
- 0755 化は外せない。`ChownInUserNamespace` では `root` は ns 内 0:0 の所有で、コンテナ内の非 root（subuid）は 0700 の `/` を辿れない
- bundle ディレクトリ（0700・起動ユーザー所有）が実際には他ユーザーを遮る見込みはあるが、oci の判定にも契約にも入っていない

選択肢（オーナー判断待ち）:

- A: 閉じ込めの祖先を `PreserveIfChowned` にも効かせる（#4804 の拡張）。祖先と `root` の所有 uid は ns の中から見た値で、`chown_root` より前に比べる。展開中の再確認を祖先へ移し、契約の文言を改める。cri 側は祖先を既に常に渡している
- B: create でも `root` を 0700 に保つ。非 root のコンテナユーザーが動かなくなるため現実的でない
- C（#4801 で採用）: まず `ChownInUserNamespace` + `Strip` で所有者の写像だけ有効にし、特殊ビットの保持は A（#4849）に回す。A は #4849 で実装済み

範囲の欠け（着手前の記録。展開モード #4847・注入点 #4848 で解消済み）: helper の Extract モード（tag 3）は予約のまま `unimplemented` で、pull・create は今もプロセス内で oci の展開を呼ぶ。
`ChownInUserNamespace` は user namespace 外では `FailedPrecondition` になるため、対応表だけを切り替えると範囲写像の環境で pull と create が全て失敗する。
切り替えの前に、helper の展開モード（複数 blob の fd の受け渡し・options と制限値の受け渡し）・cri 側の注入点・plugin-cri の本番実装・
`image_pull.rs` の root 所有者の期待値の切り替えが要る。H6 を「展開の結線」と「対応表の切り替え」に分けることを提案する。
