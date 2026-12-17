# rootless での CDI deviceNodes のホストのノードの bind による供給方式（設計・判断シート）

rootless（非特権 user namespace）で、検証済みの CDI `deviceNodes` をコンテナの `/dev` へ供給する方式を整理する。core の rootless の基本デバイス 6 種の供給（`open_tree(2)` + `move_mount(2)`、#1659・#1660）を CDI のノードへ広げられるか、広げるなら何を条件にするかを判断材料にまとめる。

> **位置づけ**: 状態は **オーナー承認済み**（2026-12-17、[#3000 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/3000#issuecomment-7792746214)）。判断シート Q1〜Q7 はすべて推奨どおり決定した（元の検討は [#2986](https://github.com/Fandhe-AI/fandhe-container/issues/2986)）。実装は分割案の issue で進め、実装が入るまで `crates/gpu` の `create_device_nodes` は rootless の `mknod` の `EPERM` を `PermissionDenied` で返す現状を保つ（fail-closed）。spec 側で rootless の CDI 供給を GPU-2 の範囲に入れるかは spec リポの課題で、本承認では決めていない。

- 対象ビヘイビア: GPU-2・GPU-4・CORE-6・SEC-5・SEC-1・SEC-4。関連: GPU-3・OCI-4・PLUG-1・PLUG-11・REPAIR-3・REPAIR-4
- タスク: TASK-127 追補・TASK-129。関連 issue: #1659・#1660・#1676・#2979（TASK-127.1 の `deviceNodes` の mknod）・#563（TASK-129.4）・#553（TASK-128）・#2774・#2241
- 関連文書: [cri-devices-cdi.md](cri-devices-cdi.md)・[dev-default-mounts.md](dev-default-mounts.md)（3.6・4 章）・[cgroups.md](cgroups.md)（デバイス cgroup）
- 確認日: 2026-10-27（`origin/main` のソースで確認）

## 一次情報

### コード（本リポ）

| 項目 | 場所と識別子 |
| ---- | ------------ |
| gpu の mknod | `crates/gpu/src/cdi_apply/device_nodes.rs` の `create_device_nodes`。`EPERM` は `PermissionDenied` のまま返す。rootless の振り分けは `crates/gpu/src/cdi_apply/supply.rs` の `device_node_supply`（#5549。起動オプションへは supervisor の `CdiStartPlan::apply_to_launch_options` が載せる。名前の入力は CRI の `cdi_devices`・#2774） |
| core の固定 6 種 | `crates/core/src/sys.rs` の `HostDeviceNode`（列挙子 6 つの固定表）・`verify_device_node_fd`（`rdev == makedev(固定表の値)` のみ照合）・`VerifiedDeviceNodeFd`・`open_tree_clone` |
| core の供給方式の選択 | `crates/core/src/exec/devices.rs` の `DeviceSupply::BindFromHost`（`DevptsGidSource::Rootless` の申告で決まる）・`bind_host_devices`・`bind_one`・`roll_back_dev` |
| gpu から core への受け渡し | gpu の `device_node_supply` が同じ申告で `DeviceNodeSupply::BindFromHost`（core の `CdiDeviceNodeSpec` の列）を返し、呼び出し側がそれを core の `create_default_devices_with_cdi` と同じ規則の検証（`LaunchOptions::with_cdi_device_nodes`）へ渡す（#5549・#2774） |
| `mounts[]` の bind の種別拒否 | `crates/core/src/exec/bind_mounts.rs` の `pin_source` → `sys::verify_bind_source_fd` → `BindSourceError::NotDirOrRegular` → `ViolationReason::BindSourceUnsupportedType`（試験 `sec1_source_unsupported_type_is_rejected`） |
| `mounts[]` の bind の `nodev` | `crates/core/src/oci_runtime/bind_mounts.rs` の `parse_options`（`nosuid`・`nodev` は常に付与され外せない。#1910） |
| 違反記録 | `crates/core/src/exec/violation.rs` の `ViolationReason::HostDeviceNodeUnexpected`（`host_device_node_unexpected`）。CDI 用は `CdiDeviceNodeUnexpected`（`cdi_device_node_unexpected`。#5547） |
| CDI の検証型と照合 | `crates/core/src/sys/cdi_device_node.rs` の `CdiDeviceNodeRequest`・`open_verified_cdi_host_node`・`VerifiedCdiDeviceNodeFd`・`open_tree_clone_cdi`（#5547） |
| CDI の bind の入口 | `crates/core/src/exec/devices.rs` の `create_default_devices_with_cdi`・`cdi_requests`・`bind_cdi_node`（#5548。下位ディレクトリは `ensure_cdi_dirs` が作り、後始末で消す。本番の起動では init が pivot の前に `LaunchOptions` の要求で呼ぶ。#2774） |
| gpu の依存 | `crates/gpu/Cargo.toml` の外部 crate は serde と serde-saphyr のみ。gpu は Linux だけで core に一方向に依存する（#5537。cgroup の規則の写しと `device_node_supply` が core の型を使う）。core は gpu に依存しない。`open_tree` / `move_mount` のラッパーは core の `sys` にだけある |

### カーネル（Linux v6.12 の原文で確認。#5547）

`v6.12` のタグの原文で確かめた（2026-12-17）。

- `fs/namei.c` の `may_open_dev`: マウントの `MNT_NODEV` か superblock の `SB_I_NODEV` があると、`may_open` が文字・ブロックデバイスの open を `EACCES` で拒む
- `fs/super.c` の `alloc_super`: `s_user_ns` が init user namespace でない superblock には `SB_I_NODEV` が付く（user namespace の中で作ったマウントのノードは開けない）
- `fs/namei.c` の `vfs_mknod`: 文字・ブロックデバイス（whiteout を除く）の作成は `capable(CAP_MKNOD)`（init user namespace の権限）を要し、無ければ `EPERM`
- `fs/namespace.c` の `open_tree`: `OPEN_TREE_CLONE` は `may_mount()`（呼び出し元の mount namespace を所有する user namespace の `CAP_SYS_ADMIN`）を要し、無ければ `EPERM`。`AT_RECURSIVE` は `OPEN_TREE_CLONE` が無いと `EINVAL`
- `fs/namespace.c` の `__do_loopback`: 複製元のマウントが unbindable でないこと（`IS_MNT_UNBINDABLE`）、呼び出し元の mount namespace に属すること（`check_mnt`）と、非再帰の複製では複製する dentry の配下に `MNT_LOCKED` の子マウントが無いこと（`has_locked_children`）を要し、満たさなければ `EINVAL`。複製（`clone_mnt`）は元の `mnt_flags`（`MNT_LOCK_*` を含む）を引き継ぎ、ルートの `MNT_LOCKED` だけを外す
- `fs/namespace.c` の `do_move_mount`: 接続先が呼び出し元の mount namespace に属すること、未接続の複製は匿名の namespace のルートであること、元と接続先のディレクトリかどうかが一致すること（ファイルにはファイルを載せる）を要し、満たさなければ `EINVAL`。`move_mount` も `may_mount()` を要する
- mount ID: `fs/proc/fd.c` の fdinfo の `mnt_id` は `real_mount(file->f_path.mnt)->mnt_id`（fd が開かれたときのマウント）。`mnt_alloc_id` はマウントごとに ID を割り当て、`unshare(CLONE_NEWNS)` の複製でも新しい ID になり、外れた ID は再利用される。よって照合する 2 つの fd は同じ mount namespace の中（`unshare` の後）で開き、照合の間は両方を保持する
- 読み取り専用はデバイスの書き込み open を止めない: `sb_permission` が `EROFS` で拒むのは通常ファイル・ディレクトリ・symlink だけで、`fs/open.c` の `do_dentry_open` は `special_file` に書き込みの権利（`file_get_write_access`）を取らない

### spec

- GPU-2 の前提は rootful（sudo で namespace を作れる環境）。GPU-4 は rootless では device cgroup が使えずデバイス制限が実質機能しないことの明記を求める。PoC-14 は非特権環境の代替に `--standalone` 相当を挙げる
- rootless での CDI 供給を GPU-2 の範囲に入れるかは spec の確定範囲の外。spec リポ側で扱う確認事項として報告する（本書は先取りしない）

## 現状

- gpu は `mknodat` でノードを作り、rootless では `EPERM` を `PermissionDenied` で返して起動できない
- core の rootless は基本 6 種だけをホストのノードの bind で供給する。供給方式は `DevptsGidSource` の申告で決まり、`EPERM` を見て切り替えない
- rootless では device cgroup を適用しない（`DevicePolicyOutcome::NotApplied(Rootless)`）。残る層はホストのノードの bind・rootfs の `nodev`（#1676）・Landlock（[cgroups.md](cgroups.md)）

## #1660 の経路と `mounts[]` の bind の関係

### #1660 は広げるのではなく、第 2 の検証型を作る

`HostDeviceNode` は 6 列挙子の固定表で、`open_tree_clone` は `VerifiedDeviceNodeFd` しか受けない。doc も「CDI の deviceNodes は別責務で、ここへ列挙子を足して受け付けない」とする。したがって「#1660 を広げる」とは列挙子を足すことではなく、期待する `(種別, rdev)` を受ける別の検証型（`VerifiedCdiDeviceNodeFd`）を core の `sys` に作ることを意味する。

このとき fail-closed の根拠は「固定表に無い値は表現できない」から「gpu の `resolve_device_nodes` とホストの照合を通った値に由来する」へ移る。信頼境界が core の型から CDI spec の出所の検査へ動くことが、この設計の要点である。

### `mounts[]` の bind（`bind_mounts.rs`）は入口にならない

独立した 2 つの理由がある。

1. **種別の拒否**: 受ける種別はディレクトリと通常ファイルだけで、デバイスは `BindSourceUnsupportedType` で拒否される
2. **外せない `nodev`**: `mounts[]` の bind には常に `nosuid|nodev` が付く。`nodev` が付くとノードは開けない

種別の検査を外してもノードは使えない。入口は `devices.rs` 型（マウント属性を足さず、順序を固定した経路）にする必要がある。gpu の `cdi_apply/mounts.rs` は CDI の mount を `mounts[]` の経路へ渡す設計なので、同じ理由でデバイスノードには使えない。結論として、`mounts[]` も `HostDeviceNode` も広げず、`devices.rs` 型の新しい入口を作る。

## 方式の比較

| 案 | 内容 | 利点 | 欠点 | 分離への影響 | 評価 |
| -- | ---- | ---- | ---- | ------------ | ---- |
| A | 検証済み CDI の文字デバイスに限り、ホストのノードを fd 起点で bind する（#1660 と同じ手順を第 2 の検証型で） | rootless で GPU が使える。基本 6 種と同じ検証の型 | 信頼境界が CDI spec の出所に移る。device cgroup が無い | 利用者のホスト上の DAC 以上は与えない。要求外のノードは置かない | **推奨** |
| B | rootless では CDI の `deviceNodes` を恒久的に拒否する | 実装なし。GPU-2 の rootful 前提と整合 | rootless で GPU を使えない | 緩めない | A が承認されないときの既定 |
| C | ホストの `/dev/<vendor>` のディレクトリごと bind する | 実装が単純 | 配下がすべて入り、ノードごとの照合ができない。`mounts[]` 経路は `nodev` も付く | 広がりすぎる | 不採用 |
| D | PoC-14 の `--standalone` 相当（namespace 分離なし） | 実装が単純 | コンテナにならず、分離（CORE 系）を満たさない | 分離なし | 不採用 |
| E | `mknod` の `EPERM` を見て bind へ縮退する | 呼び出し側が単純 | [cri-devices-cdi.md](cri-devices-cdi.md) と #1660 の「申告で決める」原則に反する | 失敗が黙って別経路に変わる | 不採用 |

## 許すノードの条件（方式 A）

- **供給方式は申告で決める**: `DevptsGidSource::Rootless` → `BindFromHost`。`EPERM` の後で切り替えない
- **対象**: `resolve_device_nodes` を通った `ResolvedDeviceNode` に由来する値だけ。CDI spec のディレクトリは root 所有で他者が書けないこと（PLUG-11 と同型。[cri-devices-cdi.md](cri-devices-cdi.md)）を前提とする。spec の読み込み経路は TASK-127 の別の子の担当
- **種別**: 文字デバイス（`c` / `u`）に限る。ブロック（`b`）は生のディスクへ届きうる。FIFO（`p`）は検証の前提（バインド元が文字デバイス 1 個）が成り立たない。どちらも rootless では拒否のまま。nvidia の CDI spec はすべて文字デバイスで実用上困らない
- **`fileMode`・`uid`・`gid`**: rootless では適用しない（ホストの inode の chmod・chown はしない。`devices.rs` のモード補正をしない方針と同じ）。ホストの値と食い違った指定の扱いは判断シート Q3
- **`permissions`（`rwm`）**: device cgroup が無いと効かない。読み取り専用の bind でも書き込みの open は止まらない（v6.12 の原文で確認。上の「カーネル」）。`rw` を含まない指定の扱いは判断シート Q4

## 宛先と元の検証

### 宛先

- コンテナ内の path は `/dev/` 配下だけ（gpu の `parse_dev_path` が既にそうしている）
- core が載せた `/dev` の tmpfs のルート fd 起点で、途中のディレクトリを `O_NOFOLLOW` で辿るか作る
- 末端はモード 0 の空ファイルを `O_CREAT|O_EXCL|O_NOFOLLOW` で作る。`EEXIST` は拒否し、基本 6 種との衝突も拒否する。作成時の fd と同じ inode であることを照合する
- 後の段のマウントが `/dev/<先頭の要素>` と重なる要求は拒否する。重なると後の段がノードか中間ディレクトリを覆い、黙ってノードが見えなくなる。
  `mounts[]` の bind の許可リスト（`/dev/termination-log`・`/dev/shm`）と devpts・`/dev/mqueue`・`/dev/console` は予約名
  （`exec::devices` の `RESERVED_DEV_NAMES`）で、tmpfs・注入ディレクトリは `LaunchOptions::with_cdi_device_nodes` で拒否する

### 元

- hostPath は `/dev/` 配下に限る
- `pivot_root` の前に開いたホストの `/dev` の fd 起点で、1 要素ずつ `O_PATH|O_NOFOLLOW` で辿る（`pin_source` と同じ型）。途中の symlink も拒否する。gpu の `RealHost::lstat` は `symlink_metadata(path)` で最終要素は辿らないが途中は辿る点が異なる
- 同じ fd の `fstat` で `S_IFCHR` を確かめ、`rdev == makedev(resolved.major, resolved.minor)` を照合してから `open_tree_clone` する。照合の後にパスを開き直さない（TOCTOU なし）
- `AT_RECURSIVE`・`nosuid`・`noexec`・`nodev`・`mount_setattr` は付けない（#1659 と同じ。ルートが文字デバイス 1 個のため）

### 呼び出し順

- `unshare(CLONE_NEWNS)` の後・`pivot_root` の前（`__do_loopback` の `check_mnt`）
- 同じスレッドで seccomp の適用前（`DeniedSyscall::OpenTree`・`MoveMount`）
- 載せた後に開き直し、種別・`rdev`・自分のマウントであることを再確認する
- 失敗時は `roll_back_dev` と同じ順に後始末する（逆順に `MNT_DETACH` → 同じ inode のときだけ空ファイルを消す → この呼び出しが作った空ディレクトリを消す）

## 置き場所（gpu か core か）

- 候補 (i): core の `sys` と `exec::devices` に、gpu が作れる「検証済みのノードの要求」（core 所有の型）を受ける安全な入口を置く
- 候補 (ii): gpu の `sys` に `open_tree`・`move_mount` を重複して実装する
- 推奨は「`unsafe` を重複させない」ことまで。最終判断は「CDI の適用を core の起動経路へ配線する設計」（#2774）に従う（Q7 の決定）
- 依存の向きは gpu → core（Linux のみ。#562 で追加）のまま、core → gpu は張らない。PLUG-1・REPAIR-1 の観点で、境界をまたぐ型は下位 crate か core 所有にする

## 分離の論拠（GPU-4・SEC-5・SEC-1）

- rootless ではノードへの到達が、ホストの devtmpfs の inode の DAC（利用者の uid と補助グループ）だけで決まる。利用者がコンテナの外で開けるもの以上は与えない
- 危険は、コンテナ内の（信頼できないイメージの）プロセスが要求外のデバイスに届くこと。次で閉じる
  - spec で要求されたノードだけを置く
  - イメージ同梱のノードは `/dev` の tmpfs で隠れ、rootfs の `nodev`（#1676）で開けない
  - 新しい `mknod` は Landlock（`MAKE_CHAR`・`MAKE_BLOCK` を許さない）と init user namespace の `CAP_MKNOD` の要件で止まる
- ioctl の制限は GPU-3（TASK-128・#553）の担当。rootless で device cgroup が効かない制約の文書化は #563（TASK-129.4）を参照し、本書で重複して書かない

## seccomp（GPU-3・CORE-5）

- CDI のノードを供給する起動でも、seccomp は core の拒否一覧（`crates/core/src/seccomp.rs` の `DeniedSyscall`）のままにする。
  一覧は `openat`・`ioctl` を含まず、ノードの open と ioctl を塞がない（試験 `gpu3_device_node_syscalls_not_denied`）
- gpu の moby 既定プロファイル（`crates/gpu/src/landlock_seccomp/moby_default.rs`。許可リスト方式）は core の起動経路で使わない。
  拒否一覧と許可リストの合成は別の設計で、ここでは採らない
- ioctl の可否は Landlock の `IOCTL_DEV` が担う。`/dev` の tmpfs は `nodev` を付けないため `/dev` の規則が `IOCTL_DEV` を持ち、
  `/dev` の下に bind したノードにも及ぶ（`crates/core/src/landlock/rules.rs` の `implicit_rights`）
- ノードごとの Landlock の規則（`RuleOrigin` の種類の追加）は作らない。Landlock は祖先の権利を子で狭められず、`/dev` の規則が
  既に `READ`・`WRITE`・`IOCTL_DEV` を持つため権利は変わらず、効くのはマウントの識別子の照合だけになる。作るには exec の再適用の
  ために `state.json` の `launch_isolation` の `RecordedTarget` の形式を変え、ファイルへの規則の shadowed 判定
  （`WriteRestrictionShadowed`）を作り替える必要がある。識別子の照合が要る場面が出てから扱う（識別子の記録は `MountedBy::CdiDeviceNode`・
  `CdiDeviceDir` で既に残している）

## 監査と観測（SEC-4・REPAIR-4）

- 照合に失敗したら bind せずに拒否し、違反記録を残す。理由は CDI 専用のものを新設する（Q6 の決定。既存の `host_device_node_unexpected` は再利用しない）
- 記録するパスは、spec 由来の値をそのまま載せず、長さ上限と字句検証を通した値に限る（Q6 の決定。gpu のエラー文言が固定でパスを含めない方針、OWASP A09 と揃える）
- 成功の結果は core の `DeviceNodeStatus::BoundFromHost` に相当する状態と観測値で報告する

## 残余（REPAIR-3）

- 0660 の `root:render` 系のノード（AMD・Intel）は利用者の補助グループに依存する。コンテナ内で補助グループを設定し直すと開けなくなる見込み（実機で未確認）
- CDI hooks の rootless での所有者検査（`cdi_apply/hooks.rs`）は本書の範囲外
- 実機確認（非特権 user namespace・Linux 5.2 以降・実 GPU）は人間担当
- 新しいマウント API が無いカーネルは `Unimplemented`（#1660 と同じ）
- rootful の差は #2241 を参照
- spec 側の確認事項: rootless の CDI 供給を GPU-2 の範囲に入れるか

## 判断シート（オーナー承認事項）

番号で答えられる形にする。推奨を併記する。2026-12-17 にオーナーが全問を推奨どおり承認した（「決定」の列。記録は #3000 のコメント）。

| Q | 問い | 推奨 | 決定 |
| - | ---- | ---- | ---- |
| Q1 | 方式 A か B か | A（承認されなければ B のまま） | 推奨どおり |
| Q2 | 文字デバイスに限るか | 限る | 推奨どおり |
| Q3 | `fileMode`・`uid`・`gid` がホストの値と食い違うとき拒否か報告のみか | 拒否 | 推奨どおり |
| Q4 | `rw` を含まない `permissions` を rootless で拒否するか | 拒否 | 推奨どおり |
| Q5 | ホストのノードのマウントがホストの `/dev` と同じマウント（devtmpfs）であることを mount ID で照合するか | 照合する | 推奨どおり |
| Q6 | 違反の理由を再利用するか新設するか。記録するパスの扱い | 新設し、検証済みの値だけ記録 | 推奨どおり |
| Q7 | 置き場所は #2774 の配線の設計に委ねるか | 委ねる（`unsafe` の重複だけ避ける） | 推奨どおり |

### 実装 issue の分割案

| # | 内容 | 粒度 | 依存・ID |
| - | ---- | ---- | -------- |
| 1 | core の `sys` に検証型と照合（元の fd 起点の辿り・`S_IFCHR`・`rdev`）を足す | 2h | CORE-6・SEC-5 |
| 2 | `exec::devices` に CDI ノードの bind の入口を足す（dry-run の単体試験つき） | 2h | 1・#2774 の配線の設計 |
| 3 | gpu 側の rootless での振り分け（申告で `mknod` と bind を分ける） | 2h | 2・GPU-2 |
| 4 | 実機前提の結合試験（`--ignored`・人間担当） | 人間担当 | 3・GPU-4 |
