# OCI 既定の /dev の残りと rootless の /dev 供給方式（設計ドラフト）

OCI 既定の `/dev` のうち、基本デバイスノード 6 種と default symlink 4 本の後に残る `/dev/pts`・`/dev/ptmx`・`/dev/shm`・`/dev/console` と、rootless（user namespace）での `/dev/*` の供給方式を整理し、確定した方式と、起票した実装 issue の一覧を示す。

> **位置づけ**: TASK-29 追補・#1609 の設計ドラフト。方式はオーナー判断（2026-10-10。#1609 のコメントに記録）で確定し、実装・調査 issue 9 件を Phase 3 の親 #54 の配下に起票した（5 章）。

- 対象ビヘイビア: CORE-1・CORE-2・OCI-4・SEC-1（関連: CORE-5・CORE-6・SEC-5・SUP-12）
- タスク: TASK-29 追補、TASK-27.6（#834）、MS-2
- 確認日: 2026-10-10
- 確定日: 2026-10-10（オーナー判断。#1609 のコメント）

## 1. 一次情報

| 文書 | 版 | 節 | 要点 |
| ---- | -- | -- | ---- |
| OCI runtime-spec `config-linux.md` | v1.3.0 | Default Filesystems | `/proc`・`/sys`・`/dev/pts`（devpts）・`/dev/shm`（tmpfs）を SHOULD で提供。`/dev/mqueue` は表に無い |
| 同上 | v1.3.0 | Default Devices | 6 種に加え、`terminal` 有効時は pty を `/dev/console` へ bind mount。`/dev/ptmx` は `/dev/pts/ptmx` の bind mount または symlink |
| runc `libcontainer/specconv/example.go` | v1.5.2 | 既定マウント | devpts: `nosuid,noexec,newinstance,ptmxmode=0666,mode=0620,gid=5`。shm: `nosuid,noexec,nodev,mode=1777,size=65536k`。`/dev` は tmpfs（`nosuid,strictatime,mode=755,size=65536k`）。`/dev/mqueue` は runc の生成 config にある |
| 同上（rootless 変換） | v1.5.2 | `ToRootless` | マウントオプションから `gid=` と `uid=` を取り除く |
| runc `libcontainer/rootfs_linux.go` | v1.5.2 | `createDevices`・`bindMountDeviceNode`・`setupPtmx` | user namespace では mknod 不可のためホストのノードを bind。bind 先は fd 起点で `O_CREAT\|O_NOFOLLOW` により作る。`/dev/ptmx` は `pts/ptmx` への相対 symlink（既存を unlink してから作る） |
| Linux `Documentation/filesystems/devpts.rst` | v6.12 | 全体 | devpts は mount ごとに独立し、`/dev/pts/ptmx`（0000）を作る。`/dev/ptmx` を symlink または bind にする場合は `ptmxmode=0666` が要る。`max=<count>` で instance ごとの上限を設けられる |

未確認（実装 issue の着手時に確かめる）: `user_namespaces(7)` / `mount_namespaces(7)` における userns 内での devpts・mqueue マウント条件、Docker の `/dev/shm` 既定 64 MiB と `--ipc=host` の扱い。本書では確認できていないため、確定扱いしない。

## 2. 現状（本リポ）

- `create_default_devices` は rootfs の `dev` に専用の nodev なし tmpfs（`sys::mount_dev_tmpfs_on`・#1652）を載せてから、基本 6 デバイスと default symlink 4 本をそのマウントのルート fd 起点で作る（#1653）。ノードはホストの rootfs に残らず、イメージ同梱の `dev` 配下は覆い隠される（覆い隠す効果は `dev` 配下に限る。3.1 の注記）。起動順序は `prepare_rootfs` → `create_default_devices`（`dev` に tmpfs → ノード → symlink → `pts` に devpts → `ptmx` の symlink。devpts と `ptmx` は #1656）→ `mount_tmpfs` → `pivot_root`。`/dev` の tmpfs の付け替え先は、検証を通った `dev` の fd を表す型（`exec::devices` の `DevMountTarget`）でしか渡せず、`sys::mount_dev_tmpfs_on` の呼び出しが 1 か所であることを単体テストがソースの走査で確かめる（#1664 の事後監査 P2）。`mount_tmpfs` は `/dev` 配下の宛先（`/dev/shm` 等）に（#4888 以降は、許可リストの `mounts[]` の bind の宛先も同じく。`mount_tmpfs` と bind の段は同じ `Option<&DeviceReport>` を受ける）、同じ rootfs に対する `create_default_devices` の結果（`DeviceReport`）を順序の証跡として要求し、rootfs の `dev` が今もその tmpfs のルートでなければ何も作らずに拒否する（#1669 の事後監査 P2）
- `/dev/shm` は `TmpfsMountSet::ensure_default_dev_shm` が、利用者の指定（`--shm-size`・`--tmpfs /dev/shm`）が無いとき既定 64 MiB（`DEFAULT_DEV_SHM_SIZE_BYTES`）の件を足す（#1654）。supervisor の `to_tmpfs_set` が `--ipc=host` 以外で呼ぶ。ホストの `/dev/shm` の bind は許可リストの宛先として受ける（#4888。bind があるときはこの暗黙の件を載せない。3.4）
- `sys` の新マウント API ラッパーは tmpfs（`mount_tmpfs_on`・`mount_dev_tmpfs_on`）と devpts（`mount_devpts_on`・#1655）があり、devpts は `create_default_devices` が呼ぶ（#1656）
- `process.terminal: true` は opt-in した launcher だけが受け（#4070）、pivot 後・ステージ列の前に init の pty の slave を `/dev/console` へ bind する（#4071。3.5）。opt-in しない launcher は拒否する。`mounts[]` は bind だけを検証して適用し（#1915。[bind-mounts](../api/bind-mounts.md)）、bind 以外の種類は拒否する。`mounts[]` の bind は `/dev` 配下の宛先を原則拒否し、`/dev/termination-log`（ファイル）と `/dev/shm`（ディレクトリ）の完全一致の 2 つだけ受ける（#4888。CLI・stack の手書き bundle も同じ判定を通る。[bind-mounts](../api/bind-mounts.md)）。`/proc` と基本 6 デバイスは `mounts[]` を使わず暗黙の固定集合
- Landlock のルールは `root` に加え、暗黙の `/dev`・`/dev/pts`・`/dev/shm` を実マウントの属性から導いた権利で足す（#1657）。定義は `dev_mounts` モジュールの1か所で、exec 側と共有する。`mounts[]` が同じマウント先を指す場合は統合せず拒否する（例外は `/dev/shm` の bind。#4888 で暗黙の規則を外して bind の規則に置き換える。3.4。start が許可表で受けた暗黙の供給済み項目はルールを作らず読み飛ばす。[#2347](https://github.com/Fandhe-AI/fandhe-container/issues/2347) の A-2・#4717・#4718。[oci-mounts-implicit-entries](oci-mounts-implicit-entries.md)）。`PSEUDO_FS` に devpts は入れない（pty への書き込みに `WRITE_FILE` が要り、書き込み制限に VFS の裏付けがあるため）。利用者指定の tmpfs（`--tmpfs`・`/dev/shm` の上書き）は反映しない。ruleset は fork 前に親で作るため、適用時に各パスが期待する fs（tmpfs / devpts）の独立したマウントのルートであることを確かめ、無ければ `landlock_implicit_mount_missing`、素のディレクトリ等なら `landlock_implicit_mount_mismatch`（どちらも `FailedPrecondition`）で拒否する。`/dev/shm` を載せない `--ipc=host` では `ImplicitDevMounts::WithoutShm`（supervisor の `ContainerOptions::implicit_dev_mounts`）を使う（#1672 の事後監査 P2）
- 読み取り専用の root（`root.readonly=true`）でも、`/dev` は書き込みと実行が可能な tmpfs で、Landlock でも `/dev` に `WRITE` を許す（`EXECUTE` は `/` のルールから継承され、`/dev` だけ外せない。VFS 側も `noexec` なし）。runc・Docker と同じだが、「読み取り専用の root で `mounts[]` が空なら書き込めるパスが無い」という #1657 以前の性質は成り立たない（#1672 の事後監査 P2）。`/dev/shm` も書き込みは可能（`noexec`・`nodev`）
- 起動時（`exec::spawn_container_with_stages` の fork 後の親）に `/proc/sys/dev/tty/legacy_tiocsti` を読み、`1` のときだけ `legacy_tiocsti_enabled` の警告を 1 行出す。観測だけで起動は止めない（`legacy_tiocsti` モジュール。#1658 の案 A＋C・案 B〔seccomp で ioctl を request 単位で拒否〕は不採用・#1739）。本番 launcher への配線は未実装
- rootless は `mknod` を使わず、ホストの `/dev/<名前>` を `open_tree(2)` + `move_mount(2)` で tmpfs 上の空ファイルへ fd 起点で bind する（#1660 で実装。供給方式は `DevptsGidSource` の申告で決め、`mknod` の `EPERM` では切り替えない。ホスト側ノードの不一致は `host_device_node_unexpected`〔SEC-5〕で拒否し、新マウント API が無いカーネルは縮退せず `Unimplemented`）。実機での確認は結合試験 `default_devices`（人間担当）

## 3. 方式の比較

### 3.1 `/dev` 自体を tmpfs にするか

| 案 | 利点 | 欠点 |
| -- | ---- | ---- |
| tmpfs にする（runc 方式） | ノードがホスト側 rootfs ディレクトリに残らない。イメージ同梱の偽ノードを覆い隠せる | 順序変更（`prepare_rootfs` → `/dev` に tmpfs → ノード → devpts・shm → `pivot_root`）。既存の `EEXIST` 検証の意味が変わる |
| 現状維持 | 変更が小さい | ホスト側にノードが残る |

tmpfs にする（runc 方式）に確定（4 章の判断 1）。実装は #1652・#1653。

イメージ同梱の偽ノードを覆い隠せるのは `dev` 配下に限る（#1667 の事後監査 P2）。rootfs の残りの部分（例: イメージが `/dev` 以外に同梱したブロックデバイスのノード）は、rootful では rootfs の自己 bind に `nodev` が無く、汎用のデバイス cgroup（`BPF_CGROUP_DEVICE`）も core に無いため、Landlock の `READ_FILE`・`WRITE_FILE` の範囲で開けてしまっていた。そこで rootfs の自己 bind に、rootful・rootless を問わず常に `nodev` を付けた（#1676。オーナー判断 2026-10-10。`mount_setattr(2)`〔Linux 5.12 以降。Landlock ABI 6 の前提の Linux 6.12 に含まれる〕で mount top 1 枚だけに足し、失敗は rootless の `EPERM` を含め縮退せず拒否する。`/dev` の tmpfs・devpts・基本デバイスのホストのノードの bind〔#1660〕は別マウントのため `nodev` は及ばない）。既定のデバイス cgroup の許可リストは #1677 で追跡する（GPU 向けの TASK-129 とは別）。CDI `deviceNodes`（TASK-127・#547）が `/dev` 以外を指すと、この `nodev` で開けなくなる。配置先の扱いは TASK-127 で決める。新たなノードの作成（mknod）は Landlock の `MAKE_CHAR`・`MAKE_BLOCK` 不許可が止め、`/dev`・`/dev/shm` での拒否は `tests/landlock_implicit_dev.rs` が照合する

既定のデバイス制限の層（rootfs の `nodev`・Landlock・デバイス cgroup）の一覧と errno（`EACCES`／`EPERM`）は [cgroups.md](./cgroups.md) の「デバイス cgroup」の節にまとめ、`tests/device_cgroup_layers.rs` が層ごとに実機照合する（#1681）。

### 3.2 暗黙の固定集合か `mounts[]` の汎用処理か

暗黙の固定集合は `/proc`・基本 6 デバイスと揃い、小さく入れられる。`mounts[]` 経由は汎用だが `mounts[]` の受け入れ処理に依存する。bind は受け入れ済み（#1915）。暗黙集合と一致する項目は [#2347](https://github.com/Fandhe-AI/fandhe-container/issues/2347) の A-2（2026-11-13 決定）で供給済みとして受ける（#4713〜#4718。任意宛先の tmpfs は見送り。[oci-mounts-implicit-entries](oci-mounts-implicit-entries.md)）。Landlock のルール生成が `mounts[]` 前提のため、暗黙集合を採るなら暗黙分のルールを別途足す必要がある。

暗黙の固定集合に確定した（判断 2）。`mounts[]` の受け入れ処理は待たない。暗黙分の Landlock ルールは #1657 で扱う。

### 3.3 devpts と `/dev/ptmx`

- devpts は `fsopen("devpts")` と `fsconfig` を `sys` に新設し、オプションは型付きフィールドからキー単位で渡す。利用者の文字列や `data` 文字列は渡さない。常に独立 instance にする
- instance ごとの上限 `max=61` を常に付ける（#1658 のオーナー判断 2026-10-11、案 (a)。実装 #1738）。`kernel.pty.reserve` が守るのは初期 mount namespace からマウントした instance だけで、コンテナ同士は `pty_limit - pty_reserve` の共有枠を取り合うため、1 つのコンテナが使い切れる。`max=` は instance 単位で効く。61 は (4096 − 1024) / 50 ≈ 61 で、既定の `kernel.pty.max`・`kernel.pty.reserve` のもとで 50 コンテナが上限まで使っても共有枠が尽きない。sysctl を変えたホストや 50 超の同時起動では保証しない
- rootless で `gid=5` が写像されていない場合、runc は `gid=` を除く。本リポも `gid=` を除いて載せる（runc `ToRootless` と同じ。判断 3）
- `/dev/ptmx` は `pts/ptmx` への symlink にする（runc と同じ。#1656）。symlink はマウント後に置く必要があり、`devices.rs` の default symlink 集合に足すと順序が逆になる。既存の `ptmx` が完全一致でなければ拒否する

### 3.4 `/dev/shm`

`--shm-size` 未指定でも 64 MiB（`nosuid,noexec,nodev,mode=1777`）をマウントする（`mounts[]` に `/dev/shm` の bind がある起動を除く。#4888）。利用者指定との重複は指定を優先する。`--ipc=host` では `/dev/shm` を載せず、Landlock の暗黙分も `ImplicitDevMounts::WithoutShm` にする（#1672 の事後監査 P2）。ホストの `/dev/shm` を `mounts[]` の bind で載せる経路は #4888 で受ける。その起動では暗黙の件を載せず、Landlock も `WithoutShm` にして bind の規則（`Mount`）を使う。bind と `--shm-size`・`--tmpfs /dev/shm`・`/dev/shm` 配下の tmpfs・pod の共有 `/dev/shm` との併用は `OverlapsTmpfs` で拒否する。既定と同値の `--shm-size 64m` は暗黙の件と同じ扱いになり、bind が勝つ。

### 3.5 `/dev/console`

実装済み（#4071。CORE-2・OCI-4・CRI-6・SEC-1）。`terminal: true` のとき、init の pty（コンテナの devpts から #4070 が割り当てる）の slave を `/dev/console` へ bind する。`terminal: false` では作らない。

- 位置は pivot 後・ステージ列の前。bind の `open_tree`・`move_mount` が既定の seccomp の拒否集合にあり、mount namespace を所有する userns の `CAP_SYS_ADMIN` も要るため、制限の後ではできない（runc の `setupConsole`・`mountConsole` も caps 削減の前）
- bind 元は `/dev/pts` の `st_dev` と major 136 で検証した slave の fd だけ（型 `VerifiedPtySlaveFd`）。bind 先は `/dev`（tmpfs）の fd 起点に `O_EXCL|O_NOFOLLOW` で作り、載せる直前に shared でないこと（`target_on_shared_mount`）と固定した位置から動いていないこと（`target_moved`）を、載せた後に `rdev`・`st_dev`・自分のマウントであることを開き直して確かめる。複製は非再帰。失敗は起動失敗（縮退しない。後始末は PID 1 の終了で mount namespace ごと消える）
- 割り当てがステージ列（`setresuid`）より前になるため、`process.user` が 0/0 以外のときは capability の残る pre-stage で slave の uid を補正する（runc の `fixStdioPermissions` 相当）
- `terminal` のとき `readonlyPaths`・`maskedPaths` に `/dev/console` を指定した config は、保護が効かないまま console が作られるため start が `InvalidArgument` で拒否する

### 3.6 rootless の供給

| 案 | 内容 | 評価 |
| -- | ---- | ---- |
| (a) ホストのノードを `open_tree` + `move_mount` で bind | rootfs の `dev` に fd 起点で空ファイルを作り、ホスト側を `O_PATH\|O_NOFOLLOW` で開いて文字デバイスと `rdev` を検証してから載せる | 検証と TOCTOU 耐性が高い。新規 sys ラッパーが要る |
| (b) 既存の `mount(2)` + `MS_BIND` に合わせる | `bind_mount_recursive` の流儀 | 実装は軽いが、パス経由で競合の余地が増える |
| (c) 供給せず fail-closed のまま | 現状 | rootless で実用にならない |

(a) に確定した（判断 4）。実装は #1659・#1660。`nodev` の rootfs を検出していない既知の問題（`devices.rs` に記載済み）は併せて扱う。bind したマウントへの `nosuid`・`noexec` は付与しない（下記）。

bind したマウントへの `nosuid`・`noexec` は付与しない（#1659 の判断。CORE-6・SEC-5）。マウントのルートが文字デバイス 1 個で他のファイルへ届かず、exec と setuid が通常ファイルにしか効かないため守る対象が無い（runc の `bindMountDeviceNode` も `MS_BIND` のみ）。複製はホスト側マウントのフラグを継承する。`nodev` は付けない（ノードが使えなくなる）。よってデバイスノードの bind には `mount_setattr` を掛けない（rootfs の `nodev` 専用のラッパーは #1676）。

### 3.7 失敗時の後始末

`mount_tmpfs` と同じく、この呼び出しで作ったマウントを逆順に `MNT_DETACH` で外し、この呼び出しで作った空ディレクトリ・ファイルだけを消す。プロセスは破棄する契約に揃える。新マウント API が `ENOSYS` のときは `mount(2)` へ縮退せず fail-closed にする。

## 4. 確定した事項（オーナー判断 2026-10-10）

1. `/dev` 自体を tmpfs にする（3.1）
2. `/dev/pts`・`/dev/shm` は暗黙の固定集合として常に載せる（3.2）
3. rootless で gid 5 が写像されていなければ、devpts の `gid=` を除いて載せる（3.3）
4. rootless の基本デバイスは (a) `open_tree` + `move_mount` の bind で供給する（3.6）

分割案は #54 の配下に 2h 粒度で起票した（5 章）。

## 5. 実装 issue（2h 粒度。#54 配下）

本番 launcher への配線は #1816 で済んだ（`PrePivotSetup.devices`）。最小入口 `spawn_container` はこれらを呼ばず、配線しないと #2700 で決めた（CORE-2・SEC-2・REPAIR-3。オーナー確認待ち）。理由は、製品コードの呼び出し元が無く（結合試験のみ。本番は `spawn_container_via_intermediate`）、Landlock 無しでは制限適用の証跡が作られず exec が常に拒否され `/dev` を足しても効果が無く、`DevptsGidSource` の入力で公開シグネチャが変わり、`masked_paths` も飛ばす最小構成への部分適用は実装済みを装うことになり、`/dev` が要る試験には試験専用の入口 `spawn_container_with_stages_and_devices` があるため。`--ipc=host`・`--shm-size`・`--tmpfs`・secrets の起動オプションは #2625 で本番 launcher へ結線済み（core の `oci_runtime::LaunchOptions`。`--ipc=host` は IPC namespace を作らず `/dev/shm` を載せず Landlock を `WithoutShm` にする）。CLI から supervisor への受け渡しは未実装。ホストの `/dev/shm` の bind は #4888 で、許可リストの宛先として `mounts[]` から受ける（3.4）。

| 順 | issue | 旧分割案 | 内容 | 依存 | ID |
| -- | ----- | -------- | ---- | ---- | -- |
| 1 | #1652 | #8 | `/dev` に載せる nodev なしの tmpfs を新マウント API で作る `sys` の入口 | #1651（本書の確定） | CORE-1・SEC-1 |
| 2 | #1653 | #8 | rootfs の `/dev` に tmpfs を載せてから基本デバイスノードと default symlink を作る（順序の変更） | #1652 | CORE-1・SEC-1 |
| 3 | #1654 | #1 | `--shm-size` 未指定時も `/dev/shm` に既定 64 MiB | #1653 | CORE-1・SUP-12 |
| 4 | #1655 | #2 | devpts の `sys` ラッパー（`fsopen`・`fsconfig`） | #1651（本書の確定） | CORE-1・SEC-1 |
| 5 | #1656 | #3 | `/dev/pts`（独立 instance）と `/dev/ptmx` の symlink、rootless の `gid=` | #1655・#1653・#1654 | CORE-1・OCI-4・SEC-1 |
| 6 | #1657 | #4 | 暗黙の `/dev`・`/dev/pts`・`/dev/shm` の Landlock ルール | #1654・#1656 | CORE-5 |
| 7 | #1658 | #5 | pty の ioctl（`TIOCSTI` 等）の扱いの調査と判断（コード変更なし） | #1656 | CORE-5・SEC-1 |
| 8 | #1659 | #6 | `open_tree`・`move_mount` の `sys` ラッパー | #1651（本書の確定） | CORE-6・SEC-5・CORE-1 |
| 9 | #1660 | #7 | rootless 経路の基本デバイスの bind 供給 | #1659・#1653 | CORE-6・SEC-5・CORE-1 |
| - | 起票しない | #9 | `/dev/mqueue`（spec 判断待ち） | spec 判断 | CORE-1 |
| - | #4071 | #3765 | `/dev/console`（terminal 有効時に init の slave を bind。実装済み。3.5） | #4070 | CORE-2・OCI-4・CRI-6 |

旧分割案 #8 は確定し、#1・#3・#7 の前提として前に置いた（#1652・#1653）。

新規 `unsafe` は各 crate の `sys` モジュール内に限り、`// SAFETY:`・security-auditor 観点のレビュー・PR への記録を要する（[coding-rust](../../.claude/rules/coding-rust.md)）。

## 6. spec 側の確認事項（ユーザーへ報告済み）

- CORE-1 が列挙する 6 デバイスに `/dev/pts`・`/dev/shm` 等を加えるか
- `/dev/mqueue` を既定とするか（OCI runtime-spec v1.3.0 の既定表には無く、runc の生成 config にある）
- rootless のデバイス供給をどのビヘイビアに対応づけるか

spec リポ側の課題としてユーザーへ報告済み。本リポでは spec 側の判断を先取りしない。
