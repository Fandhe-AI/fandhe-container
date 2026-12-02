# mounts[] の bind・sysfs 以外の項目を受けるか（判断記録）

OCI `config.json` の `mounts[]` のうち、bind と `/sys` の sysfs 以外の項目（暗黙に供給済みの `/proc`・`/dev` 系、任意宛先の tmpfs など）を受けるか拒むかの判断材料を整理する（OCI-4・SEC-1・SEC-2・CORE-5）。

> **位置づけ**: **決定済み（2026-11-13、A-2）**。オーナーが [#2347](https://github.com/Fandhe-AI/fandhe-container/issues/2347) で A-2（緩い一致で暗黙の供給済み項目を受ける）を一式で採った。B（任意宛先の tmpfs）は見送り、後続の課題とする。`/dev/mqueue`・`/sys/fs/cgroup` は拒否のまま。実装は #4713〜#4718（許可表 `crates/core/src/oci_runtime/implicit_mounts.rs`・start の読み飛ばし #4717・Landlock の規則生成の読み飛ばし #4718）で、利用者向けの書き方は [bind-mounts](../api/bind-mounts.md)「暗黙の供給済み項目」。以下の「現状」「選択肢」は判断時点の材料として残す。

- 対象ビヘイビア: OCI-4（`config.json` の互換性）・SEC-1・SEC-2・CORE-5
- タスク: TASK-29 追補。関連: #1910（bind のみ受けるオーナー決定 2026-10-12）・#2020（sysfs を受ける。PR #2288）・#1609・#1651・#1657（暗黙の `/dev`）・PR #2344

## 現状

- 種類の分類は `crates/core/src/oci_runtime/sysfs_mount.rs` の `OciMountKind::of`（Bind / Sysfs / Other）。bind 側・sysfs 側・Landlock 側が共有する
- `BindMountSet::from_mounts`（`bind_mounts.rs`）は sysfs を読み飛ばし、それ以外の非 bind を `Unimplemented`（message: `mount type is not supported (only bind mounts)`）で拒否する。bind の宛先 `/proc`・`/sys`・`/dev` とその配下は `RESERVED_DESTINATIONS` で拒否する。例外は `/dev/termination-log`（ファイル）と `/dev/shm`（ディレクトリ）の完全一致の 2 つだけで、許可リストの判定（`dev_bind_allowlist_kind`）が受ける（#4888）
- `start.rs` は `validate_bind_mounts` → `SysfsMountSpec::from_mounts` の順に fork 前で検証する。拒否は launcher の監査 sink に記録される（SEC-4）
- 暗黙に供給しているもの（`crates/core/src/dev_mounts.rs`・`tmpfs.rs`・`exec.rs` の `mount_proc`）:

| 宛先 | 供給方法 | 属性 |
| ---- | -------- | ---- |
| `/proc` | `mount_proc` が常に載せる | 別実装（`mounts[]` 非依存） |
| `/dev` | 暗黙の固定集合 | tmpfs・`nosuid`（`strictatime`） |
| `/dev/pts` | 暗黙の固定集合 | devpts・`nosuid,noexec` |
| `/dev/shm` | 暗黙の固定集合（`--ipc=host`・`mounts[]` に `/dev/shm` の bind がある起動では載せない。#4888） | tmpfs・`nosuid,nodev,noexec`・既定 64 MiB・`mode=1777` |
| `/sys` | `mounts[]` の sysfs を受けて供給（#2020） | sysfs |

- **`/dev/mqueue` と `/sys/fs/cgroup` は供給していない**。暗黙の固定集合に `/dev/mqueue` は入っていない
- Landlock は `mounts[]` が暗黙の固定集合と同じ宛先を指すと拒否する（`landlock/rules.rs`）
- 任意宛先の tmpfs は CLI の `--tmpfs` 用に `TmpfsMountSet`（`tmpfs.rs`）がある。`push` が宛先と件数（`TMPFS_MAX_MOUNTS`）を検証し、`nosuid`・`nodev` を常に付ける。`/proc`・`/sys` 配下と `/dev` 自身は拒否する

## 標準の既定 config との突き合わせ

出典: opencontainers/runc `libcontainer/specconv/example.go` の `Example()`（commit a75076b4a413f628c4b6aa4c5568b159aa128a56 で確認）。`ToRootless()` は `/sys` を rbind の bind へ置き換える（options は下の「一次資料の確認」の表）。runc は Apache-2.0 で NOTICE を持つ。帰属の扱いは下の「一次資料の確認」節（ライセンスと NOTICE）に記録した（2026-11-22 の利用者判断でルートの `NOTICE` に追記済み）。

| 宛先 | 既定 config（type / options） | 本ランタイムが載せるもの | 今の扱い | A での扱い |
| ---- | ----------------------------- | ------------------------ | -------- | ---------- |
| `/proc` | proc / なし | `mount_proc` | 拒否 | 受けて読み飛ばす |
| `/dev` | tmpfs / `nosuid,strictatime,mode=755,size=65536k` | tmpfs・`nosuid` | 拒否 | A-1 は `size` の差で外れうる。A-2 で判断 |
| `/dev/pts` | devpts / `nosuid,noexec,newinstance,ptmxmode=0666,mode=0620,gid=5` | devpts・`nosuid,noexec` | 拒否 | 同上 |
| `/dev/shm` | tmpfs / `nosuid,noexec,nodev,mode=1777,size=65536k` | 一致（既定 64 MiB） | 拒否（tmpfs の項目。bind は #4888 で受ける） | tmpfs の項目は判断待ち。bind の `/dev/shm` は #4888 のオーナー決定（2026-11-19）で受ける（`--ipc=host` でも。本書の推奨とは異なる） |
| `/dev/mqueue` | mqueue / `nosuid,noexec,nodev` | 供給なし | 拒否 | 拒否のまま（新規供給は別 issue） |
| `/sys` | sysfs / `nosuid,noexec,nodev,ro` | sysfs（#2020） | 受ける | 変わらない |
| `/sys/fs/cgroup` | cgroup / `nosuid,noexec,nodev,relatime,ro` | 供給なし | 拒否 | 拒否のまま（cgroup namespace と `ro` の設計が要る） |
| `/sys`（rootless 版） | bind（rbind） | — | `RESERVED_DESTINATIONS` で拒否 | A の範囲外 |

要点: A を字義どおり採っても、標準の既定 config は `/dev/mqueue` と `/sys/fs/cgroup` の 2 項目で拒否され続ける。互換性を目的にするなら、この 2 項目の扱いも同時に決める必要がある。

## 一次資料の確認（#4712）

後続の許可表（#4713〜#4718。宛先ごとの許可 options と値の範囲）の入力として、3 つの一次資料の既定を commit を固定して確かめた（2026-11-21。OCI-4・SEC-1・TASK-29 追補・MS-2）。値は各ファイルの記述をそのまま書き、本ランタイムの判断は加えていない。

出典:

| 略号 | リポジトリ・ファイル・箇所 | commit |
| ---- | -------------------------- | ------ |
| runc | opencontainers/runc `libcontainer/specconv/example.go` の `Example()` と `ToRootless()` | a75076b4a413f628c4b6aa4c5568b159aa128a56 |
| moby | moby/moby `daemon/pkg/oci/defaults.go` の `DefaultLinuxSpec()`（旧 `oci/defaults.go` から移動している） | 8b0c45e42959ea5322cfb33bfb97a40ed64d4a07 |
| spec | opencontainers/runtime-spec `config-linux.md` の Default Filesystems | 20f948a4a944629335518533250dd719fedd73f2 |

宛先ごとの type と options（`—` はその資料に項目が無い）:

| 宛先 | runc `Example()` | runc `ToRootless()` の変更 | moby `DefaultLinuxSpec()` | spec（SHOULD） |
| ---- | ---------------- | -------------------------- | ------------------------- | -------------- |
| `/proc` | proc / なし | 変更なし | proc / `nosuid,noexec,nodev` | proc |
| `/dev` | tmpfs / `nosuid,strictatime,mode=755,size=65536k` | 変更なし | tmpfs / `nosuid,strictatime,mode=755,size=65536k` | — |
| `/dev/pts` | devpts / `nosuid,noexec,newinstance,ptmxmode=0666,mode=0620,gid=5` | `gid=` を除く（`nosuid,noexec,newinstance,ptmxmode=0666,mode=0620`） | devpts / `nosuid,noexec,newinstance,ptmxmode=0666,mode=0620,gid=5` | devpts |
| `/dev/shm` | tmpfs / `nosuid,noexec,nodev,mode=1777,size=65536k` | 変更なし | tmpfs（source `shm`）/ `nosuid,noexec,nodev,mode=1777`（`size=` なし） | tmpfs |
| `/dev/mqueue` | mqueue / `nosuid,noexec,nodev` | 変更なし | mqueue / `nosuid,noexec,nodev` | — |
| `/sys` | sysfs / `nosuid,noexec,nodev,ro` | none（source `/sys`）/ `rbind,nosuid,noexec,nodev,ro` に置き換える | sysfs / `nosuid,noexec,nodev,ro` | sysfs |
| `/sys/fs/cgroup` | cgroup / `nosuid,noexec,nodev,relatime,ro` | 変更なし | cgroup / `ro,nosuid,noexec,nodev` | — |

読み取れること（許可表の入力）:

- `ToRootless()` は `/sys` の置き換えのほか、全項目の options から `gid=`・`uid=` で始まるものを除く（`/dev/pts` の `gid=5` が消える）。rootless の config では `/dev/pts` の `gid=` が無いことがありうる
- `/proc` は runc が options なし、moby が `nosuid,noexec,nodev`。本ランタイムの `mount_proc`（core の `sys::mount_proc_at`）は常に `MS_NOSUID | MS_NODEV | MS_NOEXEC` で載せる。そのため runc の options なしは制限を緩めず（供給側が 3 つの制限を保つ）、moby の 3 つの制限は供給側で満たせる。許可表では、緩める方向の指定を受けないことに加え、供給側で満たせない制限（例: `/proc` の `ro`）を要求された場合は黙って載せずに拒否する（A-2 の方針。SEC-1）
- `/dev/shm` は moby の既定 spec に `size=` が無い。moby がコンテナの作成時に `/dev/shm` をどう置き換えるか（`size=` の付与・ipc モードごとの bind）は、本書の時点で未確認（`defaults.go` の外の処理）。`size=` が無い `/dev/shm` を受けるかは #4715 で決める
- `/sys/fs/cgroup` の options は runc に `relatime` があり moby に無い（どちらも拒否のまま。本書の「標準の既定 config との突き合わせ」の表と A の方針）
- runtime-spec は type だけを SHOULD として挙げ、options は規定しない。`/dev`・`/dev/mqueue`・`/sys/fs/cgroup` は表に無い

ライセンスと NOTICE（同じ commit で確かめた事実だけ。判断は書かない）:

| リポジトリ | LICENSE | NOTICE |
| ---------- | ------- | ------ |
| opencontainers/runc（a75076b4） | Apache License 2.0 | あり（`runc` / `Copyright 2012-2015 Docker, Inc.` ほか。本リポの `NOTICE` には別の commit 4ca628d1 で sysctl の件の帰属行がある） |
| moby/moby（8b0c45e4） | Apache License 2.0 | あり（`Docker` / `Copyright 2012-2017 Docker, Inc.` ほか。本リポの `NOTICE` には readonlyPaths・maskedPaths の件の帰属行がある） |
| opencontainers/runtime-spec（20f948a4） | Apache License 2.0 | 無い（ルートに `NOTICE` が無い） |

本節は mounts の type と options の値を表にまとめたもので、コードは写していない。利用者の判断（2026-11-22）で、runc（a75076b4）と moby（8b0c45e4）の帰属行を、出典と本書への対応つきでルートの `NOTICE` に追記した（[licensing](../../.claude/rules/licensing.md)）。runtime-spec は NOTICE を持たないため、出典は本節の表に書くだけにした。

## 選択肢

### A. 一致する項目を供給済みとして受ける（A-2 を採用。2026-11-13）

暗黙に供給済みの項目と一致する `mounts[]` の項目を、重複なく読み飛ばして受ける。「一致」の定義がオーナーの判断点である。

- **A-1 厳格一致**: type・宛先・options が完全一致。`mode=`・`size=` の差で標準の既定 config でも外れやすい
- **A-2 緩い一致**: type と宛先が一致し、options が供給済みの属性を緩めない集合に収まる。`nosuid`・`nodev`・`noexec`・`ro` は供給側より緩めない方向だけ受ける。`mode=`・`size=`・`gid=`・`ptmxmode=`・`newinstance`・`strictatime` は値を照合するか無視するかを決める。供給済みの属性より強い制限（例: `/dev` に `noexec`）を求める指定は、黙って満たさない起動をせず拒否する（SEC-1）
- `/dev/mqueue`・`/sys/fs/cgroup` は供給していないため A でも拒否のまま。供給するなら別 issue
- `--ipc=host`（`/dev/shm` を載せない構成）で `mounts[]` に `/dev/shm` があれば、載らないものを受けたことになるため拒否を推奨する。ただし #4888 のオーナー決定（2026-11-19）で、`/dev/shm` の bind は `--ipc=host` でも受ける。bind は載らないものを受けるのではなく、その宛先を供給する（tmpfs の項目は従来どおり拒否を推奨）
- 触る箇所: `OciMountKind::of` に「暗黙に供給済み」の分類を足す／`BindMountSet::from_mounts` が sysfs と同様に読み飛ばすか、`SysfsMountSpec` と同じ形の専用検証型で照合・監査する／`landlock/rules.rs` の重複拒否を分類で除外する／`MountDestination` の正規化を共有する／`/proc` は `mount_proc` の属性と照合する

### B. A に加えて任意宛先の tmpfs を受ける（見送り。後続の課題）

必要な設計:

- 受ける options の許可集合、`size` の上限、`mode` の範囲、`uid=` / `gid=` の扱い
- 必ず `TmpfsMountSet::push` を通す（`tmpfs.rs` の契約）。`mount(2)` の data は型付きフィールドからのみ組み立て、利用者の options 文字列を連結しない
- `--tmpfs` との重複検査と件数上限（`TMPFS_MAX_MOUNTS`）の共有
- Landlock のルール（利用者指定の tmpfs は今は反映しない）
- memory cgroup の課金で上限が効くこと。bind・保護パスとの重なり検査の順序

### C. 拒否のまま確定する

標準ツールが作る `config.json` は利用者側で書き換える必要があり、OCI-4 の互換性は下がる。決定時は `Unimplemented` を `InvalidArgument`（静的な文言。config の値を含めない）へ替える案を併記する。利用者向け doc（[bind-mounts](../api/bind-mounts.md)）の更新が要る。

## 決定と実装

- 決定: A-2 を一式で採用（#2347・2026-11-13）。B は見送り、C は採らない
- 実装: 分類（#4713）、許可表（#4714）、`/dev/shm` の `size=` と `--shm-size`（#4715）、`--ipc=host`（#4716）、start での読み飛ばし（#4717）、launch の Landlock の規則生成での読み飛ばし（#4718。受けた項目はルールを作らず、規則は暗黙分だけの場合と同一。実際に載せる暗黙分に無い項目は `ImplicitMountConflict` で拒否する）
- 受けない指定の拒否は今と同じく launcher の監査 sink に記録される（SEC-4）
- #4888 の bind の受け入れとの同居: `type=tmpfs` の `/dev/shm` と `type=bind` の `/dev/shm` が同じ config にあれば拒否する（#4717 で実装済み。`DevShmBindConflict`）
