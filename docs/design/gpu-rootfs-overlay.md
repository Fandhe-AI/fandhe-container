# 読み取り専用 rootfs と CDI の createContainer hook の両立（設計・判断シート）

読み取り専用 rootfs（OCI の `root.readonly=true`）で、CDI の `createContainer` hook（symlink の作成・ldcache の更新など、
rootfs へ書き込む）を成功させる方法を決める（GPU-8・TASK-131.1・#567。親は #566・TASK-131・MS-10）。

> **位置づけ**: D1 案 A・D2 の推奨は **オーナー承認済み**（2026-12-17、[#567 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/567#issuecomment-7785463119)。#567 の受け入れ条件「CORE-5 との調整案をユーザーへ報告し承認を得る」）。
> 本書の時点で製品コードは変えていない。

- 対象ビヘイビア: GPU-8。関連: CORE-5・SEC-1・SEC-2・GPU-2・GPU-3・OCI-4
- 後続: #568（TASK-131.2 実装）・#569（TASK-131.3 試験）。hook を core の起動経路へ配線する issue は #5573（#2774 の後続）
- 関連文書: [shared-rootfs-overlay.md](shared-rootfs-overlay.md)・[image-rootfs-lifetime.md](image-rootfs-lifetime.md)・[dev-default-mounts.md](dev-default-mounts.md)
- 確認日: 2026-12-17（`origin/main` 3bb2ed10 のソースと、下に挙げる外部のソースで確認）

## 結論

- 本リポの `root.readonly` は `pivot_root` の **後** に `/` へ付く（`make_root_read_only`）。hook は `pivot_root` の **前** に走る
  （`hooks.rs` の実行順序の契約）。よって hook の時点の rootfs は書ける。PoC-14 の `EROFS` は、PoC が hook の **前** に rootfs を
  読み取り専用にした構成（`--cdi-ro-rootfs`）の結果で、本リポの順序では起きない
- この順序は runc と同じ（v1.3.0 の `prepareRootfs`: マウント → デバイス → `createContainer` hook → `pivot_root`。
  読み取り専用化は `finalizeRootfs` の `setReadonly` で pivot の後）
- GPU-8 の「書き込み対象パスへ overlay/tmpfs を別に用意する」は、パスごとのマウントではなく **hook の段を読み取り専用化より前に固定する
  順序の契約** で満たす（D1 案 A を推す）。新しい書き込み可能なマウントを足さないので、ワークロードが書ける範囲は広がらない
- hook の時点で rootfs そのものが書けない構成（読み取り専用の媒体上の rootfs など）は、hook を走らせる前に構造化エラーで拒否する（D2）

## 一次情報

### PoC-14 の実測（x86_64 の実機）

出典: `docs/spec/03-poc/gpu-passthrough-cdi/results/poc14-x86-host-ro_rootfs_case.log`（hook の定義は同じ場所の
`poc14-x86-host-cdi_merged.json`）。NVIDIA Container Toolkit 1.20.0・ドライバ 595.91.07。7 件中 6 件が `EROFS`。

| # | hook（`nvidia-cdi-hook` の副コマンド） | 引数の要旨 | 結果 | 失敗した操作 |
| - | ---- | ---- | ---- | ---- |
| 1 | `create-symlinks` | `/usr/lib/x86_64-linux-gnu/gbm/`・`/usr/lib/x86_64-linux-gnu/nvidia/xorg/` に 1 本ずつ | EROFS | `mkdirat .../usr/lib/x86_64-linux-gnu/gbm` |
| 2 | `create-symlinks` | `/usr/lib/x86_64-linux-gnu/` に 31 本・`.../vdpau/` に 2 本 | EROFS | リンクの作成 |
| 3 | `enable-cuda-compat` | `--host-driver-version=595.91.07` | 成功 | （書き込みなし） |
| 4 | `update-ldcache` | `--folder /usr/lib/x86_64-linux-gnu --folder .../vdpau` | EROFS | `mkdirat run/nvidia-ctk-hook` |
| 5 | `disable-device-node-modification` | なし | EROFS | `mkdirat run/nvidia-ctk-hook<uuid>` |
| 6 | `update-application-profile` | なし | EROFS | `mkdirat etc/nvidia` |
| 7 | `create-symlinks` | `/dev/dri/by-path/` に 2 本 | EROFS | `mkdirat .../dev/dri/by-path` |

### hook ごとの書き込み先（nvidia-container-toolkit v1.20.0 のソース）

出典は [NVIDIA/nvidia-container-toolkit](https://github.com/NVIDIA/nvidia-container-toolkit) の tag `v1.20.0`
（commit 5505e2f9）の `cmd/nvidia-cdi-hook/` と `internal/ldconfig/`。パスはコンテナの rootfs 内。hook は Go の `os.Root` で
rootfs の外へ出ない形で開く。

| hook | 書き込むもの | 条件 | 出典 |
| ---- | ---- | ---- | ---- |
| `create-symlinks` | `--link` の各リンクと、その親ディレクトリ（`MkdirAll`）。同じ先を指すリンクが既にあれば何もしない | 常に | `create-symlinks/create-symlinks.go` |
| `enable-cuda-compat` | `/etc/ld.so.conf.d/00-compat-*.conf`（`CreateTemp`）と親 | `/usr/local/cuda/compat/libcuda.so.*.*` があり、ホストのドライバより新しいとき | `cudacompat/cudacompat.go` |
| `update-ldcache` | `/run/nvidia-ctk-hook/<uuid>`（`MkdirAll`）・`/etc/ld.so.conf`（無いときだけ）・`/etc/ld.so.conf.d/00-nvcr-*.conf` と `zz-nvcr-*.conf`（`CreateTemp`）・`/etc/ld.so.cache`（`ldconfig -C`）。musl のイメージでは `/etc/ld-musl-<arch>.path` へ追記 | 常に | `internal/ldconfig/ldconfig.go`・`ldconfig_linux.go` |
| `disable-device-node-modification` | `/run/nvidia-ctk-hook<uuid>`（`MkdirAll`）、その上の tmpfs（`size=` 内容の長さ）、tmpfs 上の `nvct-params`、`/proc/driver/nvidia/params` への読み取り専用の bind | ホストの params に `ModifyDeviceFiles: 1` があるとき | `disable-device-node-modification/params_linux.go` |
| `update-application-profile` | `/etc/nvidia/nvidia-application-profiles-rc.d/`（0555）と `10-container.conf`（0444） | コンテナの `/dev` に GPU の minor が見つかったとき | `update-application-profile/update-application-profile.go` |
| `chmod` | 指定パスの mode | spec に含まれるとき（PoC-14 の spec には無い） | `chmod/chmod.go` |

補足:

- `update-ldcache` は自分を `CLONE_NEWNS` 付きで再実行し、その private な mount namespace の中で `/run/nvidia-ctk-hook/<uuid>` に
  tmpfs とホストの `ldconfig` の bind を載せ、rootfs へ `pivot_root` してから `ldconfig` を走らせる。これらのマウントはコンテナに残らない。
  残るのは空のディレクトリ `/run/nvidia-ctk-hook/<uuid>` と `/etc` 配下のファイル
- `ldconfig` は `--folder` のディレクトリへ soname の symlink も作る（ldconfig(8) の既定の挙動。toolkit のソースではなく
  ldconfig の仕様からの **推測**。`-N` を渡していないことはソースで確認）
- `disable-device-node-modification` の tmpfs と bind は、hook を走らせた mount namespace（本リポではコンテナの mount namespace。
  `CdiHookStage` が検証する）に残る
- GPU-8 の本文が挙げる `/usr/lib/.../gbm/`・`/etc/nvidia/`・`/run/nvidia-ctk-hook*` は上の表に含まれる。実際の書き込み先はこれより広い
  （`/usr/lib/x86_64-linux-gnu/` そのもの・`/etc/ld.so.*`・`/dev/dri/by-path/`）

### 本リポの順序

| 段 | 場所 | rootfs の状態 |
| ---- | ---- | ---- |
| `prepare_rootfs` → `create_default_devices`（`/dev` の tmpfs）→ `mount_tmpfs` → `inject_files` → `mount_etc_files` → `mount_binds` → cgroup 参加（hook があるときだけ。hook の子にも資源の上限が掛かる）→ `cdi_hooks`（#5573）→ `readonly_paths` → `masked_paths` → `pivot_root` | `crates/core/src/exec/process.rs` の `run_pre_pivot_with_console` の doc | 書ける |
| `make_root_read_only`（`mount_setattr(MOUNT_ATTR_RDONLY)` を `/` へ非再帰で） | `crates/core/src/exec.rs` | pivot の後に `/` だけ読み取り専用 |
| CDI hook の実行 | `crates/gpu/src/cdi_apply/hooks.rs`（core の段 `cdi_hooks` から supervisor の `cdi_start` が注入して呼ぶ。#5573） | — |

既定の rootfs はコンテナごとに展開した木（[image-rootfs-lifetime.md](image-rootfs-lifetime.md)）、opt-in の `--rootfs-overlay` では
コンテナごとの upper を持つ overlay（[shared-rootfs-overlay.md](shared-rootfs-overlay.md)）。どちらでも hook の書き込みは
そのコンテナの分だけに落ち、共有の下位層には届かない。

## 判断事項

### D1: 読み取り専用 rootfs で hook を成功させる方法（オーナー承認済み。2026-12-17、#567 のコメント）

| 案 | 内容 | 評価 |
| ---- | ---- | ---- |
| **A（推奨）** | 順序の契約で満たす。hook はコンテナ自身の書ける rootfs に書き、`root.readonly` は pivot の後に `/` へ付ける（今の実装と runc の順序）。マウントは足さない | 書ける範囲が広がらない。追加のマウント・`unsafe` が無い。hook の書き込みが rootfs に残る（下の「残余」） |
| B | hook があり `root.readonly=true` のとき、rootfs 全体へ tmpfs を upper にした overlay を被せる（#5395 の組み立てを流用） | hook の書き込みが再起動で消え、rootfs が汚れない。overlay の組み立てが既定の経路に入り、upper の大きさの上限・rootless での可否の判断が要る |
| C | GPU-8 の本文どおり、書き込み対象パスごとに tmpfs / overlay を載せる | 採らない。`/usr/lib/x86_64-linux-gnu/` や `/etc` へ tmpfs を載せるとイメージの中身が隠れる。パスごとの overlay は CDI の `mounts` の bind より前に載せる必要があり、hook の種類が増えるたびに一覧を追う必要もある |

案 A は GPU-8 の「期待」（hook が成功する）を満たすが、手段の書き方（overlay/tmpfs を別に用意）と違う。
GPU-8 と CORE-5 の文言の調整が要るかは spec リポ側の判断として報告する（本書は spec を書き換えない）。

### D2: hook の時点で rootfs が書けないとき（オーナー承認済み。2026-12-17、#567 のコメント）

bundle の rootfs が読み取り専用のマウント上にある構成では、案 A でも hook は `EROFS` で失敗する。

- **推奨**: 最初の hook を走らせる前に rootfs の自己 bind が読み取り専用かを確かめ、読み取り専用か判定できなければ
  `FailedPrecondition`（固定の英語の文言・パスを載せない）で拒否する。hook が途中まで書いてから失敗する事態を避ける
- 手段: hook の段の検証が既に読む `/proc/thread-self/mountinfo` の自己 bind の行で、マウントの options（6 列目。`MNT_READONLY`）か
  super options（最後の列。`SB_RDONLY`）のどちらかが `ro` なら読み取り専用とみなす（`fstatfs(2)` の `ST_RDONLY` と同じ範囲）。
  `fstatfs(2)` は gpu の `sys` に新しい `unsafe` が要るため採らない（2026-12-17、#568 で決定）
- 採らない: その構成のときだけ overlay を被せる。需要が見えておらず、案 B と同じ判断が要る。要る利用者が出たら D1 の案 B と合わせて決め直す

## 脅威と前提

- **書ける範囲**: 案 A は新しい書き込み可能なマウントを足さない。pivot の後は `/` が読み取り専用で、`/dev`（tmpfs。
  [dev-default-mounts.md](dev-default-mounts.md)）など既存の書けるマウントだけが残る
- **hook が作るマウント（残余）**: `disable-device-node-modification` の tmpfs（`/run/nvidia-ctk-hook<uuid>`）は、非再帰の
  読み取り専用化の対象外のため、ワークロードから書ける。大きさは params の長さで、tmpfs の割り当て単位（1 ページ）に収まる。
  runc の `setReadonly` も非再帰（`MS_BIND|MS_REMOUNT|MS_RDONLY`、`MS_REC` なし）で、runc を使う Docker でも同じ残り方になると見ている（**推測**。実機では未確認）。
  塞ぐなら、hook の後に rootfs 配下へ増えたマウントを mountinfo で見つけて読み取り専用にする段が要る（本書では採らない）
- **共有の下位層**: hook を走らせる rootfs はコンテナ自身のもの（展開した木か、upper を持つ overlay）でなければならない。
  共有のイメージの木を直接 rootfs にする経路を作るときは、hook の前に本書を見直す
- **hook の信頼**: hook はホスト側の root のバイナリで、rootfs の外にも書ける。信頼は CDI spec の置き場所の検査（TASK-126）と
  `open_hook_executables` の所有者の検査が担い、本書は変えない（OWASP A08）
- **Landlock・seccomp**: hook は pivot 前に走り、ワークロードへの Landlock・seccomp（CORE-5・GPU-3）より前。hook の書き込みのために
  ワークロードの Landlock の規則を広げない
- **書き込みの残り**: 同じ rootfs で hook を再び走らせる経路があると、`CreateTemp` の `00-nvcr-*.conf`・`zz-nvcr-*.conf` と
  `/run/nvidia-ctk-hook*` の空ディレクトリが回ごとに増える。害は小さく、上限も無い。再実行の経路ができたときに扱う

## やらないこと

- 書き込み対象パスごとの tmpfs / overlay（D1 案 C）
- 読み取り専用の媒体上の rootfs を overlay で書けるようにすること（D2）
- hook が作ったマウントの読み取り専用化（上の「残余」）
- GPU-8・CORE-5 の spec の文言の変更（spec リポ側）
- hook を core の起動経路へ配線すること（#5573 で実施済み。本書は配線の位置の要件だけを決める）

## #568・#569 への引き継ぎ（D1 案 A・D2 推奨の承認済みの内容）

- **配線の位置の要件**（配線する issue が守る）: hook の段は `run_pre_pivot_with_console` の `mount_binds` の後・`readonly_paths` の前に
  置く。CDI の `deviceNodes`・`mounts` の適用より後（`update-application-profile` がコンテナの `/dev` の GPU を数えるため。runc の順序とも揃う）。`make_root_read_only` は pivot の後のまま動かさない
- **#568**（`crates/gpu`）: D2 の事前検査。`check_hook_stage_mountinfo`（`verify_hook_stage` と、最初の hook の前の再検証が呼ぶ）で
  自己 bind の行の `ro` を見て `FailedPrecondition`。`ro`・`rw` の語や列が無い行は判定不能として拒否する。判定は純関数に分け、
  単体試験で具体値を照合する。overlay/tmpfs のマウントは
  作らないので、issue の題と「対象パス以外は読み取り専用のまま」の受け入れ条件は、「pivot 後の `/` が読み取り専用で、hook の書き込みが
  rootfs に残る」へ書き換える
- **#569**: (1) 既定の集合: 偽の hook（PoC-14 の 6 件と同じパスへ書くスクリプト）が書ける rootfs で全件成功し、読み取り専用と判定した
  rootfs では hook を 1 件も走らせずに拒否されること。(2) 実機前提: `crates/gpu/tests/cuda_workload.rs`（層 B）に `root.readonly=true` の
  場合を足し、実 GPU の 7 hook が成功し、pivot 後に `/usr/lib/x86_64-linux-gnu/` への書き込みが `EROFS` になることを確かめる
  （配線の後。`docs/verification/real-machine-tests.md` と AGENTS.md の対応一覧に足す）
