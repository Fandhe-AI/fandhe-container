# CRI の devices・CDI の受け入れ方針（判断記録）

CRI の `ContainerConfig.devices`（`Device{container_path, host_path, permissions}`）と `ContainerConfig.cdi_devices`（`CDIDevice{name}`）を受け入れるかの判断材料を整理する（CRI-2・GPU-1）。

> **位置づけ**: 案 B（下記。配線の境界は案 Y）を 2026-12-17 に採用した（窓口の判断）。それに伴う依存の拡大（supervisor → gpu で `serde-saphyr` が推移で入る）は 2026-12-17 に利用者が承認した（[記録コメント](https://github.com/Fandhe-AI/fandhe-container/pull/5546#issuecomment-7792754889)）。配線は [#2774](https://github.com/Fandhe-AI/fandhe-container/issues/2774) で行い、cri は `cdi_devices` を受け入れ、`devices` は `UNIMPLEMENTED` のまま拒否する（分離を緩めない）。案 C（一般デバイス）は未決（#2673）。

- 対象ビヘイビア: CRI-2・GPU-1。関連: GPU-2・GPU-3・GPU-4・GPU-8・GPU-9・OCI-4・SEC-1・PLUG-11
- タスク: TASK-114 追補・TASK-56。関連: #541・#60・#2606（受け入れ順序は [cri-config-acceptance.md](cri-config-acceptance.md) の順 11）

## 現状

- cri: `crates/cri/src/bundle/spec.rs` が `devices` の非空を `devices is not supported`（固定文言。値を含めない）の `UNIMPLEMENTED` で拒否する。両方あるときは `devices` の文言になる。
  `cdi_devices` は supervisor の文書と同じ上限（128 件・1 件 256 バイト）・形（`vendor/class=name` の ASCII 図形文字で `,` を含まない）・重複を検証し、
  違反は `cdi_devices is invalid` の `INVALID_ARGUMENT`。名前は予約注釈 `io.fandhe.container.cri.cdi-devices`（`,` 連結）で `CreateRequest` に載せる。
  注釈の合計の上限（core の 4 KiB）を超える要求は `INVALID_ARGUMENT`。利用者の annotations が予約キーを持てば `annotations is invalid`
- plugin-cri: create が予約注釈の名前を解決し、起動オプション文書へ `cdi-device`・`cdi-env`・世代を書く（`cdi_options.rs`）。
  ID 単位のロックを core の create が終わるまで持ち、失敗したら書いた文書を消す。解決・書き込みに失敗したら core の create に入らない
- core: `linux.devices` は `UnappliedField::LinuxDevices`、`linux.resources.devices` は `UnappliedField::LinuxResourcesDevices` として create / start が拒否する。`exec/devices.rs` が作るのは OCI 既定の 6 デバイスだけ。`DeviceAllowList`（`cgroups/device.rs`）は封印され、公開の構築は固定表の `oci_default()` だけ（外部入力から major / minor を受ける経路は設計上作らない）
- gpu: CDI spec の解析・集計・usr-merge 正規化（TASK-126）、適用の部品（TASK-127・128・129・131）、名前（`vendor/class=name`）から spec を引く解決と `/etc/cdi`・`/var/run/cdi` の走査・所有者の検査（`cdi_resolve`）は実装済み。起動の経路へ配線したのは名前の解決・`deviceNodes`（rootless）・env・mounts まで（下の「配線の現状」。hooks は #5573）
- 試験: `crates/cri/tests/bundle_spec.rs` の `cri2_gpu1_devices_are_rejected_with_fixed_message`・`gpu2_cri2_cdi_devices_are_validated_at_the_entry`、
  `crates/plugin-cri/tests/stale_cleanup.rs` の `gpu2_*`

## 依存の連鎖

受け入れは次の順に進める（1〜5 は適用の部品、6 が配線。GPU-3 の `/proc` の規則は #557 に残る）。

1. GPU-1（解析・集計。済み）
2. GPU-2（TASK-127・#546。mknod・bind・hook のホスト側実行）
3. GPU-4（TASK-129・#559。device cgroup の許可リスト）
4. GPU-3（TASK-128・#553。Landlock・seccomp）
5. GPU-8（TASK-131・#566）
6. cri の配線（CRI-2・#2774。`cdi_devices` だけ。CDI の mounts・hooks の配線は #5573）

一般デバイスの `devices[]` は GPU-9 にかかり、spec 側で **検討中**のため確定扱いしない。確定は spec リポ側の課題である。core の `linux.devices` の解釈には OCI-4、権限の拡張の扱いには SEC-1 を併記する。

## 選択肢

### A. 判断が出るまで `UNIMPLEMENTED` を維持する（推奨・当面）

受けて値を捨てると、要求したデバイスが黙って無いコンテナが起動する。device cgroup 無しに付与すれば Docker・runc より弱い fail-open になる。どちらも作らない。

### B. TASK-127・129・128 の完了後に CDI だけ受け入れる

`cdi_devices` を gpu の適用へ配線する。名前から spec を引く解決は gpu（`cdi_resolve`）に置く。

配線の境界（#2774）: create / start を組み立てる crate（supervisor か cli）が gpu に依存し、core には gpu が core の型へ写したデータを受ける口だけを足す（依存は gpu → core の一方向のまま）。config.json の `linux.devices`・`linux.resources.devices` は `UnappliedField` のまま拒否する（CLI など CDI 以外の経路から外部の major / minor を入れない。core の device cgroup の許可リストの方針と同じ）。

配線の現状（#2774）:

- 済み: supervisor の `cdi_start` が名前を解決し、`deviceNodes` の cgroup の追加規則を core の `CgroupLimitPlan` へ載せる。
  未対応の edits（hooks・`additionalGids`・`intelRdt`）を含む要求は `Unimplemented` で拒否する
- 済み: mounts（#5573）。`cdi_start` が gpu の `cdi_bind_mounts` で bind に写し、core の `LaunchOptions::with_cdi_mounts` へ載せる
  （start が `mounts[]` の後ろへ足し、config の bind と同じ検査で受ける）。集計の前に usr-merge を正規化する。`hostPath` は
  ホストの `/`、`containerPath` は bundle の `root.path`（core の start と同じ固定の fd 越し）で検出する（`usr_merge_layouts`）。
  残余: `--rootfs-overlay` の rootfs は start がコンテナの namespace で組むため検出の時点では空で split になり、usr-merge の
  イメージで `/lib/...` の `containerPath` は core が symlink として拒否する（安全側。起動できない）
- 済み: env。`CdiStartPlan::apply_to_launch_options` が core の `LaunchOptions::with_cdi_env` へ載せ、`merged_env` が
  config.json の `process.env` → CDI の env → 利用者の `--env` の順に重ねる（同じキーは後が勝つ）。理由: CDI の env は
  デバイスの既定値で、上流の CDI も `process.env` の上に重ねる。利用者が明示した値はデバイスの既定より優先する（Docker の
  `--env` がイメージの `ENV` を上書きするのと同じ向き）。形式・件数は core が再検証し、`message` は固定文言（キー・値を含まない）。
  exec・healthcheck にも同じ順で載る（`store::launch_env_for` が記録した `cdi-env` → `--env` の順で返す。#2713 の契約）
- 拒否のまま: hooks。spec が指定するホストのバイナリを動かすため、実行の配線と信頼の前提（下の「受け入れの前に」）が
  揃うまで `Unimplemented` で拒否し、黙って落とさない（`message` に名前・パスを含まない）
- 済み: rootless の `deviceNodes` を `CdiStartPlan::apply_to_launch_options` が core の `LaunchOptions` へ検証済みの要求として載せ、
  init が pivot の前にホストの `/dev` のノードと照合して bind する（major / minor は期待値。外から受けた値で作らない）。
  bind したノードと中間ディレクトリの識別子は Landlock の記録（`MountedBy::CdiDeviceNode`・`CdiDeviceDir`）に残す。
  rootful の申告は `Unimplemented`
- 済み: 起動の前の拒否。ノードか中間ディレクトリを覆う `--tmpfs`・注入ディレクトリと、`Rootful` の申告は
  `LaunchOptions::with_cdi_device_nodes` が `InvalidArgument`、rootless 以外の権限モデルとの組は launch の冒頭が
  fork の前に `FailedPrecondition` で拒否する（init まで遅らせない）。Landlock の記録の上限（`MAX_MOUNTED_TARGETS`）は
  各段の上限の合算にした（CDI はノードの上限 × 深さの上限。入力の段で数え直さずに済み、合算も数千件で確保の上限として足りる）
- 済み: start の入力。起動オプション文書（`FCOPT1`）の `cdi-device`（名前）・`cdi-env`（create の時点で解決した env）を
  `ProductionStartDeps::prepare_cgroup` が cgroup を作る前に解決し直し、cgroup の計画へ載せる。`build_launcher` が
  tmpfs・注入・pid の TARGET を決めた後に起動オプションへ載せる。解決し直した env が記録と違えば `FailedPrecondition`
  （spec が create の後に書き換わったとき、launch と exec の env を食い違わせない）
- 済み: 文書の書き手（CRI の `cdi_devices`。上の「現状」の plugin-cri）
- 後続: hooks（#5573）、seccomp・`/proc` の Landlock の規則（#557）。CRI の `devices[]`（#5566）と CLI の `--device`（#5567）は GPU-9 の確定待ち
- 前提: 本番の start は rootless だけ（#2241）。rootless では device cgroup を付けず（`NotApplied(Rootless)`）、
  user namespace の中の `mknod` は `EPERM` になる。ノードはホストのノードの bind で供給する
  （[cdi-rootless-device-nodes.md](cdi-rootless-device-nodes.md)。2026-12-17 オーナー承認済み・#3000）

### C. 一般デバイスの `devices[]` も受け入れる

GPU-9 の確定とオーナー判断が要る。

## 受け入れの前に後続が満たす要件

- device cgroup（TASK-129）無しに `devices[]` を受けない
- rootless では device cgroup が効かない（GPU-4）。mknod の `EPERM` を黙ってホストの bind に縮退させない。[dev-default-mounts.md](dev-default-mounts.md)・`DeviceSupply::BindFromHost` と整合をとる。rootless の CDI `deviceNodes` をホストのノードの bind で供給する方式は [cdi-rootless-device-nodes.md](cdi-rootless-device-nodes.md)（#2986。2026-12-17 にオーナー承認済み、#3000）
- CDI spec ディレクトリは root 所有で他ユーザーが書けないことを検査する（PLUG-11 と同型）
- CDI hook は spec が指定するホスト側のバイナリを実行する。完全性（OWASP A08）のため、hook のパスの信頼を前提にする
- `host_path` は文字・ブロックデバイスであることを、symlink を辿らない fd 起点の stat で検証し、major / minor は stat の値を正とする
- `permissions` は `rwm` の部分集合であることを検証する

## 観察事項

`ContainerConfig.annotations` は cri が見ていないため、device plugin が従来の注釈（`cdi.k8s.io/*`）で CDI デバイスを要求しても黙って無視され、デバイス無しで起動する。分離を弱める方向ではないが、fail-closed の既定として拒否を推奨する。拒否するかはオーナー判断の事項で、本書の時点では挙動を変えない。
