# CRI の devices・CDI の受け入れ方針（判断記録）

CRI の `ContainerConfig.devices`（`Device{container_path, host_path, permissions}`）と `ContainerConfig.cdi_devices`（`CDIDevice{name}`）を受け入れるかの判断材料を整理する（CRI-2・GPU-1）。

> **位置づけ**: 案 B（下記。配線の境界は案 Y）を 2026-12-17 に採用した（窓口の判断）。それに伴う依存の拡大（supervisor → gpu で `serde-saphyr` が推移で入る）は 2026-12-17 に利用者が承認した（[記録コメント](https://github.com/Fandhe-AI/fandhe-container/pull/5546#issuecomment-7792754889)）。配線は [#2774](https://github.com/Fandhe-AI/fandhe-container/issues/2774) で行い、cri は `cdi_devices` を受け入れ、`devices` は `UNIMPLEMENTED` のまま拒否する（分離を緩めない）。案 C（一般デバイス）は未決（#2673）。

- 対象ビヘイビア: CRI-2・GPU-1。関連: GPU-2・GPU-3・GPU-4・GPU-8・GPU-9・OCI-4・SEC-1・PLUG-11
- タスク: TASK-114 追補・TASK-56。関連: #541・#60・#2606（受け入れ順序は [cri-config-acceptance.md](cri-config-acceptance.md) の順 11）

## 現状

- cri: `crates/cri/src/bundle/spec.rs` が `devices` の非空を `devices is not supported`（固定文言。値を含めない）の `UNIMPLEMENTED` で拒否する。両方あるときは `devices` の文言になる。
  `cdi_devices` は supervisor の文書と同じ上限（128 件・1 件 256 バイト）・形（`vendor/class=name` の ASCII 図形文字で `,` を含まない）・重複を検証し、
  違反は `cdi_devices is invalid` の `INVALID_ARGUMENT`。名前は予約注釈 `io.fandhe.container.cri.cdi-devices`（`,` 連結）で `CreateRequest` に載せる。
  これらは `CreateContainer` の入口で、記録の書き込みとイメージ展開の前に拒否する（#5570）。注釈の合計の上限（core の 4 KiB）も同じ
  文言で入口で見る。実行層が足す注釈（image-id・世代・image-root）の分は plugin-cri が `RuntimeAdapter::with_annotation_reserve` で
  渡して引く（image-root の長さは配置で変わり、cri からは見えない）。利用者の annotations が予約キーを持てば `annotations is invalid`
- plugin-cri: create が予約注釈の名前を解決し、起動オプション文書へ `cdi-device`・`cdi-env`・世代を書く（`cdi_options.rs`）。
  ID 単位のロックを core の create が終わるまで持ち、失敗したら書いた文書を消す。解決・書き込みに失敗したら core の create に入らない
- core: `linux.devices` は `UnappliedField::LinuxDevices`、`linux.resources.devices` は `UnappliedField::LinuxResourcesDevices` として create / start が拒否する。`exec/devices.rs` が作るのは OCI 既定の 6 デバイスだけ。`DeviceAllowList`（`cgroups/device.rs`）は封印され、公開の構築は固定表の `oci_default()` だけ（外部入力から major / minor を受ける経路は設計上作らない）
- gpu: CDI spec の解析・集計・usr-merge 正規化（TASK-126）、適用の部品（TASK-127・128・129・131）、名前（`vendor/class=name`）から spec を引く解決と `/etc/cdi`・`/var/run/cdi` の走査・所有者の検査（`cdi_resolve`）は実装済み。起動の経路へ配線したのは名前の解決・`deviceNodes`（rootless）・env・mounts・hooks（rootless）まで（下の「配線の現状」）
- 試験: `crates/cri/tests/bundle_spec.rs` の `cri2_gpu1_devices_are_rejected_with_fixed_message`・`gpu2_cri2_cdi_devices_are_validated_at_the_entry`、
  `crates/plugin-cri/tests/stale_cleanup.rs` の `gpu2_*`

## 依存の連鎖

受け入れは次の順に進める（1〜5 は適用の部品、6 が配線。GPU-3 の `/proc` の規則は #557 に残る）。

1. GPU-1（解析・集計。済み）
2. GPU-2（TASK-127・#546。mknod・bind・hook のホスト側実行）
3. GPU-4（TASK-129・#559。device cgroup の許可リスト）
4. GPU-3（TASK-128・#553。Landlock・seccomp）
5. GPU-8（TASK-131・#566）
6. cri の配線（CRI-2・#2774。`cdi_devices` だけ。CDI の mounts・hooks は #5573 で配線済み）

一般デバイスの `devices[]` は GPU-9 にかかり、spec 側で **検討中**のため確定扱いしない。確定は spec リポ側の課題である。core の `linux.devices` の解釈には OCI-4、権限の拡張の扱いには SEC-1 を併記する。

## 選択肢

### A. 判断が出るまで `UNIMPLEMENTED` を維持する（推奨・当面）

受けて値を捨てると、要求したデバイスが黙って無いコンテナが起動する。device cgroup 無しに付与すれば Docker・runc より弱い fail-open になる。どちらも作らない。

### B. TASK-127・129・128 の完了後に CDI だけ受け入れる

`cdi_devices` を gpu の適用へ配線する。名前から spec を引く解決は gpu（`cdi_resolve`）に置く。

配線の境界（#2774）: create / start を組み立てる crate（supervisor か cli）が gpu に依存し、core には gpu が core の型へ写したデータを受ける口だけを足す（依存は gpu → core の一方向のまま）。config.json の `linux.devices`・`linux.resources.devices` は `UnappliedField` のまま拒否する（CLI など CDI 以外の経路から外部の major / minor を入れない。core の device cgroup の許可リストの方針と同じ）。

配線の現状（#2774）:

- 済み: supervisor の `cdi_start` が名前を解決し、`deviceNodes` の cgroup の追加規則を core の `CgroupLimitPlan` へ載せる。
  未対応の edits（`additionalGids`・`intelRdt`）を含む要求は `Unimplemented` で拒否する（別 issue で扱う）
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
- 済み: hooks（#5573）。`CdiStartPlan::from_edits` が gpu の `validate_create_container_hooks` で検証して計画に持ち
  （`createContainer` 以外は `Unimplemented`）、start が cgroup を作る前に `CdiStartPlan::open_pre_pivot_hook` でホストの
  資格情報のまま実行ファイルと作業ディレクトリ（状態ルート直下の `@cdi-hooks/<id>/<起動ごとの一意名>`。0700）を検査して fd で持つ（不合格の
  監査は下の「受け入れの前に」）。core の init が pivot の前（`mount_binds` の後・`readonly_paths` の前。
  [gpu-rootfs-overlay](gpu-rootfs-overlay.md) の順序の契約）で検査済みの fd から実行する（段 `cdi_hooks`）。
  rootful は `Unimplemented`。start が hook を開いていない計画は、申告が何であっても起動の前に拒否する（`start_entry` の
  `apply_cdi`。hook を落として起動しない）。作業ディレクトリは、launch までに失敗した start が自分の分だけを消し（後始末が
  確かめられたとき）、残り（launch が成功した起動・再 launch の期限切れ・supervisor の異常終了の分）は delete の後始末が
  ID ごと消す（`store::remove_stale_bounded`。#5581）。hook が作った別 UID の物などで消せなければ残し、delete の警告の `message` で hook の
  場所が残ったと分かるようにする（`store::stale_removal_warning_message`。plugin-cri の `target` は `container_options` のまま）。同じ ID の
  create（`store::prepare_create`）がもう一度試し、また失敗したら分類だけを `cdi_hook_dir_removal_failed` の行に出して続ける。
  行は stderr の専用スレッドが書くため、単一スレッドを要する core の create の監査（SEC-4）より後に出す
  （`PreparedOptions::report_hook_dir_left`）。各 hook の成否と時間は
  `PrePivotReport`（#5585）で supervisor の `OpRecorder` へ写し、1 行 1 JSON の `start_metrics`（start の成功・失敗・
  期限切れのどれでも出る）と `restart_metrics`（再起動の launch。値は start からの累積）に op `pre_pivot_hook`・
  `pre_pivot_hook.<CODE>` で出す（REPAIR-4）。launch の期限で init ごと止めた途中の hook の分だけは出ず、
  `supervisor.start` の失敗として残る。start の手順 5 の計測（`supervisor.cdi_plan`・`supervisor.cdi_spec_read` と、cgroup の
  制限の適用の `cgroup.*`）も同じ記録器に入れ、途中で失敗した start でも同じ行に出す（#5561）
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
- 後続: seccomp・`/proc` の Landlock の規則（#557）。CRI の `devices[]`（#5566）と CLI の `--device`（#5567）は GPU-9 の確定待ち
- 前提: 本番の start は rootless だけ（#2241）。rootless では device cgroup を付けず（`NotApplied(Rootless)`）、
  user namespace の中の `mknod` は `EPERM` になる。ノードはホストのノードの bind で供給する
  （[cdi-rootless-device-nodes.md](cdi-rootless-device-nodes.md)。2026-12-17 オーナー承認済み・#3000）

### C. 一般デバイスの `devices[]` も受け入れる

GPU-9 の確定とオーナー判断が要る。

## 受け入れの前に後続が満たす要件

- device cgroup（TASK-129）無しに `devices[]` を受けない
- rootless では device cgroup が効かない（GPU-4）。mknod の `EPERM` を黙ってホストの bind に縮退させない。[dev-default-mounts.md](dev-default-mounts.md)・`DeviceSupply::BindFromHost` と整合をとる。rootless の CDI `deviceNodes` をホストのノードの bind で供給する方式は [cdi-rootless-device-nodes.md](cdi-rootless-device-nodes.md)（#2986。2026-12-17 にオーナー承認済み、#3000）
- CDI spec ディレクトリは root 所有で他ユーザーが書けないことを検査する（PLUG-11 と同型）
- CDI hook は spec が指定するホスト側のバイナリを実行する（OWASP A08）。hook の実行は次をすべて満たすときだけ受ける（#5573）
  - spec の出所: `/etc/cdi`・`/var/run/cdi` が root 所有で他ユーザーが書けない（gpu の `cdi_resolve` の所有者の検査。
    PLUG-11 と同型）。満たさなければ名前の解決で `PermissionDenied`
  - 実行ファイルの信頼: start がホストの mount namespace で、user namespace に入る前に `open_hook_executables` で検査する。
    supervisor が読める通常ファイル・実行ビットあり・group / other が書けない・所有者が root か supervisor の uid・
    スクリプト（`#!`）でない。祖先のディレクトリは所有者が同じ条件で group / other が書けない（sticky は可）。
    最終要素の symlink は辿り、開いた実体と正規化先の同一性を確かめる。検査した実体の fd を保持し、その fd から exec する
    （パスの再解決による差し替えを防ぐ）。不合格と読めない（`EACCES`）は `PermissionDenied` で拒否する（緩めない。
    namespace の中で見える overflow uid を信用しない）
  - 監査（SEC-4）: 実行ファイルの信頼の不合格は、拒否の前に監査へ 1 件残す（層 `plugin_trust`・理由 `cdi_hook_untrusted`・
    hook のパス・コンテナ ID。`EACCES` も信頼を確かめられないので含める。記録の成否は拒否を変えない）。存在しない（`NotFound`）・定義の誤り（`InvalidArgument`）は
    信頼の違反でないので記録しない。hook の実行の失敗（非ゼロの終了・時間切れ）は分離の違反でないので監査に入れず、
    start の失敗として返し、gpu の `CdiHookRunRecorder` で op の計測に残す（REPAIR-4）
  - 実行の権限: rootless の start だけで受ける（本番の start は rootless だけ。#2241）。hook はコンテナの init の子として、
    init と同じ namespace（user・mount ほか）の中で、コンテナの uid 0（ホストでは写像先の非特権 uid。SEC-5）として走る。ホストの root では走らない。rootful の申告では `Unimplemented` で拒否する
  - 実行の位置と環境: core の pre-pivot の段の `mount_binds` の後・`readonly_paths` の前（[gpu-rootfs-overlay.md](gpu-rootfs-overlay.md)
    の順序の契約）。ワークロードの seccomp・Landlock より前に走る。env は hook の指定分だけでホストの env を継承しない。
    時間切れ（既定 30 秒・上限 300 秒）で kill して回収する。最初の失敗で中止し、`pivot_root` へ進まない（fail-closed）
  - 満たせない間: 上の条件のどれかを確かめられない構成（rootful・hook の bundle を置く作業ディレクトリが信頼できない等）では
    hooks を含む要求を `Unimplemented` か `PermissionDenied` で拒否し、hook を落として起動しない
- `host_path` は文字・ブロックデバイスであることを、symlink を辿らない fd 起点の stat で検証し、major / minor は stat の値を正とする
- `permissions` は `rwm` の部分集合であることを検証する

## 観察事項

`ContainerConfig.annotations` は cri が見ていないため、device plugin が従来の注釈（`cdi.k8s.io/*`）で CDI デバイスを要求しても黙って無視され、デバイス無しで起動する。分離を弱める方向ではないが、fail-closed の既定として拒否を推奨する。拒否するかはオーナー判断の事項で、本書の時点では挙動を変えない。
