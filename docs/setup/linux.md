# Linux の配置手順

fandhe-container の実行ファイル（CLI・supervisor・特権ランチャー）を Linux に置く手順を定める。CLI の `start` は自分の実体と同じディレクトリの `fandhe-container-supervisor` を起動するため、CLI と supervisor は必ず同じディレクトリに置く。

- 対象ビヘイビア: SUP-14・CORE-6（関連: CLI-1・CLI-2・SEC-1・REPAIR-5）
- タスク: TASK-171 追補（#1721）・#2068。`start` の解決規則は TASK-79 追補（#1718）、`fandhe-container setup` はステップ `privileged-launcher-install` として rootful の手順を表示する（実行はしない。#1722）
- 設計: [privilege-separation.md](../design/privilege-separation.md) の「インストールスクリプト」

> 未検証の注記（REPAIR-3）: rootful の手順は `scripts/install-privileged-launcher.sh` の自己テスト（スタブのみ・root 不要）で確かめたもので、root での実機実行と検証は未実施である（#538・#539）。rootless の手順は CLI の結合試験（symlink 経由の `start`）に基づくが、実機での手順全体の通し確認は未実施である。rootless の範囲写像（subuid / subgid）の実機確認も未実施である（#1621）。rootless の `start` は supervisor が core の本番 launcher で起動するが（#1819）、委譲 cgroup の準備を含む実機での確認は未実施である（#2062）。rootful のインストールでは、非 root の呼び出し元で、CLI の実体の隣に信頼できる `fandhe-container-launcher`（root か呼び出し元の所有・group / other 書き込み不可・実行ビットつきの通常ファイル）があるときに限り、`start` がランチャーを選んで起動するが（#2442。uid 0 の呼び出し元はランチャーの選択より前に `privilege_gate` が拒否する）、ランチャー経由の本物の systemd-run・file capability・`setsid` を通す実機での確認は未実施である（#538・#539）。root（uid 0）で対象 ID が存在し `start` が権限モデルの検査に到達した場合は、`PERMISSION_DENIED`（終了コード 6）の恒久拒否で終わる（#2241 の決定 D1 A・#4709）。LDAP / sssd の環境での所有者名の解決と、ambient capability つきの構成で `getent` の子に capability が渡らないことも実機では未確認である（手順書は [subid-nss-ambient-getent.md](../verification/subid-nss-ambient-getent.md)・#2637）。

## 配置の規則

| ファイル | 役割 | 付与する権限 |
| -------- | ---- | ------------ |
| `fandhe-container` | CLI | なし（capability も setuid も付けない） |
| `fandhe-container-supervisor` | コンテナごとの監視プロセス | なし |
| `fandhe-container-launcher` | rootful の特権ランチャー | file capability（xattr 非対応なら setuid root）。rootful のみ |
| `fandhe-container-plugin-net` | rootful のユーザー定義ネットワークの plugin（任意） | なし。他の 3 つとは別の固定の場所に置く（「rootful」） |

- CLI と supervisor は起動契約（`FCSUP1`）の版が揃っている必要がある。別々の版を混ぜない
- `PATH` 上に symlink を置いて起動してもよい。CLI は `/proc/self/exe` の解決結果（実体のパス）を見るため、symlink の置き場所ではなく実体のディレクトリの supervisor を使う。`PATH` 探索・環境変数・引数による上書きは無い

## root（uid 0）のままでは start できない

uid 0（real / effective / saved / fs のどれかが 0）のままの `start` は、権限モデルの検査に到達すると
`PERMISSION_DENIED`（終了コード 6）で拒否される。未実装ではなく意図した恒久的な拒否である
（SEC-5・CORE-6・#2241 の決定 D1 A・#4709）。

- 理由: user namespace を作らずホスト root のまま動かすと、コンテナ内 root がホスト root そのものになり、
  非特権 UID への写像（SEC-5）が効かないため
- 代替: 非 root の利用者で起動する。既定は下の rootless。権限の昇格が要る構成では、下の rootful の手順で
  特権ランチャー（SUP-14）を置き、CLI は非 root のまま実行する（ランチャーは uid を 0 にしない）
- root で `fandhe-container doctor` を実行すると、user scope・ID 写像・ランチャーの検査を省いた通知
  （`*_CHECK_SKIPPED_AS_ROOT`）だけを出す

## rootful（インストールスクリプト）

root で次を実行する（スクリプト内で sudo は呼ばない）。入力元と許可済みの sha256 は 3 つとも必須で、入力元の symlink は不可。

```bash
scripts/install-privileged-launcher.sh \
  --launcher target/release/fandhe-container-launcher --launcher-sha256 <launcher の sha256> \
  --supervisor target/release/fandhe-container-supervisor --supervisor-sha256 <supervisor の sha256> \
  --cli target/release/fandhe-container --cli-sha256 <CLI の sha256>
```

- sha256 は 64 桁の 16 進で、配置するファイルの期待値を入力元とは別の経路で得る。リリース物ならば別の経路で配られた `SHA256SUMS`、手元でビルドしたならばビルド直後の信頼できる状態で `sha256sum target/release/...` を取って控えた値を使う。インストールの直前に入力元から計算し直した値では、差し替えを防げない
- 照合は配置先に複製した一時ファイルに対して行い、不一致なら `error: source-hash-mismatch`（終了コード 3）を出して何も置換しない。署名の検証は未実装

- 配置先は既定 `/usr/local/libexec/fandhe-container`。`--dest-dir <絶対パス>` で変えられる
- 配置先は根から全要素が root 所有・g/o 書き込み不可の通常ディレクトリでなければならない。満たさないときは補修せず終了コード 3 で止まる
- 3 ファイルは同じロックのもとで一組として置換し、途中で止まったら旧ファイルへ戻す。launcher にだけ file capability を付け、読み戻して照合する
- 成功すると stdout に `installed: method=file-capability dest-dir=<path>` の 1 行を出す

rootful のユーザー定義ネットワークの plugin（`fandhe-container-plugin-net`。NET-1・PLUG-11）も置くときは、上のコマンドに次の 2 つを足す。片方だけなら終了コード 2 で止まる。

```bash
  --plugin-net target/release/fandhe-container-plugin-net --plugin-net-sha256 <plugin-net の sha256>
```

- 配置先は `/usr/libexec/fandhe-container/plugins/fandhe-container-plugin-net` に固定で、`--dest-dir` では変わらない。supervisor が検証して起動するのは system の探索先 `/usr/libexec/fandhe-container/plugins/` の bin だけなので、CLI などと同じディレクトリに置いても見つからない
- 権限は root 所有（`root:root`）・`0755`（group / other は書き込み不可）で、capability は付けない。根から配置先までのディレクトリは root 所有・group / other 書き込み不可でなければならず、無ければ `0755` で作る
- sha256 の照合と属性の検証は、CLI・supervisor・launcher の置換より前に済ませる。plugin-net の置換は最後に行い、そこだけが失敗したときは CLI・supervisor・launcher は新しく、plugin-net は旧のまま（新規なら無いまま）になる。3 つは戻さず、`warning: plugin-net-not-replaced` と終了コード 1 で知らせる。同じコマンドの再実行で揃う
- 許可済みハッシュ一覧は書かない。置いた後に「plugin の許可済みハッシュ一覧（PLUG-11）」の手順で足す

配置後は非 root で `fandhe-container doctor` を実行し、`"check":"launcher"` の行でランチャーの信頼条件と file capability（または setuid root）が揃っていることを確かめる（#2599。hash / 署名は照合しない）。

`PATH` 上から呼べるようにするには、root が symlink を手作業で作る。スクリプトは作らない。

```bash
ln -s /usr/local/libexec/fandhe-container/fandhe-container /usr/local/bin/fandhe-container
```

symlink はインストーラの信頼チェーンの外にある。CLI と supervisor の間に権限の境界は無く（同一ユーザーで起動する）、特権経路はランチャーが自分の実体の隣の supervisor を自前で検証するため、symlink が昇格の経路にはならない。

## rootless（root 不要）

rootless（CORE-6 の既定）では launcher は使わず、スクリプトも不要である。利用者所有のディレクトリに CLI と supervisor を同じ場所へ置く。

```bash
install -d -m 0755 ~/.local/libexec/fandhe-container ~/.local/bin
install -m 0755 target/release/fandhe-container ~/.local/libexec/fandhe-container/fandhe-container
install -m 0755 target/release/fandhe-container-supervisor ~/.local/libexec/fandhe-container/fandhe-container-supervisor
ln -sf ~/.local/libexec/fandhe-container/fandhe-container ~/.local/bin/fandhe-container
```

- どちらにも capability も setuid も付けない
- `~/.local/bin` が `PATH` に入っていなければ追加する
- 置き場所とその祖先は、他の利用者が書き込めないようにする（g/o 書き込み不可）。CLI と supervisor の間に権限の境界は無いが、他人が書ける場所に置くとファイルを差し替えられる
- 更新するときは CLI と supervisor を同じ版で置き直す

## CRI の pod sandbox と保持役（rootless のみ。H6・#2877）

plugin-cri は rootless（非 root）で `RunPodSandbox` のたびに、supervisor の bin の `pod-holder` モードを pod の namespace の保持役として起動する。前提は次のとおり。

- supervisor の bin が plugin-cri の実体と同じディレクトリにあり、利用者（か root）所有・group / other 書き込み不可・利用者に読めること（0755 など）。満たさないと `RunPodSandbox` は `FAILED_PRECONDITION`（`supervisor executable is not trusted or not readable`）で失敗する
- 非特権 user namespace を作れること（Ubuntu 24.04 以降の `kernel.apparmor_restrict_unprivileged_userns=1` では `PermissionDenied` で失敗するため緩和が要る。subuid / subgid の範囲写像は次節）
- ホストに `/dev/shm` のディレクトリ（symlink でないもの）があること。保持役は自分の mount ns の `/dev/shm` に pod で共有する tmpfs（64 MiB）を載せるため、無ければ `RunPodSandbox` は保持役の起動で失敗する（#4821）。保持役の ns は private な複製で、ホストの `/dev/shm` は変わらない
- uid 0 の plugin-cri は起動時に止まる（下の「起動時の展開設定の権限の解決」）。start も `PERMISSION_DENIED` で恒久拒否する（#2241 の決定 D1 A・#4709）

POD のコンテナは保持役の user・ipc namespace に join する（H5・#2876 は配線済み）。保持役の netns を pod ネットワークへ渡す配線は未実装（H8・#2878）。
pod の `/dev/shm` は、ipc が `POD` で CRI mounts に `/dev/shm` が無いコンテナが共有する（#4823・S3。条件は [cri-config-acceptance](../design/cri-config-acceptance.md)「pod の ipc 共有の受け入れ方式」）。特権ランチャー経由の構成（supervisor が ambient capability つき）では `--pod-shm` を `Unimplemented` で拒否するため、ipc `POD` の CRI コンテナは Start できない（オーナー決定 2026-11-19。縮退させずに受け入れる）。

## containerd の shim（rootless のみ。#3684）

`containerd-shim-fandhe-container-v2`（`fandhe-container-plugin-cri` が持つ bin。CRI-5）は、containerd が exec する shim v2 で、本番の実行層（`CoreLifecycleRuntime`）を登録する。supervisor は shim の実体と同じディレクトリの固定名（`fandhe-container-supervisor`）から解決するため、同じディレクトリに置く。特権ランチャーは置かない（置くと rootful のインストールとみなされる）。

```bash
cargo build --release -p fandhe-container-plugin-cri -p fandhe-container-supervisor
install -m 0755 target/release/containerd-shim-fandhe-container-v2 ~/.local/libexec/fandhe-container/containerd-shim-fandhe-container-v2
install -m 0755 target/release/fandhe-container-supervisor ~/.local/libexec/fandhe-container/fandhe-container-supervisor
```

- 対応は rootless だけである。uid 0 の shim（rootful の containerd と、rootlesskit 配下で euid が 0 になる構成）では Create は通るが Start が `PERMISSION_DENIED` で恒久拒否される（権限検査に到達した場合。それより前に、plugin の実体の隣に supervisor が無ければ `FAILED_PRECONDITION` が返る）（#2241 の決定 D1 A・#4709）
- 動く構成は、非 root で直接起動した containerd 2.x を、委譲 scope（`systemd-run --user --scope -p Delegate=yes`）の中で動かす構成である。shim は containerd の環境（`XDG_RUNTIME_DIR`・user manager）と cgroup を継ぐ。実機での通しは `crates/plugin-cri/tests/shim_v2_containerd_real.rs`（手順は [real-machine-tests.md](../verification/real-machine-tests.md)。CI の platform-ci〔ubuntu〕で実行（#4104）。ランナー以外の実機での記録は #3685）
- `delete` action（containerd が shim の死後に呼ぶ。#4151・#4152・#4153）は、残ったコンテナを止めて回収し、終了状態を返す。記録が無い・回収済みのときは固定の応答で冪等に成功する。Creating の記録と supervisor が居ない Running の記録は回収せずエラーを返す（クラッシュ復旧の GC・手動回収に任せる）。非 Linux は引数の検証だけ。詳細は [shim-v2-production-binary.md](../design/shim-v2-production-binary.md) D6
- shim の隣の supervisor の bin は、`RunPodSandbox` の保持役と同じ基準で検査される（利用者か root の所有・group / other 書き込み不可・利用者に読める通常ファイル・置き場所の祖先も他の利用者が書けないこと）。exec は検証済み fd で起動する。満たさないと exec は `FAILED_PRECONDITION`（`supervisor executable is not trusted or not readable`）で失敗する。上の `install -m 0755` の手順どおりなら通る（CRI-5・SEC-1・PLUG-11・#4499）
- exec（`Exec`・`Start(exec_id)`）は rootless で supervisor の stream-exec helper 経由で動く（#4149）。ただし env・cwd（`/` 以外）・user・stdio の FIFO・terminal は `UNIMPLEMENTED` のため、containerd の CRI が作る stdio つきの exec はまだ通らない（REPAIR-3）
- 未実装（REPAIR-3）: `-publish-binary` によるイベントの publish。macOS・Windows では Shutdown だけを処理する縮退（[shim-v2-production-binary.md](../design/shim-v2-production-binary.md)）

## rootless の範囲写像（subuid / subgid）

rootless の `start` は、`/etc/subuid` と `/etc/subgid` の設定で ID 写像を選ぶ（CORE-6・SEC-5・#2243）。

| `/etc/subuid` | `/etc/subgid` | 結果 |
| ---- | ---- | ---- |
| 自分の行あり | 自分の行あり | 範囲写像（コンテナ 0 → 自分の uid / gid、1 以降 → 設定の範囲）。`uidmap` パッケージの `/usr/bin/newuidmap`・`/usr/bin/newgidmap` が要る |
| 無い（ファイル無し・自分の行無し） | 無い（同） | 1 対 1 写像（コンテナ 0 → 自分の uid / gid のみ） |
| 片方だけ | — | `FAILED_PRECONDITION` で起動しない（1 対 1 へ黙って縮退しない） |
| 読めない・書式不正 | — | `FAILED_PRECONDITION` で起動しない |

- helper 経由の範囲写像には Linux 6.9 以降（pidfd のプロセスグループ送信）が要る。満たさないカーネルでは helper を起動する前に `FAILED_PRECONDITION` で拒否する（CORE-6・SEC-5・#2644。本番の起動は Landlock ABI 6〔Linux 6.12 以降〕が必須のため、通常は満たされる。`doctor` が範囲写像になる設定のとき `start` の前に `ID_MAP_HELPER_KERNEL_UNSUPPORTED` / `ID_MAP_HELPER_PIDFD_UNAVAILABLE` で知らせる。#2715）
- 注入ファイル（secret）を置く memfd の「実行できない」保証（`F_SEAL_EXEC`）は Linux 6.3 以降に限る。本番の起動は Landlock ABI 6（6.12 以降）が必須のため通常は満たされる（SEC-5・CORE-6・#2759。`docs/design/rootless-id-map-holder.md`）
- 自分の行は、ユーザー名（`alice:100000:65536`。ダミーの値）か数値の uid で書く。名前は `/etc/passwd` から実効 uid で引き、行が無いときだけ NSS（固定パスの `getent passwd <uid>` を 5 秒の期限つきで実行）で引く。環境変数 `USER` は使わない（#2390・SEC-5・CORE-6。`docs/design/subid-owner-resolution.md`）
- `getent` は `/usr/bin/getent` などの固定候補だけを見る（`PATH` は探索しない）。実体と祖先ディレクトリが root 所有で group / other から書き込めないことが条件で、満たさないときは NSS を引かず、数値 uid の行だけで照合する（`doctor` が `SUBID_OWNER_LOOKUP_UNAVAILABLE` で通知する）
- LDAP・sssd の停止などで NSS の参照が失敗・期限切れになると、`start` は 1 対 1 へ縮退せず `FAILED_PRECONDITION` / `TIMEOUT` で止まる（`doctor` は `SUBID_OWNER_LOOKUP_FAILED`。警告）
- `getent` が使えず（`/etc/passwd` にも行が無い）、`/etc/subuid`・`/etc/subgid` に名前で書かれた行がある構成では、自分の行か判定できないため `start` は拒否する（`doctor` は `SUBID_OWNER_UNDETERMINED`。警告）。第 1 欄に数値の uid を書くか、信頼できる `getent` を入れる（#2545）
- `/etc/nsswitch.conf` の `subid:` で範囲を NSS から配る構成（libsubid・sssd・FreeIPA）は未対応で、`subid:` の最初の語が `files` 以外のとき（大文字小文字を区別しない。shadow 4.13 の `nss.c` と同じ判定）`start` は拒否する（`doctor` は `SUBID_NAME_SERVICE_UNSUPPORTED`。読めない・NUL などで判定できないのは `NSSWITCH_UNUSABLE`）。範囲は `/etc/subuid`・`/etc/subgid` のファイルに書く（#2545）
- 範囲があるのに `uidmap` が無い・検証に通らないときも起動に失敗する（1 対 1 へ縮退しない）
- これらの前提は `fandhe-container doctor` で `start` の前に確かめられる（読み取りのみ。`start` と同じ判定を使う。CORE-6・SEC-5・#2387）。主な `code` は、`SUBORDINATE_IDS_INCOMPLETE`（片方だけ）・`SUBUID_UNUSABLE` / `SUBGID_UNUSABLE`（読めない・書式不正）・`SUBORDINATE_ID_RANGE_INVALID`（範囲を写像にできない）・`ID_MAP_HELPER_NOT_FOUND` / `ID_MAP_HELPER_UNTRUSTED`（`newuidmap` / `newgidmap` が無い・信頼できない。欠けた側ごとに 1 件）・`ID_MAP_HELPER_KERNEL_UNSUPPORTED`（pidfd のグループ送信が使えない。Linux 6.9 未満など）・`ID_MAP_HELPER_PIDFD_UNAVAILABLE`（自プロセスの pidfd を開けない）で、いずれも警告（終了コード 3）。`SUBORDINATE_IDS_NOT_CONFIGURED`（1 対 1 写像になる）は通知のみで終了コードは 0 のまま
- 起動したコンテナにどの写像が効いているかは、`state.json` の `launchIsolation.id_mapping` と、supervisor の `inspect` 出力の `idMapping` で確かめられる（CORE-6・REPAIR-4・#2388）。`model` は `single`（1 対 1）か `subordinate`（範囲写像）で、`uid` / `gid` はコンテナ側先頭・ホスト側先頭・個数の配列である（`inspect` では `containerId`・`hostId`・`size`）。この記録を作る前の `state.json` では `null` になる（1 対 1 とは推測しない）。記録は観測用で、写像の選択には使わない

## 起動の前提（systemd の user マネージャ）

rootless の `start` は supervisor を `systemd-run --user --scope` で包んで起動する（CORE-3・CORE-4）。次を満たす環境が前提になる。

- `systemd-run` が固定の場所（`/usr/sbin`・`/usr/bin`・`/sbin`・`/bin`・NixOS の `/run/current-system/sw/bin`）にある。`PATH` は探さない。実体が root か実行ユーザー所有の通常ファイルで、group / other から書き込めず、祖先ディレクトリも同じ条件であること（plugin の信頼の基準 PLUG-11 と同じ。sticky bit は例外にしない）。マルチユーザー構成の Nix の `/nix/store`（group 書き込み可・sticky）は祖先として拒否される可能性があり、実機では確かめていない
- `XDG_RUNTIME_DIR` が絶対パスで、`$XDG_RUNTIME_DIR/systemd/private` に自分のソケットがあり、実際に接続できる（systemd のログインセッションまたは `loginctl enable-linger` で user マネージャが動いている）。ファイルだけ残って listener がいない死んだソケットは、doctor が `USER_MANAGER_SOCKET_REFUSED` で報告する

満たしているかは読み取り専用の診断で確かめられる。

```bash
fandhe-container doctor
```

診断は stdout に JSON Lines で出る（`code` と対処 `remediation` つき）。終了コードは、前提が満たされない警告があれば 3、判定できなければ 4、問題がなければ 0 である。root で実行すると検査を省く。rootless の ID 写像の前提（subuid・subgid・`newuidmap` / `newgidmap`）も検査する（上の節）。doctor は実行した CLI 自身の cgroup が委譲されているかも検査する（`delete` と同じ検出）。委譲されていないこと（`CGROUP_NOT_DELEGATED`）は `start` に影響しないため通知のみで、終了コードは 0 のままである。

`delete` は cgroup の配置を記録したコンテナを消すとき、実行中の cgroup が委譲されている必要がある。通常のログインセッション（SSH・TTY ログイン）の cgroup は委譲されていないため、そのまま実行すると失敗する（事前に doctor の `CGROUP_NOT_DELEGATED` で確かめられる）。委譲されたスコープの中で実行する。

## 状態ルートとイメージルートの置き場所

状態ルート（`--root`）とイメージルート（`--image-root`）は、ローカルのファイルシステム（tmpfs・ext4・xfs・btrfs など）に置く。
FUSE（sshfs など）とネットワークのファイルシステム（NFS・SMB など）の上は対象外である（REPAIR-5・CLI-1・#4785）。

- 既定の場所: 状態ルートは rootless で `$XDG_RUNTIME_DIR/fandhe-container`、イメージルートは `<状態ルート>/.cri/images`。
  多くの環境でローカルの tmpfs になる
- 起きること: 下のデーモンや接続先が応答しなくなると、CLI のコマンドがストアを開けず 10 秒で `TIMEOUT`（終了コード 7）になるか、
  開いた後に止まって戻らなくなることがある
- 確かめ方: `findmnt -T <ルートのパス>` の `FSTYPE` を見る（`fuse.*`・`nfs`・`cifs` なら対象外）
- 対処: 接続先やデーモンを復旧させる。戻らないときは、コマンドを止めてからそのファイルシステムをアンマウントし、
  ローカルのパスを `--root`・`--image-root` に指定し直す。FUSE の待ちは `SIGKILL` でも終わらないことがあり、
  その場合はデーモンの復旧かアンマウントが先になる

どの操作に期限があるかの一覧と理由は [cli-store-io-deadlines.md](../design/cli-store-io-deadlines.md) にある。

## CRI plugin（`fandhe-container-plugin-cri`）を使う場合

CRI plugin の `start`・`kill`・`stop`・`delete` は CLI と同じ経路で supervisor を使う（#2434・CRI-2）。

- `fandhe-container-supervisor` を plugin の実体（`fandhe-container-plugin-cri`）と同じディレクトリにも置く。CLI の `start` と同じ規則で、`PATH` 探索・環境変数・引数による上書きは無い。見つからなければ `FAILED_PRECONDITION`
- 前項の bin は、`RunPodSandbox` の保持役・CRI の Exec の helper・`start`（ランチャーを使わない直接経路）が同じ基準で検査する（利用者か root の所有・group / other 書き込み不可・祖先も他の利用者が書けない・利用者に読める通常ファイル）。満たさないと `FAILED_PRECONDITION`（`supervisor executable is not trusted or not readable`）で失敗する。`start` の直接経路は `systemd-run` がパスで exec するため、検査から exec までに差し替えの窓が残る（同じ uid か root のみ。CRI-6・SEC-1・PLUG-11・#4499）
- plugin のプロセスの環境に `XDG_RUNTIME_DIR` が必要（user マネージャへの到達に使う）。上の「起動の前提」を同じく満たすこと
- cgroup の配置を記録したコンテナの `delete` は、plugin プロセス自身の cgroup が委譲されている必要がある（CLI の `delete` と同じ検出で、検出に失敗すると記録を残したまま失敗する）。plugin を委譲されたスコープの中（例: `systemd-run --user --scope -p Delegate=yes -- fandhe-container-plugin-cri ...`）で動かす
- `start` の権限モデルは CLI と同じ規則（plugin の実体の隣に信頼できるランチャーがあればランチャー経由。uid 0 の `StartContainer` は gRPC のステータス `PERMISSION_DENIED` で恒久拒否（本番の plugin は uid 0 ではその前に起動時に止まる。下の「起動時の展開設定の権限の解決」）（権限検査に到達した場合。それより前に、plugin の実体の隣に supervisor が無ければ `FAILED_PRECONDITION` が返る）。CLI の終了コード 6 は `fandhe-container start` の契約で、CRI の RPC には当たらない。#2442・#2241 の決定 D1 A・#4709）。インストールスクリプトは plugin を置かない。実機での通しは未確認（#850・#2062）

```bash
systemd-run --user --scope -p Delegate=yes -- fandhe-container delete <id>
```

- 範囲写像から 1 対 1 写像へ変えた後（`/etc/subuid`・`/etc/subgid` の自分の行を外した後）は、前に展開した rootfs を
  plugin が消せず、回収のログが失敗を出し続ける。手順は [rootfs-reclaim-recovery.md](rootfs-reclaim-recovery.md)

### 起動時の展開設定の権限の解決

plugin は起動時、要求を受け付ける前に、イメージ展開に使う権限モデルを `start` と同じ解決
（上の「rootless の範囲写像」の選択）で決める（SEC-5・OCI-1・CRI-2・#4764）。
解決に失敗すると plugin は起動しない（終了コード 1。pull や `StartContainer` まで進まない）。
uid 0 の拒否は監査 relay・状態ルート・インスタンスロック・`--op-stats-file` の置き先を作る前に行うため、何も残らない（#5206）。
stderr の固定行で原因を見分ける。

| stderr の行 | 原因 | 対処 |
| ---- | ---- | ---- |
| `error: PERMISSION_DENIED: the rootful privilege model is permanently refused by policy (SEC-5)` | uid（real / effective / saved / fs）のどれかが 0 のまま起動した | 非 root の利用者で起動する（上の「root（uid 0）のままでは start できない」） |
| `error: FAILED_PRECONDITION: cannot determine the plugin process credentials` | 起動時に `/proc/self/status` を読めない・書式が壊れている | `/proc` のマウントを確かめる |
| `error: FAILED_PRECONDITION: failed to resolve the image extraction privilege` | subuid / subgid が片方だけ・読めない・書式不正、自分の名前を `/etc/passwd`・`getent` で決められない | 上の「rootless の範囲写像」の表に合わせて直し、`fandhe-container doctor` で確かめる |
| `error: DEADLINE_EXCEEDED: failed to resolve the image extraction privilege` | NSS の参照（`getent`）が期限切れになった | LDAP・sssd などの NSS を復旧するか、`/etc/subuid`・`/etc/subgid` の第 1 欄を数値の uid にする |

### CRI ストリーミング（Exec・Attach・PortForward）の待ち受け

plugin は CRI ストリーミングの URL の先として TCP の待ち受けを開く。既定は `127.0.0.1` の空きポートで、外部には公開しない（kubelet と同じホストで使う場合はそのままでよい）。

別ホストの kubelet から到達させる必要があるときだけ、次の引数で明示的に外部へ公開する（#4110・CRI-6）。

```bash
fandhe-container-plugin-cri --socket <PATH> \
  --streaming-bind 0.0.0.0:10010 --streaming-allow-external --streaming-advertise 192.0.2.7
```

- `--streaming-allow-external` は loopback 以外の `--streaming-bind` と組で指定する。`0.0.0.0`・`::` で待ち受けるときは、発行 URL に載せる到達可能な `--streaming-advertise`（具体的なユニキャスト IP）が必須。不正な組み合わせは起動しない（終了コード 2）
- ストリーミングには TLS も認証も無い。URL に含まれる使い捨てトークン（単回使用・有効期間 60 秒）が唯一の認可なので、公開するときはファイアウォール等でアクセス元を kubelet に限るなど前段の守りを必ず置く
- 外部公開で待ち受けたときは、起動時に stderr へ警告の 1 行（`cri_streaming_external_exposure`）を出す
- 設計は `docs/design/cri-streaming-server.md`

## plugin の許可済みハッシュ一覧（PLUG-11）

plugin は、自分のスコープの許可済みハッシュ一覧に sha256 が載っているときだけ起動する（設計は [plugin-hash-allowlist.md](../design/plugin-hash-allowlist.md)、2026-11-13 に #2231 で承認）。

> 現状（REPAIR-3）: Linux の CLI は plugin を起動しないため、一覧を読まない。一覧の読み込みと照合は core に実装済み（#4670・#4671）で、Linux で一覧を使う最初の経路は supervisor による `fandhe-container-plugin-net` の起動である。その bin は create_network・delete_network・attach・detach の受け口まで実装してあり（#4723・#4724。引数 `--state-root=<絶対パス>` が必須）、起動前の検証と一覧の照合も supervisor に実装済み（#4725）だが、起動の結線（#3074）は未実装。下の手順は、結線が入ったときに使う一覧の作り方である。

- 置き場所（固定。フラグ・環境変数・`--root` で変える経路は無い）:
  - system: `/usr/libexec/fandhe-container/plugins/allowed-sha256sums`
  - user: `$XDG_DATA_HOME/fandhe-container/plugins/allowed-sha256sums`（`XDG_DATA_HOME` が絶対パスのときだけ。無ければ `~/.local/share/fandhe-container/plugins/allowed-sha256sums`）
- 照合はスコープごと: system の plugin は system の一覧、user の plugin は user の一覧だけで照合する。`PATH` 探索で見つかった候補は登録の前に除く
- 形式: `sha256sum` の出力の行。ラベル（ファイル名）部分は照合に使わない
- 一覧ファイルも plugin と同じ所有者・モード・祖先の検査を受ける
- 載せる対象は、そのスコープに置く plugin の bin
- `fandhe-container-plugin-net` は system だけに置く（#4725。理由は [privilege-separation.md](../design/privilege-separation.md) 7 章）。特権を引き継いで動くため、supervisor は user の置き場を見ない
- `fandhe-container-plugin-net` の bin・一覧・それぞれの祖先のディレクトリ（bin や一覧が symlink なら、実体とその祖先も）は、すべて root 所有にする。利用者の所有が 1 つでもあれば supervisor は拒否する。`cp -a` は元の所有者を残すので、`install -o root -g root` で置く

system スコープの例（root が要る。fandhe-container は実行しない）。bin を「rootful」のインストールスクリプトで置いたなら、最初の 2 行は要らない:

```bash
sudo install -d -o root -g root -m 0755 /usr/libexec/fandhe-container/plugins
sudo install -o root -g root -m 0755 fandhe-container-plugin-net /usr/libexec/fandhe-container/plugins/
sha256sum /usr/libexec/fandhe-container/plugins/fandhe-container-plugin-net \
  | sudo tee -a /usr/libexec/fandhe-container/plugins/allowed-sha256sums
```

user スコープの例（`XDG_DATA_HOME` を使わない場合）:

```bash
sha256sum ~/.local/share/fandhe-container/plugins/fandhe-container-plugin-<名前> \
  >> ~/.local/share/fandhe-container/plugins/allowed-sha256sums
```

- bin を差し替えたら、一覧から古い行を消してから新しい行を足す（古い行が残ると、差し替え前の bin も通る）
- 一覧は呼び出しごとに読み直し、キャッシュしない
- 一覧が無ければどの plugin も拒否し、読めない・信頼できない・形式が不正なら誤りで止まる。macOS の CLI では、それぞれ `plugin hash allowlist is missing`（`FAILED_PRECONDITION`・5）と `plugin hash allowlist is untrusted or malformed`（`PERMISSION_DENIED`・6）を出す
