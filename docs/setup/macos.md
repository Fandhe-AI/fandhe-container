# macOS セットアップ前提条件

macOS 利用者が fandhe-container を使う前に整えておく前提条件（対応版・Virtualization.framework の entitlement とコード署名・ゲストカーネルと initrd の用意）を定める。実装済みのものと未実装・判断待ちのものを分けて書く。

- 対象ビヘイビア: MAC-1・CLI-2・MVM-5（関連: CLI-1・MAC-4・PLUG-11・OCI-5・MVM-1・MVM-4・REPAIR-3）
- タスク: TASK-80 追補・TASK-64・TASK-192.19
- 関連 issue: #3801・#3800・#3803・#3988・#4015・#3997・#3783・#2602・#2452・#1906（既定方式）・#1628（実機確認）・#1867・#1868・#1869・#2231・#2232・#2431・#1823

> 未検証の注記（REPAIR-3）: 本書は実装（`crates/platform-macos`・`crates/cli`・`guest/kernel/`・`scripts/build-guest-initrd.sh`）と `docs/verification/real-machine-tests.md` の手順に合わせて書いたもので、macOS 実機では未確認である。実機での確認は #1628（人間担当）で行う。microVM（Hypervisor.framework）の節は `crates/microvm`・`fandhe-container-plugin-microvm` と `docs/verification/real-machine-tests.md` の実機前提テストの項に合わせたもので、合成ゲストまでの実機確認は #3803（macOS 27.2・Apple M4 Max）で済み、実 Linux ゲストの確認は #3988（人間担当）で行う。一次資料で確かめられていない事項は「要確認」と明記している。

## 現状（実装済みと未実装）

| 項目 | 状態 | 備考 |
| ---- | ---- | ---- |
| VM の設定・起動・停止、virtiofs のデバイス構成、ゲスト内 mount の指示と報告の検証（`crates/platform-macos`） | 実装済み（実機未確認） | 実行前提は entitlement とコード署名（下記）。実機確認は #1628 |
| macOS backend plugin（`fandhe-container-plugin-macos`）の UDS 越しの create / start / stop / kill / delete / state | 実装済み（実機未確認） | create は bundle の `config.json` と固定の設置場所の kernel・initrd から組む。bind mount は共有ルート配下の読み取り専用のディレクトリだけ（#2281） |
| microVM（Hypervisor.framework。`crates/microvm` の `hvf`・`fandhe-container-plugin-microvm` の start / stop） | 実装済み（実機確認は合成ゲストまで） | 実行前提は `com.apple.security.hypervisor` の署名と Apple Silicon の macOS 15 以降（「microVM（Hypervisor.framework）の entitlement とコード署名」節）。合成ゲストの記録は #3803、実 Linux ゲストは #3988 |
| ゲストカーネル・initrd のビルドスクリプト | 実装済み（macOS ホストでのビルド・リンクと VM での起動は未確認） | `make guest-kernel-build`・`make guest-initrd-build` |
| `fandhe-container setup` の手順表示 | 実装済み | 表示のみ。検出も適用もしない |
| CLI から plugin を起動する経路と RPC | 起動と死活確認まで実装済み（#4684・#4705。設計は #1869、2026-11-13 に #2232 で承認） | 検証を通った plugin を起動して `ping` を 1 往復させるが、都度起動ではコマンドをまたいでコンテナを保てないため、日常操作コマンドは `FAILED_PRECONDITION`（5）で fail-closed に止まる（#370） |
| macOS の plugin の信頼性検証（PLUG-11） | core・CLI とも実装済み（#1865・#1867。所有者・モード・祖先・symlink 実体・拡張 ACL） | 拒否は `PERMISSION_DENIED`（6）・`platform backend plugin failed trust verification`、候補なしは `FAILED_PRECONDITION`（5）・`platform backend plugin is not installed`。許可済みハッシュ一覧は読み込み済み（#4697）で、一覧が無ければ `plugin hash allowlist is missing`（5）。検証と死活確認を通っても `platform backend plugin cannot keep containers across commands`（5）で止まる（#4705・#370） |
| `setup` のステップの自動検出・適用 | 未実装（TASK-125） | |

判断待ち:

- 既定方式（常駐 VM の共用）の未決事項: #1906（`docs/design/macos-shared-vm.md`、承認待ち）
- 状態ルートの既定: #2431（`docs/design/macos-state-root.md`。案 A 承認済み: 既定なし・`--root` 必須で `FAILED_PRECONDITION`。#4665）

## `fandhe-container setup` の表示

macOS で `fandhe-container setup` を実行すると、次の 3 ステップを 1 行 1 JSON で表示する（CLI-1・CLI-2。#2452）。各行の `instructions` は本書の該当節と同じ手順の固定文言（英語）で、CLI は表示するだけで実行しない。

| ステップ ID | 本書の節 | 管理者権限 |
| ----------- | -------- | ---------- |
| `virtualization-entitlement` | entitlement とコード署名 | 不要 |
| `macos-min-version` | macOS の版 | 不要 |
| `hypervisor-entitlement` | microVM（Hypervisor.framework）の entitlement とコード署名 | 不要 |

- `hypervisor-entitlement` は条件 `microvm`（出力の `condition` フィールド。microVM バックエンドを使うときだけ要る。MVM-5）つきで、macOS の既定（Virtualization.framework）には不要。条件つきのため終了コードには影響しない
- `setup` は macOS の版も署名も検出・変更しない。ステップが残るため終了コードは 8（`UNIMPLEMENTED`）になる
- ステップの検出・適用は `setup` の範囲外で、plugin 経由の将来仕様（TASK-125。#1869 の設計）である（REPAIR-3）

## macOS の版

ステップ ID: `macos-min-version`。対象: MAC-1

- macOS 13 以上は Virtualization.framework を使うための暫定の最低版で、spec では未定義である。確定したら spec 側の更新が必要になるため、ユーザーへ報告する
- 確認コマンド:

  ```sh
  sw_vers -productVersion
  ```

- 上の暫定最低版は Virtualization.framework の分である。microVM（Hypervisor.framework）のバックエンドは macOS 15 以降を要する（「microVM（Hypervisor.framework）の entitlement とコード署名」節）
- fandhe-container は macOS の版を確認も更新もしない
- 対象は Apple Silicon だけで、Intel Mac は対象外（ゲストカーネルは arm64 のみ・#1823。CI の型検査も `aarch64-apple-darwin` だけで `x86_64-apple-darwin` は足さない・2026-12-10 の利用者の判断・#2656）

## entitlement とコード署名

ステップ ID: `virtualization-entitlement`。対象: MAC-1

- 署名の対象は backend plugin の `fandhe-container-plugin-macos` である。CLI やほかのバイナリではない
- 必要な entitlement は `com.apple.security.virtualization` のみ。ad-hoc 署名でよい
- entitlements の plist は次のとおり（`crates/platform-macos/tests/vm_boot.entitlements` と同じ内容。同ファイルを流用してよい。XML コメントは足さない。コメント内の `--` を `codesign` が構文エラーにし、`plutil -lint` では検出できない）:

  ```xml
  <?xml version="1.0" encoding="UTF-8"?>
  <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
  <plist version="1.0">
  <dict>
      <key>com.apple.security.virtualization</key>
      <true/>
  </dict>
  </plist>
  ```

- 署名コマンド（`<...>` は環境に合わせて置き換える）:

  ```sh
  codesign --sign - --force --entitlements <plist のパス> <fandhe-container-plugin-macos のパス>
  ```

- 再ビルドすると署名が外れるため、ビルドのたびに署名し直す
- 署名の確認方法（例: `codesign --display --entitlements - <パス>`）は一次資料で確かめていないため要確認
- 注意: この entitlement は、署名したバイナリに VM の作成を許す。`fandhe-container-plugin-macos` 以外に付けない。sudo も SIP の変更も要らない。fandhe-container はバイナリへの署名を行わない

## microVM（Hypervisor.framework）の entitlement とコード署名

ステップ ID: `hypervisor-entitlement`（条件 `microvm`）。対象: MVM-5・MAC-1。

- 署名の対象は microVM の backend plugin `fandhe-container-plugin-microvm` である。手元で実機前提テスト（`hvf_device`・`hvf_microvm`・plugin-microvm の E2E。手順は `docs/verification/real-machine-tests.md`）を回す場合は、その試験バイナリにも同じ署名が要る。CLI やほかのバイナリではない
- 必要な entitlement は `com.apple.security.hypervisor` のみ（[Apple の entitlement のページ](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.hypervisor)）。`com.apple.vm.hypervisor` は macOS 10.15 以前向けで、本バックエンドは macOS 15 以降が対象のため不要
- entitlements の plist は次のとおり（`crates/microvm/tests/hvf.entitlements` と同じ内容。同ファイルを流用してよい。XML コメントは足さない。コメント内の `--` を `codesign` が構文エラーにし、`plutil -lint` では検出できない）:

  ```xml
  <?xml version="1.0" encoding="UTF-8"?>
  <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
  <plist version="1.0">
  <dict>
      <key>com.apple.security.hypervisor</key>
      <true/>
  </dict>
  </plist>
  ```

- 署名コマンド（`<...>` は環境に合わせて置き換える）:

  ```sh
  codesign --sign - --force --entitlements <plist のパス> <fandhe-container-plugin-microvm のパス>
  ```

- 再ビルドすると署名が外れるため、ビルドのたびに署名し直す。`CARGO_TARGET_DIR` を変えるとバイナリの場所も変わる
- 許可済みハッシュ一覧に載せる値は署名後のバイナリの sha256 とし、再ビルドと再署名のたびに取り直す（#1539。一覧の作り方は「許可済みハッシュ一覧」節）
- 対応環境: Apple Silicon の macOS 15 以降のみ。macOS 15 未満は `UNIMPLEMENTED`（`hypervisor GIC requires macOS 15 or later`。GICv3 の `hv_gic_*` API の版による）、Intel Mac（macOS の x86_64）でも plugin-microvm は `UNIMPLEMENTED` になる
- 実機の記録（macOS 27.2・Apple M4 Max・#3803）: ad-hoc 署名（`--sign -`）で `hv_vm_create` は成功し、entitlement が無いときの戻り値は `HV_DENIED` だった。実装は `HV_DENIED` を `PermissionDenied`（CLI では `PERMISSION_DENIED`）に写す（`crates/microvm/src/hvf_abi.rs`）
- 実機の上限の記録（macOS 27.2・Apple M4 Max・#3997）: IPA 幅は既定 36 ビット・最大 40 ビット、`hv_vm_get_max_vcpu_count` は 64 だった。実装の上限（IPA 36 ビット・vCPU 32 台）はこの範囲に収まる。64 は照会した値で、他の機種・版の値は見ていない
- 注意: この entitlement は、署名したバイナリに VM の作成を許す。`fandhe-container-plugin-microvm`（と手元の実機前提試験バイナリ）以外に付けない。試験バイナリの署名は手元の確認用で配布しない。sudo も SIP の変更も要らない。fandhe-container はバイナリへの署名を行わない

## ゲストカーネルと initrd の用意と配置

- カーネル: `make guest-kernel-build` で作る。出力は `target/guest-kernel/<guest/kernel/source.lock の版>/arm64/Image`（ほかに `config`・`build-info.txt`）。GPL-2.0 で、ソース提供の材料と取得物の sha256 照合は `guest/kernel/README.md` にある。tarball の署名検証は未確認。ビルド環境のユーザー名・ホスト名は中立の固定値で埋め込まれる（#4590）。それ以前にビルドした Image はログを public の issue へ貼る前に作り直す（詳細は同 README）
- initrd: `make guest-initrd-build` で作る（`rustup target add aarch64-unknown-linux-musl` が要る）。出力は `target/guest-initrd/aarch64/initrd.cpio.gz` と `build-info.txt`（`GUEST_INITRD_WITH_RUNTIME=1` で共用 VM 向けの cli・supervisor も入る。#2275）
- どちらの成果物もコミットしない。macOS ホストでのビルド・リンクと VM での起動は未確認である（#1628）
- 配置: plugin-macos は固定の `/usr/local/libexec/fandhe-container/guest/Image`（カーネル）と `/usr/local/libexec/fandhe-container/guest/initrd.img`（initrd。`make guest-initrd-build` の `initrd.cpio.gz` を置く）を読む。差し替える設定は無い（#4691・[plugin-backend-wiring.md](../design/plugin-backend-wiring.md) 4.3「W7 の決定」）。置くには管理者の権限が要る。CLI から plugin へ往復する配線は #4705 の残り。共用 VM の保持役とゲスト向けバイナリの配置は #1906 の判断待ち
- platform-macos の実機前提テスト（`vm_boot` など）では環境変数 `FANDHE_CONTAINER_MACOS_VM_KERNEL` などで渡す（plugin-macos E2E は上の固定の設置場所を読む。`docs/verification/real-machine-tests.md`の「ゲスト資産の用意」を参照）。試験専用で、製品の設定経路ではない

## plugin の配置と信頼性検証

導入場所と信頼性検証（PLUG-11）の要件を次に示す。許可済みハッシュ一覧（次節）に載っていない plugin は拒否される（fail-closed）。

- 導入場所（ファイル名は `fandhe-container-plugin-macos`）:
  - system: `/usr/local/libexec/fandhe-container/plugins`
  - user: `$XDG_DATA_HOME/fandhe-container/plugins`（`XDG_DATA_HOME` が絶対パスのときだけ使う。無ければ `~/Library/Application Support/fandhe-container/plugins`）
  - `PATH` の探索は opt-in のみ（`--plugin-path-search`、または `FANDHE_CONTAINER_PLUGIN_PATH_SEARCH=1`）。候補ごとに警告が出る（#1539・#1863）
- 所有者・モード: ファイル、探索先、`/` までの全祖先が、root か実行ユーザーの所有で、group と other に書き込み権限が無いこと（sticky ビットも例外にしない）。symlink の plugin は実体とその祖先で判定する。探索先と祖先が symlink の場合は拒否する（`/tmp`・`/var` を通るパスは使えない）
- 拡張 ACL: ディレクトリやファイルに拡張 ACL があれば、中身を解釈せずに拒否する。`~/Library` 配下は既定の ACL（`group:everyone deny delete`）で拒否されうる（実機未確認。要確認。確認例: `ls -le <パス>`）
- `/usr/local` が group 書き込み可の環境（古い Homebrew など）では、system の探索先が祖先の検査で拒否される
- 署名後のハッシュ: plugin-macos は Virtualization.framework の entitlement のために署名が要り（上の「entitlement とコード署名」と `docs/verification/real-machine-tests.md` の `codesign` の手順を参照）、署名でバイナリが変わる。許可済みハッシュ一覧に載せる値は署名後のバイナリの sha256 とし、再ビルドと再署名のたびに取り直す（#1539）。plugin-microvm も署名が要るため同様に署名後の sha256 を使う（「microVM（Hypervisor.framework）の entitlement とコード署名」節）
- CLI の失敗: 拒否は `PERMISSION_DENIED`（6）、候補なしは `FAILED_PRECONDITION`（5）。どちらもパス・plugin 名を出力しない固定文言（#1867）
- 未確認: 権限の実態は実機で未確認（#1628・#1923）

## 許可済みハッシュ一覧（PLUG-11）

plugin は、自分のスコープの許可済みハッシュ一覧に sha256 が載っているときだけ起動する（#4697。設計は [plugin-hash-allowlist.md](../design/plugin-hash-allowlist.md)、2026-11-13 に #2231 で承認）。

- 置き場所（固定。フラグ・環境変数・`--root` で変える経路は無い）:
  - system: `/usr/local/libexec/fandhe-container/plugins/allowed-sha256sums`
  - user: `$XDG_DATA_HOME/fandhe-container/plugins/allowed-sha256sums`（`XDG_DATA_HOME` が絶対パスのときだけ。無ければ `~/Library/Application Support/fandhe-container/plugins/allowed-sha256sums`）
- 照合はスコープごと: system の plugin は system の一覧、user の plugin は user の一覧だけで照合する。`PATH` 探索で見つかった候補は登録の前に除く
- 形式: `shasum -a 256`（`sha256sum` 互換）の出力の行。ラベル（ファイル名）部分は照合に使わない
- 一覧ファイルも plugin と同じ所有者・モード・祖先・拡張 ACL の検査を受ける
- 載せる値は署名後のバイナリの sha256 とする（#1539）。再ビルド・再署名のたびに古い行を消して取り直す

system スコープの例（管理者の権限が要る。fandhe-container は実行しない）:

```sh
shasum -a 256 /usr/local/libexec/fandhe-container/plugins/fandhe-container-plugin-macos \
  | sudo tee -a /usr/local/libexec/fandhe-container/plugins/allowed-sha256sums
```

user スコープの例（`XDG_DATA_HOME` を使わない場合）:

```sh
shasum -a 256 ~/Library/Application\ Support/fandhe-container/plugins/fandhe-container-plugin-macos \
  >> ~/Library/Application\ Support/fandhe-container/plugins/allowed-sha256sums
```

- 一覧は呼び出しごとに読み直し、キャッシュしない。書き換えは次のコマンドから効く
- CLI の失敗（どちらもパス・plugin 名を出さない固定文言）:
  - スコープの一覧が無い: `plugin hash allowlist is missing`（`FAILED_PRECONDITION`・5）。一覧が無ければどの plugin も拒否する
  - 一覧が読めない・信頼できない・形式が不正: `plugin hash allowlist is untrusted or malformed`（`PERMISSION_DENIED`・6）

## 状態ルート

macOS には状態ルートの既定が無く（案 A 承認済み・恒久）、`--root` の指定が要る。無ければ `FAILED_PRECONDITION`（#2431・#4665）。`FileStateStore` は所有者・権限（0700）・拡張 ACL の有無を検査する（OCI-5）。

## 判断待ちの一覧

| issue | 内容 | 影響する節 |
| ----- | ---- | ---------- |
| #1906 | 既定方式（常駐 VM の共用）の未決事項 | ゲストカーネルと initrd の用意と配置 |
| #1628 | 実機での最小 VM の起動確認（人間担当） | 全節 |
| #3988 | Apple Silicon 実機での実 Linux ゲストの割り込みと UART の確認（人間担当） | 現状 |
| #4015 | Apple Silicon 実機での level 扱いの SPI と virtio の trigger の既定の確認（人間担当。#3908・#4014 の後） | 現状 |
| #1867 | macOS の信頼性検証の結果を CLI に反映（反映済み） | plugin の配置と信頼性検証 |
| #370 | コマンドをまたいでコンテナを保つ（常駐の plugin） | 現状 |
| #2431 | 状態ルートの既定 | 状態ルート |
