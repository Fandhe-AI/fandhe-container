# ゲスト向け cli・supervisor を入れた initrd のサイズ測定記録

macOS の共用ゲスト VM（既定方式）に入れる CLI（Linux 版）と supervisor を initrd に梱包するスクリプトの拡張（#2275・MAC-4・TASK-191・G8）と、そのサイズの記録。設計は [macos-shared-vm.md](../macos-shared-vm.md) の「ゲスト向けバイナリ」。

## 梱包の配置（実装済み）

`scripts/build-guest-initrd.sh --with-runtime`（環境変数 `GUEST_INITRD_WITH_RUNTIME=1`）で有効になる opt-in。指定しない場合の出力（cpio のバイト列）は従来と同じで、`/init` 1 個だけである。

| パス | 種別 | mode | 所有者 |
| ---- | ---- | ---- | ------ |
| `/init` | file | 0755 | root |
| `/usr/libexec/fandhe-container/fandhe-container` | file（CLI） | 0755 | root |
| `/usr/libexec/fandhe-container/fandhe-container-supervisor` | file | 0755 | root |

- 親ディレクトリ（`usr`・`usr/libexec`・`usr/libexec/fandhe-container`）は 0755・root で、ファイルより先に cpio へ置く（カーネルの initramfs 展開は親のエントリが無いファイルを落とすため）
- CLI は `current_exe()` と同じディレクトリの固定名 `fandhe-container-supervisor` を起動するため、2 つは同じディレクトリに置く。ゲスト内の呼び出し側（#2273・#4658）はこの固定の絶対パスで呼び、`PATH` を探さない
- 特権ランチャー `fandhe-container-launcher` は入れない。CLI の隣にあると rootful 扱いでランチャー経由になるため。ゲスト内の範囲写像は launcher ではなく setuid の `newuidmap`・`newgidmap`（`--newuidmap` / `--newgidmap`。#4660）で行う
- 非特権ユーザーがバイナリを書き換えられないよう、所有者は root・mode は 0755 にする
- 入力は `--cli` / `--supervisor`（両方指定か両方省略）で渡せる。省略時は `aarch64-unknown-linux-musl` で `-p fandhe-container-cli --bin fandhe-container -p fandhe-container-supervisor --bin fandhe-container-supervisor` を 1 回の `cargo build --release --locked` で作る（feature は既定のまま）
- 上限: 入力 1 個 64 MiB、全入力（init・cli・supervisor と、指定時は helper 2 個）の合計 192 MiB。検査（静的リンク・ET_EXEC・aarch64・所有者・書き込み権限）は全入力に同じものを適用する
- `build-info.txt` の既存 8 行の後ろに `runtime`・`cpio_bytes`・`initrd_bytes` と、`--with-runtime` のときは各バイナリの path・sha256・bytes を追記する
- `--newuidmap` / `--newgidmap`（両方指定。`--with-runtime` が必要）は helper を `/usr/bin/` に root・04755 で、`/etc` の `passwd`・`group`・`nsswitch.conf`・`subuid`・`subgid` を root・0644 で入れ、`build-info.txt` に helper の path・sha256 と `subid_range` を追記する。helper も入力の検査と合計サイズの上限に数える

## 実測値

`scripts/build-guest-initrd.sh --with-runtime` の出力（`build-info.txt`）。2026-12-03、rustc 1.100.0、ホスト macOS arm64、リンカ rust-lld、feature は既定。ビルドを含む所要は約 20 秒。

| 項目 | bytes |
| ---- | ----- |
| init | 775,464 |
| cli | 7,083,776 |
| supervisor | 6,128,328 |
| cpio（無圧縮） | 13,988,512 |
| initrd（gzip） | 4,963,061 |

- 3 個とも静的リンクの ET_EXEC（aarch64）で、スクリプトの検査を通った
- 2026-11-13 の計測は `undefined symbol: renameat2` でリンクに失敗していた。core が `renameat2` を `syscall(2)` で発行する形に直して解消した（#4773）
- 測り直すとき: `TMPDIR` をリポ外の領域に向け、`GUEST_INITRD_WITH_RUNTIME=1 scripts/build-guest-initrd.sh --output-dir <新規ディレクトリ>` を実行する

## 未決事項（判断事項）

- initrd に入れるか、データディスクに置くか: 実測値が得られてから判断する（上の表で値は得られた。判断は未了）
- `--with-runtime` を既定にするか: 同上。それまでは opt-in で、既存の実機手順（`/init` だけの initrd）を変えない

## 対象外（追跡先）

- `/etc/passwd` 相当の梱包と降格: #4658
- subordinate ID の梱包と launcher の要否: #4660
- ゲスト内の supervisor 起動モード: #4659
- guest-init からの固定パスでの起動と vsock の中継: #2273
- macOS ホストでのリンク、VM での起動、ゲスト内での実行の確認: #1628・#2282（人間担当）
- 配布を有効にするときの `NOTICE`・third-party licenses の同梱: [licensing](../../../.claude/rules/licensing.md) の「配布物への同梱」に従う
