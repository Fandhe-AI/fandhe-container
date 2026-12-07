# ゲスト initrd 用の newuidmap・newgidmap のビルド

macOS ゲスト VM の initrd に入れる shadow の `newuidmap`・`newgidmap` を、静的リンクの aarch64 実行ファイルとしてビルドする手順です（#4660・SEC-5・CORE-6・MAC-4）。
ゲストの rootless 実行で範囲写像（subuid・subgid）を書くのに使います。
initrd への梱包（setuid の 04755 と `/etc` の subid 一式）は `scripts/build-guest-initrd.sh` の `--newuidmap`・`--newgidmap` が行います。

バイナリはコミットしません。`make ci` と CI は取得も実ビルドも行わず、スタブの自己テストだけを回します。

## 固定している上流

| 項目 | 値 |
| ---- | -- |
| 版 | shadow 4.20.4 |
| URL | `https://github.com/shadow-maint/shadow/releases/download/4.20.4/shadow-4.20.4.tar.xz` |
| sha256 | `639d03cd7821b4086deba50485a1b8041acbb0d1d3c33c20ebd4708e0eeb9bc7` |

値の正は [`source.lock`](source.lock) です。`build.sh` は tarball を sha256 で照合し、合わなければ展開もビルドもしません（`checksum-mismatch`・終了コード 4）。
版を上げるときは `source.lock` の 3 行と、ルートの `NOTICE` の shadow の節を同じ PR で直します。

## ビルドの中身

- `configure --host=aarch64-linux-musl --disable-shared --enable-static --enable-subordinate-ids` で、PAM・audit・SELinux・ACL・nscd・sssd・su などを外します
- `lib/` をビルドした後、`src/` の `newuidmap`・`newgidmap` だけを `LDFLAGS="-all-static -no-pie -Wl,-s"` でリンクします
  - libtool は `-static` を「libtool のライブラリだけ静的」と解釈し、結果が動的リンクになるため `-all-static` を使います
  - 結果は ET_EXEC・PT_INTERP なしの aarch64 実行ファイルで、`scripts/build-guest-initrd.sh` の検査（静的・ET_EXEC・aarch64）に通ります
- `make install` も root も使いません。出力は `newuidmap`・`newgidmap`・`build-info.txt`（版・URL・sha256・ツールチェーン・ターゲット・各バイナリの sha256）です

## 必要なもの

- Linux のホスト（macOS・Windows は `unsupported-os` で終了コード 2）
- `-dumpmachine` が `aarch64-*musl*` を返す C コンパイラ（`--cc` か環境変数 `CC`）。ほかは `toolchain-required` で終了コード 2
- make・tar・xz、取得するなら curl。ビルドに pkg-config と Linux のカーネルヘッダ（`linux/openat2.h`）も要ります

ツールチェーンはリポジトリに固定していません。利用者が用意したものを使い、その版は `build-info.txt` に残ります。

## 使い方

```bash
make guest-subid-build                        # target/guest-subid/<版>/aarch64/ に出力
guest/subid/build.sh --output-dir /path/to/out --cc aarch64-linux-musl-gcc --jobs 8
guest/subid/build.sh --tarball /path/to/shadow-4.20.4.tar.xz   # 取得済みの tarball も同じ sha256 で照合
```

| 引数 | 環境変数 | 内容 |
| ---- | -------- | ---- |
| `--output-dir <dir>` | `GUEST_SUBID_OUTPUT_DIR` | 既定 `target/guest-subid/<版>/aarch64`。空または未存在のディレクトリのみ |
| `--tarball <path>` | `GUEST_SUBID_TARBALL` | 取得済みの tarball を使う |
| `--cc <compiler>` | `CC` | 既定 `cc`。文字種は `[A-Za-z0-9._/+-]`（相対パスは絶対パスにした後で検査するので、作業ディレクトリも空白を含まないこと。外れたら `bad-argument`） |
| `--jobs N` | | 1〜256 |
| `--build-timeout S` | | 既定 1800、1〜21600（make 1 回あたり） |

| 終了コード | 意味 | エラーコードの例 |
| ---------- | ---- | ---------------- |
| 0 | 成功（stdout に出力先を 1 行） | |
| 1 | ビルドの失敗 | `build-failed` |
| 2 | 引数・環境・ツール・ロック・アーカイブ・出力先の不正 | `unsupported-os`・`toolchain-required`・`bad-lock`・`unsafe-archive-entry`・`output-exists` |
| 3 | 期限切れ | `fetch-timeout`・`extract-timeout`・`build-timeout`・`toolchain-timeout` |
| 4 | 完全性の検証失敗（ビルドしない） | `checksum-mismatch` |

自己テストは `make guest-subid-build-selftest` です（スタブの tar.xz・make・コンパイラ・curl のみ）。

### 例: Apple Silicon の Mac から alpine のコンテナで作る

alpine（aarch64）は musl が標準のため、そのままの `cc` が条件を満たします。手順の一例で、リポジトリはこのイメージに依存しません。

```bash
docker run --rm --platform linux/arm64 -v "$PWD":/src -w /src alpine:3.22 \
  sh -c 'apk add --no-cache bash build-base pkgconf linux-headers xz curl && guest/subid/build.sh'
```

## initrd への梱包

```bash
make guest-initrd-build GUEST_INITRD_WITH_RUNTIME=1 \
  GUEST_INITRD_NEWUIDMAP=target/guest-subid/4.20.4/aarch64/newuidmap \
  GUEST_INITRD_NEWGIDMAP=target/guest-subid/4.20.4/aarch64/newgidmap
```

## ライセンスと帰属

- shadow は BSD-3-Clause です（上流の `COPYING`）。上流に NOTICE は無く、ルートの `NOTICE` に著作権表示とライセンス本文を載せています
- 静的リンクした musl libc は MIT です。同じくルートの `NOTICE` に載せています
- GPL のファイル（`src/vipw.c`）はビルドしません
- 配布物（initrd・release の添付）には `LICENSE-APACHE`・`LICENSE-MIT`・`NOTICE` を添えます（`.claude/rules/licensing.md`「配布物への同梱」）
