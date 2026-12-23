# 分離の方式の指定（`--isolation`・TOML の `isolation`）

コンテナを動かす分離の方式の選び方と、OS ごとの現状の挙動（#2283・CLI-1・STACK-1・MAC-4・MVM-1・WIN-1・TASK-191）。

## 書き方

- CLI: `create --isolation <shared-vm|vm>`、または `create --isolation=<shared-vm|vm>`。1 回まで
- TOML: `[services.<name>]` の下の `isolation = "shared-vm"` / `isolation = "vm"`。`up` が子の `create` へ `--isolation` として渡す
- 省くと各 OS の既定。値は小文字の 2 つだけで、ほかの綴り・重複・値なしは `INVALID_ARGUMENT`（TOML は読み込みで失敗）

## OS ごとの挙動

| OS | 省略（既定） | `shared-vm` | `vm` |
| -- | ------------ | ----------- | ---- |
| macOS | 常駐 VM 共用（保持役への中継） | 既定と同じ | 1 コンテナ = 1 VM（ID ごとの容量 1 の保持役へ中継。[構成](../design/macos-isolation-vm.md)） |
| Linux | 通常のコンテナ実行 | `UNIMPLEMENTED`（対象外） | `UNIMPLEMENTED`（MVM-1 の microVM。#5438） |
| Windows | WSL2 の構成 | 既定と同じ | `UNIMPLEMENTED` |

- `UNIMPLEMENTED` は終了コード 8・固定文言 `isolation mode is not implemented on this platform`。`create` は状態ルートを作る前に、`up` は最初のサービスを起動する前に返す
- Windows はホストの cli がゲストの Linux の cli へ中継し、ゲストが判定する。補助は `wsl.exe` へ内部用の印 `FANDHE_CONTAINER_INTERNAL_WINDOWS_HOST_RELAY=1` を `WSLENV` で渡し、ゲストは印があるときだけ `shared-vm` を既定と同じ意味で受ける（`create`・`up` とも。#5439・WIN-1）
- `up` は今は Linux（と Windows のゲスト）だけで動く。macOS の `up` は isolation を見る前に `UNIMPLEMENTED`
- macOS の `vm` は 1 つの `--root` に同時に 16 個まで。達すると `create` は `RESOURCE_EXHAUSTED`（終了コード 10）で何も作らない。`delete` で 1 つ減らせば作れる（[数え方](../design/macos-isolation-vm.md#数の上限)）
- macOS では同じ ID を `vm` と既定（`shared-vm`）の両方に作れない。もう一方の経路に在れば `create` は `ALREADY_EXISTS`（終了コード 4）。大文字小文字だけ違う ID も、どちらかの経路に bundle か vm 用ディレクトリが在れば同じ（既定の経路に登録だけが残った物は、`vm` の `create` だけが断る）
