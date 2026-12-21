# 権限モデルを変えた後に残る展開済み rootfs の手動回収（OCI-7・SEC-5・REPAIR-4）

plugin-cri は、参照の無い展開済み rootfs を `RemoveImage` の後と起動時に消す（`crates/plugin-cri/src/rootfs_reclaim.rs`）。
消し方は、その時点の展開設定の権限モデル（[linux.md](linux.md)「rootless の範囲写像」）で選ぶ。

| 今の権限モデル | 消し方 |
| ---- | ---- |
| 範囲写像（`/etc/subuid`・`/etc/subgid` に自分の行あり） | user namespace の helper がコンテナ内の root として消す |
| 1 対 1 写像（行なし） | plugin プロセスの権限で消す |

## 起きること

範囲写像で展開した木には subuid の範囲が所有するファイルが入る。その後に自分の行を外して 1 対 1 写像へ変えると、
plugin の権限ではそれらを消せず、回収のたびに失敗として残る（逆向き、1 対 1 から範囲写像への変更では、
helper が自分の uid を写すため消せる）。

- 見分け方: stderr の `"event":"rootfs_reclaim"` の行が、再起動や `RemoveImage` のたびに `"level":"warn"` と
  0 でない `"failed"` を出し続ける
- 害: 容量が戻らず、ログが鳴り続ける。展開済みの記録（`unpack-record`）は消す前に外れているため、残った木が
  rootfs として再び使われることは無い

## 自動で消さない理由

- エントリの所有者を見て消し方を選んでも、範囲写像の行を外した後は helper がその ID を写せず、やはり消せない
- 権限の足りない削除を続けると、消せた分だけ消えた半端な木が残る。消せるかが分からないときは残して失敗として数える
  （SEC-5。範囲写像ではホスト権限の削除へ切り替えない）

## 手順

`<state_root>` は plugin-cri の状態ルート（rootless の既定は `$XDG_RUNTIME_DIR/fandhe-container`）。

1. 権限モデルを戻せるなら戻す。`/etc/subuid`・`/etc/subgid` に自分の行を戻して plugin を再起動すると、
   起動時の回収が消す
2. 戻せないときは plugin を止め、`<state_root>/.cri/images/rootfs/reclaim/` の下のエントリだけを root 権限で消す

   ```bash
   sudo rm -rf --one-file-system -- "<state_root>/.cri/images/rootfs/reclaim/<64 桁の hex>"
   ```

   - `reclaim/` の下は名前を外し終えた木だけで、どのイメージ・コンテナからも参照されない
   - `rootfs/sha256/` の下は使用中の木を含むため、手で消さない
