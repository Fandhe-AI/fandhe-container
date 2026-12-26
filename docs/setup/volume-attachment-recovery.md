# 使われていない attach の記録の手動削除（CRI-7・STACK-8・SEC-1）

`up` と `down` は、別のホストで付けた attach の記録と、確かめられない記録を外さない
（判定と、同じホストでも断る場面は [stack-up-wiring.md](../design/stack-up-wiring.md)「ホストの見分け方」。#5966）。
使っているコンテナがもう無いときだけ、次の手順で記録を消す。

## 見分け方

stderr に次の `message` が出る。`of` の後がボリューム、末尾がコンテナの ID（`<project>.<service>`）。

```text
attachments of shop.db were recorded on another host or cannot be verified; see docs/setup/volume-attachment-recovery.md (volumes): shop.web
```

ホームを共有する別のホストで `up` したものなら、そのホストで `down` する。手では消さない。

## 手順

使用中の記録を消すと、`down --volumes` と `volume rm` がそのボリュームの中身を消せてしまう。1 を確かめられなければ消さない。

1. 先に、ホームを共有するすべてのホストで、`fandhe-container list` にその ID のコンテナが無く、プロセスも残っていないことを
   確かめる。`--root` を変えて使っているなら、その状態ルートごとに見る
2. `message` に出たボリュームの置き場で、その ID の記録を探す

   ```bash
   dir="${XDG_DATA_HOME:-$HOME/.local/share}/fandhe-container/volumes/shop.db/_attachments"
   grep -lF '"container_id":"shop.web"' "$dir"/*
   ```

   ボリュームは `--root` をまたいで共有される。中身の `state_root` が、断られた `up`・`down` の状態ルートと同じ記録だけを対象にする。
   何も出なければ、記録が壊れている。空の記録は次で探す。空でもなければ、`$dir` のファイルを 1 つずつ見る

   ```bash
   find "$dir" -type f -size 0
   ```

   空・壊れた記録からは、どのコンテナのものか分からない。そのボリュームを使うコンテナがどのホストにも無いと確かめてから消す

3. 見つかったファイルだけを、名前を確かめて `rm -i` で消す。ボリュームの `_data/` と、ほかの記録には触れない
4. `up` か `down` をやり直す
